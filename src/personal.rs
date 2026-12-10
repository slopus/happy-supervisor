//! Personal mode (docs/personal.md): one supervisor an app runs as its user, holding one link per
//! control plane, driven over a control channel of JSON lines on stdin and stdout.
//!
//! Each link is a node of its own: its own state directory under the personal one, credentials,
//! [`client::run_link`] (so its own `link::Session`) and [`Node`](crate::dispatch::Node), so
//! its processes, watches, streams and tunnels are its alone.

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::client::{self, RunExit};
use crate::error::{Error, ErrorKind, Result};
use crate::state::{LinkSettings, StateDir};

/// The longest link ID the app may choose.
const MAX_LINK_ID_BYTES: usize = 256;

/// A link's state, as the app sees it (personal.md, States).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum LinkState {
    /// Dialing, or waiting to redial. `last_error` is why the last attempt failed.
    #[serde(rename_all = "camelCase")]
    Connecting {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_error: Option<String>,
    },
    Connected,
    /// The control plane refused the credential. The link stays stopped.
    Revoked,
    /// The link cannot run.
    Error {
        message: String,
    },
}

/// The link object of the control channel. Never a token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkInfo {
    pub link: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub node_id: String,
    pub endpoint: String,
    #[serde(flatten)]
    pub state: LinkState,
}

/// A request on the control channel, without its `id`. Not `Debug`: `link.add` and
/// `link.token` hold a connect token.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all_fields = "camelCase", deny_unknown_fields)]
enum Op {
    #[serde(rename = "link.add")]
    Add {
        link: String,
        endpoint: String,
        node_id: String,
        token: String,
        #[serde(default)]
        name: Option<String>,
    },
    #[serde(rename = "link.token")]
    Token { link: String, token: String },
    #[serde(rename = "link.remove")]
    Remove { link: String },
    #[serde(rename = "link.list")]
    List {},
}

/// Runs personal mode on this process's stdin and stdout until stdin ends or `stop` resolves.
/// Takes the state directory's lock first.
pub async fn run(
    state: StateDir,
    links: Links,
    stop: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    serve(state, links, stdin, tokio::io::stdout(), stop).await
}

/// How many links one process holds (personal.md, Links).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Links {
    /// The default: one, so an app runs a process per control plane.
    One,
    /// `--multi-link`: any number.
    Many,
}

/// [`run`] over any reader and writer, for tests.
pub async fn serve(
    state: StateDir,
    limit: Links,
    input: impl AsyncBufRead + Unpin + Send + 'static,
    mut output: impl AsyncWrite + Unpin + Send + 'static,
    stop: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let (installation_id, stored, _lock) = {
        let state = state.clone();
        tokio::task::spawn_blocking(move || {
            let lock = state.lock()?;
            Ok::<_, Error>((state.installation_id()?, state.links()?, lock))
        })
        .await
        .map_err(|err| Error::new(ErrorKind::Io, err.to_string()))??
    };
    let (lines, mut to_write) = mpsc::unbounded_channel::<Json>();
    let writer = tokio::spawn(async move {
        while let Some(line) = to_write.recv().await {
            let mut text = line.to_string();
            text.push('\n');
            if output.write_all(text.as_bytes()).await.is_err() || output.flush().await.is_err() {
                break;
            }
        }
    });
    let hub = Arc::new(Hub {
        root: state,
        limit,
        links: Mutex::new(BTreeMap::new()),
        adding: Mutex::new(HashSet::new()),
        lines,
    });
    for (state, settings) in stored {
        hub.start(state, settings, None);
    }
    let links = hub.list().await;
    hub.send(json!({
        "event": "ready",
        "version": crate::VERSION,
        "installationId": installation_id,
        "links": links,
    }));

    let mut input = input.lines();
    let mut requests = tokio::task::JoinSet::new();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            line = input.next_line() => match line {
                Ok(Some(line)) if line.trim().is_empty() => {}
                Ok(Some(line)) => {
                    let hub = hub.clone();
                    requests.spawn(async move { hub.request(&line).await });
                }
                Ok(None) => break,
                Err(err) => {
                    tracing::warn!("the control channel failed: {err}");
                    break;
                }
            },
            Some(_) = requests.join_next(), if !requests.is_empty() => {}
            () = &mut stop => break,
        }
    }
    requests.shutdown().await;
    hub.stop_all().await;
    drop(hub);
    let _ = writer.await;
    Ok(())
}

/// Every link of the process, and the control channel's output.
struct Hub {
    root: StateDir,
    limit: Links,
    links: Mutex<BTreeMap<String, Running>>,
    /// Link IDs a `link.add` is joining.
    adding: Mutex<HashSet<String>>,
    lines: mpsc::UnboundedSender<Json>,
}

/// One running link.
struct Running {
    state: StateDir,
    settings: LinkSettings,
    /// Connect tokens for the link, each used once (personal.md, Connect tokens).
    tokens: mpsc::UnboundedSender<String>,
    status: watch::Receiver<LinkState>,
    /// Dropping it stops the link.
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
    reporter: JoinHandle<()>,
}

impl Hub {
    fn send(&self, line: Json) {
        let _ = self.lines.send(line);
    }

    /// Starts serving a stored link, with `token` for its first connection when the app gave
    /// one.
    fn start(self: &Arc<Self>, state: StateDir, settings: LinkSettings, token: Option<String>) {
        let (status_tx, status) = watch::channel(LinkState::Connecting { last_error: None });
        let (tokens, next) = mpsc::unbounded_channel();
        if let Some(token) = token {
            let _ = tokens.send(token);
        }
        let ask = {
            let (lines, link) = (self.lines.clone(), settings.link.clone());
            Box::new(move || {
                let _ = lines.send(json!({ "event": "tokenNeeded", "link": link }));
            })
        };
        let app = client::AppAuth {
            endpoint: settings.endpoint.clone(),
            node_id: settings.node_id.clone(),
            tokens: next,
            ask,
        };
        let (stop, stopped) = oneshot::channel::<()>();
        let task = {
            let state = state.clone();
            let link = settings.link.clone();
            tokio::spawn(async move {
                let stopped = async {
                    let _ = stopped.await;
                };
                match client::run_link(state, app, status_tx, stopped).await {
                    Ok(RunExit::Revoked) => tracing::warn!("link {link:?} was revoked"),
                    Ok(RunExit::Interrupted) => {}
                    Err(err) => tracing::error!("link {link:?} stopped: {err}"),
                }
            })
        };
        let reporter = {
            let (hub, mut status, link) =
                (Arc::downgrade(self), status.clone(), settings.link.clone());
            tokio::spawn(async move {
                while status.changed().await.is_ok() {
                    let Some(hub) = hub.upgrade() else { return };
                    if let Some(info) = hub.info(&link).await {
                        hub.send(json!({ "event": "link", "link": info }));
                    }
                }
            })
        };
        let running = Running {
            state,
            settings: settings.clone(),
            tokens,
            status,
            stop,
            task,
            reporter,
        };
        lock(&self.links).insert(settings.link, running);
    }

    /// Handles one request line and writes its reply.
    async fn request(self: &Arc<Self>, line: &str) {
        let (id, result): (Json, Result<Json, Refusal>) = match serde_json::from_str::<Json>(line) {
            Ok(Json::Object(mut request)) => {
                let id = request.remove("id").unwrap_or(Json::Null);
                let result = match id {
                    Json::String(_) | Json::Number(_) => {
                        match serde_json::from_value::<Op>(Json::Object(request)) {
                            Ok(op) => self.perform(op).await,
                            Err(err) => Err(Error::invalid_params(err.to_string()).into()),
                        }
                    }
                    _ => Err(
                        Error::invalid_params("a request needs an id, a string or a number").into(),
                    ),
                };
                (id, result)
            }
            Ok(_) => (
                Json::Null,
                Err(Error::invalid_params("a request is a JSON object").into()),
            ),
            Err(_) => (
                Json::Null,
                Err(Error::invalid_params("a request is one line of JSON").into()),
            ),
        };
        self.send(match result {
            Ok(ok) => json!({ "id": id, "ok": ok }),
            Err(error) => json!({ "id": id, "error": error.to_json() }),
        });
    }

    async fn perform(self: &Arc<Self>, op: Op) -> Result<Json, Refusal> {
        match op {
            Op::Add {
                link,
                endpoint,
                node_id,
                token,
                name,
            } => {
                let settings = LinkSettings {
                    link,
                    endpoint,
                    node_id,
                    name,
                };
                let info = self.add(settings, token).await?;
                Ok(json!({ "link": info }))
            }
            Op::Token { link, token } => {
                let links = lock(&self.links);
                let running = links.get(&link).ok_or_else(|| unknown(&link))?;
                let _ = running.tokens.send(token);
                Ok(json!({}))
            }
            Op::Remove { link } => {
                self.remove(&link).await?;
                Ok(json!({}))
            }
            Op::List {} => Ok(json!({ "links": self.list().await })),
        }
    }

    /// `link.add`: stores the link's settings, nothing secret, and starts it with `token`.
    async fn add(
        self: &Arc<Self>,
        settings: LinkSettings,
        token: String,
    ) -> Result<LinkInfo, Refusal> {
        let link = settings.link.clone();
        if link.is_empty() || link.len() > MAX_LINK_ID_BYTES {
            return Err(Error::invalid_params(format!(
                "a link ID is 1 to {MAX_LINK_ID_BYTES} bytes"
            ))
            .into());
        }
        crate::enroll::check_url(&settings.endpoint, "wss", "ws")?;
        let node_id = &settings.node_id;
        if node_id.is_empty()
            || node_id.len() > MAX_LINK_ID_BYTES
            || node_id.chars().any(char::is_control)
        {
            return Err(Error::invalid_params(format!(
                "a node ID is 1 to {MAX_LINK_ID_BYTES} bytes without control characters"
            ))
            .into());
        }
        let in_use = || {
            Error::new(
                ErrorKind::AlreadyExists,
                format!("the link {link:?} exists; remove it first"),
            )
        };
        {
            let links = lock(&self.links);
            let mut adding = lock(&self.adding);
            if links.contains_key(&link) || adding.contains(&link) {
                return Err(in_use().into());
            }
            if self.limit == Links::One && !(links.is_empty() && adding.is_empty()) {
                return Err(Refusal::LinkLimit);
            }
            adding.insert(link.clone());
        }
        let root = self.root.clone();
        let stored = settings.clone();
        let added = blocking(move || {
            let staged = root.stage_link()?;
            let committed = root.commit_link(&staged, &stored);
            if committed.is_err() {
                let _ = staged.remove_link();
            }
            committed
        })
        .await;
        lock(&self.adding).remove(&link);
        self.start(added?, settings, Some(token));
        let info = self.info(&link).await.ok_or_else(|| {
            Error::not_found(format!("the link {link:?} was removed while it was added"))
        })?;
        self.send(json!({ "event": "link", "link": info }));
        Ok(info)
    }

    /// `link.remove`: stops the link, which says `bye` and kills its commands, then deletes its
    /// state.
    async fn remove(&self, link: &str) -> Result<()> {
        let running = lock(&self.links)
            .remove(link)
            .ok_or_else(|| unknown(link))?;
        let state = running.stop().await;
        blocking(move || state.remove_link()).await?;
        self.send(json!({ "event": "linkRemoved", "link": link }));
        Ok(())
    }

    async fn list(&self) -> Vec<LinkInfo> {
        let ids: Vec<String> = lock(&self.links).keys().cloned().collect();
        let mut infos = Vec::new();
        for id in ids {
            if let Some(info) = self.info(&id).await {
                infos.push(info);
            }
        }
        infos
    }

    /// The link object of a running link, or `None` once removed.
    async fn info(&self, link: &str) -> Option<LinkInfo> {
        let links = lock(&self.links);
        let running = links.get(link)?;
        let settings = &running.settings;
        Some(LinkInfo {
            link: link.to_owned(),
            name: settings.name.clone(),
            node_id: settings.node_id.clone(),
            endpoint: settings.endpoint.clone(),
            state: running.status.borrow().clone(),
        })
    }

    /// Stops every link, each saying `bye` and killing its commands.
    async fn stop_all(&self) {
        let links = std::mem::take(&mut *lock(&self.links));
        futures_util::future::join_all(links.into_values().map(Running::stop)).await;
    }
}

impl Running {
    /// Stops the link and waits until its commands are killed. Returns its state directory.
    async fn stop(self) -> StateDir {
        drop(self.stop);
        let _ = self.task.await;
        self.reporter.abort();
        self.state
    }
}

/// A control-channel error: an api.md error, or `link_limit`, which only this channel has.
enum Refusal {
    Error(Error),
    /// A second link in a process without `--multi-link`.
    LinkLimit,
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Refusal {
        Refusal::Error(error)
    }
}

impl Refusal {
    fn to_json(&self) -> Json {
        match self {
            Refusal::Error(error) => json!(error),
            Refusal::LinkLimit => json!({
                "kind": "link_limit",
                "message": "this supervisor holds one link; run one per control plane, or start \
                            it with --multi-link",
            }),
        }
    }
}

fn unknown(link: &str) -> Error {
    Error::not_found(format!("no link {link:?}"))
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| Error::new(ErrorKind::Io, format!("a blocking task failed: {err}")))?
}
