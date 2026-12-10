//! Personal mode (docs/personal.md): one supervisor an app runs as its user, holding one link per
//! control plane, driven over a control channel of JSON lines on stdin and stdout.
//!
//! Each link is a node of its own: its own state directory under the personal one, credentials,
//! [`client::run_link`] (so its own `link::Session`) and [`Node`](crate::dispatch::Node), so
//! its processes, watches, streams and tunnels are its alone.

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::client::{self, RunExit};
use crate::error::{Error, ErrorKind, Result};
use crate::protocol::PersonalInfo;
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

/// The link object of the control channel. Never the node token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkInfo {
    pub link: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub credential_discovery: bool,
    #[serde(flatten)]
    pub state: LinkState,
}

/// A request on the control channel, without its `id`. Not `Debug`: `link.add` holds a join
/// token.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all_fields = "camelCase", deny_unknown_fields)]
enum Op {
    #[serde(rename = "link.add")]
    Add {
        link: String,
        join_url: String,
        join_token: String,
        #[serde(default)]
        name: Option<String>,
        credential_discovery: bool,
    },
    #[serde(rename = "link.update")]
    Update {
        link: String,
        credential_discovery: bool,
    },
    #[serde(rename = "link.remove")]
    Remove { link: String },
    #[serde(rename = "link.list")]
    List {},
}

/// Runs personal mode on this process's stdin and stdout until stdin ends or `stop` resolves.
/// Takes the state directory's lock first.
pub async fn run(state: StateDir, stop: impl Future<Output = ()> + Send + 'static) -> Result<()> {
    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    serve(state, stdin, tokio::io::stdout(), stop).await
}

/// [`run`] over any reader and writer, for tests.
pub async fn serve(
    state: StateDir,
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
        links: Mutex::new(BTreeMap::new()),
        adding: Mutex::new(HashSet::new()),
        lines,
    });
    for (state, settings) in stored {
        hub.start(state, settings);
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
    links: Mutex<BTreeMap<String, Running>>,
    /// Link IDs a `link.add` is joining.
    adding: Mutex<HashSet<String>>,
    lines: mpsc::UnboundedSender<Json>,
}

/// One running link.
struct Running {
    state: StateDir,
    credential_discovery: Arc<AtomicBool>,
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

    /// Starts serving a stored link, and reports each change of its state as a `link` event.
    fn start(self: &Arc<Self>, state: StateDir, settings: LinkSettings) {
        let credential_discovery = Arc::new(AtomicBool::new(settings.credential_discovery));
        let (status_tx, status) = watch::channel(LinkState::Connecting { last_error: None });
        let (stop, stopped) = oneshot::channel::<()>();
        let task = {
            let (state, allowed) = (state.clone(), credential_discovery.clone());
            let link = settings.link.clone();
            tokio::spawn(async move {
                let stopped = async {
                    let _ = stopped.await;
                };
                match client::run_link(state, allowed, status_tx, stopped).await {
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
            credential_discovery,
            status,
            stop,
            task,
            reporter,
        };
        lock(&self.links).insert(settings.link, running);
    }

    /// Handles one request line and writes its reply.
    async fn request(self: &Arc<Self>, line: &str) {
        let (id, result) = match serde_json::from_str::<Json>(line) {
            Ok(Json::Object(mut request)) => {
                let id = request.remove("id").unwrap_or(Json::Null);
                let result = match id {
                    Json::String(_) | Json::Number(_) => {
                        match serde_json::from_value::<Op>(Json::Object(request)) {
                            Ok(op) => self.perform(op).await,
                            Err(err) => Err(Error::invalid_params(err.to_string())),
                        }
                    }
                    _ => Err(Error::invalid_params(
                        "a request needs an id, a string or a number",
                    )),
                };
                (id, result)
            }
            Ok(_) => (
                Json::Null,
                Err(Error::invalid_params("a request is a JSON object")),
            ),
            Err(_) => (
                Json::Null,
                Err(Error::invalid_params("a request is one line of JSON")),
            ),
        };
        self.send(match result {
            Ok(ok) => json!({ "id": id, "ok": ok }),
            Err(error) => json!({ "id": id, "error": error }),
        });
    }

    async fn perform(self: &Arc<Self>, op: Op) -> Result<Json> {
        match op {
            Op::Add {
                link,
                join_url,
                join_token,
                name,
                credential_discovery,
            } => {
                let info = self
                    .add(link, &join_url, &join_token, name, credential_discovery)
                    .await?;
                Ok(json!({ "link": info }))
            }
            Op::Update {
                link,
                credential_discovery,
            } => {
                let info = self.update(&link, credential_discovery).await?;
                Ok(json!({ "link": info }))
            }
            Op::Remove { link } => {
                self.remove(&link).await?;
                Ok(json!({}))
            }
            Op::List {} => Ok(json!({ "links": self.list().await })),
        }
    }

    /// `link.add`: joins into a staged directory, puts it in place, and starts the link.
    async fn add(
        self: &Arc<Self>,
        link: String,
        join_url: &str,
        join_token: &str,
        name: Option<String>,
        credential_discovery: bool,
    ) -> Result<LinkInfo> {
        if link.is_empty() || link.len() > MAX_LINK_ID_BYTES {
            return Err(Error::invalid_params(format!(
                "a link ID is 1 to {MAX_LINK_ID_BYTES} bytes"
            )));
        }
        let in_use = || {
            Error::new(
                ErrorKind::AlreadyExists,
                format!("the link {link:?} exists; remove it first"),
            )
        };
        if lock(&self.links).contains_key(&link) || !lock(&self.adding).insert(link.clone()) {
            return Err(in_use());
        }
        let added = self
            .join(&link, join_url, join_token, name, credential_discovery)
            .await;
        lock(&self.adding).remove(&link);
        let (state, settings) = added?;
        self.start(state, settings);
        let info = self.info(&link).await.ok_or_else(|| {
            Error::not_found(format!("the link {link:?} was removed while it was added"))
        })?;
        self.send(json!({ "event": "link", "link": info }));
        Ok(info)
    }

    async fn join(
        &self,
        link: &str,
        join_url: &str,
        join_token: &str,
        name: Option<String>,
        credential_discovery: bool,
    ) -> Result<(StateDir, LinkSettings)> {
        let root = self.root.clone();
        let staged = blocking(move || root.stage_link()).await?;
        let personal = PersonalInfo {
            credential_discovery,
        };
        let joined =
            crate::enroll::join_with(join_url, join_token, name, Some(personal), &staged).await;
        let settings = LinkSettings {
            link: link.to_owned(),
            credential_discovery,
        };
        let root = self.root.clone();
        let stored = settings.clone();
        let committed = blocking(move || {
            let committed = joined.and_then(|_| root.commit_link(&staged, &stored));
            if committed.is_err() {
                let _ = staged.remove_link();
            }
            committed
        })
        .await?;
        Ok((committed, settings))
    }

    /// `link.update`: stores the link's consent and applies it from the next command on.
    async fn update(&self, link: &str, credential_discovery: bool) -> Result<LinkInfo> {
        let (state, allowed) = {
            let links = lock(&self.links);
            let running = links.get(link).ok_or_else(|| unknown(link))?;
            (running.state.clone(), running.credential_discovery.clone())
        };
        let settings = LinkSettings {
            link: link.to_owned(),
            credential_discovery,
        };
        blocking(move || state.store_link_settings(&settings)).await?;
        let changed = allowed.swap(credential_discovery, Ordering::SeqCst) != credential_discovery;
        let info = self.info(link).await.ok_or_else(|| unknown(link))?;
        if changed {
            self.send(json!({ "event": "link", "link": info }));
        }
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

    /// The link object of a running link, its credentials read again, or `None` once removed.
    async fn info(&self, link: &str) -> Option<LinkInfo> {
        let (state, allowed, status) = {
            let links = lock(&self.links);
            let running = links.get(link)?;
            (
                running.state.clone(),
                running.credential_discovery.load(Ordering::SeqCst),
                running.status.borrow().clone(),
            )
        };
        let credentials = blocking(move || state.credentials()).await.ok().flatten();
        Some(LinkInfo {
            link: link.to_owned(),
            name: credentials.as_ref().map(|c| c.name.clone()),
            node_id: credentials.as_ref().map(|c| c.node_id.clone()),
            endpoint: credentials.map(|c| c.endpoint),
            credential_discovery: allowed,
            state: status,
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
