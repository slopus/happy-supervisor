//! Consent-gated, one-shot personal inference. No command runtime or tool execution.
#![forbid(unsafe_code)]
mod request;
mod response;

use happy_transport::protocol::InferenceProvider;
use reqwest::header::{ACCEPT, HeaderValue};
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const DEADLINE: Duration = Duration::from_secs(600);
const CODEX: &str = "https://chatgpt.com/backend-api/codex/responses";

pub struct Adapters {
    local: Option<(SocketAddr, Option<String>)>,
    slots: Arc<Semaphore>,
}

impl Adapters {
    /// No credential probing or endpoint discovery. Only local non-secret configuration.
    pub fn personal() -> Self {
        let local = std::env::var("HAPPY_INFERENCE_OPENAI_ADDR")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|a: &SocketAddr| a.ip().is_loopback() && a.port() != 0)
            .map(|a| (a, std::env::var("HAPPY_INFERENCE_OPENAI_MODEL").ok()))
            .filter(|(_, m)| m.as_deref().is_none_or(request::model));
        Self {
            local,
            slots: Arc::new(Semaphore::new(4)),
        }
    }

    pub fn providers(&self) -> Vec<InferenceProvider> {
        let mut out = vec![InferenceProvider::Codex];
        if self.local.is_some() {
            out.push(InferenceProvider::Openai);
        }
        out
    }

    pub fn request(&self, provider: InferenceProvider) -> Option<Request> {
        let target = match provider {
            InferenceProvider::Codex => Target::Codex,
            InferenceProvider::Openai => {
                let (addr, model) = self.local.clone()?;
                Target::Local(addr, model)
            }
        };
        Some(Request {
            target,
            _permit: self.slots.clone().try_acquire_owned().ok()?,
        })
    }
}

enum Target {
    Codex,
    Local(SocketAddr, Option<String>),
    #[cfg(test)]
    MockCodex(SocketAddr, PathBuf),
}
pub struct Request {
    target: Target,
    _permit: OwnedSemaphorePermit,
}

#[derive(Deserialize)]
struct Login {
    auth_mode: Option<String>,
    tokens: Tokens,
}
#[derive(Deserialize)]
struct Tokens {
    access_token: String,
    account_id: String,
}

async fn tokens(path: PathBuf) -> Option<Tokens> {
    let meta = tokio::fs::symlink_metadata(&path).await.ok()?;
    if !meta.is_file() || meta.len() > 65536 {
        return None;
    }
    let mut bytes = Vec::new();
    tokio::fs::File::open(path)
        .await
        .ok()?
        .take(65537)
        .read_to_end(&mut bytes)
        .await
        .ok()?;
    if bytes.len() > 65536 {
        return None;
    }
    let login: Login = serde_json::from_slice(&bytes).ok()?;
    if login
        .auth_mode
        .as_deref()
        .is_some_and(|mode| mode != "chatgpt")
        || login.tokens.access_token.is_empty()
        || login.tokens.account_id.is_empty()
    {
        return None;
    }
    Some(login.tokens)
}

impl Request {
    pub async fn serve(self, mut pipe: DuplexStream) {
        let status =
            match tokio::time::timeout(Duration::from_secs(30), request::read(&mut pipe)).await {
                Ok(Some(mut body)) => match self.send(&mut body).await {
                    Ok((res, login)) => {
                        response::stream(&mut pipe, res, login.as_ref()).await;
                        return;
                    }
                    Err(status) => status,
                },
                _ => "400 Bad Request",
            };
        let _ = pipe
            .write_all(
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await;
    }

    async fn send(
        &self,
        body: &mut serde_json::Value,
    ) -> Result<(reqwest::Response, Option<Tokens>), &'static str> {
        const UNAVAILABLE: &str = "502 Bad Gateway";
        const AUTH: &str = "401 Unauthorized";
        let (url, login) = match &self.target {
            Target::Local(addr, model) => {
                if let Some(name) = model {
                    body["model"] = name.clone().into();
                }
                (format!("http://{addr}/v1/responses"), None)
            }
            Target::Codex => {
                let home = std::env::var_os("CODEX_HOME")
                    .map(PathBuf::from)
                    .or_else(|| std::env::home_dir().map(|p| p.join(".codex")))
                    .filter(|p| p.is_absolute())
                    .ok_or(AUTH)?;
                (
                    CODEX.to_owned(),
                    Some(tokens(home.join("auth.json")).await.ok_or(AUTH)?),
                )
            }
            #[cfg(test)]
            Target::MockCodex(addr, path) => (
                format!("http://{addr}/backend-api/codex/responses"),
                Some(tokens(path.clone()).await.ok_or(AUTH)?),
            ),
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(90))
            .build()
            .map_err(|_| UNAVAILABLE)?;
        let mut request = client
            .post(url)
            .header(ACCEPT, "text/event-stream")
            .json(body);
        if let Some(login) = &login {
            let mut account = HeaderValue::from_str(&login.account_id).map_err(|_| AUTH)?;
            account.set_sensitive(true);
            request = request
                .bearer_auth(&login.access_token)
                .header("chatgpt-account-id", account)
                .header("originator", "happy_supervisor")
                .header(
                    "user-agent",
                    concat!("happy-supervisor/", env!("CARGO_PKG_VERSION")),
                );
        }
        let res = request.send().await.map_err(|_| UNAVAILABLE)?;
        match res.status().as_u16() {
            200 if res
                .headers()
                .get("content-type")
                .and_then(|s| s.to_str().ok())
                .is_some_and(|v| v.split(';').next() == Some("text/event-stream")) =>
            {
                Ok((res, login))
            }
            401 | 403 => Err(AUTH),
            429 => Err("429 Too Many Requests"),
            _ => Err(UNAVAILABLE),
        }
    }
}

#[cfg(test)]
mod tests;
