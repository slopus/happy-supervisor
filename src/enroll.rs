//! Joining a control plane (docs/api.md, Joining and credentials). Owned by the transport
//! track; the scaffold froze the signature.

use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper_util::rt::TokioIo;
use url::Url;

use crate::error::{Error, ErrorKind, Result};
use crate::protocol::{JoinError, JoinRequest, JoinResponse};
use crate::state::{Credentials, StateDir};
use crate::tailcat;

const JOIN_TIMEOUT: Duration = Duration::from_secs(60);
/// A join response over Tailcat is a few hundred bytes.
const MAX_RESPONSE_BYTES: usize = 1 << 20;

/// Exchanges a join token at the full join endpoint `url` for node credentials, and stores
/// them. `name` defaults to the hostname.
pub async fn join(
    url: &str,
    token: &str,
    name: Option<String>,
    state: &StateDir,
) -> Result<Credentials> {
    let url = check_url(url, "https", "http")?;
    let info = {
        let state = state.clone();
        tokio::task::spawn_blocking(move || {
            let installation_id = state.installation_id()?;
            let sandbox = crate::sandbox::probe();
            let identity = crate::identity::Identity::open(&state)?;
            Ok::<_, Error>(crate::node_info::collect(
                &installation_id,
                name.as_deref(),
                &sandbox,
                &identity,
            ))
        })
        .await
        .map_err(|err| Error::new(ErrorKind::Io, format!("node info collection failed: {err}")))??
    };
    let request = JoinRequest {
        join_token: token.to_string(),
        installation_id: info.installation_id.clone(),
        name: info.name.clone(),
        info,
    };

    let (status, body) = if url.scheme() == tailcat::SCHEME {
        post_over_tailcat(&url, &request, state).await?
    } else {
        post(&url, &request).await?
    };
    if status != StatusCode::OK {
        let reason = serde_json::from_slice::<JoinError>(&body)
            .map(|e| format!(": {}", e.error))
            .unwrap_or_default();
        return Err(match status.as_u16() {
            401 | 403 => Error::new(
                ErrorKind::PermissionDenied,
                format!("the join token is invalid, expired or spent ({status}){reason}"),
            ),
            _ => Error::new(ErrorKind::Io, format!("join failed with {status}{reason}")),
        });
    }
    let joined: JoinResponse = serde_json::from_slice(&body).map_err(|err| {
        Error::new(
            ErrorKind::Io,
            format!(
                "bad join response from {}: {err}",
                tailcat::shown(url.as_str())
            ),
        )
    })?;
    check_url(&joined.endpoint, "wss", "ws")?;

    let credentials = Credentials {
        endpoint: joined.endpoint,
        node_id: joined.node_id,
        node_token: joined.node_token,
        name: request.name,
    };
    let stored = credentials.clone();
    let state = state.clone();
    tokio::task::spawn_blocking(move || state.store_credentials(&stored))
        .await
        .map_err(|err| Error::new(ErrorKind::Io, format!("storing credentials failed: {err}")))??;
    Ok(credentials)
}

fn join_failed(url: &Url, err: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorKind::Io,
        format!(
            "join request to {} failed: {err}",
            tailcat::shown(url.as_str())
        ),
    )
}

/// `POST url` over HTTPS, or HTTP to a loopback host. Redirects are not followed.
async fn post(url: &Url, request: &JoinRequest) -> Result<(StatusCode, Bytes)> {
    let client = reqwest::Client::builder()
        .timeout(JOIN_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| Error::new(ErrorKind::Io, format!("cannot start HTTPS: {err}")))?;
    let response = client
        .post(url.clone())
        .json(request)
        .send()
        .await
        .map_err(|err| {
            Error::new(
                ErrorKind::Io,
                format!("join request to {url} failed: {err}"),
            )
        })?;
    let status = response.status();
    let body = response
        .bytes()
        .await
        .map_err(|err| Error::new(ErrorKind::Io, format!("join response from {url}: {err}")))?;
    Ok((status, body))
}

/// The same request over Tailcat, as HTTP/1.1: Tailcat encrypts the stream, and its address
/// proves the server.
async fn post_over_tailcat(
    url: &Url,
    request: &JoinRequest,
    state: &StateDir,
) -> Result<(StatusCode, Bytes)> {
    let body = serde_json::to_vec(request).map_err(|err| join_failed(url, err))?;
    let exchange = async {
        let (io, host, target) = crate::ws::connect(url, Some(&state.hidden_dir())).await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|err| format!("HTTP: {err}"))?;
        tokio::spawn(connection);
        let request = Request::post(target)
            .header(header::HOST, host)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|err| format!("bad request: {err}"))?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|err| format!("HTTP: {err}"))?;
        let status = response.status();
        let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|err| format!("reading the response: {err}"))?;
        Ok::<_, String>((status, body.to_bytes()))
    };
    tokio::time::timeout(JOIN_TIMEOUT, exchange)
        .await
        .map_err(|_| join_failed(url, "timed out"))?
        .map_err(|err| join_failed(url, err))
}

/// Parses a control-plane URL: `secure` and `tailcat` always, `plain` only to a loopback host, and
/// never with user credentials in it (api.md, Joining and credentials).
pub(crate) fn check_url(url: &str, secure: &str, plain: &str) -> Result<Url> {
    let parsed = Url::parse(url).map_err(|err| {
        Error::invalid_params(format!("bad URL {:?}: {err}", tailcat::shown(url)))
    })?;
    if parsed.scheme() == tailcat::SCHEME {
        tailcat::check(&parsed).map_err(|err| {
            Error::invalid_params(format!("bad URL {:?}: {err}", tailcat::shown(url)))
        })?;
        return Ok(parsed);
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::invalid_params(format!(
            "the URL {url:?} carries credentials"
        )));
    }
    let loopback = match parsed.host() {
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    let scheme = parsed.scheme();
    if scheme == secure || (scheme == plain && loopback) {
        Ok(parsed)
    } else {
        Err(Error::invalid_params(format!(
            "the URL {url:?} must be {secure}:// ({plain}:// only to a loopback host)"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_secure_unless_loopback() {
        for ok in [
            "https://control.example.com/api/nodes/join",
            "http://127.0.0.1:8080/join",
            "http://localhost/join",
            "http://[::1]:9/join",
        ] {
            assert!(check_url(ok, "https", "http").is_ok(), "{ok}");
        }
        assert!(check_url("wss://edge.example.com/c", "wss", "ws").is_ok());
        assert!(check_url("ws://127.0.0.2:1/c", "wss", "ws").is_ok());

        assert_eq!(
            check_url("http://control.example.com/join", "https", "http")
                .unwrap_err()
                .message,
            r#"the URL "http://control.example.com/join" must be https:// (http:// only to a loopback host)"#
        );
        assert!(check_url("ws://10.0.0.1/c", "wss", "ws").is_err());
        assert!(check_url("https://edge.example.com/c", "wss", "ws").is_err());
        assert_eq!(
            check_url("https://u:p@control.example.com/join", "https", "http")
                .unwrap_err()
                .message,
            r#"the URL "https://u:p@control.example.com/join" carries credentials"#
        );
        assert!(
            check_url("not a url", "https", "http")
                .unwrap_err()
                .message
                .starts_with(r#"bad URL "not a url""#)
        );
    }
}
