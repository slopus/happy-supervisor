//! TCP tunnels to the node's loopback ports, and to the hosts an egress policy allows
//! (docs/tunnels.md): `tcp.open`, then `tcp.*` streams in the same stream table, and under the
//! same flow control, as the credential proxy.

mod routes;
use happy_streams::connect;
pub use routes::NetworkRoutes;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpStream;

use crate::error::{Error, ErrorKind, Result};
use crate::exec::TunnelRoute;
use crate::policy::Egress;
use crate::protocol::{DenyReason, RemoteHost, TcpMessage, TcpOpenParams, TcpTarget};
use crate::proxy::{ProxyManager, Resolver, egress};
use crate::sandbox::NetnsControl;
use crate::streams::Streams;

/// Every tunnel of this node. Cheap to clone.
#[derive(Clone)]
pub struct TunnelManager {
    pub(crate) routes: NetworkRoutes,
    streams: Arc<Streams>,
    resolver: Arc<dyn Resolver>,
}

impl TunnelManager {
    /// Tunnels share `proxy`'s stream table, so the node-wide stream limit counts both, and its
    /// resolver.
    pub fn new(proxy: &ProxyManager) -> TunnelManager {
        TunnelManager {
            routes: NetworkRoutes::default(),
            streams: proxy.streams().clone(),
            resolver: proxy.resolver().clone(),
        }
    }

    /// Connects to the loopback port, through `route`, or to a host its egress policy allows,
    /// and opens the stream. `Ok` once connected. `route` applies to a loopback target only.
    pub async fn open(&self, params: TcpOpenParams, route: TunnelRoute) -> Result<()> {
        let id = params.stream_id;
        // Registered before the first await: `tcp.data` sent right behind `tcp.open` is
        // handled after this future first runs, and must find the stream.
        let pending = self.streams.register(id)?;
        pending
            .connect(async {
                let port = params.port;
                match (&params.target, route) {
                    (TcpTarget::Loopback { host, .. }, TunnelRoute::Loopback) => {
                        let addresses: Vec<SocketAddr> = host
                            .addresses()
                            .iter()
                            .map(|&ip| SocketAddr::new(ip, port))
                            .collect();
                        connect(&addresses, &format!("{}:{port}", String::from(*host))).await
                    }
                    (TcpTarget::Loopback { .. }, TunnelRoute::Netns(netns)) => {
                        connect_in(netns, port).await
                    }
                    (TcpTarget::Team { host }, _) => {
                        let addresses = self.routes.check(host, port, &self.resolver).await?;
                        connect(&addresses, &format!("{host}:{port}")).await
                    }
                    (TcpTarget::Remote { host, egress }, _) => {
                        self.connect_out(host, egress, port).await
                    }
                }
            })
            .await
    }

    /// Connects from the node's own network to `host:port`, if `egress` allows it, with the
    /// decision of an isolated command's proxy.
    async fn connect_out(
        &self,
        host: &RemoteHost,
        egress: &Egress,
        port: u16,
    ) -> Result<TcpStream> {
        let addresses = egress::decide(egress, &self.resolver, host.as_str(), port)
            .await
            .map_err(|reason| refusal(host, port, reason))?;
        connect(&addresses, &format!("{host}:{port}")).await
    }

    pub(crate) fn register(&self, id: crate::protocol::StreamId) -> Result<happy_streams::Pending> {
        self.streams.register(id)
    }

    /// A `tcp.*` message from the control plane. Never blocks.
    pub fn on_event(&self, message: TcpMessage) {
        self.streams.on_tcp(message);
    }

    /// The session was lost: every tunnel is reset and its socket closed. The table is shared
    /// with the proxy, so this ends proxy streams too.
    pub fn session_lost(&self) {
        self.streams.session_lost();
    }
}

/// Connects to `127.0.0.1:port` in a sandbox's network namespace, through its helper.
async fn connect_in(netns: Arc<NetnsControl>, port: u16) -> Result<TcpStream> {
    let target = format!("127.0.0.1:{port} in the process's network");
    let connected = tokio::task::spawn_blocking(move || netns.connect(port))
        .await
        .map_err(|err| Error::new(ErrorKind::Io, format!("connecting failed: {err}")))?;
    let socket = connected
        .and_then(|socket| {
            socket.set_nonblocking(true)?;
            TcpStream::from_std(socket)
        })
        .map_err(|err| match err.kind() {
            std::io::ErrorKind::ConnectionRefused => Error::new(
                ErrorKind::ConnectionRefused,
                format!("{target} refused the connection"),
            ),
            _ => {
                let message = format!("{target}: {err}");
                Error::new(Error::from(err).kind, message)
            }
        })?;
    let _ = socket.set_nodelay(true);
    Ok(socket)
}

/// What `tcp.open` replies when the egress policy refuses `host:port`.
fn refusal(host: &RemoteHost, port: u16, reason: DenyReason) -> Error {
    match reason {
        DenyReason::Resolve => Error::new(ErrorKind::NotFound, format!("{host} does not resolve")),
        reason => Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "the egress policy refused {host}:{port}: {}",
                egress::why(reason)
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{MAX_STREAMS, ProxyMessage, StreamId};
    use crate::streams::Upstream;

    struct Nowhere;

    impl Upstream for Nowhere {
        fn proxy(&self, _: ProxyMessage) {}
        fn tcp(&self, _: TcpMessage) {}
    }

    #[tokio::test]
    async fn past_the_stream_limit_tcp_open_is_too_large() {
        let tunnels = TunnelManager {
            routes: NetworkRoutes::default(),
            streams: Arc::new(Streams::new(Box::new(Nowhere))),
            resolver: Arc::new(crate::proxy::SystemResolver),
        };
        let _open: Vec<_> = (0..MAX_STREAMS)
            .map(|_| tunnels.streams.register(StreamId::generate()).unwrap())
            .collect();
        let err = tunnels
            .open(
                TcpOpenParams {
                    stream_id: StreamId::generate(),
                    port: 1,
                    target: TcpTarget::Loopback {
                        host: crate::protocol::LoopbackHost::V4,
                        exec_id: None,
                    },
                },
                TunnelRoute::Loopback,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err,
            Error::new(ErrorKind::TooLarge, "1024 streams are open")
        );
    }
}
