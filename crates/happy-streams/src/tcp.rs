//! TCP registration, cancellation and bidirectional socket pump. Callers own policy and DNS.
use super::{Key, Piece, Refused, Streams, Tunnel};
use happy_transport::protocol::{
    MAX_STREAMS, MAX_TCP_DATA_BYTES, StreamId, TCP_CONNECT_TIMEOUT_MS,
};
use happy_transport::{Error, ErrorKind, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// Keeps this generation registered until the pump finishes or its owner is cancelled.
struct Lease {
    streams: Arc<Streams>,
    key: Key,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.streams.discard(self.key);
    }
}

/// A reserved stream. Dropping it cancels the open and frees its slot and buffered data.
#[must_use]
pub struct Pending {
    lease: Lease,
    tunnel: Tunnel,
}

impl Streams {
    /// Reserve synchronously before dispatching policy checks or dialing to another task.
    pub fn register(self: &Arc<Self>, id: StreamId) -> Result<Pending> {
        let tunnel = self.open_tcp(id).map_err(|refused| match refused {
            Refused::InUse => Error::new(ErrorKind::AlreadyExists, format!("stream {id} is open")),
            Refused::Busy => Error::too_large(format!("{MAX_STREAMS} streams are open")),
        })?;
        Ok(Pending {
            lease: Lease {
                streams: self.clone(),
                key: tunnel.key,
            },
            tunnel,
        })
    }
}

impl Pending {
    /// Serve a virtual TCP stream in-process. The handler and both pumps live in the same
    /// task so reset, loss and deadline cancel the handler even if no bytes are moving.
    pub fn serve<F>(
        self,
        deadline: Duration,
        handler: impl FnOnce(DuplexStream) -> F + Send + 'static,
    ) where
        F: Future<Output = ()> + Send + 'static,
    {
        tokio::spawn(async move {
            let Pending {
                lease,
                tunnel: Tunnel { key, pieces, abort },
            } = self;
            let streams = &lease.streams;
            let (pipe, local) = tokio::io::duplex(MAX_TCP_DATA_BYTES);
            let (reader, writer) = tokio::io::split(pipe);
            let work = async {
                tokio::try_join!(
                    upload(streams, key, reader),
                    download(streams, key, writer, pieces),
                    async {
                        handler(local).await;
                        Ok(())
                    }
                )
            };
            tokio::select! {
                biased;
                _ = abort => {},
                _ = tokio::time::sleep(deadline) => streams.reset(key,"stream timed out"),
                result = work => if result.is_err() { streams.reset(key,"local stream closed"); },
            }
        });
    }

    /// Run the caller's authorization and dial future until connected or reset. Only the socket
    /// pump outlives this call. Lost sessions cancel pending dials just like a peer reset.
    pub async fn connect(mut self, dial: impl Future<Output = Result<TcpStream>>) -> Result<()> {
        let reset = || {
            Error::new(
                ErrorKind::Io,
                "the stream was reset before the connection was established",
            )
        };
        let socket = tokio::select! {
            biased;
            _ = &mut self.tunnel.abort => return Err(reset()),
            connected = dial => connected?,
        };
        if self.lease.streams.room(self.lease.key).is_none() {
            reset_socket(&socket);
            return Err(reset());
        }
        tokio::spawn(run(self.lease, socket, self.tunnel));
        Ok(())
    }
}

/// Why a tunnel's socket closes before both directions ended.
enum Close {
    /// The control plane reset the stream, or the session was lost.
    Abort,
    /// The local socket failed. The control plane gets `tcp.reset` with this reason.
    Failed(String),
}

/// Connects to the first of `addresses` that accepts, all within the connect timeout. `target`
/// names them in errors.
pub async fn connect(addresses: &[SocketAddr], target: &str) -> Result<TcpStream> {
    let attempts = async {
        let mut refused = false;
        let mut last = None;
        for &address in addresses {
            match TcpStream::connect(address).await {
                Ok(socket) => return Ok(socket),
                Err(err) => {
                    refused |= err.kind() == std::io::ErrorKind::ConnectionRefused;
                    last = Some(err);
                }
            }
        }
        Err((refused, last))
    };
    match tokio::time::timeout(Duration::from_millis(TCP_CONNECT_TIMEOUT_MS), attempts).await {
        Ok(Ok(socket)) => {
            let _ = socket.set_nodelay(true);
            Ok(socket)
        }
        Ok(Err((true, _))) => Err(Error::new(
            ErrorKind::ConnectionRefused,
            format!("{target} refused the connection"),
        )),
        Ok(Err((false, err))) => Err(Error::new(
            ErrorKind::Io,
            match err {
                Some(err) => format!("connecting to {target} failed: {err}"),
                None => format!("{target} has no address"),
            },
        )),
        Err(_) => Err(Error::new(
            ErrorKind::TimedOut,
            format!("connecting to {target} timed out after {TCP_CONNECT_TIMEOUT_MS} ms"),
        )),
    }
}

/// Carries one tunnel until both directions ended, or it is reset or lost.
async fn run(lease: Lease, mut socket: TcpStream, tunnel: Tunnel) {
    let streams = &lease.streams;
    let Tunnel {
        key: id,
        pieces,
        abort,
    } = tunnel;
    let close = {
        let (reader, writer) = socket.split();
        let upload = upload(streams, id, reader);
        let download = download(streams, id, writer, pieces);
        tokio::select! {
            biased;
            _ = abort => Some(Close::Abort),
            result = async { tokio::try_join!(upload, download) } => result.err(),
        }
    };
    match close {
        None => {}
        Some(Close::Abort) => reset_socket(&socket),
        Some(Close::Failed(reason)) => {
            streams.reset(id, &reason);
            reset_socket(&socket);
        }
    }
}

/// The local socket to the control plane, reading only as much as the window allows.
async fn upload(
    streams: &Streams,
    id: Key,
    mut reader: impl AsyncRead + Unpin,
) -> Result<(), Close> {
    let mut buf = vec![0u8; MAX_TCP_DATA_BYTES];
    loop {
        let room = loop {
            let changed = streams.changed().notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            match streams.room(id) {
                None => return Err(Close::Abort),
                Some(0) => changed.await,
                Some(room) => break room,
            }
        };
        let n = reader
            .read(&mut buf[..room])
            .await
            .map_err(|err| Close::Failed(format!("reading the local socket failed: {err}")))?;
        if n == 0 {
            streams.end_outbound(id);
            return Ok(());
        }
        if !streams.send_all(id, &buf[..n]).await {
            return Err(Close::Abort);
        }
    }
}

/// The control plane's bytes to the local socket, credited once written. Its `tcp.end`
/// becomes a write shutdown.
async fn download(
    streams: &Streams,
    id: Key,
    mut writer: impl AsyncWrite + Unpin,
    mut pieces: mpsc::UnboundedReceiver<Piece>,
) -> Result<(), Close> {
    let failed =
        |err: std::io::Error| Close::Failed(format!("writing the local socket failed: {err}"));
    while let Some(piece) = pieces.recv().await {
        match piece {
            Piece::Data(data) => {
                writer.write_all(&data).await.map_err(failed)?;
                streams.consumed(id, data.len());
            }
            Piece::Abort => return Err(Close::Abort),
        }
    }
    writer.shutdown().await.map_err(failed)
}

/// Makes the coming close an RST.
fn reset_socket(socket: &TcpStream) {
    // Deprecated because a nonzero linger blocks in close. Zero never does.
    #[allow(deprecated)]
    let _ = socket.set_linger(Some(Duration::ZERO));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NODE_UNCREDITED, Reserve, Upstream};
    use happy_transport::protocol::{Bytes, TcpCredit, TcpData, TcpEnd, TcpMessage, TcpReset};
    use tokio::time::timeout;

    const WAIT: Duration = Duration::from_secs(5);
    struct Recorder(mpsc::UnboundedSender<TcpMessage>);

    impl Upstream for Recorder {
        #[cfg(feature = "proxy")]
        fn proxy(&self, _: happy_transport::protocol::ProxyMessage) {
            panic!("unexpected proxy message");
        }
        fn tcp(&self, message: TcpMessage) {
            let _ = self.0.send(message);
        }
    }

    fn setup() -> (Arc<Streams>, mpsc::UnboundedReceiver<TcpMessage>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Arc::new(Streams::new(Box::new(Recorder(tx)))), rx)
    }

    fn reset(stream_id: StreamId) -> TcpMessage {
        TcpMessage::Reset(TcpReset {
            stream_id,
            reason: "done".into(),
        })
    }

    #[test]
    fn reservations_count_against_the_limit_until_dropped() {
        let (streams, _) = setup();
        let mut pending: Vec<_> = (0..1024)
            .map(|_| streams.register(StreamId::generate()).unwrap())
            .collect();
        let id = pending[0].lease.key.id;
        assert_eq!(
            streams.register(id).err().unwrap().kind,
            ErrorKind::AlreadyExists
        );
        assert_eq!(
            streams.register(StreamId::generate()).err().unwrap().kind,
            ErrorKind::TooLarge
        );
        pending.pop();
        assert!(streams.register(StreamId::generate()).is_ok());
    }

    #[test]
    fn credit_is_bounded_and_reset_and_loss_release_the_global_budget() {
        let (streams, _) = setup();
        let pending: Vec<_> = (0..33)
            .map(|_| streams.register(StreamId::generate()).unwrap())
            .collect();
        let data = vec![0; 65537];
        for p in &pending[..32] {
            let key = p.lease.key;
            streams.on_tcp(TcpMessage::Credit(TcpCredit {
                stream_id: key.id,
                bytes: u64::MAX,
            }));
            for _ in 0..16 {
                assert!(matches!(
                    streams.send_data(key, &data),
                    Reserve::Sent(65536)
                ));
            }
            assert_eq!(streams.room(key), Some(0));
        }
        let last = pending[32].lease.key;
        assert_eq!(NODE_UNCREDITED, 32 << 20);
        assert_eq!(streams.room(last), Some(0));
        streams.on_tcp(reset(pending[0].lease.key.id));
        assert_eq!(streams.room(last), Some(65536));
        streams.session_lost();
        assert_eq!(streams.room(last), None);
        assert_eq!(streams.table.lock().unwrap().uncredited, 0);
    }

    #[test]
    fn pending_data_enforces_chunk_window_and_end() {
        let (streams, mut events) = setup();
        let stream_id = StreamId::generate();
        let data = |len| {
            TcpMessage::Data(TcpData {
                stream_id,
                data: Bytes(vec![7; len]),
            })
        };
        for reason in [
            "tcp.data over 64 KiB",
            "tcp.data overran the window",
            "tcp.data after the end",
        ] {
            let _p = streams.register(stream_id).unwrap();
            match reason {
                "tcp.data over 64 KiB" => streams.on_tcp(data(65537)),
                "tcp.data overran the window" => {
                    for _ in 0..16 {
                        streams.on_tcp(data(65536));
                    }
                    assert!(events.try_recv().is_err());
                    streams.on_tcp(data(1));
                }
                _ => {
                    streams.on_tcp(TcpMessage::End(TcpEnd { stream_id }));
                    streams.on_tcp(data(1));
                }
            }
            assert_eq!(
                events.try_recv().unwrap(),
                TcpMessage::Reset(TcpReset {
                    stream_id,
                    reason: reason.into()
                })
            );
        }
    }

    #[tokio::test]
    async fn reset_and_loss_cancel_a_pending_dial_without_touching_a_new_registration() {
        let (streams, mut events) = setup();
        let id = StreamId::generate();
        for lost in [false, true] {
            let pending = streams.register(id).unwrap();
            let old = pending.lease.key;
            let (started, ready) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(pending.connect(async move {
                started.send(()).unwrap();
                std::future::pending().await
            }));
            ready.await.unwrap();
            if lost {
                streams.session_lost();
            } else {
                streams.on_tcp(reset(id));
            }
            let next = streams.register(id).unwrap();
            assert_eq!(
                timeout(WAIT, task)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap_err()
                    .kind,
                ErrorKind::Io
            );
            streams.reset(old, "late error");
            assert!(!streams.send_all(old, b"stale").await);
            assert!(events.try_recv().is_err());
            assert_eq!(streams.room(next.lease.key), Some(65536));
        }
    }

    #[tokio::test]
    async fn buffered_data_and_fin_allow_a_response_after_shutdown() {
        timeout(WAIT, async {
            let (streams, mut events) = setup();
            let stream_id = StreamId::generate();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let pending = streams.register(stream_id).unwrap();
            streams.on_tcp(TcpMessage::Data(TcpData {
                stream_id,
                data: Bytes(b"request".to_vec()),
            }));
            streams.on_tcp(TcpMessage::End(TcpEnd { stream_id }));
            pending
                .connect(connect(&[listener.local_addr().unwrap()], "no-dns.invalid"))
                .await
                .unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            socket.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");
            socket.write_all(b"response").await.unwrap();
            socket.shutdown().await.unwrap();
            let mut response = Vec::new();
            while let Some(event) = events.recv().await {
                match event {
                    TcpMessage::Data(m) => response.extend(m.data.0),
                    TcpMessage::End(m) => {
                        assert_eq!(m.stream_id, stream_id);
                        break;
                    }
                    other => panic!("unexpected event {other:?}"),
                }
            }
            assert_eq!(response, b"response");
        })
        .await
        .unwrap();
    }
}
