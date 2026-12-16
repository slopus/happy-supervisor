//! One command's proxy (v2 proxy.md): its HTTP and SOCKS5 listeners, the decision every
//! outbound request goes through, the `net.denied` events, and the command's environment.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use super::{ProxyManager, Resolver, address, http, socks5};
use crate::policy::{Egress, HostRules};
use crate::protocol::{
    DenyReason, ExecId, HostPattern, NetDenied, ProxyToken, TCP_CONNECT_TIMEOUT_MS, Via,
};
use crate::sandbox::Endpoint;

pub use crate::protocol::ProxySpec as CredentialRoute;

/// Where the command reaches the HTTP proxy when it listens on a [`ListenOn::UnixDir`]: inside
/// the sandbox's network namespace, where the sandbox helper bridges it to `http.sock`.
pub const SANDBOX_HTTP: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3128);
/// Likewise for the SOCKS5 proxy and `socks.sock`.
pub const SANDBOX_SOCKS: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080);

/// `net.denied` events per command per second; the rest are counted in `dropped`.
const DENIED_PER_SECOND: usize = 20;

pub struct CommandProxyConfig {
    pub exec_id: ExecId,
    /// `network.egress` and `network.ports` of an isolated command. `None` in host mode.
    pub egress: Option<(HostRules, Option<Vec<u16>>)>,
    pub credential: Option<CredentialRoute>,
    pub listen: ListenOn,
}

pub enum ListenOn {
    /// `127.0.0.1:<ephemeral>`, one port each.
    Loopback,
    /// `127.0.0.1` at the first free ports of this range, HTTP first. On Windows the sandbox's
    /// firewall filters permit only the range the install recorded.
    LoopbackRange(RangeInclusive<u16>),
    /// `http.sock` and `socks.sock` in this directory, created if missing and removed with
    /// them once empty. Unix only.
    UnixDir(PathBuf),
}

/// The one line an HTTP client gets with `403`. A command's output is often all a model reads,
/// so a refusal by the policy says that the sandbox blocked the host and that the command needs
/// more access to reach it. The control plane names that access, so the line names none of its
/// tools, and it tells nothing of the policy beyond the host and port.
pub(crate) fn explain(reason: DenyReason, host: &str, port: u16) -> String {
    let why = match reason {
        DenyReason::Resolve => return format!("happy-supervisor: {host} does not resolve\n"),
        DenyReason::Credential => {
            return format!(
                "happy-supervisor: {host}:{port} is reachable only through the HTTP proxy\n"
            );
        }
        reason => why(reason),
    };
    format!(
        "happy-supervisor: the sandbox's network policy blocked {host}:{port} ({why}); to reach \
         it, run the command again with escalated permissions or full access\n"
    )
}

/// Why the egress policy refused a host, in a few words.
pub(crate) fn why(reason: DenyReason) -> &'static str {
    match reason {
        DenyReason::Egress => "host not allowed",
        DenyReason::Port => "port not allowed",
        DenyReason::Address => "resolves only to internal addresses",
        DenyReason::Resolve => "does not resolve",
        DenyReason::Credential => "reachable only through the HTTP proxy",
    }
}

/// What happens to one outbound request.
pub(crate) enum Route {
    /// Through the control plane (proxy.md, How requests travel).
    Credential,
    /// Straight out, to the first of these checked addresses that accepts.
    Direct(Vec<SocketAddr>),
    /// Refused by policy; a `net.denied` was sent or counted.
    Refused(DenyReason),
    /// Host mode only: the name did not resolve. Not a policy decision, so no event.
    Unresolved,
}

impl Route {
    /// A passwordless client must be safe on every address `connect` might try.
    pub(crate) fn is_public_direct(&self) -> bool {
        let Self::Direct(addresses) = self else {
            return false;
        };
        let own = address::own_addresses();
        !addresses.is_empty()
            && addresses
                .iter()
                .all(|addr| address::public(addr.ip(), &own))
    }
}

/// One command's proxies, shared by their connections.
pub(crate) struct Command {
    pub(crate) exec_id: ExecId,
    egress: Option<Egress>,
    pub(crate) credential: Option<(ProxyToken, Vec<HostPattern>)>,
    /// `happy:<secret>` for credential and non-public HTTP routes. Set when the HTTP proxy has a
    /// credential route and listens on TCP, where any local process could reach it.
    pub(crate) password: Option<String>,
    pub(crate) node: ProxyManager,
    limiter: Mutex<Limiter>,
    pub(crate) tasks: Tasks,
}

impl Command {
    /// The decision order of v2 proxy.md: credential route, egress, resolve and filter.
    pub(crate) async fn route(&self, host: &str, port: u16, via: Via) -> Route {
        let host = normalize(host);
        let host = host.as_str();
        if self.credential_host(host) {
            return match (via, &self.egress) {
                (Via::Socks5, _) => self.refuse(host, port, via, DenyReason::Credential),
                (Via::Http, Some(egress)) if !egress.rules.allows_host(host) => {
                    self.refuse(host, port, via, DenyReason::Egress)
                }
                (Via::Http, _) => Route::Credential,
            };
        }
        let Some(egress) = &self.egress else {
            return match resolve(&self.node.resolver, host).await {
                Some(ips) => Route::Direct(ips.into_iter().map(|ip| (ip, port).into()).collect()),
                None => Route::Unresolved,
            };
        };
        match decide(egress, &self.node.resolver, host, port).await {
            Ok(addresses) => Route::Direct(addresses),
            Err(reason) => self.refuse(host, port, via, reason),
        }
    }

    pub(crate) fn credential_host(&self, host: &str) -> bool {
        self.credential
            .as_ref()
            .is_some_and(|(_, hosts)| hosts.iter().any(|pattern| pattern.matches(host)))
    }

    fn refuse(&self, host: &str, port: u16, via: Via, reason: DenyReason) -> Route {
        let mut limiter = self.limiter.lock().unwrap();
        if let Admit::Send { dropped } = limiter.admit(Instant::now()) {
            (self.node.on_denied)(NetDenied {
                exec_id: self.exec_id.clone(),
                host: host.to_owned(),
                port,
                via,
                reason,
                dropped,
            });
        }
        Route::Refused(reason)
    }
}

/// What `egress` decides for `host:port`, `host` normalized: the host, then the port, then the
/// addresses it resolves to (v2 proxy.md; tunnels.md, Opening). `Ok` holds the addresses that
/// may be connected to, never empty.
pub(crate) async fn decide(
    egress: &Egress,
    resolver: &Arc<dyn Resolver>,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, DenyReason> {
    if !egress.rules.allows_host(host) {
        return Err(DenyReason::Egress);
    }
    if egress
        .ports
        .as_ref()
        .is_some_and(|ports| !ports.contains(&port))
    {
        return Err(DenyReason::Port);
    }
    let ips = resolve(resolver, host).await.ok_or(DenyReason::Resolve)?;
    let own = address::own_addresses();
    let mut allowed = Vec::new();
    let mut reason = DenyReason::Address;
    for ip in ips {
        match reachable(&egress.rules, ip, &own) {
            Ok(()) => allowed.push((ip, port).into()),
            Err(DenyReason::Egress) => reason = DenyReason::Egress,
            Err(_) => {}
        }
    }
    if allowed.is_empty() {
        return Err(reason);
    }
    Ok(allowed)
}

/// The host's addresses, canonical (IPv4-mapped as IPv4). `None` when there are none.
async fn resolve(resolver: &Arc<dyn Resolver>, host: &str) -> Option<Vec<IpAddr>> {
    let ips = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => {
            let resolver = resolver.clone();
            let name = host.to_owned();
            tokio::task::spawn_blocking(move || resolver.lookup(&name))
                .await
                .ok()?
                .ok()?
        }
    };
    let mut ips: Vec<IpAddr> = ips.into_iter().map(|ip| ip.to_canonical()).collect();
    ips.dedup();
    (!ips.is_empty()).then_some(ips)
}

/// Whether an isolated command may connect to `ip`, one address of a host `egress` allows. The
/// most specific prefix containing it decides (`egress` when it denies); one that denies the
/// IPv4 address it carries (NAT64, 6to4) also drops it. With no prefix, it must not be internal
/// (`address`).
fn reachable(rules: &HostRules, ip: IpAddr, own: &[IpAddr]) -> Result<(), DenyReason> {
    let carried = match ip {
        IpAddr::V6(v6) => address::embedded_v4(v6),
        IpAddr::V4(_) => None,
    };
    if carried.is_some_and(|v4| rules.address(v4.into()) == Some(false)) {
        return Err(DenyReason::Egress);
    }
    match rules.address(ip) {
        Some(true) => Ok(()),
        Some(false) => Err(DenyReason::Egress),
        None if address::internal(ip, own) => Err(DenyReason::Address),
        None => Ok(()),
    }
}

/// Lowercase, no trailing dot, no IPv6 brackets, IP literals in canonical form.
pub(crate) fn normalize(host: &str) -> String {
    let host = host.strip_suffix('.').unwrap_or(host);
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    match host.parse::<IpAddr>() {
        Ok(ip) => ip.to_canonical().to_string(),
        Err(_) => host.to_ascii_lowercase(),
    }
}

/// Connects to the first address that accepts, each within the tunnel connect timeout.
pub(crate) async fn connect(addresses: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::InvalidInput, "no address");
    for address in addresses {
        let timeout = Duration::from_millis(TCP_CONNECT_TIMEOUT_MS);
        match tokio::time::timeout(timeout, TcpStream::connect(address)).await {
            Ok(Ok(tcp)) => {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Ok(Err(err)) => last = err,
            Err(_) => last = io::Error::new(io::ErrorKind::TimedOut, "connect timed out"),
        }
    }
    Err(last)
}

/// A sliding one-second window of the events sent, and the refusals since the last one.
#[derive(Default)]
pub(crate) struct Limiter {
    sent: VecDeque<Instant>,
    dropped: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Admit {
    Send { dropped: Option<u64> },
    Drop,
}

impl Limiter {
    pub(crate) fn admit(&mut self, now: Instant) -> Admit {
        while self
            .sent
            .front()
            .is_some_and(|&at| now.duration_since(at) >= Duration::from_secs(1))
        {
            self.sent.pop_front();
        }
        if self.sent.len() >= DENIED_PER_SECOND {
            self.dropped += 1;
            return Admit::Drop;
        }
        self.sent.push_back(now);
        let dropped = std::mem::take(&mut self.dropped);
        Admit::Send {
            dropped: (dropped > 0).then_some(dropped),
        }
    }
}

/// The proxy's tasks. Closing aborts them and refuses new ones.
#[derive(Default)]
pub(crate) struct Tasks(Mutex<Option<JoinSet<()>>>);

impl Tasks {
    fn open() -> Tasks {
        Tasks(Mutex::new(Some(JoinSet::new())))
    }

    pub(crate) fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        if let Some(set) = self.0.lock().unwrap().as_mut() {
            while set.try_join_next().is_some() {}
            set.spawn(task);
        }
    }

    fn close(&self) {
        self.0.lock().unwrap().take();
    }
}

/// A byte stream a proxy serves: TCP or a Unix socket.
pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Io for T {}

enum Listener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
}

impl Listener {
    /// `after` is the port the other listener of the pair took in a range.
    async fn bind(
        listen: &ListenOn,
        name: &str,
        after: Option<u16>,
    ) -> io::Result<(Listener, Endpoint)> {
        match listen {
            ListenOn::Loopback => {
                let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let address = tcp.local_addr()?;
                Ok((Listener::Tcp(tcp), Endpoint::Tcp(address)))
            }
            ListenOn::LoopbackRange(range) => {
                let first = after.map_or(*range.start(), |port| port.saturating_add(1));
                for port in first..=*range.end() {
                    if let Ok(tcp) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
                        let address = tcp.local_addr()?;
                        return Ok((Listener::Tcp(tcp), Endpoint::Tcp(address)));
                    }
                }
                Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("no free proxy port in {}-{}", range.start(), range.end()),
                ))
            }
            #[cfg(unix)]
            ListenOn::UnixDir(dir) => {
                std::fs::create_dir_all(dir)?;
                let path = dir.join(name);
                let unix = tokio::net::UnixListener::bind(&path)?;
                Ok((Listener::Unix(unix), Endpoint::Unix(path)))
            }
            #[cfg(not(unix))]
            ListenOn::UnixDir(_) => {
                let _ = name;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Unix socket listeners need a Unix host",
                ))
            }
        }
    }

    async fn accept(&self) -> io::Result<Box<dyn Io>> {
        match self {
            Listener::Tcp(tcp) => {
                let (stream, _) = tcp.accept().await?;
                let _ = stream.set_nodelay(true);
                Ok(Box::new(stream))
            }
            #[cfg(unix)]
            Listener::Unix(unix) => Ok(Box::new(unix.accept().await?.0)),
        }
    }
}

async fn accept<F, Fut>(listener: Listener, command: Arc<Command>, serve: F)
where
    F: Fn(Arc<Command>, Box<dyn Io>) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    loop {
        match listener.accept().await {
            Ok(stream) => command.tasks.spawn(serve(command.clone(), stream)),
            Err(err) => {
                tracing::warn!(exec_id = %command.exec_id, "proxy accept failed: {err}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// A running command proxy. Dropping it stops both listeners, resets the command's open
/// streams and removes its Unix sockets.
pub struct CommandProxy {
    pub http: Endpoint,
    pub socks: Endpoint,
    command: Arc<Command>,
}

/// Starts the command's HTTP and SOCKS5 proxies.
pub async fn start(cfg: CommandProxyConfig, node: &ProxyManager) -> io::Result<CommandProxy> {
    let CommandProxyConfig {
        exec_id,
        egress,
        credential,
        listen,
    } = cfg;
    let password = match (&credential, &listen) {
        (Some(_), ListenOn::Loopback | ListenOn::LoopbackRange(_)) => {
            let mut secret = [0u8; 32];
            super::random_bytes(&mut secret).map_err(io::Error::other)?;
            let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret);
            Some(format!("happy:{secret}"))
        }
        _ => None,
    };
    let egress = egress.map(|(rules, ports)| Egress { rules, ports });
    let command = Arc::new(Command {
        exec_id,
        egress,
        credential: credential.map(|route| (route.token, route.hosts)),
        password,
        node: node.clone(),
        limiter: Mutex::default(),
        tasks: Tasks::open(),
    });
    let (http_listener, http) = Listener::bind(&listen, "http.sock", None).await?;
    let http_port = match &http {
        Endpoint::Tcp(address) => Some(address.port()),
        Endpoint::Unix(_) => None,
    };
    let (socks_listener, socks) = match Listener::bind(&listen, "socks.sock", http_port).await {
        Ok(bound) => bound,
        Err(err) => {
            remove_socket(&http);
            return Err(err);
        }
    };
    command
        .tasks
        .spawn(accept(http_listener, command.clone(), http::serve));
    command
        .tasks
        .spawn(accept(socks_listener, command.clone(), socks5::serve));
    Ok(CommandProxy {
        http,
        socks,
        command,
    })
}

impl CommandProxy {
    /// The variables to set in the command's environment, replacing any given.
    /// `supervisor` is this binary, which `GIT_SSH_COMMAND` runs as `__connect`.
    pub fn env(&self, supervisor: &Path) -> Vec<(String, String)> {
        let (http, socks) = match (&self.http, &self.socks) {
            (Endpoint::Tcp(http), Endpoint::Tcp(socks)) => (*http, *socks),
            _ => (SANDBOX_HTTP, SANDBOX_SOCKS),
        };
        let credential = self.ca_bundle().map(|ca_bundle| CredentialEnv {
            password: self.command.password.as_deref(),
            ca_bundle,
        });
        command_env(&match (&self.command.egress, credential) {
            (Some(_), credential) => CommandEnv::Isolated {
                http,
                socks,
                supervisor,
                credential,
            },
            (None, Some(credential)) => CommandEnv::Host { http, credential },
            (None, None) => return Vec::new(),
        })
    }

    /// The CA bundle the command must be able to read, when it has a credential route.
    pub fn ca_bundle(&self) -> Option<&Path> {
        self.command
            .credential
            .as_ref()
            .map(|_| self.command.node.ca_bundle())
    }
}

impl Drop for CommandProxy {
    fn drop(&mut self) {
        self.command
            .node
            .streams
            .exec_stopped(&self.command.exec_id);
        self.command.tasks.close();
        remove_socket(&self.http);
        remove_socket(&self.socks);
    }
}

fn remove_socket(endpoint: &Endpoint) {
    if let Endpoint::Unix(path) = endpoint {
        let _ = std::fs::remove_file(path);
        if let Some(dir) = path.parent() {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// What the command's environment points at (v2 proxy.md, What the command sees).
pub enum CommandEnv<'a> {
    /// A host-mode command with a credential route.
    Host {
        http: SocketAddr,
        credential: CredentialEnv<'a>,
    },
    Isolated {
        http: SocketAddr,
        socks: SocketAddr,
        supervisor: &'a Path,
        credential: Option<CredentialEnv<'a>>,
    },
}

pub struct CredentialEnv<'a> {
    /// `happy:<secret>` for a proxy on a TCP port.
    pub password: Option<&'a str>,
    pub ca_bundle: &'a Path,
}

const CA_VARIABLES: [&str; 5] = [
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "GIT_SSL_CAINFO",
];

/// The command's proxy variables, which replace any the control plane passed.
pub fn command_env(env: &CommandEnv) -> Vec<(String, String)> {
    let (http, credential) = match env {
        CommandEnv::Host { http, credential } => (*http, Some(credential)),
        CommandEnv::Isolated {
            http, credential, ..
        } => (*http, credential.as_ref()),
    };
    let http_url = match credential.and_then(|c| c.password) {
        Some(password) => format!("http://{password}@{http}"),
        None => format!("http://{http}"),
    };
    let mut vars: Vec<(String, String)> =
        ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"]
            .into_iter()
            .map(|name| (name.to_owned(), http_url.clone()))
            .collect();
    if let CommandEnv::Isolated {
        socks, supervisor, ..
    } = env
    {
        for name in ["ALL_PROXY", "all_proxy"] {
            vars.push((name.to_owned(), format!("socks5h://{socks}")));
        }
        vars.push((
            "GIT_SSH_COMMAND".to_owned(),
            format!(
                "ssh -o ProxyCommand='{} __connect %h %p'",
                proxy_command_word(supervisor)
            ),
        ));
    }
    for name in ["NO_PROXY", "no_proxy"] {
        vars.push((name.to_owned(), "localhost,127.0.0.1,::1".to_owned()));
    }
    if let Some(credential) = credential {
        let bundle = credential.ca_bundle.to_string_lossy();
        vars.extend(
            CA_VARIABLES
                .into_iter()
                .map(|name| (name.to_owned(), bundle.clone().into_owned())),
        );
    }
    vars
}

/// `path` as one word of the shell command ssh runs for `ProxyCommand`, which sits inside the
/// single quotes of `GIT_SSH_COMMAND`: double-quoted when needed, and `%` doubled for ssh.
fn proxy_command_word(path: &Path) -> String {
    let path = path.to_string_lossy().replace('%', "%%");
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+:\\".contains(c);
    if path.chars().all(plain) {
        return path;
    }
    let escaped: String = path
        .chars()
        .flat_map(|c| match c {
            '"' | '\\' | '$' | '`' => vec!['\\', c],
            '\'' => "'\\''".chars().collect(),
            c => vec![c],
        })
        .collect();
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_sends_twenty_a_second_then_counts() {
        let mut limiter = Limiter::default();
        let start = Instant::now();
        let first: Vec<Admit> = (0..22).map(|_| limiter.admit(start)).collect();
        assert_eq!(first[0], Admit::Send { dropped: None });
        assert_eq!(first[19], Admit::Send { dropped: None });
        assert_eq!(first[20..], [Admit::Drop, Admit::Drop]);
        assert_eq!(
            limiter.admit(start + Duration::from_millis(999)),
            Admit::Drop
        );
        assert_eq!(
            limiter.admit(start + Duration::from_secs(1)),
            Admit::Send { dropped: Some(3) }
        );
        assert_eq!(
            limiter.admit(start + Duration::from_secs(1)),
            Admit::Send { dropped: None }
        );
    }

    #[test]
    fn only_a_direct_route_with_all_public_addresses_can_skip_auth() {
        let direct = |ips: &[&str]| {
            Route::Direct(
                ips.iter()
                    .map(|ip| SocketAddr::new(ip.parse().unwrap(), 443))
                    .collect(),
            )
        };
        assert!(direct(&["8.8.8.8", "2606:4700:4700::1111"]).is_public_direct());
        assert!(!direct(&[]).is_public_direct());
        assert!(!Route::Credential.is_public_direct());
        assert!(!Route::Refused(DenyReason::Egress).is_public_direct());
        assert!(!Route::Unresolved.is_public_direct());
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "100.64.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::ffff:10.0.0.1",
            "fd00::1",
            "64:ff9b::7f00:1",
            "2001:db8::1",
            "2002:808:808::1",
            "3fff::1",
        ] {
            assert!(!direct(&["8.8.8.8", ip]).is_public_direct(), "{ip}");
        }
    }

    struct Public;

    impl Resolver for Public {
        fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
            match host {
                "api.stripe.com" | "js.stripe.com" => Ok(vec!["8.8.8.8".parse().unwrap()]),
                "www.google.com" => Ok(vec![
                    "142.250.80.4".parse().unwrap(),
                    "::ffff:142.250.80.4".parse().unwrap(),
                    "2607:f8b0:4006:80a::2004".parse().unwrap(),
                ]),
                _ => Err(io::Error::new(io::ErrorKind::NotFound, "no such name")),
            }
        }
    }

    #[tokio::test]
    async fn a_public_host_is_protected_only_on_the_command_that_lists_it() {
        use crate::link::{ManualClock, Role, Session};
        use crate::proxy::NodeCa;

        let private = tempfile::tempdir().unwrap();
        let public = tempfile::tempdir().unwrap();
        let ca = NodeCa::load_or_create(private.path(), public.path()).unwrap();
        let (_session, outbox) = Session::new(
            Role::ControlPlane {
                resume_window_ms: 0,
            },
            ManualClock::new(0),
        );
        let node =
            ProxyManager::new(outbox, ca, |_| panic!("unexpected denial")).with_resolver(Public);
        let config = |id: &str, host: &str| CommandProxyConfig {
            exec_id: ExecId::try_from(id).unwrap(),
            egress: None,
            credential: Some(CredentialRoute {
                token: ProxyToken::try_from(id).unwrap(),
                hosts: vec![HostPattern::try_from(host).unwrap()],
            }),
            listen: ListenOn::Loopback,
        };
        let browser = start(config("browser", "git-relay.happy.invalid"), &node)
            .await
            .unwrap();
        let billing = start(config("billing", "api.stripe.com"), &node)
            .await
            .unwrap();
        let api = "api.stripe.com";
        assert!(
            browser
                .command
                .route(api, 443, Via::Http)
                .await
                .is_public_direct()
        );
        assert!(matches!(
            billing.command.route(api, 443, Via::Http).await,
            Route::Credential
        ));
        assert!(
            billing
                .command
                .route("js.stripe.com", 443, Via::Http)
                .await
                .is_public_direct()
        );
    }

    #[tokio::test]
    async fn decide_lets_a_public_host_through_on_an_allowed_port() {
        let resolver: Arc<dyn Resolver> = Arc::new(Public);
        let egress = Egress {
            rules: HostRules {
                default: crate::policy::Default::Allow,
                allow: vec![],
                deny: vec![],
            },
            ports: Some(vec![443]),
        };
        assert_eq!(
            decide(&egress, &resolver, "www.google.com", 443).await,
            Ok(vec![
                "142.250.80.4:443".parse().unwrap(),
                "[2607:f8b0:4006:80a::2004]:443".parse().unwrap(),
            ])
        );
        assert_eq!(
            decide(&egress, &resolver, "www.google.com", 80).await,
            Err(DenyReason::Port)
        );
        assert_eq!(
            decide(&egress, &resolver, "nowhere.test", 443).await,
            Err(DenyReason::Resolve)
        );
    }

    #[test]
    fn proxy_command_word_quotes_only_when_needed() {
        assert_eq!(
            proxy_command_word(Path::new("/usr/local/bin/happy-supervisor")),
            "/usr/local/bin/happy-supervisor"
        );
        assert_eq!(
            proxy_command_word(Path::new("/opt/My Apps/100%/hs")),
            "\"/opt/My Apps/100%%/hs\""
        );
        assert_eq!(
            proxy_command_word(Path::new("/opt/it's $x/hs")),
            "\"/opt/it'\\''s \\$x/hs\""
        );
    }
}
