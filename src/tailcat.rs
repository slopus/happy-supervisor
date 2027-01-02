//! Reaching a control plane over Tailcat (docs/api.md, Tailcat): a `tailcat://` URL names a
//! Tailcat address, and a connection to it is a stream through this binary's own copy of Tailcat.
//!
//! An address carries its server's key and pre-shared key, so whoever reads it can reach the
//! server's socket. It is not a credential: the join token and the node token still decide who is
//! let in. It is kept out of logs ([`shown`]) and off the command line, where any user's `ps`
//! would show it: it travels as the host name of a SOCKS5 request.
//!
//! Each connection has a Tailcat of its own, which ends with it. Tailcat in turn runs a command
//! that waits for the end of its stdin, a pipe only this process holds, and ends with that
//! command, so a killed process leaves none behind.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use url::Url;

/// The URL scheme: `tailcat://<address>:<port>/<path>`.
pub const SCHEME: &str = "tailcat";

/// The `Host` header of requests over Tailcat, whose address must not be repeated in them.
pub const HOST: &str = "server.tailcat";

/// With the `tailcat-testing` feature, the program to run in place of the embedded Tailcat.
#[cfg(feature = "tailcat-testing")]
pub const PROGRAM_ENV: &str = "HAPPY_SUPERVISOR_TAILCAT";

/// How long Tailcat may take to say where its SOCKS proxy listens.
const START_TIMEOUT: Duration = Duration::from_secs(10);
/// A SOCKS5 host name's length is one byte.
const MAX_ADDRESS: usize = 255;

/// Tailcat for this target, gzipped, with the SHA-256 of what it inflates to
/// (vendor/tailcat/README.md).
struct Embedded {
    gzip: &'static [u8],
    sha256: &'static str,
}

macro_rules! embedded {
    ($($os:literal, $arch:literal => $file:literal, $sha256:literal;)*) => {
        $(
            #[cfg(all(target_os = $os, target_arch = $arch))]
            const EMBEDDED: Option<Embedded> = Some(Embedded {
                gzip: include_bytes!(concat!("../vendor/tailcat/", $file, ".gz")),
                sha256: $sha256,
            });
        )*
        #[cfg(not(any($(all(target_os = $os, target_arch = $arch)),*)))]
        const EMBEDDED: Option<Embedded> = None;
    };
}

embedded! {
    "macos", "aarch64" => "darwin-arm64",
        "0bb26b2ef2d582101844b869650436e74a575171032c9cc33e3c80629fe010a1";
    "macos", "x86_64" => "darwin-x64",
        "915a77cadd0fab7c1241665fd08dc6fa468786ce92c16e417b247e8eeaa723d5";
    "linux", "aarch64" => "linux-arm64",
        "d0fe3a8ff263206a482ab94cad630e36e9cda13b3b62c9a6e28a1939ed37c74c";
    "linux", "x86_64" => "linux-x64",
        "7bfc1dd14e72a614f8c54f586090920798f7f6895c9931a1c04fc7226b0d6432";
    "windows", "x86_64" => "win32-x64",
        "e7f100e350374fef4d1c4640c86a1b1f3b05303a6fcaffa836870d02344d9bd1";
}

/// Whether `url` is a `tailcat://` URL that can be dialed: an address, a port, no credentials.
/// `Err` says what is wrong with it, without the address.
pub fn check(url: &Url) -> Result<(), String> {
    let address = url.host_str().unwrap_or_default();
    let well_formed = address.len() <= MAX_ADDRESS
        && address.strip_prefix("tc").is_some_and(|rest| {
            rest.len() >= 32
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        });
    if url.scheme() != SCHEME
        || !well_formed
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err("it is not tailcat://<address>:<port>/<path>".to_string());
    }
    match url.port() {
        Some(1..) => Ok(()),
        _ => Err("a tailcat:// URL names its port".to_string()),
    }
}

/// `url` as logs and errors may show it: a Tailcat address is replaced by `[address]`.
pub fn shown(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case(SCHEME) => {
            let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
            let port = authority
                .rsplit_once(':')
                .map(|(_, port)| port)
                .filter(|port| port.parse::<u16>().is_ok())
                .map_or(String::new(), |port| format!(":{port}"));
            format!("{SCHEME}://[address]{port}{path}")
        }
        _ => url.to_string(),
    }
}

/// A connection through its own Tailcat, which ends when this is dropped.
pub struct Stream {
    tcp: TcpStream,
    _tailcat: Child,
}

/// Connects to `url`, which [`check`] accepted. `dir` is an owner-only directory, where the
/// embedded Tailcat is unpacked once. `Err` describes a failure worth retrying, without the
/// address.
pub async fn connect(url: &Url, dir: &Path) -> Result<Stream, String> {
    check(url)?;
    let (address, port) = (
        url.host_str().unwrap_or_default(),
        url.port().unwrap_or_default(),
    );
    let program = {
        let dir = dir.to_path_buf();
        tokio::task::spawn_blocking(move || program(&dir))
            .await
            .map_err(|err| format!("unpacking Tailcat: {err}"))??
    };
    let mut tailcat = start(&program).await?;
    let proxy = tokio::time::timeout(START_TIMEOUT, proxy_port(&mut tailcat))
        .await
        .map_err(|_| "Tailcat did not start in time".to_string())??;
    let mut tcp = TcpStream::connect(("127.0.0.1", proxy))
        .await
        .map_err(|err| format!("connecting to Tailcat: {err}"))?;
    let _ = tcp.set_nodelay(true);
    socks5(&mut tcp, address, port).await?;
    Ok(Stream {
        tcp,
        _tailcat: tailcat,
    })
}

/// The Tailcat to run: the embedded one, unpacked into `dir` unless an intact copy is there.
fn program(dir: &Path) -> Result<PathBuf, String> {
    #[cfg(feature = "tailcat-testing")]
    if let Some(program) = std::env::var_os(PROGRAM_ENV) {
        return Ok(program.into());
    }
    let embedded = EMBEDDED.ok_or("this build has no Tailcat; use an https:// address")?;
    unpack(&embedded, dir).map_err(|err| format!("unpacking Tailcat into {}: {err}", dir.display()))
}

fn unpack(embedded: &Embedded, dir: &Path) -> std::io::Result<PathBuf> {
    let name = format!(
        "tailcat-{}{}",
        &embedded.sha256[..16],
        std::env::consts::EXE_SUFFIX
    );
    let path = dir.join(name);
    // Checked before every start, so a damaged copy is replaced.
    if std::fs::read(&path).is_ok_and(|bytes| sha256(&bytes) == embedded.sha256) {
        return Ok(path);
    }
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(embedded.gzip).read_to_end(&mut bytes)?;
    if sha256(&bytes) != embedded.sha256 {
        return Err(std::io::Error::other(
            "the embedded copy does not match its checksum",
        ));
    }
    let staged = dir.join(format!("tailcat-{}.tmp", uuid::Uuid::now_v7().simple()));
    let written = write_program(&staged, &bytes).and_then(|()| std::fs::rename(&staged, &path));
    if let Err(err) = written {
        let _ = std::fs::remove_file(&staged);
        return Err(err);
    }
    Ok(path)
}

fn write_program(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o700);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn sha256(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Starts Tailcat's SOCKS proxy on a free loopback port, with a client key of its own. It dials
/// only Tailcat addresses, which its clients name.
async fn start(program: &Path) -> Result<Child, String> {
    let mut command = Command::new(program);
    command.args(["--key=new", "socks", "--listen=127.0.0.1:0"]);
    // What Tailcat runs, and ends with: it prints the proxy's URL, then waits for stdin to end.
    #[cfg(unix)]
    command.args(["/bin/sh", "-c", r#"echo "$all_proxy"; exec cat >/dev/null"#]);
    #[cfg(windows)]
    command.args(["cmd.exe", "/d", "/c", "echo %all_proxy%& sort >nul"]);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    // Join tokens arrive in the environment.
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("HAPPY_") {
            command.env_remove(name);
        }
    }
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);
    let mut tries = 0;
    loop {
        match command.spawn() {
            Ok(child) => return Ok(child),
            // Another thread forked while the copy was being written, and has yet to exec.
            Err(err) if err.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 20 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(err) => return Err(format!("starting Tailcat: {err}")),
        }
    }
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// The port in `socks5h://127.0.0.1:<port>`, the line Tailcat's command prints.
async fn proxy_port(tailcat: &mut Child) -> Result<u16, String> {
    let stdout = tailcat.stdout.take().ok_or("Tailcat has no stdout")?;
    let mut lines = tokio::io::BufReader::new(stdout.take(4096)).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let port = line
            .trim()
            .strip_prefix("socks5h://127.0.0.1:")
            .and_then(|port| port.parse().ok());
        if let Some(port) = port {
            return Ok(port);
        }
    }
    Err("Tailcat stopped before it was ready".to_string())
}

/// A SOCKS5 CONNECT without authentication (RFC 1928) to `address`, as a host name.
async fn socks5(tcp: &mut TcpStream, address: &str, port: u16) -> Result<(), String> {
    let io = |err: std::io::Error| format!("connecting over Tailcat: {err}");
    let length = u8::try_from(address.len()).map_err(|_| "the address is too long".to_string())?;
    tcp.write_all(&[5, 1, 0]).await.map_err(io)?;
    let mut method = [0; 2];
    tcp.read_exact(&mut method).await.map_err(io)?;
    if method != [5, 0] {
        return Err("Tailcat's proxy refused the connection".to_string());
    }
    let mut request = vec![5, 1, 0, 3, length];
    request.extend_from_slice(address.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    tcp.write_all(&request).await.map_err(io)?;
    let mut reply = [0; 4];
    tcp.read_exact(&mut reply).await.map_err(io)?;
    if reply[1] != 0 {
        return Err(format!(
            "the Tailcat address did not answer (SOCKS reply {})",
            reply[1]
        ));
    }
    let bound = match reply[3] {
        1 => 4,
        4 => 16,
        3 => usize::from(tcp.read_u8().await.map_err(io)?),
        other => return Err(format!("a bad SOCKS reply (address type {other})")),
    };
    let mut rest = vec![0; bound + 2];
    tcp.read_exact(&mut rest).await.map_err(io)?;
    Ok(())
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: &str = "tcAbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_";

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    #[test]
    fn urls_keep_the_address_as_written() {
        let ok = url(&format!("tailcat://{ADDRESS}:24783/v0/supervisors/join"));
        assert_eq!(check(&ok), Ok(()));
        assert_eq!(ok.host_str(), Some(ADDRESS));
        for bad in [
            format!("tailcat://{ADDRESS}/join"),
            format!("tailcat://{ADDRESS}:0/join"),
            format!("tailcat://u:p@{ADDRESS}:1/join"),
            "tailcat://example.com:1/join".to_string(),
            "tailcat://tcshort:1/join".to_string(),
            "https://example.com:1/join".to_string(),
        ] {
            assert!(check(&url(&bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn logs_never_show_the_address() {
        assert_eq!(
            shown(&format!("tailcat://{ADDRESS}:24783/v0/supervisors/join")),
            "tailcat://[address]:24783/v0/supervisors/join"
        );
        assert_eq!(
            shown(&format!("TAILCAT://{ADDRESS}")),
            "tailcat://[address]"
        );
        assert_eq!(
            shown(&format!("tailcat://u:p@{ADDRESS}/x")),
            "tailcat://[address]/x"
        );
        assert_eq!(shown("wss://example.com/c"), "wss://example.com/c");
        let refused = check(&url(&format!("tailcat://{ADDRESS}/join"))).unwrap_err();
        assert!(!refused.contains(ADDRESS));
    }

    #[test]
    fn the_embedded_copy_is_unpacked_and_repaired() {
        let Some(embedded) = EMBEDDED else { return };
        let dir = tempfile::tempdir().unwrap();
        let path = unpack(&embedded, dir.path()).unwrap();
        assert_eq!(sha256(&std::fs::read(&path).unwrap()), embedded.sha256);
        std::fs::write(&path, b"damaged").unwrap();
        assert_eq!(unpack(&embedded, dir.path()).unwrap(), path);
        assert_eq!(sha256(&std::fs::read(&path).unwrap()), embedded.sha256);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        let version = std::process::Command::new(&path)
            .arg("version")
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&version.stdout).trim(),
            "v0.7.0-happy.3"
        );
    }
}
