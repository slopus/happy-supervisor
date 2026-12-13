//! Local authorization for the joined supervisor's optional team network routes.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use crate::error::{Error, ErrorKind, Result};
use crate::protocol::{LoopbackHost, MAX_NETWORK_ROUTES, NetworkRoute, RemoteHost};
use crate::proxy::{Resolver, address, egress};

/// Exact destinations configured at startup. An empty list disables the capability.
#[derive(Clone, Debug, Default)]
pub struct NetworkRoutes(Vec<NetworkRoute>);

impl NetworkRoutes {
    /// Each entry is `host:port` or `[IPv6]:port`. No implicit ports or wildcard rules.
    pub fn parse(entries: &[String]) -> Result<Self> {
        let mut routes = Vec::new();
        for entry in entries {
            let invalid =
                || Error::invalid_params("--network-route requires HOST:PORT or [IPv6]:PORT");
            let (host, port) = entry.rsplit_once(':').ok_or_else(invalid)?;
            if host.starts_with('[') {
                host.strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(|s| s.parse::<Ipv6Addr>().ok())
                    .ok_or_else(invalid)?;
            } else if host.contains(':') {
                return Err(invalid());
            }
            let host = RemoteHost::try_from(host.to_owned())
                .map_err(|_| invalid())?
                .to_string();
            if host.parse::<IpAddr>().is_ok_and(prohibited)
                || matches!(host.as_str(), "metadata.google.internal" | "metadata.goog")
            {
                return Err(Error::invalid_params(
                    "a network route cannot reach a metadata or reserved address",
                ));
            }
            let port = port
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(invalid)?;
            let route = NetworkRoute { host, port };
            if !routes.contains(&route) {
                if routes.len() == MAX_NETWORK_ROUTES {
                    return Err(Error::too_large(format!(
                        "at most {MAX_NETWORK_ROUTES} network routes"
                    )));
                }
                routes.push(route);
            }
        }
        Ok(Self(routes))
    }

    pub(crate) fn describe(&self) -> Vec<NetworkRoute> {
        self.0.clone()
    }

    /// Authorize the exact pair before any DNS lookup. Reject the whole answer if any
    /// address is prohibited, then dial the checked addresses without resolving again.
    pub(super) async fn check(
        &self,
        host: &RemoteHost,
        port: u16,
        resolver: &Arc<dyn Resolver>,
    ) -> Result<Vec<SocketAddr>> {
        let denied = || {
            Error::new(
                ErrorKind::PermissionDenied,
                "team network route is not allowed",
            )
        };
        if !self
            .0
            .iter()
            .any(|r| r.host == host.as_str() && r.port == port)
        {
            return Err(denied());
        }
        let addresses = match LoopbackHost::parse(host.as_str()) {
            Some(loopback) => loopback.addresses().to_vec(),
            None => egress::resolve(resolver, host.as_str())
                .await
                .ok_or_else(|| Error::not_found(format!("{host} does not resolve")))?,
        };
        if addresses.iter().copied().any(prohibited) {
            return Err(denied());
        }
        Ok(addresses
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }
}

// Private LAN and loopback addresses are useful here. Link-local services and cloud
// metadata endpoints are excluded even when explicitly configured or reached via DNS.
fn prohibited(ip: IpAddr) -> bool {
    fn v4(ip: Ipv4Addr) -> bool {
        ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip.octets()[0] == 0
            || matches!(ip.octets(), [100, 100, 100, 200] | [168, 63, 129, 16])
    }
    match ip.to_canonical() {
        IpAddr::V4(ip) => v4(ip),
        IpAddr::V6(ip) => {
            ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
                || ip == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)
                || (!ip.is_loopback() && address::embedded_v4(ip).is_some_and(v4))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn team_routes_are_bounded_exact_and_canonical() {
        let rules = NetworkRoutes::parse(&[
            "DB.internal.:5432".into(),
            "db.internal:5432".into(),
            "[::1]:443".into(),
            "[::ffff:10.0.0.1]:80".into(),
        ])
        .unwrap();
        assert_eq!(
            serde_json::to_value(rules.describe()).unwrap(),
            serde_json::json!([
                {"host":"db.internal","port":5432}, {"host":"::1","port":443}, {"host":"10.0.0.1","port":80}
            ])
        );
        for entry in [
            "*.corp:80",
            "10.0.0.0/8:80",
            "host:0",
            "host:65536",
            "host:*",
            "host",
            "::1:80",
            "[example]:80",
            "169.254.169.254:80",
            "[::ffff:169.254.169.254]:80",
            "[64:ff9b::a9fe:a9fe]:80",
            "[2002:a9fe:a9fe::]:80",
            "[fd00:ec2::254]:80",
            "100.100.100.200:80",
            "168.63.129.16:80",
            "metadata.google.internal.:80",
        ] {
            assert!(NetworkRoutes::parse(&[entry.into()]).is_err(), "{entry}");
        }
        let many: Vec<_> = (1..=65).map(|i| format!("localhost:{i}")).collect();
        assert_eq!(
            NetworkRoutes::parse(&many[..64]).unwrap().describe().len(),
            64
        );
        assert_eq!(
            NetworkRoutes::parse(&many).unwrap_err().kind,
            ErrorKind::TooLarge
        );
    }

    struct Answers(Arc<AtomicUsize>);
    impl Resolver for Answers {
        fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
            assert_eq!(host, "db.internal");
            let mut ips = vec!["10.0.0.1".parse().unwrap()];
            if self.0.fetch_add(1, Ordering::SeqCst) > 0 {
                ips.push("169.254.169.254".parse().unwrap());
            }
            Ok(ips)
        }
    }

    #[tokio::test]
    async fn team_routes_check_before_dns_and_reject_mixed_metadata_answers() {
        let routes = NetworkRoutes::parse(&["db.internal:5432".into()]).unwrap();
        let calls = Arc::new(AtomicUsize::default());
        let resolver: Arc<dyn Resolver> = Arc::new(Answers(calls.clone()));
        let host = |name: &str| RemoteHost::try_from(name.to_owned()).unwrap();
        for (name, port) in [
            ("db.internal", 5433),
            ("alt.db.internal", 5432),
            ("10.0.0.1", 5432),
        ] {
            assert_eq!(
                routes
                    .check(&host(name), port, &resolver)
                    .await
                    .unwrap_err()
                    .kind,
                ErrorKind::PermissionDenied
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let db = host("db.internal");
        assert_eq!(
            routes.check(&db, 5432, &resolver).await.unwrap(),
            ["10.0.0.1:5432".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            routes.check(&db, 5432, &resolver).await.unwrap_err().kind,
            ErrorKind::PermissionDenied
        );
    }
}
