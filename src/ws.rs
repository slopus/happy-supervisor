//! Shared WebSocket transport and the supervisor's own dialer.
pub use happy_transport::ws::*;
#[cfg(feature = "node")]
mod dial;
#[cfg(feature = "node")]
pub use dial::{Dialed, accept, dial};

#[cfg(all(test, feature = "node"))]
mod tests {
    use super::*;
    #[test]
    fn the_accept_key_is_rfc_6455s() {
        assert_eq!(
            accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }
}
