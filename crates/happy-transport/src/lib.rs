//! Shared transport for Happy endpoints. The application supplies credentials, dialing,
//! dispatch and policy. This crate never executes commands.
#![forbid(unsafe_code)]

pub mod error;
pub mod link;
pub mod protocol;
pub mod server;
pub mod wire;
pub mod ws;
pub use error::{Error, ErrorKind, Result};

#[cfg(any(test, feature = "testing"))]
pub mod testkit;

/// The version reported as `supervisorVersion` and in `hello`: the release version a release
/// build sets in `HAPPY_SUPERVISOR_VERSION` (deploy/README.md), else the crate version.
pub const VERSION: &str = match option_env!("HAPPY_SUPERVISOR_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
