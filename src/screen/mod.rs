//! Screen streams (api.md, Screens; screens.md): capture, encode, seal and publish a display or
//! an app's windows as one happy-stream-v1 broadcast on a MoQ relay, and apply viewers' input.

use crate::error::{Error, ErrorKind, Result};
use crate::protocol::{
    ScreenInfo, ScreenInput, ScreenRelayParams, ScreenStartParams, ScreenStartResult,
    ScreenStopParams, ScreenViewersParams,
};

/// What this node can stream (NodeInfo `screen`).
pub fn info() -> ScreenInfo {
    ScreenInfo {
        capture: false,
        sources: Vec::new(),
        encoder: None,
        input: ScreenInput::default(),
        audio: false,
        reason: Some("screen streaming is not built into this node yet".to_string()),
    }
}

/// The node's screen streams.
#[derive(Default)]
pub struct ScreenManager {}

impl ScreenManager {
    pub async fn start(&self, params: ScreenStartParams) -> Result<ScreenStartResult> {
        let _ = params;
        Err(unsupported())
    }

    pub fn relay(&self, params: ScreenRelayParams) -> Result<()> {
        Err(Error::not_found(format!(
            "no screen stream {}",
            params.stream_id
        )))
    }

    pub fn viewers(&self, params: ScreenViewersParams) -> Result<()> {
        Err(Error::not_found(format!(
            "no screen stream {}",
            params.stream_id
        )))
    }

    pub async fn stop(&self, params: ScreenStopParams) -> Result<()> {
        Err(Error::not_found(format!(
            "no screen stream {}",
            params.stream_id
        )))
    }
}

fn unsupported() -> Error {
    Error::new(ErrorKind::NotSupported, info().reason.unwrap_or_default())
}
