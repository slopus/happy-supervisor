//! One personal link's approval. The app alone has `decide`. No part is persisted or sent
//! as a credential. A queued operation carries the grant current when its message arrived.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::watch;

use crate::error::{Error, ErrorKind, Result};
use crate::link::{Clock, SystemClock};
use crate::protocol::{PersonalAccessParams, PersonalAccessResult as State, PersonalScope};

const REQUEST_MS: u64 = 10 * 60 * 1000;
// Monotonic timers can pause during system sleep. Bound the delay before checking the wall
// clock again even when the grant lasts hours. Idle and unlimited links have no timer.
const RECHECK_MS: u64 = 250;

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum Decision {
    Allow {
        scope: PersonalScope,
        // An explicit null is unlimited. A missing field must never imply that choice.
        #[serde(deserialize_with = "Option::deserialize")]
        expires_at: Option<u64>,
    },
    Deny {},
    Later {},
}

type Prompt = dyn Fn(&str, bool, u64) + Send + Sync;

pub(crate) struct Gate {
    state: Mutex<State>,
    clock: Arc<dyn Clock>,
    prompt: Box<Prompt>,
    changed: watch::Sender<()>,
}

impl Gate {
    pub(super) fn new(prompt: impl Fn(&str, bool, u64) + Send + Sync + 'static) -> Self {
        Self {
            state: Mutex::new(State::Required {}),
            clock: Arc::new(SystemClock),
            prompt: Box::new(prompt),
            changed: watch::Sender::new(()),
        }
    }

    /// Library callers without a control channel can never grant access.
    pub(crate) fn locked() -> Arc<Self> {
        Arc::new(Self::new(|_, _, _| {}))
    }

    /// A prompt and its response, expiry cleanup and the next prompt are serialized. The
    /// cleanup only signals resources to stop, never waits for an in-flight operation.
    pub(crate) fn query(&self, params: PersonalAccessParams, stop: impl FnOnce()) -> State {
        let mut state = super::lock(&self.state);
        let now = self.clock.now_ms();
        match *state {
            State::Pending { expires_at, .. } if now >= expires_at => *state = State::TimedOut {},
            State::Approved {
                expires_at: Some(end),
                ..
            } if now >= end => {
                self.changed.send_replace(());
                stop();
                *state = State::Expired {};
            }
            _ => {}
        }
        if params.request
            && matches!(
                *state,
                State::Required {} | State::Declined {} | State::TimedOut {} | State::Expired {}
            )
        {
            let request_id = uuid::Uuid::now_v7().to_string();
            let expires_at = now.saturating_add(REQUEST_MS);
            (self.prompt)(&request_id, params.private_task, expires_at);
            *state = State::Pending {
                request_id,
                expires_at,
            };
        }
        state.clone()
    }

    pub(super) fn decide(&self, id: &str, decision: Decision) -> Result<()> {
        let mut state = super::lock(&self.state);
        let now = self.clock.now_ms();
        if !matches!(&*state, State::Pending {request_id, expires_at} if request_id == id && now < *expires_at)
        {
            return Err(Error::invalid_params(
                "no matching live access request on this link",
            ));
        }
        *state = match decision {
            Decision::Allow { scope, expires_at } => {
                if expires_at.is_some_and(|end| end <= now || end > 9_007_199_254_740_991) {
                    return Err(Error::invalid_params(
                        "expiresAt must be a future UTC millisecond timestamp or null",
                    ));
                }
                State::Approved { scope, expires_at }
            }
            Decision::Deny {} => State::Denied {},
            Decision::Later {} => State::Declined {},
        };
        self.changed.send_replace(());
        Ok(())
    }

    pub(crate) fn grant(&self) -> Option<Grant> {
        let state = super::lock(&self.state);
        let State::Approved { scope, expires_at } = *state else {
            return None;
        };
        let grant = Grant {
            scope,
            expires_at,
            clock: self.clock.clone(),
            changed: self.changed.subscribe(),
        };
        grant.valid().then_some(grant)
    }

    pub(crate) fn close(&self) {
        let mut state = super::lock(&self.state);
        *state = State::Denied {};
        self.changed.send_replace(());
    }

    pub(crate) async fn enforce_expiry(&self, stop: impl Fn()) {
        let mut changed = self.changed.subscribe();
        loop {
            let state = self.query(
                PersonalAccessParams {
                    request: false,
                    private_task: false,
                },
                &stop,
            );
            if let State::Approved {
                expires_at: Some(end),
                ..
            } = state
            {
                let delay = end.saturating_sub(self.clock.now_ms()).min(RECHECK_MS);
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_millis(delay)) => (),
                    _ = changed.changed() => (),
                }
            } else {
                let _ = changed.changed().await;
            }
        }
    }
}

/// A new grant never revives a handler or a start queued under an earlier one.
#[derive(Clone)]
pub(crate) struct Grant {
    pub(crate) scope: PersonalScope,
    expires_at: Option<u64>,
    clock: Arc<dyn Clock>,
    changed: watch::Receiver<()>,
}

impl Grant {
    pub(crate) fn valid(&self) -> bool {
        self.expires_at.is_none_or(|end| self.clock.now_ms() < end)
            && matches!(self.changed.has_changed(), Ok(false))
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.valid() { Ok(()) } else { Err(denied()) }
    }

    pub(crate) async fn revoked(&self) {
        let mut changed = self.changed.clone();
        let _ = changed.changed().await;
    }
}

pub(crate) fn denied() -> Error {
    Error::new(
        ErrorKind::PermissionDenied,
        "this operation requires personal access for this task",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::ManualClock;

    fn query(gate: &Gate, request: bool) -> State {
        gate.query(
            PersonalAccessParams {
                request,
                private_task: true,
            },
            || panic!("unexpected cleanup"),
        )
    }

    fn pending(gate: &Gate) -> String {
        let State::Pending { request_id, .. } = query(gate, true) else {
            panic!("a new request")
        };
        request_id
    }

    #[test]
    fn timeout_is_exact_and_cannot_be_extended_by_polling_or_a_late_answer() {
        let clock = ManualClock::new(1234);
        let mut gate = Gate::new(|_, _, _| {});
        gate.clock = clock.clone();
        let id = pending(&gate);
        clock.advance(599_999);
        assert_eq!(
            query(&gate, true),
            State::Pending {
                request_id: id.clone(),
                expires_at: 601_234
            }
        );
        clock.advance(1);
        assert!(
            gate.decide(
                &id,
                Decision::Allow {
                    scope: PersonalScope::Anywhere,
                    expires_at: None
                }
            )
            .is_err()
        );
        assert_eq!(query(&gate, false), State::TimedOut {});
        let next = pending(&gate);
        assert_ne!(id, next);
        assert!(gate.decide(&id, Decision::Deny {}).is_err());
        gate.decide(&next, Decision::Deny {}).unwrap();
        assert_eq!(query(&gate, true), State::Denied {});
    }

    #[tokio::test]
    async fn wall_clock_jump_invalidates_queued_work_before_cleanup_and_retry() {
        let clock = ManualClock::new(10);
        let mut gate = Gate::new(|_, _, _| {});
        gate.clock = clock.clone();
        assert!(gate.grant().is_none());
        let id = pending(&gate);
        gate.decide(
            &id,
            Decision::Allow {
                scope: PersonalScope::Anywhere,
                expires_at: Some(100),
            },
        )
        .unwrap();
        let old = gate.grant().unwrap();
        assert!(old.valid());
        clock.advance(90);
        assert!(!old.valid());
        assert!(gate.grant().is_none());
        let mut stopped = false;
        let state = gate.query(
            PersonalAccessParams {
                request: true,
                private_task: false,
            },
            || {
                assert!(old.changed.has_changed().unwrap());
                stopped = true;
            },
        );
        assert!(stopped);
        let State::Pending { request_id, .. } = state else {
            panic!("a new request")
        };
        gate.decide(
            &request_id,
            Decision::Allow {
                scope: PersonalScope::Private,
                expires_at: None,
            },
        )
        .unwrap();
        assert!(gate.grant().unwrap().valid());
        tokio::time::timeout(Duration::from_secs(1), old.revoked())
            .await
            .unwrap();
        assert!(!old.valid());
        gate.close();
        assert!(gate.grant().is_none());
    }

    #[test]
    fn racing_decisions_have_exactly_one_winner() {
        let gate = Gate::new(|_, _, _| {});
        let id = pending(&gate);
        std::thread::scope(|scope| {
            let first = scope.spawn(|| gate.decide(&id, Decision::Deny {}));
            let second = scope.spawn(|| {
                gate.decide(
                    &id,
                    Decision::Allow {
                        scope: PersonalScope::Anywhere,
                        expires_at: None,
                    },
                )
            });
            let denied = first.join().unwrap().is_ok();
            let allowed = second.join().unwrap().is_ok();
            assert_ne!(denied, allowed);
            assert_eq!(gate.grant().is_some(), allowed);
        });
    }
}
