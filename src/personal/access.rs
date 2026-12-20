//! One personal link's approval. The app alone has `decide`. An approval covers the link
//! (`private` or `anywhere`, as before tasks) or one task (`task`); approvals are kept in the
//! link's `access.json`, so they survive a restart. A queued operation carries the approvals
//! current when its message arrived.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::error::{Error, ErrorKind, Result};
use crate::link::{Clock, SystemClock};
use crate::protocol::{
    PersonalAccessParams, PersonalAccessResult as State, PersonalScope, PersonalTask,
};

const REQUEST_MS: u64 = 10 * 60 * 1000;
// Monotonic timers can pause during system sleep. Bound the delay before checking the wall
// clock again even when the grant lasts hours. Idle and unlimited links have no timer.
const RECHECK_MS: u64 = 250;
/// The most tasks one link keeps approvals for. The oldest goes first.
const MAX_TASKS: usize = 1024;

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

/// What `accessNeeded` tells the app: the request, the task that asked and whether it is
/// private, and the deadline.
pub(super) struct Asked<'a> {
    pub(super) request_id: &'a str,
    pub(super) private_task: bool,
    pub(super) task: Option<&'a PersonalTask>,
    pub(super) expires_at: u64,
}

type Prompt = dyn Fn(Asked<'_>) + Send + Sync;
type Store = dyn Fn(&[u8]) + Send + Sync;

/// The open request: for the link, or for one task.
#[derive(Clone)]
struct Pending {
    request_id: String,
    expires_at: u64,
    task: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Approval {
    scope: PersonalScope,
    #[serde(deserialize_with = "Option::deserialize")]
    expires_at: Option<u64>,
}

/// `access.json`: the live approvals, nothing else. A denial is the app's to keep.
#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Saved {
    link: Option<Approval>,
    /// Task ID to expiry, `null` for unlimited.
    tasks: BTreeMap<String, Option<u64>>,
}

struct Inner {
    /// The link's own state, as before tasks. Never `pending`: that is `pending`.
    link: State,
    pending: Option<Pending>,
    /// Each approved task's expiry, in the order approved.
    tasks: Vec<(String, Option<u64>)>,
    /// How the last request for a task ended, when it did not approve it.
    last: Option<(String, State)>,
    /// Work must stop: a denial or a reset ended approvals outside an expiry check.
    stop: bool,
}

pub(crate) struct Gate {
    state: Mutex<Inner>,
    clock: Arc<dyn Clock>,
    prompt: Box<Prompt>,
    store: Box<Store>,
    /// Fires when approvals end (expiry, denial, reset, close), never when one is added.
    changed: watch::Sender<()>,
    /// Fires on every change, for the expiry loop.
    wake: watch::Sender<()>,
}

impl Gate {
    pub(super) fn new(
        saved: Option<&[u8]>,
        prompt: impl Fn(Asked<'_>) + Send + Sync + 'static,
        store: impl Fn(&[u8]) + Send + Sync + 'static,
    ) -> Self {
        let saved: Saved = saved
            .and_then(|bytes| serde_json::from_slice(bytes).ok())
            .unwrap_or_default();
        let link = match saved.link {
            Some(Approval { scope, expires_at }) if scope != PersonalScope::Task => {
                State::Approved { scope, expires_at }
            }
            _ => State::Required {},
        };
        Self {
            state: Mutex::new(Inner {
                link,
                pending: None,
                tasks: saved.tasks.into_iter().take(MAX_TASKS).collect(),
                last: None,
                stop: false,
            }),
            clock: Arc::new(SystemClock),
            prompt: Box::new(prompt),
            store: Box::new(store),
            changed: watch::Sender::new(()),
            wake: watch::Sender::new(()),
        }
    }

    /// Library callers without a control channel can never grant access.
    pub(crate) fn locked() -> Arc<Self> {
        Arc::new(Self::new(None, |_| {}, |_| {}))
    }

    fn save(&self, inner: &Inner) {
        let link = match inner.link {
            State::Approved { scope, expires_at } => Some(Approval { scope, expires_at }),
            _ => None,
        };
        let saved = Saved {
            link,
            tasks: inner.tasks.iter().cloned().collect(),
        };
        (self.store)(&serde_json::to_vec(&saved).expect("approvals serialize"));
    }

    /// Ends what expired. Returns whether the saved approvals changed.
    fn sweep(&self, inner: &mut Inner, now: u64, stop: impl FnOnce()) -> bool {
        let mut saved = false;
        if inner.pending.as_ref().is_some_and(|p| now >= p.expires_at) {
            let ended = inner.pending.take().expect("checked");
            match ended.task {
                None => inner.link = State::TimedOut {},
                Some(task) => inner.last = Some((task, State::TimedOut {})),
            }
        }
        if matches!(inner.link, State::Approved { expires_at: Some(end), .. } if now >= end) {
            inner.link = State::Expired {};
            saved = true;
            inner.stop = true;
        }
        let before = inner.tasks.len();
        inner
            .tasks
            .retain(|(_, end)| end.is_none_or(|end| now < end));
        // An expired task's grants end by their own expiry. Its running work is left alone:
        // stopping it would stop every other task's too.
        saved |= inner.tasks.len() != before;
        if std::mem::take(&mut inner.stop) {
            self.changed.send_replace(());
            stop();
        }
        saved
    }

    /// Something is approved, so work may be running under it.
    fn holds(inner: &Inner) -> bool {
        matches!(inner.link, State::Approved { .. }) || !inner.tasks.is_empty()
    }

    fn covers(link: &State, private_task: bool) -> bool {
        match link {
            State::Approved {
                scope: PersonalScope::Anywhere,
                ..
            } => true,
            State::Approved {
                scope: PersonalScope::Private,
                ..
            } => private_task,
            _ => false,
        }
    }

    /// A prompt and its response, expiry cleanup and the next prompt are serialized. The
    /// cleanup only signals resources to stop, never waits for an in-flight operation.
    pub(crate) fn query(&self, params: PersonalAccessParams, stop: impl FnOnce()) -> State {
        let mut inner = super::lock(&self.state);
        let now = self.clock.now_ms();
        if self.sweep(&mut inner, now, stop) {
            self.save(&inner);
        }
        if matches!(inner.link, State::Denied {}) {
            return State::Denied {};
        }
        let pending = |inner: &Inner| {
            inner.pending.as_ref().map(|p| State::Pending {
                request_id: p.request_id.clone(),
                expires_at: p.expires_at,
            })
        };
        let state = match &params.task {
            // As before tasks: the link's one approval, even when its scope excludes this work.
            None => {
                if let Some(open) = pending(&inner) {
                    return open;
                }
                if !params.request
                    || !matches!(
                        inner.link,
                        State::Required {}
                            | State::Declined {}
                            | State::TimedOut {}
                            | State::Expired {}
                    )
                {
                    return inner.link.clone();
                }
                None
            }
            Some(task) => {
                if Self::covers(&inner.link, params.private_task) {
                    return inner.link.clone();
                }
                if let Some((_, expires_at)) = inner.tasks.iter().find(|(id, _)| *id == task.id) {
                    return State::Approved {
                        scope: PersonalScope::Task,
                        expires_at: *expires_at,
                    };
                }
                // Concurrent requests share the first one, whichever task made it.
                if let Some(open) = pending(&inner) {
                    return open;
                }
                if !params.request {
                    return match &inner.last {
                        Some((id, last)) if *id == task.id => last.clone(),
                        _ => State::Required {},
                    };
                }
                Some(task)
            }
        };
        let request_id = uuid::Uuid::now_v7().to_string();
        let expires_at = now.saturating_add(REQUEST_MS);
        (self.prompt)(Asked {
            request_id: &request_id,
            private_task: params.private_task,
            task: state,
            expires_at,
        });
        inner.pending = Some(Pending {
            request_id: request_id.clone(),
            expires_at,
            task: state.map(|task| task.id.clone()),
        });
        self.wake.send_replace(());
        State::Pending {
            request_id,
            expires_at,
        }
    }

    pub(super) fn decide(&self, id: &str, decision: Decision) -> Result<()> {
        let mut inner = super::lock(&self.state);
        let now = self.clock.now_ms();
        let Some(pending) = inner
            .pending
            .clone()
            .filter(|p| p.request_id == id && now < p.expires_at)
        else {
            return Err(Error::invalid_params(
                "no matching live access request on this link",
            ));
        };
        match decision {
            Decision::Allow { scope, expires_at } => {
                if expires_at.is_some_and(|end| end <= now || end > 9_007_199_254_740_991) {
                    return Err(Error::invalid_params(
                        "expiresAt must be a future UTC millisecond timestamp or null",
                    ));
                }
                match (scope, &pending.task) {
                    (PersonalScope::Task, None) => {
                        return Err(Error::invalid_params(
                            "a request without a task cannot be approved for one task",
                        ));
                    }
                    (PersonalScope::Task, Some(task)) => {
                        inner.tasks.retain(|(id, _)| id != task);
                        if inner.tasks.len() >= MAX_TASKS {
                            inner.tasks.remove(0);
                        }
                        inner.tasks.push((task.clone(), expires_at));
                    }
                    _ => inner.link = State::Approved { scope, expires_at },
                }
                inner.last = None;
            }
            Decision::Deny {} => {
                inner.stop = Self::holds(&inner);
                inner.link = State::Denied {};
                inner.tasks.clear();
                if inner.stop {
                    self.changed.send_replace(());
                }
            }
            Decision::Later {} => match &pending.task {
                None => inner.link = State::Declined {},
                Some(task) => inner.last = Some((task.clone(), State::Declined {})),
            },
        }
        inner.pending = None;
        self.save(&inner);
        self.wake.send_replace(());
        Ok(())
    }

    /// Forgets every approval, as the app's reset asks. Work stops; the next use asks again.
    pub(crate) fn reset(&self) {
        let mut inner = super::lock(&self.state);
        inner.stop = Self::holds(&inner);
        inner.link = State::Required {};
        inner.pending = None;
        inner.tasks.clear();
        inner.last = None;
        if inner.stop {
            self.changed.send_replace(());
        }
        self.save(&inner);
        self.wake.send_replace(());
    }

    /// The approvals live now, for one message's operations.
    pub(crate) fn grants(&self) -> Option<Grants> {
        let inner = super::lock(&self.state);
        let link = match inner.link {
            State::Approved { scope, expires_at } => Some(Approval { scope, expires_at }),
            _ => None,
        };
        if link.is_none() && inner.tasks.is_empty() {
            return None;
        }
        let grants = Grants {
            link,
            tasks: Arc::new(inner.tasks.iter().cloned().collect()),
            clock: self.clock.clone(),
            changed: self.changed.subscribe(),
        };
        grants.any_valid().then_some(grants)
    }

    pub(crate) fn close(&self) {
        let mut inner = super::lock(&self.state);
        inner.link = State::Denied {};
        self.changed.send_replace(());
        self.wake.send_replace(());
    }

    pub(crate) async fn enforce_expiry(&self, stop: impl Fn()) {
        let mut wake = self.wake.subscribe();
        loop {
            let next = {
                let mut inner = super::lock(&self.state);
                let now = self.clock.now_ms();
                if self.sweep(&mut inner, now, &stop) {
                    self.save(&inner);
                }
                let link = match inner.link {
                    State::Approved {
                        expires_at: Some(end),
                        ..
                    } => Some(end),
                    _ => None,
                };
                inner
                    .tasks
                    .iter()
                    .filter_map(|(_, end)| *end)
                    .chain(link)
                    .min()
                    .map(|end| end.saturating_sub(now))
            };
            match next {
                Some(delay) => {
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_millis(delay.min(RECHECK_MS))) => (),
                        _ = wake.changed() => (),
                    }
                }
                None => {
                    let _ = wake.changed().await;
                }
            }
        }
    }
}

/// The approvals as one message found them. A later approval never reaches it.
#[derive(Clone)]
pub(crate) struct Grants {
    link: Option<Approval>,
    tasks: Arc<BTreeMap<String, Option<u64>>>,
    clock: Arc<dyn Clock>,
    changed: watch::Receiver<()>,
}

impl Grants {
    /// Some approval still holds: for stream messages, which name no task.
    pub(crate) fn any_valid(&self) -> bool {
        let now = self.clock.now_ms();
        matches!(self.changed.has_changed(), Ok(false))
            && self
                .link
                .iter()
                .map(|a| a.expires_at)
                .chain(self.tasks.values().copied())
                .any(|end| end.is_none_or(|end| now < end))
    }

    /// The approval that covers work for this task, if one does.
    pub(crate) fn for_work(&self, private_task: bool, task: Option<&str>) -> Option<Grant> {
        let grant = |expires_at| Grant {
            expires_at,
            clock: self.clock.clone(),
            changed: self.changed.clone(),
        };
        let link = self.link.filter(|a| match a.scope {
            PersonalScope::Anywhere => true,
            PersonalScope::Private => private_task,
            PersonalScope::Task => false,
        });
        let found = match (link, task) {
            (Some(a), _) => grant(a.expires_at),
            (None, Some(task)) => grant(*self.tasks.get(task)?),
            (None, None) => return None,
        };
        found.valid().then_some(found)
    }
}

/// A new grant never revives a handler or a start queued under an earlier one.
#[derive(Clone)]
pub(crate) struct Grant {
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
                task: None,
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
        let mut gate = Gate::new(None, |_| {}, |_| {});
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
        let mut gate = Gate::new(None, |_| {}, |_| {});
        gate.clock = clock.clone();
        assert!(gate.grants().is_none());
        let id = pending(&gate);
        gate.decide(
            &id,
            Decision::Allow {
                scope: PersonalScope::Anywhere,
                expires_at: Some(100),
            },
        )
        .unwrap();
        let old = gate.grants().unwrap().for_work(true, None).unwrap();
        assert!(old.valid());
        clock.advance(90);
        assert!(!old.valid());
        assert!(gate.grants().is_none());
        let mut stopped = false;
        let state = gate.query(
            PersonalAccessParams {
                request: true,
                private_task: false,
                task: None,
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
        assert!(gate.grants().unwrap().any_valid());
        tokio::time::timeout(Duration::from_secs(1), old.revoked())
            .await
            .unwrap();
        assert!(!old.valid());
        gate.close();
        assert!(gate.grants().is_none());
    }

    #[test]
    fn racing_decisions_have_exactly_one_winner() {
        let gate = Gate::new(None, |_| {}, |_| {});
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
            assert_eq!(gate.grants().is_some(), allowed);
        });
    }

    fn ask(gate: &Gate, private_task: bool, task: &str) -> State {
        gate.query(
            PersonalAccessParams {
                request: true,
                private_task,
                task: Some(PersonalTask {
                    id: task.into(),
                    name: format!("Task {task}"),
                }),
            },
            || panic!("unexpected cleanup"),
        )
    }

    fn allow(gate: &Gate, state: State, scope: PersonalScope) {
        let State::Pending { request_id, .. } = state else {
            panic!("a new request")
        };
        gate.decide(
            &request_id,
            Decision::Allow {
                scope,
                expires_at: None,
            },
        )
        .unwrap();
    }

    #[test]
    fn each_task_is_approved_on_its_own_and_kept() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let saved = Arc::new(Mutex::new(Vec::new()));
        let gate = {
            let (asked, saved) = (asked.clone(), saved.clone());
            Gate::new(
                None,
                move |a| {
                    asked
                        .lock()
                        .unwrap()
                        .push((a.task.map(|t| t.name.clone()), a.private_task))
                },
                move |bytes| *saved.lock().unwrap() = bytes.to_vec(),
            )
        };
        allow(&gate, ask(&gate, false, "a"), PersonalScope::Task);
        assert_eq!(
            ask(&gate, false, "a"),
            State::Approved {
                scope: PersonalScope::Task,
                expires_at: None
            }
        );
        let grants = gate.grants().unwrap();
        assert!(grants.for_work(false, Some("a")).is_some());
        assert!(grants.for_work(false, Some("b")).is_none());
        assert!(grants.for_work(true, None).is_none());
        // Another task asks again, and a private approval still leaves a shared task to ask.
        allow(&gate, ask(&gate, true, "b"), PersonalScope::Private);
        assert!(matches!(ask(&gate, true, "c"), State::Approved { .. }));
        assert!(matches!(ask(&gate, false, "d"), State::Pending { .. }));
        assert_eq!(
            *asked.lock().unwrap(),
            [
                (Some("Task a".to_owned()), false),
                (Some("Task b".to_owned()), true),
                (Some("Task d".to_owned()), false)
            ]
        );
        // A new start restores both approvals.
        let restored = Gate::new(Some(&saved.lock().unwrap()), |_| {}, |_| {});
        assert!(matches!(ask(&restored, false, "a"), State::Approved { .. }));
        assert!(matches!(ask(&restored, true, "e"), State::Approved { .. }));
        restored.reset();
        assert!(restored.grants().is_none());
    }

    #[test]
    fn adding_an_approval_keeps_earlier_grants() {
        let gate = Gate::new(None, |_| {}, |_| {});
        allow(&gate, ask(&gate, false, "a"), PersonalScope::Task);
        let first = gate.grants().unwrap().for_work(false, Some("a")).unwrap();
        allow(&gate, ask(&gate, false, "b"), PersonalScope::Task);
        assert!(first.valid());
        let State::Pending { request_id, .. } = ask(&gate, false, "c") else {
            panic!("a new request")
        };
        gate.decide(&request_id, Decision::Deny {}).unwrap();
        assert!(!first.valid());
        let mut stopped = false;
        let state = gate.query(
            PersonalAccessParams {
                request: true,
                private_task: false,
                task: None,
            },
            || stopped = true,
        );
        assert_eq!(state, State::Denied {});
        assert!(stopped);
    }
}
