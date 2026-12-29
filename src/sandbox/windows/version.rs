//! Why this Windows has no container that can enforce a policy, in words for the computer's owner
//! (policy.md, Windows). Only the container's own answer decides whether there is a sandbox. When
//! there is none, the version decides whether there should be one, and what the owner is told.

use crate::node_info::windows::{CURRENT_VERSION, registry};
use crate::protocol::SandboxStatus;

const NOT_ELEVEN: &str = "The sandbox needs Windows 11.";
/// Its first sentence is fixed, and no other reason starts with it: control planes read it
/// (policy.md, Windows).
const TOO_OLD: &str = "Update Windows to turn on the sandbox. It needs Windows 11 24H2 or later with the October 2026 update.";

/// The first version of each release of Windows 11 whose container has all of it. That was an
/// optional update of September 2026, so October's is the first that every computer gets.
const FIRST: [(u32, u32); 4] = [
    (26100, 9550), // 24H2
    (26200, 9550), // 25H2
    (26300, 9550), // 26H2
    (28000, 3086), // 26H1, for new ARM computers
];

fn not_offered(detail: &str) -> String {
    format!("Windows does not offer the sandbox on this computer ({detail}).")
}

/// The status when Windows says it lacks the container, or part of it, and what to tell the
/// owner. It is unsupported only on a version known to be too old. `detail` is what Windows said.
pub(super) fn without_container(detail: &str) -> SandboxStatus {
    let kind = registry::string(CURRENT_VERSION, "InstallationType");
    let build = registry::string(CURRENT_VERSION, "CurrentBuildNumber");
    let explained = build.and_then(|build| {
        let update = registry::dword(CURRENT_VERSION, "UBR")?;
        too_old(kind.as_deref(), build.parse().ok()?, update)
    });
    match explained {
        Some(text) => SandboxStatus::Unsupported {
            reason: text.to_string(),
        },
        None => SandboxStatus::Unavailable {
            reason: not_offered(detail),
        },
    }
}

fn too_old(kind: Option<&str>, build: u32, update: u32) -> Option<&'static str> {
    const WINDOWS_11: u32 = 22000;
    if build < WINDOWS_11 || kind.is_some_and(|kind| kind != "Client") {
        return Some(NOT_ELEVEN);
    }
    let old = match FIRST.iter().find(|(release, _)| *release == build) {
        Some((_, first)) => update < *first,
        None => build < FIRST[0].0,
    };
    old.then_some(TOO_OLD)
}

#[cfg(test)]
mod tests {
    use super::{NOT_ELEVEN, TOO_OLD, not_offered, too_old};

    #[test]
    fn only_an_old_windows_starts_with_the_sentence_control_planes_read() {
        const FIXED: &str = "Update Windows to turn on the sandbox.";
        assert!(TOO_OLD.starts_with(FIXED));
        assert!(!NOT_ELEVEN.starts_with(FIXED));
        assert!(!not_offered("PSEC is not enabled").starts_with(FIXED));
    }

    #[test]
    fn an_owner_is_told_to_update_only_where_that_helps() {
        for (kind, build, update, expected) in [
            ("Client", 19045, 6456, Some(NOT_ELEVEN)),  // Windows 10
            ("Server", 20348, 4294, Some(NOT_ELEVEN)),  // Server 2022
            ("Server", 26100, 33438, Some(NOT_ELEVEN)), // Server 2025
            ("Server Core", 26100, 33438, Some(NOT_ELEVEN)),
            ("Client", 22631, 6199, Some(TOO_OLD)), // 23H2
            ("Client", 26100, 8000, Some(TOO_OLD)),
            ("Client", 26200, 9278, Some(TOO_OLD)), // August 2026: the container, not all of it
            ("Client", 26200, 9550, None),
            ("Client", 26200, 10251, None),
            ("Client", 28000, 2804, Some(TOO_OLD)),
            ("Client", 28000, 3086, None),
            ("Client", 29000, 1, None),
        ] {
            assert_eq!(
                too_old(Some(kind), build, update),
                expected,
                "{kind} {build}.{update}"
            );
        }
        assert_eq!(too_old(None, 26200, 10251), None);
    }
}
