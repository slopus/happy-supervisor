//! Whether this Windows is too old to have the sandbox, in words for the computer's owner
//! (policy.md, Windows).

use crate::node_info::windows::{CURRENT_VERSION, registry};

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

/// What to tell the owner of a Windows too old to have the sandbox. `None` on every other one, and
/// where the version cannot be read.
pub(super) fn too_old() -> Option<&'static str> {
    let kind = registry::string(CURRENT_VERSION, "InstallationType");
    let build = registry::string(CURRENT_VERSION, "CurrentBuildNumber")?;
    let update = registry::dword(CURRENT_VERSION, "UBR")?;
    judge(kind.as_deref(), build.parse().ok()?, update)
}

fn judge(kind: Option<&str>, build: u32, update: u32) -> Option<&'static str> {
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
    use super::{NOT_ELEVEN, TOO_OLD, judge};

    #[test]
    fn only_an_old_windows_starts_with_the_sentence_control_planes_read() {
        const FIXED: &str = "Update Windows to turn on the sandbox.";
        assert!(TOO_OLD.starts_with(FIXED));
        assert!(!NOT_ELEVEN.starts_with(FIXED));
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
                judge(Some(kind), build, update),
                expected,
                "{kind} {build}.{update}"
            );
        }
        assert_eq!(judge(None, 26200, 10251), None);
    }
}
