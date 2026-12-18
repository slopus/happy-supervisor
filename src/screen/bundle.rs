//! `Happy Supervisor.app` (screens.md, Permissions): the app bundle the screen worker runs
//! from, so macOS grants Screen Recording and Accessibility to one identity, the bundle ID
//! `engineering.happy.supervisor`, and shows "Happy Supervisor" in System Settings. It holds a
//! copy of this binary; `LSUIElement` keeps it out of the Dock.

use std::path::Path;

use crate::error::{Error, ErrorKind, Result};

use super::worker::BUNDLE_ID;

/// Overrides the signing identity of [`install`]; ad-hoc (`-`) without it.
pub const IDENTITY_ENV: &str = "HAPPY_CODESIGN_IDENTITY";
/// The keychain holding that identity, when it is not in the search list.
pub const KEYCHAIN_ENV: &str = "HAPPY_CODESIGN_KEYCHAIN";

/// The bundle's `Info.plist`.
pub fn info_plist(version: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>{BUNDLE_ID}</string>
  <key>CFBundleName</key><string>Happy Supervisor</string>
  <key>CFBundleDisplayName</key><string>Happy Supervisor</string>
  <key>CFBundleExecutable</key><string>happy-supervisor</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>{version}</string>
  <key>CFBundleVersion</key><string>{version}</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSScreenCaptureUsageDescription</key><string>Happy Supervisor streams the apps it is asked to, to your team's viewers and agents.</string>
</dict>
</plist>
"#
    )
}

fn io(what: &str, err: std::io::Error) -> Error {
    Error::new(ErrorKind::Io, format!("{what}: {err}"))
}

/// Builds the bundle at `dest` around a copy of `exe` and signs it (with
/// `HAPPY_CODESIGN_IDENTITY`, else ad-hoc), replacing any bundle there only once the new one is
/// complete. As root, it belongs to root.
pub fn install(exe: &Path, dest: &Path) -> Result<()> {
    let name = dest
        .file_name()
        .ok_or_else(|| Error::invalid_params("the bundle path has no name"))?
        .to_string_lossy()
        .into_owned();
    let parent = dest.parent().unwrap_or(Path::new("/"));
    let staging = parent.join(format!(".{name}.new"));
    let _ = std::fs::remove_dir_all(&staging);
    let macos = staging.join("Contents/MacOS");
    std::fs::create_dir_all(&macos).map_err(|e| io("creating the bundle", e))?;
    std::fs::write(
        staging.join("Contents/Info.plist"),
        info_plist(env!("CARGO_PKG_VERSION")),
    )
    .map_err(|e| io("writing Info.plist", e))?;
    let binary = macos.join("happy-supervisor");
    std::fs::copy(exe, &binary).map_err(|e| io("copying the binary", e))?;
    let identity = std::env::var(IDENTITY_ENV).unwrap_or_else(|_| "-".to_owned());
    let mut sign = std::process::Command::new("/usr/bin/codesign");
    sign.args(["--force", "--sign", &identity, "--identifier", BUNDLE_ID]);
    if let Some(keychain) = std::env::var_os(KEYCHAIN_ENV) {
        sign.arg("--keychain").arg(keychain);
    }
    // Notarization needs the hardened runtime and a secure timestamp.
    if identity.starts_with("Developer ID") {
        sign.args(["--options", "runtime", "--timestamp"]);
    }
    let out = sign
        .arg(&staging)
        .output()
        .map_err(|e| io("running codesign", e))?;
    if !out.status.success() {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(Error::new(
            ErrorKind::Io,
            format!(
                "codesign failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    if nix::unistd::geteuid().is_root() {
        let _ = std::process::Command::new("/usr/sbin/chown")
            .args(["-R", "root:wheel"])
            .arg(&staging)
            .status();
    }
    let old = parent.join(format!(".{name}.old"));
    let _ = std::fs::remove_dir_all(&old);
    if dest.exists() {
        std::fs::rename(dest, &old).map_err(|e| io("moving the old bundle aside", e))?;
    }
    std::fs::rename(&staging, dest).map_err(|e| io("moving the bundle in place", e))?;
    let _ = std::fs::remove_dir_all(&old);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bundle_is_a_signed_agent_app_around_the_binary() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("exe");
        std::fs::copy("/usr/bin/true", &exe).unwrap();
        let dest = dir.path().join("Happy Supervisor.app");
        install(&exe, &dest).unwrap();
        let plist = std::fs::read_to_string(dest.join("Contents/Info.plist")).unwrap();
        assert!(plist.contains(
            "<key>CFBundleIdentifier</key><string>engineering.happy.supervisor</string>"
        ));
        assert!(plist.contains("<key>LSUIElement</key><true/>"));
        assert!(dest.join("Contents/MacOS/happy-supervisor").is_file());
        let verify = std::process::Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict"])
            .arg(&dest)
            .output()
            .unwrap();
        assert!(
            verify.status.success(),
            "{}",
            String::from_utf8_lossy(&verify.stderr)
        );
        let details = std::process::Command::new("/usr/bin/codesign")
            .args(["-dv"])
            .arg(&dest)
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&details.stderr)
                .contains("Identifier=engineering.happy.supervisor")
        );
        // A second install replaces the first.
        install(&exe, &dest).unwrap();
        assert!(!dir.path().join(".Happy Supervisor.app.old").exists());
    }
}
