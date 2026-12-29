//! A policy's files as the process container takes them (policy.md, Windows). The container
//! decides a path by the deepest one it was given at or above it, as the policy does.

use std::collections::BTreeSet;
use std::fs::File;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetDriveTypeW,
};

use crate::error::{Error, Result};
use crate::policy::ResolvedPolicy;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Paths {
    pub writable: Vec<String>,
    pub readable: Vec<String>,
    /// Nothing at or below can be opened, but names are shown. A denied directory that holds an
    /// allowed one is listed rather than denied: programs look at every directory on the way to
    /// their own, and node and PowerShell fail when one refuses.
    pub listed: Vec<String>,
    pub denied: Vec<String>,
    /// The writable directories a protected path is in, for [`Paths::hold`].
    pub held: Vec<PathBuf>,
}

impl Paths {
    pub(super) fn of(policy: &ResolvedPolicy) -> Result<Paths> {
        let mut paths = Paths::default();
        let layers = policy.layers();
        let named = layers.iter().map(|layer| layer.path.clone());
        let roots: BTreeSet<PathBuf> = fixed_drives()
            .into_iter()
            .chain(named.filter(|path| path.parent().is_none()))
            .filter(|root| policy.can_read(root))
            .collect();
        for root in roots {
            paths.readable.push(text(&root)?);
            if policy.can_write(&root) {
                // Windows does not apply a write grant at a drive's root to what is below it.
                for entry in std::fs::read_dir(&root)?.flatten() {
                    let path = entry.path();
                    if entry.file_type().is_ok_and(|kind| kind.is_dir()) && policy.can_write(&path)
                    {
                        paths.writable.push(text(&path)?);
                    }
                }
            }
        }
        // A path that does not exist, with its first missing component: the command must not
        // make that.
        let mut missing = BTreeSet::new();
        let mut held = BTreeSet::new();
        for layer in &layers {
            if !layer.write {
                held.extend(
                    layer
                        .path
                        .ancestors()
                        .skip(1)
                        .filter(|dir| policy.can_write(dir) && dir.is_dir())
                        .map(Path::to_path_buf),
                );
            }
            if !layer.exists {
                // One that may be written needs nothing: where it can be made, its parent is
                // writable.
                if !layer.write
                    && let Some(first) = first_missing(&layer.path)
                    && first
                        .parent()
                        .is_some_and(|parent| policy.can_write(parent))
                {
                    missing.insert(first);
                }
                continue;
            }
            if layer.read && layer.path.parent().is_none() {
                continue;
            }
            let path = text(&layer.path)?;
            if layer.write {
                // A directory in a writable drive's root is there already.
                if !paths.writable.contains(&path) {
                    paths.writable.push(path);
                }
            } else if layer.read {
                paths.readable.push(path);
            } else if layers
                .iter()
                .any(|below| below.read && below.exists && below.path.starts_with(&layer.path))
            {
                paths.listed.push(path);
            } else {
                paths.denied.push(path);
            }
        }
        for path in &missing {
            paths.denied.push(text(path)?);
        }
        paths.held = held.into_iter().collect();
        Ok(paths)
    }

    /// Keeps the writable directories above every protected path from being renamed or deleted
    /// until the result is dropped. The container matches paths, not files, so a command that
    /// moved such a directory would carry the protected path out from under its rule. The macOS
    /// profile denies the same renames.
    pub(super) fn hold(&self) -> Result<Vec<File>> {
        self.held
            .iter()
            .map(|dir| {
                std::fs::OpenOptions::new()
                    .access_mode(FILE_LIST_DIRECTORY)
                    // Not FILE_SHARE_DELETE, which renaming and deleting need.
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                    .open(dir)
                    .map_err(|err| {
                        Error::sandbox_unavailable(format!(
                            "cannot protect what the policy denies in {}: {err}",
                            dir.display()
                        ))
                    })
            })
            .collect()
    }
}

/// The first component of `path` that does not exist.
fn first_missing(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .take_while(|ancestor| std::fs::symlink_metadata(ancestor).is_err())
        .last()
        .map(Path::to_path_buf)
}

/// The roots of this computer's own drives, such as `C:\`. Network and removable ones are left
/// out: looking at one that does not answer takes long.
fn fixed_drives() -> Vec<PathBuf> {
    const DRIVE_FIXED: u32 = 3;
    ('A'..='Z')
        .map(|letter| format!("{letter}:\\"))
        .filter(|root| {
            let wide: Vec<u16> = root.encode_utf16().chain([0]).collect();
            // SAFETY: a NUL-terminated string.
            unsafe { GetDriveTypeW(wide.as_ptr()) == DRIVE_FIXED }
        })
        .map(PathBuf::from)
        // A locked one has nothing to grant.
        .filter(|root| root.is_dir())
        .collect()
}

fn text(path: &Path) -> Result<String> {
    path.to_str()
        .map(str::to_string)
        .ok_or_else(|| Error::invalid_params(format!("{} is not Unicode", path.display())))
}
