//! Exclusive use of one sandbox account. An account's folder permissions stay when its lease ends:
//! Windows writes an inherited ACE into every file below a folder, seconds for a large one, so a
//! command that finds its own there changes nothing. The lease file, held open without sharing
//! for the lease's lifetime, is the journal of the paths whose ACL names the slot's group. Whoever
//! leases the slot next first revokes what it does not want itself, so an account only ever
//! reaches what the command it runs may reach, and gives back the files the account made there,
//! which it could otherwise open to itself again. A path is journaled as [`CHANGING`] while its ACL
//! changes: a holder killed halfway through a large folder leaves one that is done over.

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Seek as _, Write as _};
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use super::acl::{self, Access};
use super::install::{self, Install, NetProfile, Slot};
use super::token;
use super::win::Sid;

const ERROR_SHARING_VIOLATION: i32 = 32;
/// How long an operation waits for a free account before it fails.
const WAIT: Duration = Duration::from_secs(60);

/// What a slot's group has at a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Grant {
    /// The folder and everything below it, or the file.
    Tree(Access),
    /// The folder alone, to pass through on the way to a grant below it.
    Pass,
}

impl Grant {
    fn mark(self) -> &'static str {
        match self {
            Grant::Pass => "^",
            Grant::Tree(Access { read, write }) => match (read, write) {
                (_, true) => "w",
                (true, false) => "r",
                (false, false) => "-",
            },
        }
    }
}

/// The marks of a path whose ACL is being changed, and of a folder where only its own is: no
/// grant's, so never one to keep.
const CHANGING: &str = "?";
const CHANGING_HERE: &str = "?^";

/// One journal line, `<mark> <path>`. A line without a mark is an older supervisor's, and as
/// good as [`CHANGING`].
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    mark: String,
    path: PathBuf,
}

impl Entry {
    fn new(path: &Path, grant: Grant) -> Entry {
        Entry {
            mark: grant.mark().to_owned(),
            path: path.to_path_buf(),
        }
    }

    fn parse(line: &str) -> Entry {
        let (mark, path) = match line.split_once(' ') {
            Some((mark @ ("^" | "w" | "r" | "-" | CHANGING | CHANGING_HERE), path)) => (mark, path),
            _ => (CHANGING, line),
        };
        Entry {
            mark: mark.to_owned(),
            path: path.into(),
        }
    }

    /// Whether it is a folder's own ACE, which nothing below has. Revoking it as if something had
    /// would rewrite the whole folder, which may be the person's profile.
    fn here(&self) -> bool {
        self.mark.ends_with('^')
    }

    /// Its mark while its ACL changes.
    fn changing(&self) -> &'static str {
        if self.here() { CHANGING_HERE } else { CHANGING }
    }

    fn revoke(&self, group: &Sid) -> io::Result<()> {
        let revoked = if self.here() {
            acl::revoke_here(&self.path, group)
        } else {
            acl::revoke(&self.path, group)
        };
        match revoked {
            Err(err) if self.path.exists() => Err(err),
            _ => Ok(()),
        }
    }
}

pub(super) struct Lease {
    pub slot: Slot,
    pub group: Sid,
    journal: File,
    entries: Vec<Entry>,
}

impl Lease {
    /// Takes a free slot for a command that wants `wants`, waiting up to a minute for one: the
    /// one that already has most of it and no other folder, else an unused one, else the closest
    /// one unused for longest. What the slot has besides is revoked.
    pub(super) fn acquire(
        install: &Install,
        dir: &Path,
        net: NetProfile,
        wants: &[(PathBuf, Grant)],
    ) -> io::Result<Lease> {
        let deadline = Instant::now() + WAIT;
        let slots: Vec<&Slot> = install
            .slots
            .iter()
            .filter(|slot| slot.net == net)
            .collect();
        let wants: Vec<Entry> = wants
            .iter()
            .map(|(path, grant)| Entry::new(path, *grant))
            .collect();
        loop {
            let mut free = Vec::new();
            for slot in &slots {
                if let Some(lease) = Lease::open(slot, dir)? {
                    let used = lease.journal.metadata()?.modified()?;
                    free.push((lease.rank(&wants, used), lease));
                }
            }
            // The others are free again once dropped here.
            if let Some((_, mut lease)) = free.into_iter().min_by_key(|(rank, _)| *rank) {
                lease.keep(dir, &wants)?;
                return Ok(lease);
            }
            if Instant::now() > deadline {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "all {} sandbox accounts for {net:?} networking stayed busy for {}s",
                        slots.len(),
                        WAIT.as_secs()
                    ),
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The slot's journal, or `None` while another operation holds it.
    fn open(slot: &Slot, dir: &Path) -> io::Result<Option<Lease>> {
        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(dir.join(format!("lease-{}", slot.account)));
        let journal = match opened {
            Ok(journal) => journal,
            Err(err) if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => return Ok(None),
            Err(err) => return Err(err),
        };
        let mut bytes = Vec::new();
        (&journal).read_to_end(&mut bytes)?;
        let entries = parse(&bytes);
        Ok(Some(Lease {
            slot: slot.clone(),
            group: Sid::parse(&slot.group_sid)?,
            journal,
            entries,
        }))
    }

    /// How good the slot is for `wants`, lowest first. One that has a folder outside of them is
    /// probably somebody else's, and taking it costs them.
    fn rank(&self, wants: &[Entry], used: SystemTime) -> (bool, usize, SystemTime) {
        let elses = |entry: &Entry| {
            let covers = |want: &Entry| {
                *want == *entry
                    || matches!(want.mark.as_str(), "w" | "r") && entry.path.starts_with(&want.path)
            };
            !entry.here() && !wants.iter().any(covers) && entry.path.exists()
        };
        let missing = wants
            .iter()
            .filter(|want| !self.entries.contains(want))
            .count();
        (self.entries.iter().any(elses), missing, used)
    }

    /// Revokes every entry that is not one of `wants`, deepest first.
    fn keep(&mut self, dir: &Path, wants: &[Entry]) -> io::Result<()> {
        self.entries.retain(|entry| entry.path.exists());
        let mut others = Vec::new();
        for entry in &mut self.entries {
            if !wants.contains(entry) {
                others.push(entry.clone());
                entry.mark = entry.changing().to_owned();
            }
        }
        // Also what makes the slot the one used last.
        self.save()?;
        if others.is_empty() {
            return Ok(());
        }
        others.sort_by_key(|entry| std::cmp::Reverse(entry.path.components().count()));
        let changing = changing(dir)?;
        for entry in &others {
            entry.revoke(&self.group)?;
        }
        // Looks at every file, which no other command need wait for.
        drop(changing);
        let (account, me) = (install::sid_of(&self.slot.account)?, token::current_user()?);
        for entry in others.iter().filter(|entry| !entry.here()) {
            acl::take_back(&entry.path, &account, &me);
        }
        self.entries.retain(|entry| entry.mark != entry.changing());
        self.save()
    }

    /// Changes the ACL at `path` with `change`, journaled before and after.
    pub(super) fn change(
        &mut self,
        path: &Path,
        grant: Grant,
        change: impl FnOnce(&Sid) -> io::Result<()>,
    ) -> io::Result<()> {
        let done = Entry::new(path, grant);
        // A denied folder may be one to pass through too.
        self.entries
            .retain(|entry| entry.path != path || entry.here() != done.here());
        self.entries.push(Entry {
            mark: done.changing().to_owned(),
            ..done.clone()
        });
        self.save()?;
        change(&self.group)?;
        self.entries.pop();
        self.entries.push(done);
        self.save()
    }

    /// Writes the journal over the old one, ended by [`END`]: killed before the rest is cut off,
    /// the rest is not read.
    fn save(&mut self) -> io::Result<()> {
        let mut text = String::new();
        for entry in &self.entries {
            text += &line(entry)?;
        }
        text.push(END);
        self.journal.rewind()?;
        self.journal.write_all(text.as_bytes())?;
        self.journal.set_len(text.len() as u64)?;
        self.journal.sync_data()
    }

    /// Revokes everything `slot` has, as uninstalling does. A command that was just stopped gets
    /// a moment to end.
    pub(super) fn clear(slot: &Slot, dir: &Path) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(mut lease) = Lease::open(slot, dir)? {
                return lease.keep(dir, &[]);
            }
            if Instant::now() > deadline {
                return Err(io::Error::other("a command still runs in the sandbox"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Ends the journal. No path holds it.
const END: char = '\0';

/// An older supervisor's journal has no [`END`].
fn parse(journal: &[u8]) -> Vec<Entry> {
    let journal = journal.split(|&byte| byte == END as u8).next();
    let text = String::from_utf8_lossy(journal.unwrap_or_default());
    text.lines().map(Entry::parse).collect()
}

fn line(entry: &Entry) -> io::Result<String> {
    let path = entry
        .path
        .to_str()
        .ok_or_else(|| io::Error::other(format!("{} is not UTF-8", entry.path.display())))?;
    Ok(format!("{} {path}\n", entry.mark))
}

/// Held while ACLs change: two accounts given the same folder at once would each read its ACL
/// and write back one without the other's change.
pub(super) fn changing(dir: &Path) -> io::Result<File> {
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("acl.lock"))?;
    lock.lock()?;
    Ok(lock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_lines_read_back_and_an_older_one_matches_nothing() {
        let read = Grant::Tree(Access {
            read: true,
            write: false,
        });
        for grant in [read, Grant::Pass] {
            let entry = Entry::new(Path::new(r"C:\a b\c"), grant);
            // What a longer journal left behind, cut inside a character.
            let mut journal = (line(&entry).unwrap() + "\0").into_bytes();
            journal.extend(b"\xad\nw C:\\old\n");
            assert_eq!(parse(&journal), [entry]);
        }
        let old = parse(b"C:\\a b\\c\n").remove(0);
        assert_eq!(
            (old.mark.as_str(), &*old.path),
            (CHANGING, Path::new(r"C:\a b\c"))
        );
    }
}
