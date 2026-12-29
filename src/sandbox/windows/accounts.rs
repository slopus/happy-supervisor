//! Removes the sandbox that releases up to 0.2.22 set up: local accounts and groups, firewall
//! filters, and permissions on folders that a killed command left behind. All of it needs an
//! administrator. Delete this file, and `install-sandbox`, once no computer can have it.

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use windows_sys::Win32::NetworkManagement::NetManagement::{NetLocalGroupDel, NetUserDel};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterDeleteByKey0, FwpmProviderDeleteByKey0,
    FwpmSubLayerDeleteByKey0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;
use windows_sys::core::GUID;

const PROVIDER: GUID = GUID::from_u128(0x6f1d5c2e_8a3b_4b7e_9c41_2d7a5e0b9f13);
const SUBLAYER: GUID = GUID::from_u128(0x3c9e7a41_5b2d_4f86_a1e3_7d40c2b6e858);
/// The first filter's key; the other ten count up from it.
const FIRST_FILTER: u128 = 0x0a1f6b52_33c1_4d0e_8e2a_51f0c7d3a101;
const FILTERS: u128 = 11;

const NETWORK_GROUPS: [&str; 3] = [
    "happy-sbx-isolated",
    "happy-sbx-nolisten",
    "happy-sbx-loopback",
];

#[derive(Debug, clap::Args)]
pub struct InstallArgs {
    /// What installers before the process container passed to remove the sandbox. It is all this
    /// command does now.
    #[arg(long)]
    uninstall: bool,
}

/// `install-sandbox`: there is nothing to install any more, so with `--uninstall` or without, it
/// removes what an earlier release installed.
pub fn install_main(InstallArgs { uninstall: _ }: InstallArgs) -> ExitCode {
    if !installed() {
        println!("the sandbox needs no setup, and no earlier one is installed");
        return ExitCode::SUCCESS;
    }
    match remove() {
        Ok(()) => {
            println!("removed the sandbox accounts, groups and filters of an earlier release");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("happy-supervisor install-sandbox: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Whether an earlier release's sandbox is on this computer.
pub(super) fn installed() -> bool {
    dir().exists()
}

/// The install record and the lists of folders each account was given.
fn dir() -> PathBuf {
    let data = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(data).join("happy-supervisor").join("sandbox")
}

/// The directory goes last, so a run that failed is found and finished by the next.
fn remove() -> io::Result<()> {
    remove_filters()?;
    for entry in std::fs::read_dir(dir())? {
        let entry = entry?;
        if let Some(account) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.strip_prefix("lease-"))
        {
            for folder in std::fs::read_to_string(entry.path())?.lines() {
                revoke(Path::new(folder), &format!("{account}-files"))?;
            }
        }
    }
    for account in accounts() {
        let name = wide(&account);
        // SAFETY: a NUL-terminated name, on this computer.
        gone(
            unsafe { NetUserDel(std::ptr::null(), name.as_ptr()) },
            &account,
        )?;
        delete_group(&format!("{account}-files"))?;
    }
    for group in NETWORK_GROUPS {
        delete_group(group)?;
    }
    std::fs::remove_dir_all(dir())
}

/// Every name an account can have: one pool per network profile, and before that a single one.
fn accounts() -> impl Iterator<Item = String> {
    ["h", "n", "i", "l", ""]
        .into_iter()
        .flat_map(|pool| (1..=99).map(move |slot| format!("happy-sbx-{pool}{slot:02}")))
}

/// Takes `group` out of the permissions of `folder` and what inherited them. One that cannot be
/// changed is named and left: with its group gone, the entry gives nobody anything.
fn revoke(folder: &Path, group: &str) -> io::Result<()> {
    if !folder.exists() {
        return Ok(());
    }
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let mut icacls = Command::new(PathBuf::from(root).join(r"System32\icacls.exe"));
    icacls.arg(folder).args(["/remove", group, "/q"]);
    crate::process::hide(&mut icacls);
    let status = icacls
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        eprintln!(
            "could not remove {group} from the permissions of {}",
            folder.display()
        );
    }
    Ok(())
}

fn delete_group(name: &str) -> io::Result<()> {
    // SAFETY: a NUL-terminated name, on this computer.
    gone(
        unsafe { NetLocalGroupDel(std::ptr::null(), wide(name).as_ptr()) },
        name,
    )
}

fn gone(code: u32, name: &str) -> io::Result<()> {
    const NERR_GROUP_NOT_FOUND: u32 = 2220;
    const NERR_USER_NOT_FOUND: u32 = 2221;
    const ERROR_NO_SUCH_ALIAS: u32 = 1376;
    match code {
        0 | NERR_GROUP_NOT_FOUND | NERR_USER_NOT_FOUND | ERROR_NO_SUCH_ALIAS => Ok(()),
        code => Err(failed(&format!("remove {name}"), code)),
    }
}

fn failed(what: &str, code: u32) -> io::Error {
    const ERROR_ACCESS_DENIED: u32 = 5;
    let err = match code {
        ERROR_ACCESS_DENIED => "run this as an administrator".to_string(),
        code => io::Error::from_raw_os_error(code as i32).to_string(),
    };
    io::Error::other(format!("cannot {what}: {err}"))
}

fn remove_filters() -> io::Result<()> {
    let mut engine = std::ptr::null_mut();
    // SAFETY: only the last pointer is used, for the handle it returns.
    let code = unsafe {
        FwpmEngineOpen0(
            std::ptr::null(),
            RPC_C_AUTHN_DEFAULT as u32,
            std::ptr::null(),
            std::ptr::null(),
            &mut engine,
        )
    };
    if code != 0 {
        return Err(failed("open the firewall", code));
    }
    let result = (|| {
        for i in 0..FILTERS {
            let key = GUID::from_u128(FIRST_FILTER + i);
            // SAFETY: the engine is open.
            filter_gone(unsafe { FwpmFilterDeleteByKey0(engine, &key) })?;
        }
        // SAFETY: as above.
        filter_gone(unsafe { FwpmSubLayerDeleteByKey0(engine, &SUBLAYER) })?;
        // SAFETY: as above.
        filter_gone(unsafe { FwpmProviderDeleteByKey0(engine, &PROVIDER) })
    })();
    // SAFETY: the engine is open, and closed once.
    unsafe { FwpmEngineClose0(engine) };
    result
}

fn filter_gone(code: u32) -> io::Result<()> {
    const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
    const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
    const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
    const FWP_E_NOT_FOUND: u32 = 0x8032_0008;
    match code {
        0
        | FWP_E_FILTER_NOT_FOUND
        | FWP_E_PROVIDER_NOT_FOUND
        | FWP_E_SUBLAYER_NOT_FOUND
        | FWP_E_NOT_FOUND => Ok(()),
        code => Err(failed("remove the firewall filters", code)),
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_account_name_a_release_made() {
        let names: Vec<String> = super::accounts().collect();
        assert_eq!(names.len(), 495);
        for name in [
            "happy-sbx-h01",
            "happy-sbx-n08",
            "happy-sbx-i99",
            "happy-sbx-l01",
            "happy-sbx-01",
        ] {
            assert!(names.iter().any(|n| n == name), "{name}");
        }
    }
}
