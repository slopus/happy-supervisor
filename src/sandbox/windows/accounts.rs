//! Removes the sandbox that releases up to 0.2.22 set up: local accounts, groups and firewall
//! filters. It needs an administrator. Delete this file, and `install-sandbox`, once no computer can have it.

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use windows_sys::Win32::NetworkManagement::NetManagement::{NetLocalGroupDel, NetUserDel};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineOpen0, FwpmFilterDeleteByKey0, FwpmProviderDeleteByKey0, FwpmSubLayerDeleteByKey0,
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
            eprintln!("happy-supervisor install-sandbox: cannot remove the earlier sandbox: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Whether an earlier release's sandbox is on this computer.
pub(super) fn installed() -> bool {
    dir().exists()
}

/// Where the install record was.
fn dir() -> PathBuf {
    let data = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(data).join("happy-supervisor").join("sandbox")
}

/// The install record goes first: 0.2.22 has no sandbox without it, while with it and without the
/// filters it would run commands with no network limits. The directory goes last, so the next run
/// finds and finishes one that failed. Permissions the accounts were given stay on their folders:
/// with the groups gone, they give nobody anything.
fn remove() -> io::Result<()> {
    let record = std::fs::remove_file(dir().join("install.json"));
    gone(record.map_or_else(|err| err.raw_os_error().unwrap_or(-1) as u32, |()| 0))?;
    for account in accounts() {
        let name = wide(&account);
        // SAFETY: a NUL-terminated name, on this computer.
        gone(unsafe { NetUserDel(std::ptr::null(), name.as_ptr()) })?;
        remove_group(&format!("{account}-files"))?;
    }
    for group in NETWORK_GROUPS {
        remove_group(group)?;
    }
    remove_filters()?;
    std::fs::remove_dir_all(dir())
}

/// Every name an account can have: one pool per network profile, and before that a single one.
fn accounts() -> impl Iterator<Item = String> {
    ["h", "n", "i", "l", ""]
        .into_iter()
        .flat_map(|pool| (1..=99).map(move |slot| format!("happy-sbx-{pool}{slot:02}")))
}

fn remove_group(name: &str) -> io::Result<()> {
    // SAFETY: a NUL-terminated name, on this computer.
    gone(unsafe { NetLocalGroupDel(std::ptr::null(), wide(name).as_ptr()) })
}

fn remove_filters() -> io::Result<()> {
    let mut engine = std::ptr::null_mut();
    // SAFETY: only the last pointer is used, for the handle it returns.
    gone(unsafe {
        FwpmEngineOpen0(
            std::ptr::null(),
            RPC_C_AUTHN_DEFAULT as u32,
            std::ptr::null(),
            std::ptr::null(),
            &mut engine,
        )
    })?;
    for i in 0..FILTERS {
        let key = GUID::from_u128(FIRST_FILTER + i);
        // SAFETY: the engine is open. It closes when this short process exits.
        gone(unsafe { FwpmFilterDeleteByKey0(engine, &key) })?;
    }
    // SAFETY: as above.
    gone(unsafe { FwpmSubLayerDeleteByKey0(engine, &SUBLAYER) })?;
    // SAFETY: as above.
    gone(unsafe { FwpmProviderDeleteByKey0(engine, &PROVIDER) })
}

/// `Ok` when what was to be removed is gone, by this call or before it.
fn gone(code: u32) -> io::Result<()> {
    match code {
        0
        | 2 // ERROR_FILE_NOT_FOUND
        | 1376 // ERROR_NO_SUCH_ALIAS
        | 2220 // NERR_GroupNotFound
        | 2221 // NERR_UserNotFound
        | 0x8032_0003 // FWP_E_FILTER_NOT_FOUND
        | 0x8032_0005 // FWP_E_PROVIDER_NOT_FOUND
        | 0x8032_0007 // FWP_E_SUBLAYER_NOT_FOUND
        | 0x8032_0008 => Ok(()), // FWP_E_NOT_FOUND
        5 => Err(io::Error::other("run this as an administrator")),
        code => Err(io::Error::from_raw_os_error(code as i32)),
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
