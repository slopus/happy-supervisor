//! The live system monitor behind `node.monitor` (api.md). Nothing runs until the control plane
//! asks: the first request starts a sampler thread, which reads the machine every [`INTERVAL`]
//! and keeps the last [`MONITOR_HISTORY_POINTS`] readings, and which stops, dropping them, once
//! [`IDLE`] passes without a request. GPU tools are slow to start, so a thread of their own reads
//! the GPUs and each sample takes its latest reading.

use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sysinfo::{
    CpuRefreshKind, DiskRefreshKind, Disks, MemoryRefreshKind, Pid, Process, ProcessRefreshKind,
    ProcessStatus, ProcessesToUpdate, RefreshKind, System, UpdateKind,
};

use crate::error::{Error, ErrorKind, Result};
#[cfg(any(target_os = "linux", windows, test))]
use crate::protocol::GpuVendor;
use crate::protocol::{
    Arch, GpuInfo, MONITOR_HISTORY_POINTS, MONITOR_PROCESS_ITEMS, MonitorArch, MonitorCpu,
    MonitorDisk, MonitorDiskIo, MonitorGpu, MonitorHistoryPoint, MonitorHost, MonitorMemory,
    MonitorPlatform, MonitorProcess, MonitorProcesses, ProcessState, SystemMonitorSample,
};

/// How often the sampler reads the machine while it is watched.
const INTERVAL: Duration = Duration::from_secs(2);
/// The sampler stops after this long without a request.
const IDLE: Duration = Duration::from_secs(60);
/// Between the sampler's first two readings, since CPU usage is the change between two.
const PRIME: Duration = Duration::from_millis(400);
/// How long a request waits for a starting sampler's first sample.
const FIRST_SAMPLE_WAIT: Duration = Duration::from_secs(3);
/// The cutoff for one live GPU reading (`nvidia-smi`, `ioreg`).
const GPU_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

/// The node's system monitor. Cheap to create: it starts nothing until the first
/// [`Monitor::sample`].
#[derive(Default)]
pub struct Monitor {
    shared: Arc<Shared>,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    sampled: Condvar,
}

#[derive(Default)]
struct State {
    running: bool,
    last_request: Option<Instant>,
    /// The latest sample, without its history.
    latest: Option<SystemMonitorSample>,
    history: VecDeque<MonitorHistoryPoint>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    fn stop(&mut self) {
        self.running = false;
        self.latest = None;
        self.history.clear();
    }
}

impl Monitor {
    pub fn new() -> Monitor {
        Monitor::default()
    }

    /// The latest sample with its history. A request to a stopped monitor starts the sampler
    /// and waits for its first sample, about half a second. Blocking; call it from
    /// `spawn_blocking`.
    pub fn sample(&self) -> Result<SystemMonitorSample> {
        let mut state = self.shared.lock();
        state.last_request = Some(Instant::now());
        if !state.running {
            let shared = self.shared.clone();
            std::thread::Builder::new()
                .name("system-monitor".into())
                .spawn(move || run(&shared))
                .map_err(|err| {
                    Error::new(
                        ErrorKind::Io,
                        format!("starting the system monitor failed: {err}"),
                    )
                })?;
            state.running = true;
        }
        let (state, _) = self
            .shared
            .sampled
            .wait_timeout_while(state, FIRST_SAMPLE_WAIT, |state| state.latest.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        let latest = state.latest.as_ref().ok_or_else(|| {
            Error::new(
                ErrorKind::Io,
                "the system monitor took over 3 s for its first sample",
            )
        })?;
        Ok(SystemMonitorSample {
            history: state.history.iter().cloned().collect(),
            ..latest.clone()
        })
    }
}

/// The sampler thread: samples until [`IDLE`] passes without a request.
fn run(shared: &Shared) {
    /// Stops the monitor when the sampler panics, so the next request starts another.
    struct OnPanic<'a>(&'a Shared);
    impl Drop for OnPanic<'_> {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.lock().stop();
            }
        }
    }
    let _on_panic = OnPanic(shared);
    let mut sampler = Sampler::start();
    sampler.sample();
    std::thread::sleep(PRIME);
    loop {
        let started = Instant::now();
        let (sample, point) = sampler.sample();
        let mut state = shared.lock();
        state.history.push_back(point);
        while state.history.len() > MONITOR_HISTORY_POINTS {
            state.history.pop_front();
        }
        state.latest = Some(sample);
        shared.sampled.notify_all();
        if state.last_request.is_none_or(|at| at.elapsed() >= IDLE) {
            state.stop();
            return;
        }
        drop(state);
        std::thread::sleep(INTERVAL.saturating_sub(started.elapsed()));
    }
}

/// What one sampler keeps between readings.
struct Sampler {
    system: System,
    disks: Disks,
    #[cfg(not(windows))]
    components: sysinfo::Components,
    host: Host,
    users: UserNames,
    /// The GPU thread's latest reading. The thread stops once this is dropped.
    gpus: Arc<Mutex<Vec<MonitorGpu>>>,
    /// The disks' byte counters at the previous reading.
    io: Option<IoCounters>,
}

/// What does not change while the sampler runs.
struct Host {
    hostname: String,
    arch: MonitorArch,
    os_name: String,
    cpu_model: String,
}

struct IoCounters {
    at: Instant,
    read: u64,
    written: u64,
}

impl Sampler {
    fn start() -> Sampler {
        let gpus = Arc::new(Mutex::new(Vec::new()));
        let slot = Arc::downgrade(&gpus);
        if let Err(err) = std::thread::Builder::new()
            .name("system-monitor-gpu".into())
            .spawn(move || watch_gpus(&slot))
        {
            tracing::warn!("starting the GPU monitor failed: {err}");
        }
        let system = System::new_with_specifics(
            RefreshKind::nothing().with_cpu(CpuRefreshKind::everything()),
        );
        let os = super::platform::os();
        let os_name = match (os.name, os.version) {
            (Some(name), Some(version)) => format!("{name} {version}"),
            (Some(name), None) => name,
            (None, _) => System::long_os_version().unwrap_or_default(),
        };
        let host = Host {
            hostname: System::host_name().unwrap_or_default(),
            arch: match os.arch {
                Arch::X86_64 => MonitorArch::X64,
                Arch::Aarch64 => MonitorArch::Arm64,
            },
            os_name,
            cpu_model: system
                .cpus()
                .first()
                .map(|cpu| cpu.brand().trim().to_string())
                .unwrap_or_default(),
        };
        Sampler {
            system,
            disks: Disks::new(),
            #[cfg(not(windows))]
            components: sysinfo::Components::new_with_refreshed_list(),
            host,
            users: UserNames::default(),
            gpus,
            io: None,
        }
    }

    /// Reads the machine. The first reading only primes the counters that rates and CPU usage
    /// are computed from.
    fn sample(&mut self) -> (SystemMonitorSample, MonitorHistoryPoint) {
        self.system
            .refresh_cpu_specifics(CpuRefreshKind::everything());
        self.system
            .refresh_memory_specifics(MemoryRefreshKind::everything());
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .without_tasks()
                .with_cpu()
                .with_memory()
                .with_user(UpdateKind::OnlyIfNotSet),
        );
        self.disks.refresh_specifics(
            true,
            DiskRefreshKind::nothing().with_storage().with_io_usage(),
        );
        #[cfg(not(windows))]
        self.components.refresh(true);

        let cpu = self.cpu();
        let (total, available) = (self.system.total_memory(), self.system.available_memory());
        let memory = MonitorMemory {
            total_bytes: total,
            used_bytes: total.saturating_sub(available),
            available_bytes: available,
            cached_bytes: cached_bytes(),
            swap_total_bytes: Some(self.system.total_swap()),
            swap_used_bytes: Some(self.system.used_swap()),
        };
        let gpus = self
            .gpus
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let (disks, disk_io) = self.disks();
        let processes = self.processes();
        let sampled_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_millis() as u64);
        let point = MonitorHistoryPoint {
            sampled_at,
            cpu_percent: cpu.usage_percent,
            memory_used_bytes: memory.used_bytes,
            gpu_percent: gpus
                .iter()
                .filter_map(|gpu| gpu.usage_percent)
                .max_by(f64::total_cmp),
            disk_read_bytes_per_second: disk_io.map(|io| io.read_bytes_per_second),
            disk_write_bytes_per_second: disk_io.map(|io| io.write_bytes_per_second),
        };
        let sample = SystemMonitorSample {
            sampled_at,
            interval_ms: INTERVAL.as_millis() as u64,
            host: MonitorHost {
                hostname: self.host.hostname.clone(),
                platform: if cfg!(target_os = "macos") {
                    MonitorPlatform::Darwin
                } else if cfg!(windows) {
                    MonitorPlatform::Win32
                } else {
                    MonitorPlatform::Linux
                },
                arch: self.host.arch,
                os_name: self.host.os_name.clone(),
                uptime_seconds: System::uptime(),
            },
            cpu,
            memory,
            gpus,
            disks,
            disk_io,
            processes,
            history: Vec::new(),
        };
        (sample, point)
    }

    fn cpu(&self) -> MonitorCpu {
        let cpus = self.system.cpus();
        let frequencies: Vec<u64> = cpus
            .iter()
            .map(|cpu| cpu.frequency())
            .filter(|&mhz| mhz > 0)
            .collect();
        let load = System::load_average();
        MonitorCpu {
            model: self.host.cpu_model.clone(),
            logical_cores: match cpus.len() {
                0 => std::thread::available_parallelism().map_or(1, |n| n.get()) as u32,
                n => n as u32,
            },
            usage_percent: if cpus.is_empty() {
                None
            } else {
                percent(self.system.global_cpu_usage())
            },
            per_core_usage_percent: if cpus.is_empty() {
                None
            } else {
                cpus.iter().map(|cpu| percent(cpu.cpu_usage())).collect()
            },
            load_average: (!cfg!(windows)).then(|| {
                [load.one, load.five, load.fifteen].map(|value| (value * 100.0).round() / 100.0)
            }),
            speed_mhz: (!frequencies.is_empty())
                .then(|| frequencies.iter().sum::<u64>() / frequencies.len() as u64),
            #[cfg(not(windows))]
            temperature_celsius: self
                .components
                .list()
                .iter()
                .filter(|component| is_cpu_sensor(component.label()))
                .filter_map(|component| component.temperature())
                .filter(|&celsius| celsius > 0.0)
                .max_by(f32::total_cmp)
                .and_then(percent),
            #[cfg(windows)]
            temperature_celsius: None,
        }
    }

    /// The disks NodeInfo lists, and what they moved per second since the previous reading.
    fn disks(&mut self) -> (Vec<MonitorDisk>, Option<MonitorDiskIo>) {
        let mut devices = HashSet::new();
        let mut counters = HashSet::new();
        let (mut read, mut written, mut counted) = (0u64, 0u64, false);
        let disks = super::platform::disks()
            .into_iter()
            .map(|info| {
                let disk = self
                    .disks
                    .list()
                    .iter()
                    .find(|disk| disk.mount_point() == Path::new(&info.mount_point));
                let device = disk
                    .map(|disk| disk.name().to_string_lossy().into_owned())
                    .unwrap_or_default();
                if let Some(disk) = disk {
                    let usage = disk.usage();
                    let totals = (usage.total_read_bytes, usage.total_written_bytes);
                    // Volumes that share a physical disk (APFS) report its counters each.
                    let shared = totals != (0, 0) && !counters.insert(totals);
                    if devices.insert(device.clone()) && !shared {
                        read += totals.0;
                        written += totals.1;
                        counted = true;
                    }
                }
                MonitorDisk {
                    mount_point: info.mount_point,
                    device,
                    file_system: Some(info.file_system).filter(|name| !name.is_empty()),
                    total_bytes: info.total_bytes,
                    used_bytes: info.total_bytes.saturating_sub(info.available_bytes),
                    available_bytes: info.available_bytes,
                }
            })
            .collect();
        let now = Instant::now();
        let previous = if counted {
            self.io.replace(IoCounters {
                at: now,
                read,
                written,
            })
        } else {
            self.io.take()
        };
        let disk_io = previous.filter(|_| counted).and_then(|previous| {
            let seconds = now.duration_since(previous.at).as_secs_f64();
            let rate =
                |total: u64, before: u64| (total.saturating_sub(before) as f64 / seconds) as u64;
            (seconds > 0.0).then(|| MonitorDiskIo {
                read_bytes_per_second: rate(read, previous.read),
                write_bytes_per_second: rate(written, previous.written),
            })
        });
        (disks, disk_io)
    }

    fn processes(&mut self) -> MonitorProcesses {
        let mut processes: Vec<&Process> = self
            .system
            .processes()
            .values()
            .filter(|process| process.thread_kind().is_none())
            .collect();
        let total = processes.len() as u32;
        processes.sort_by(|a, b| {
            b.cpu_usage()
                .total_cmp(&a.cpu_usage())
                .then(b.memory().cmp(&a.memory()))
                .then(a.pid().cmp(&b.pid()))
        });
        processes.truncate(MONITOR_PROCESS_ITEMS);
        let users = &mut self.users;
        let items = processes
            .into_iter()
            .map(|process| {
                let started = process.start_time();
                MonitorProcess {
                    pid: process.pid().as_u32(),
                    parent_pid: process.parent().map(Pid::as_u32),
                    name: process.name().to_string_lossy().into_owned(),
                    user: process.user_id().and_then(|uid| users.name(uid)),
                    state: process_state(process.status()),
                    cpu_percent: percent(process.cpu_usage()),
                    memory_bytes: process.memory(),
                    threads: process_threads(process.pid()),
                    started_at: (started > 0).then(|| started * 1000),
                }
            })
            .collect();
        MonitorProcesses {
            total,
            threads: total_threads(),
            items,
        }
    }
}

/// A percentage to one decimal. sysinfo's are `f32`, so this also keeps `12.3` from becoming
/// `12.300000190734863`.
fn percent(value: f32) -> Option<f64> {
    value
        .is_finite()
        .then(|| (f64::from(value) * 10.0).round() / 10.0)
}

/// Windows reports every process as running, which says nothing.
fn process_state(status: ProcessStatus) -> Option<ProcessState> {
    if cfg!(windows) {
        return None;
    }
    Some(match status {
        ProcessStatus::Run => ProcessState::Running,
        ProcessStatus::Sleep | ProcessStatus::UninterruptibleDiskSleep => ProcessState::Sleeping,
        ProcessStatus::Idle => ProcessState::Idle,
        ProcessStatus::Stop | ProcessStatus::Tracing => ProcessState::Stopped,
        ProcessStatus::Zombie => ProcessState::Zombie,
        _ => ProcessState::Other,
    })
}

/// Names for user IDs, looked up once each.
#[cfg(unix)]
#[derive(Default)]
struct UserNames(std::collections::HashMap<u32, Option<String>>);

#[cfg(unix)]
impl UserNames {
    fn name(&mut self, uid: &sysinfo::Uid) -> Option<String> {
        let uid: u32 = **uid;
        self.0
            .entry(uid)
            .or_insert_with(|| {
                nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
                    .ok()
                    .flatten()
                    .map(|user| user.name)
            })
            .clone()
    }
}

/// The local accounts, listed once.
#[cfg(windows)]
struct UserNames(sysinfo::Users);

#[cfg(windows)]
impl Default for UserNames {
    fn default() -> UserNames {
        UserNames(sysinfo::Users::new_with_refreshed_list())
    }
}

#[cfg(windows)]
impl UserNames {
    fn name(&mut self, uid: &sysinfo::Uid) -> Option<String> {
        self.0
            .get_user_by_id(uid)
            .map(|user| user.name().to_string())
    }
}

#[cfg(target_os = "linux")]
fn cached_bytes() -> Option<u64> {
    meminfo_cached(&std::fs::read_to_string("/proc/meminfo").ok()?)
}

#[cfg(not(target_os = "linux"))]
fn cached_bytes() -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
fn process_threads(pid: Pid) -> Option<u32> {
    stat_threads(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

#[cfg(not(target_os = "linux"))]
fn process_threads(_: Pid) -> Option<u32> {
    None
}

#[cfg(target_os = "linux")]
fn total_threads() -> Option<u64> {
    loadavg_threads(&std::fs::read_to_string("/proc/loadavg").ok()?)
}

#[cfg(not(target_os = "linux"))]
fn total_threads() -> Option<u64> {
    None
}

/// `Cached:` in `/proc/meminfo`, which counts kibibytes.
#[cfg(any(target_os = "linux", test))]
fn meminfo_cached(meminfo: &str) -> Option<u64> {
    meminfo.lines().find_map(|line| {
        let kib = line.strip_prefix("Cached:")?.trim().strip_suffix("kB")?;
        Some(kib.trim().parse::<u64>().ok()? * 1024)
    })
}

/// `num_threads` in `/proc/<pid>/stat`, the 20th field. The name (2nd) is in parentheses and
/// may hold spaces and parentheses itself, so fields are counted after the last `)`.
#[cfg(any(target_os = "linux", test))]
fn stat_threads(stat: &str) -> Option<u32> {
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(17)?.parse().ok()
}

/// The threads of every process: the denominator of the 4th field of `/proc/loadavg`.
#[cfg(any(target_os = "linux", test))]
fn loadavg_threads(loadavg: &str) -> Option<u64> {
    let (_, total) = loadavg.split_whitespace().nth(3)?.split_once('/')?;
    total.parse().ok()
}

/// A temperature sensor of the CPU package or its cores, by the names hwmon (Intel `coretemp`,
/// AMD `k10temp`'s `Tctl` and `Tdie`) and Apple's sensors (`tdie`) give them.
#[cfg(any(not(windows), test))]
fn is_cpu_sensor(label: &str) -> bool {
    let label = label.to_ascii_lowercase();
    [
        "cpu", "package", "coretemp", "k10temp", "zenpower", "tctl", "tdie",
    ]
    .iter()
    .any(|name| label.contains(name))
}

/// The GPU thread: lists the adapters as NodeInfo does, then reads them every [`INTERVAL`]
/// until the sampler drops `slot`.
fn watch_gpus(slot: &Weak<Mutex<Vec<MonitorGpu>>>) {
    let adapters = super::gpu::probe();
    loop {
        let started = Instant::now();
        let gpus = live_gpus(&adapters);
        let Some(slot) = slot.upgrade() else {
            return;
        };
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = gpus;
        drop(slot);
        if adapters.is_empty() {
            return;
        }
        std::thread::sleep(INTERVAL.saturating_sub(started.elapsed()));
    }
}

/// The adapters with what can be read of them now: NVIDIA GPUs from `nvidia-smi` (Linux and
/// Windows), and Apple and other Mac GPUs' utilization from `ioreg`. Others report only their
/// name, vendor and memory size.
fn live_gpus(adapters: &[GpuInfo]) -> Vec<MonitorGpu> {
    let mut gpus: Vec<MonitorGpu> = adapters
        .iter()
        .map(|adapter| MonitorGpu {
            name: adapter.name.clone(),
            vendor: adapter.vendor,
            usage_percent: None,
            memory_total_bytes: adapter.memory_bytes,
            memory_used_bytes: None,
            temperature_celsius: None,
            power_watts: None,
        })
        .collect();
    #[cfg(any(target_os = "linux", windows))]
    if gpus.iter().any(|gpu| gpu.vendor == GpuVendor::Nvidia) {
        let live = super::probe_output_within(
            "nvidia-smi",
            &[
                "--query-gpu=utilization.gpu,memory.total,memory.used,temperature.gpu,power.draw,name",
                "--format=csv,noheader,nounits",
            ],
            GPU_PROBE_TIMEOUT,
        )
        .map(|csv| parse_nvidia_live(&csv))
        .unwrap_or_default();
        merge_nvidia(&mut gpus, live);
    }
    #[cfg(target_os = "macos")]
    if !gpus.is_empty() {
        let usage = super::probe_output_within(
            "ioreg",
            &["-r", "-d", "1", "-w", "0", "-c", "IOAccelerator"],
            GPU_PROBE_TIMEOUT,
        )
        .map(|text| parse_ioreg_utilization(&text))
        .unwrap_or_default();
        // Only a one-to-one match says which adapter each reading is.
        if usage.len() == gpus.len() {
            for (gpu, usage) in gpus.iter_mut().zip(usage) {
                gpu.usage_percent = Some(usage);
            }
        }
    }
    gpus
}

/// `nvidia-smi --query-gpu=utilization.gpu,memory.total,memory.used,temperature.gpu,power.draw,name
/// --format=csv,noheader,nounits`, one GPU per line. A field the GPU does not report reads
/// `[N/A]` or `[Not Supported]`. The name is last because it could hold a comma.
#[cfg(any(target_os = "linux", windows, test))]
fn parse_nvidia_live(csv: &str) -> Vec<MonitorGpu> {
    csv.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.splitn(6, ',').map(str::trim).collect();
            let [usage, total, used, temperature, power, name] = fields[..] else {
                return None;
            };
            let number = |field: &str| field.parse::<f64>().ok().filter(|n| n.is_finite());
            let mib = |field: &str| field.parse::<u64>().ok().map(|mib| mib * 1024 * 1024);
            Some(MonitorGpu {
                name: name.to_string(),
                vendor: GpuVendor::Nvidia,
                usage_percent: number(usage),
                memory_total_bytes: mib(total),
                memory_used_bytes: mib(used),
                temperature_celsius: number(temperature),
                power_watts: number(power),
            })
        })
        .collect()
}

/// Replaces the NVIDIA adapters, in order, with `nvidia-smi`'s readings, which list GPUs in PCI
/// bus order as NodeInfo does. A GPU only `nvidia-smi` sees is added.
#[cfg(any(target_os = "linux", windows, test))]
fn merge_nvidia(gpus: &mut Vec<MonitorGpu>, live: Vec<MonitorGpu>) {
    let mut live = live.into_iter();
    for gpu in gpus
        .iter_mut()
        .filter(|gpu| gpu.vendor == GpuVendor::Nvidia)
    {
        match live.next() {
            Some(reading) => *gpu = reading,
            None => return,
        }
    }
    gpus.extend(live);
}

/// Each accelerator's `"Device Utilization %"` in `ioreg -r -d 1 -w 0 -c IOAccelerator`.
#[cfg(any(target_os = "macos", test))]
fn parse_ioreg_utilization(text: &str) -> Vec<f64> {
    const KEY: &str = "\"Device Utilization %\"=";
    text.match_indices(KEY)
        .filter_map(|(at, _)| {
            let digits: String = text[at + KEY.len()..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            digits.parse().ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_proc_files_give_cached_memory_and_threads() {
        let meminfo = "MemTotal:       65536000 kB\nMemFree:         1024000 kB\nCached:         20480000 kB\nSwapCached:            0 kB\n";
        assert_eq!(meminfo_cached(meminfo), Some(20_971_520_000));
        let stat = "4242 (tokio (worker) 1) S 1 4242 4242 0 -1 4194560 8317 0 0 0 52 11 0 0 20 0 17 0 2913 1257472000 9817 18446744073709551615 1 1 0 0 0 0 0 4096 17991 0 0 0 17 3 0 0 0 0 0";
        assert_eq!(stat_threads(stat), Some(17));
        assert_eq!(loadavg_threads("0.52 0.58 0.59 3/1287 90211\n"), Some(1287));
        assert_eq!(meminfo_cached("MemTotal: 1 kB\n"), None);
        assert_eq!(stat_threads("4242 (sh) S 1"), None);
    }

    #[test]
    fn nvidia_smi_readings_replace_the_nvidia_adapters() {
        let csv = "37, 23034, 1290, 41, 27.85, NVIDIA L4\n[N/A], 81559, 0, 30, [N/A], NVIDIA H100 80GB HBM3\n";
        let live = parse_nvidia_live(csv);
        assert_eq!(
            live[0],
            MonitorGpu {
                name: "NVIDIA L4".into(),
                vendor: GpuVendor::Nvidia,
                usage_percent: Some(37.0),
                memory_total_bytes: Some(23034 * 1024 * 1024),
                memory_used_bytes: Some(1290 * 1024 * 1024),
                temperature_celsius: Some(41.0),
                power_watts: Some(27.85),
            }
        );
        assert_eq!((live[1].usage_percent, live[1].power_watts), (None, None));
        let adapter = |name: &str, vendor| MonitorGpu {
            name: name.into(),
            vendor,
            usage_percent: None,
            memory_total_bytes: None,
            memory_used_bytes: None,
            temperature_celsius: None,
            power_watts: None,
        };
        let mut gpus = vec![
            adapter("ASPEED Graphics Family", GpuVendor::Other),
            adapter("NVIDIA L4", GpuVendor::Nvidia),
        ];
        merge_nvidia(&mut gpus, live);
        let names: Vec<&str> = gpus.iter().map(|gpu| gpu.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "ASPEED Graphics Family",
                "NVIDIA L4",
                "NVIDIA H100 80GB HBM3"
            ]
        );
        assert_eq!(gpus[1].usage_percent, Some(37.0));
    }

    #[test]
    fn ioreg_gives_each_accelerators_utilization() {
        let ioreg = r#"+-o AGXAcceleratorG14G  <class AGXAcceleratorG14G, id 0x1000004d5>
    {
      "PerformanceStatistics" = {"In use system memory (driver)"=0,"Alloc system memory"=1481637888,"Device Utilization %"=23,"Renderer Utilization %"=21,"Tiler Utilization %"=4}
    }
"#;
        assert_eq!(parse_ioreg_utilization(ioreg), [23.0]);
        assert_eq!(parse_ioreg_utilization(""), Vec::<f64>::new());
    }

    #[test]
    fn cpu_sensors_are_recognized_by_name() {
        for label in ["coretemp Package id 0", "k10temp Tctl", "PMU tdie1", "CPU"] {
            assert!(is_cpu_sensor(label), "{label}");
        }
        for label in ["nvme Composite", "acpitz temp1", "amdgpu edge"] {
            assert!(!is_cpu_sensor(label), "{label}");
        }
    }

    #[test]
    fn percentages_keep_one_decimal() {
        assert_eq!(percent(12.3), Some(12.3));
        assert_eq!(percent(f32::NAN), None);
    }

    #[test]
    fn the_first_sample_is_prompt_and_complete() {
        let monitor = Monitor::new();
        let started = Instant::now();
        let sample = monitor.sample().unwrap();
        let elapsed = started.elapsed();
        // It does not wait for the next reading.
        assert!(elapsed < INTERVAL, "took {elapsed:?}");
        assert_eq!(sample.interval_ms, 2000);
        assert_eq!(sample.history.len(), 1);
        assert!(sample.cpu.usage_percent.is_some());
        assert!(sample.memory.total_bytes > 0);
        assert!(sample.processes.total > 0);
        assert!(sample.processes.items.len() <= MONITOR_PROCESS_ITEMS);
        assert!(
            sample
                .processes
                .items
                .iter()
                .all(|process| process.cpu_percent.is_some()),
        );
        assert!(sample.processes.total as usize >= sample.processes.items.len());
        // A second request reads the running sampler without waiting.
        let started = Instant::now();
        monitor.sample().unwrap();
        assert!(started.elapsed() < Duration::from_millis(100));
    }
}
