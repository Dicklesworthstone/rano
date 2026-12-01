// Allow clippy lints that require significant refactoring
#![allow(clippy::collapsible_if)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::large_enum_variant)]
#![allow(clippy::field_reassign_with_default)]
#![allow(clippy::map_entry)]
#![allow(clippy::unnecessary_lazy_evaluations)]
#![allow(clippy::while_let_loop)]
#![allow(clippy::manual_map)]
#![allow(clippy::needless_borrow)]

use asupersync::runtime::config::RuntimeStorageBounds;
use asupersync::runtime::{
    BlockingAdmissionPolicy, BlockingPoolHandle, BlockingSpawnErrorKind, BlockingTaskHandle,
    Runtime, RuntimeBuilder,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::env;
use std::ffi::CStr;
use std::fs::{self, OpenOptions};
#[cfg(not(target_os = "macos"))]
use std::io::Read;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::net::IpAddr;
#[cfg(any(test, not(target_os = "macos")))]
use std::net::Ipv4Addr;
#[cfg(not(target_os = "macos"))]
use std::net::Ipv6Addr;
use std::num::NonZeroUsize;
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod config_validation;
mod pcap_capture;

static RUNNING: AtomicBool = AtomicBool::new(true);
static MONITOR_STDOUT: MonitorStdout = MonitorStdout::new();
#[cfg(unix)]
static OUTPUT_LOCK: Mutex<()> = Mutex::new(());

struct MonitorStdout {
    failed: AtomicBool,
    error: OnceLock<String>,
}

impl MonitorStdout {
    const fn new() -> Self {
        Self {
            failed: AtomicBool::new(false),
            error: OnceLock::new(),
        }
    }

    fn write_line(
        &self,
        writer: &mut impl Write,
        running: &AtomicBool,
        message: std::fmt::Arguments<'_>,
    ) -> io::Result<()> {
        if self.failed.load(Ordering::Relaxed) {
            return Ok(());
        }
        if let Err(error) = writeln!(writer, "{message}") {
            self.record_failure(running, &error);
            return Err(error);
        }
        Ok(())
    }

    fn record_failure(&self, running: &AtomicBool, error: &io::Error) {
        let _ = self.error.set(error.to_string());
        self.failed.store(true, Ordering::Relaxed);
        running.store(false, Ordering::SeqCst);
    }
}

/// Retain normal output backpressure, but let shutdown cancel a stalled pipe.
/// Writes use the borrowed descriptor under its owner's lock. Standard streams
/// additionally use the shared output lock and their ordinary stdout/stderr lock;
/// there is no output queue or additional record buffer. O_NONBLOCK prevents a
/// write after readiness notification from blocking in a race with another
/// writer. It is restored before releasing the stream lock.
#[cfg(unix)]
struct CancellableFdWriter<'a> {
    fd: RawFd,
    running: &'a AtomicBool,
    added_nonblocking: bool,
}

#[cfg(unix)]
impl<'a> CancellableFdWriter<'a> {
    fn new(output: &'a impl AsRawFd, running: &'a AtomicBool) -> io::Result<Self> {
        let fd = output.as_raw_fd();
        // SAFETY: the borrowed output keeps the descriptor open for this writer.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        let added_nonblocking = flags & libc::O_NONBLOCK == 0;
        if added_nonblocking {
            // SAFETY: F_SETFL changes only status flags on the borrowed descriptor.
            if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self {
            fd,
            running,
            added_nonblocking,
        })
    }

    fn restore_flags(&mut self) -> io::Result<()> {
        if !self.added_nonblocking {
            return Ok(());
        }
        // Preserve other status flags if their owner changed them while output
        // was waiting. Reverse only the nonblocking bit this writer added.
        // SAFETY: this writer still borrows the live output descriptor.
        let flags = unsafe { libc::fcntl(self.fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_NONBLOCK != 0 {
            // SAFETY: F_SETFL only restores the borrowed descriptor's status flags.
            if unsafe { libc::fcntl(self.fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        self.added_nonblocking = false;
        Ok(())
    }

    fn cancelled() -> io::Error {
        // Write::write_all retries Interrupted, which would turn cancellation
        // back into an unbounded shutdown wait.
        io::Error::other("output blocked during shutdown; remaining bytes were not written")
    }

    fn wait_writable(&self) -> io::Result<()> {
        if !self.running.load(Ordering::SeqCst) {
            return Err(Self::cancelled());
        }
        let mut readiness = libc::pollfd {
            fd: self.fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // A signal can be handled by a different thread. The finite wait still
        // notices the shared shutdown flag without spinning on a full pipe.
        // SAFETY: readiness is one initialized, writable pollfd.
        let result = unsafe { libc::poll(&mut readiness, 1, 50) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                return if self.running.load(Ordering::SeqCst) {
                    Ok(())
                } else {
                    Err(Self::cancelled())
                };
            }
            return Err(error);
        }
        if readiness.revents & libc::POLLNVAL != 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        if readiness.revents & (libc::POLLERR | libc::POLLHUP) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "output destination disconnected",
            ));
        }
        if result > 0 && readiness.revents & libc::POLLOUT == 0 {
            return Err(io::Error::other("output readiness failed"));
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Write for CancellableFdWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        loop {
            // Attempt a nonblocking write even after shutdown: a healthy output
            // must still receive the current poll's records and final summary.
            // SAFETY: bytes is readable for its length and fd remains borrowed.
            let written = unsafe { libc::write(self.fd, bytes.as_ptr().cast(), bytes.len()) };
            if written >= 0 {
                return Ok(written as usize);
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::WouldBlock => self.wait_writable()?,
                io::ErrorKind::Interrupted if self.running.load(Ordering::SeqCst) => {}
                io::ErrorKind::Interrupted => return Err(Self::cancelled()),
                _ => return Err(error),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for CancellableFdWriter<'_> {
    fn drop(&mut self) {
        let _ = self.restore_flags();
    }
}

#[cfg(unix)]
fn with_cancellable_fd_writer<T>(
    output: &impl AsRawFd,
    running: &AtomicBool,
    write: impl FnOnce(&mut CancellableFdWriter<'_>) -> io::Result<T>,
) -> io::Result<T> {
    let mut writer = CancellableFdWriter::new(output, running)?;
    let result = write(&mut writer);
    let restored = writer.restore_flags();
    match (result, restored) {
        (Err(error), Err(restore)) => Err(io::Error::new(
            error.kind(),
            format!("{error}; cannot restore output flags: {restore}"),
        )),
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(io::Error::new(
            error.kind(),
            format!("cannot restore output flags: {error}"),
        )),
        (Ok(value), Ok(())) => Ok(value),
    }
}

#[cfg(unix)]
fn with_output_lock<T>(write: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    // `2>&1` gives the two streams a shared open-file description, including
    // status flags. Keep their entire guarded writes exclusive so one stream
    // cannot restore blocking mode while the other still relies on O_NONBLOCK.
    // Acquire this before either std stream lock; diagnostics run after release.
    let _output = OUTPUT_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    write()
}

/// Open owned outputs without waiting indefinitely for a FIFO reader. The
/// descriptor stays nonblocking; CancellableFdWriter supplies normal write
/// backpressure and lets shutdown stop a reader that no longer makes progress.
fn open_output_file(options: &mut OpenOptions, path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};

        options.custom_flags(libc::O_NONBLOCK);
        options.open(path).map_err(|error| {
            if error.raw_os_error() == Some(libc::ENXIO)
                && fs::metadata(path).is_ok_and(|metadata| metadata.file_type().is_fifo())
            {
                io::Error::new(
                    error.kind(),
                    format!(
                        "output FIFO has no reader; start a reader before opening {}",
                        path.display()
                    ),
                )
            } else {
                error
            }
        })
    }
    #[cfg(not(unix))]
    options.open(path)
}

// Diagnostic pipes can close together with stdout. Their failure must not
// interrupt accounting for the current poll or finalizing durable sinks.
fn write_monitor_diagnostic(message: std::fmt::Arguments<'_>) {
    write_monitor_stderr(format_args!("{message}\n"));
}

fn write_monitor_stderr(message: std::fmt::Arguments<'_>) {
    #[cfg(unix)]
    {
        let _ = with_output_lock(|| {
            let stderr = io::stderr().lock();
            with_cancellable_fd_writer(&stderr, &RUNNING, |writer| writer.write_fmt(message))
        });
    }
    #[cfg(not(unix))]
    let _ = io::stderr().lock().write_fmt(message);
}

fn write_monitor_stdout(message: std::fmt::Arguments<'_>) {
    if MONITOR_STDOUT.failed.load(Ordering::Relaxed) {
        return;
    }
    #[cfg(unix)]
    let result = with_output_lock(|| {
        let stdout = io::stdout().lock();
        with_cancellable_fd_writer(&stdout, &RUNNING, |writer| {
            MONITOR_STDOUT.write_line(writer, &RUNNING, message)
        })
    });
    #[cfg(not(unix))]
    let result = MONITOR_STDOUT.write_line(&mut io::stdout().lock(), &RUNNING, message);
    if let Err(error) = result {
        // Descriptor setup/restoration failures also make stdout unsuccessful.
        MONITOR_STDOUT.record_failure(&RUNNING, &error);
        write_monitor_diagnostic(format_args!(
            "error: stdout write failed: {error}; stopping monitoring and finalizing durable sinks"
        ));
    }
}

// A failed display stops the next poll, but callers finish accounting for and
// queuing every event already observed in the current poll before sink shutdown.
macro_rules! monitor_println {
    ($($arg:tt)*) => {
        write_monitor_stdout(format_args!($($arg)*))
    };
}

macro_rules! monitor_eprintln {
    ($($arg:tt)*) => {
        write_monitor_diagnostic(format_args!($($arg)*))
    };
}

const SQLITE_QUEUE_CAPACITY: usize = 10_000;
const SQLITE_BATCH_SIZE: usize = 200;
const SQLITE_FLUSH_INTERVAL_MS: u64 = 1000;
const SQLITE_DROP_WARN_INTERVAL_SECS: u64 = 10;
const ANCESTRY_CACHE_TTL_SECS: u64 = 30;
const PTR_CACHE_MAX: usize = 1024;
const PTR_QUEUE_CAPACITY: usize = 64;
const PTR_WORKERS: usize = 2;
const PTR_TTL: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ColorMode {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DomainMode {
    Auto,
    Ptr,
    Pcap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogFormat {
    Auto,
    Pretty,
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Theme {
    Vivid,
    Mono,
    Colorblind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StatsView {
    Provider,
    Domain,
    Port,
    Process,
}

struct Cli {
    command: Option<Command>,
    monitor: MonitorArgs,
}

enum Command {
    Update(UpdateCommand),
    Report(ReportArgs),
    Export(ExportArgs),
    Config(ConfigArgs),
    Diff(DiffArgs),
    Status(StatusArgs),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ConfigArgs {
    subcommand: ConfigSubcommand,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ConfigSubcommand {
    Check { options: Vec<String> },
    Show { json: bool, options: Vec<String> },
    Paths,
}

#[derive(Clone, Debug)]
struct ConfigPaths {
    kv_path: Option<PathBuf>,
    toml_path: Option<PathBuf>,
    use_config: bool,
}

#[derive(Clone, Debug)]
struct ConfigSource {
    kind: &'static str,
    origin: String,
    keys: Vec<String>,
    provider_mode: Option<ProviderMode>,
}

struct ProviderResolution {
    matcher: ProviderMatcher,
    notes: Vec<String>,
    sources: Vec<ConfigSource>,
}

const PRESET_AUDIT: &str = "# Description: Security review / minimal noise\n\
summary_only=true\n\
stats_interval_ms=0\n\
include_udp=true\n\
no_dns=false\n\
log_format=json\n\
redact_cmdline=secrets\n";

const PRESET_QUIET: &str = "# Description: Reduce terminal output\n\
summary_only=true\n\
stats_interval_ms=0\n\
no_banner=true\n";

const PRESET_LIVE: &str = "# Description: Real-time monitoring focus\n\
stats_interval_ms=500\n\
stats_top=10\n\
stats_view=provider,domain\n\
stats_cycle_ms=5000\n";

const PRESET_VERBOSE: &str = "# Description: Maximum detail\n\
include_udp=true\n\
include_listening=true\n\
stats_interval_ms=1000\n\
stats_top=10\n";

enum PresetSource {
    Builtin,
    User(PathBuf),
}

struct PresetInfo {
    name: String,
    description: String,
    source: PresetSource,
}

struct PresetLoader {
    builtin_presets: HashMap<&'static str, &'static str>,
    user_preset_dirs: Vec<PathBuf>,
}

impl PresetLoader {
    fn new() -> Self {
        let mut builtin_presets = HashMap::new();
        builtin_presets.insert("audit", PRESET_AUDIT);
        builtin_presets.insert("quiet", PRESET_QUIET);
        builtin_presets.insert("live", PRESET_LIVE);
        builtin_presets.insert("verbose", PRESET_VERBOSE);

        let mut user_preset_dirs = Vec::new();
        if let Some(config_dir) = xdg_config_home() {
            user_preset_dirs.push(config_dir.join("rano/presets"));
        }

        Self {
            builtin_presets,
            user_preset_dirs,
        }
    }

    fn load_preset(&self, name: &str) -> Result<Vec<(String, String)>, String> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err("Preset names must contain only letters, digits, '-' or '_'".to_string());
        }

        // Search user preset directories
        for dir in &self.user_preset_dirs {
            let path = dir.join(format!("{}.conf", name));
            if path.exists() {
                let content = fs::read_to_string(&path)
                    .map_err(|e| format!("Failed to read preset {}: {}", path.display(), e))?;
                return self.parse_preset_content(&content);
            }
        }

        if let Some(content) = self.builtin_presets.get(name) {
            return self.parse_preset_content(content);
        }

        // Preset not found - list available presets
        let available = self.list_preset_names();
        Err(format!(
            "Unknown preset '{}'. Available: {}",
            name,
            available.join(", ")
        ))
    }

    fn parse_preset_content(&self, content: &str) -> Result<Vec<(String, String)>, String> {
        let mut result = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            let raw = line.split('#').next().unwrap_or("").trim();
            if raw.is_empty() {
                continue;
            }
            let mut parts = raw.splitn(2, '=');
            let key = parts.next().unwrap_or("").trim();
            let value = parts.next().unwrap_or("").trim();
            if key.is_empty() {
                return Err(format!("preset line {}: missing key", idx + 1));
            }
            if value.is_empty() {
                return Err(format!(
                    "preset line {}: missing value for '{}'",
                    idx + 1,
                    key
                ));
            }
            result.push((key.to_string(), value.to_string()));
        }
        Ok(result)
    }

    fn list_presets(&self) -> Vec<PresetInfo> {
        let mut presets = Vec::new();

        // Add built-in presets
        for (name, content) in &self.builtin_presets {
            let description = self.extract_description(content);
            presets.push(PresetInfo {
                name: name.to_string(),
                description,
                source: PresetSource::Builtin,
            });
        }

        // Add user presets
        for dir in &self.user_preset_dirs {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().is_some_and(|ext| ext == "conf") {
                        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                            // Skip if this name is already a builtin (user overrides)
                            if self.builtin_presets.contains_key(stem) {
                                // Mark as user override
                                if let Some(preset) = presets.iter_mut().find(|p| p.name == stem) {
                                    preset.source = PresetSource::User(path.clone());
                                    if let Ok(content) = fs::read_to_string(&path) {
                                        preset.description = self.extract_description(&content);
                                    }
                                }
                                continue;
                            }
                            let description = if let Ok(content) = fs::read_to_string(&path) {
                                self.extract_description(&content)
                            } else {
                                String::from("(unable to read description)")
                            };
                            presets.push(PresetInfo {
                                name: stem.to_string(),
                                description,
                                source: PresetSource::User(path),
                            });
                        }
                    }
                }
            }
        }

        // Sort by name
        presets.sort_by(|a, b| a.name.cmp(&b.name));
        presets
    }

    fn list_preset_names(&self) -> Vec<String> {
        self.list_presets().into_iter().map(|p| p.name).collect()
    }

    fn extract_description(&self, content: &str) -> String {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("# Description:") {
                return trimmed
                    .strip_prefix("# Description:")
                    .unwrap_or("")
                    .trim()
                    .to_string();
            }
        }
        String::new()
    }
}

fn apply_preset_values(values: &[(String, String)], args: &mut MonitorArgs) -> Result<(), String> {
    let mut seen = HashSet::new();
    for (key, value) in values {
        if seen.insert(key) {
            clear_config_list(key, args);
        }
        if !apply_config_value(key, value, args)? {
            args.warnings.push(format!("unknown key '{key}' in preset"));
        }
    }
    Ok(())
}

/// The typed setting parser used by runtime files, presets, CLI and validation.
/// Unknown keys are warnings at the source boundary; their values are not echoed.
fn apply_config_value(key: &str, value: &str, args: &mut MonitorArgs) -> Result<bool, String> {
    if key != "pcap_interface" && value.trim().is_empty() {
        return Err(format!("missing value for key '{key}'"));
    }
    if matches!(
        key,
        "pattern" | "exclude_pattern" | "alert_domain" | "stats_view"
    ) && value.split(',').all(|part| part.trim().is_empty())
    {
        return Err(format!("{key} must contain at least one value"));
    }
    let parsed: Result<bool, String> = (|| {
        match key {
            "pattern" => push_list_value(&mut args.patterns, value),
            "exclude_pattern" => push_list_value(&mut args.exclude_patterns, value),
            "pid" => {
                let pid = value
                    .parse::<u32>()
                    .map_err(|_| "pid must be a valid process ID (positive integer)".to_string())?;
                if pid == 0 {
                    return Err("pid must be >= 1".to_string());
                }
                args.pids.push(pid);
            }
            "no_descendants" => args.no_descendants = parse_bool(value)?,
            "interval_ms" => args.interval_ms = parse_u64(value, "interval_ms")?,
            "json" => args.json = parse_bool(value)?,
            "summary_only" => args.summary_only = parse_bool(value)?,
            "domain_mode" => {
                args.domain_mode = parse_domain_mode(value)?;
                args.pcap = false;
            }
            "pcap" => {
                args.pcap = parse_bool(value)?;
                if args.pcap {
                    args.domain_mode = DomainMode::Pcap;
                } else if args.domain_mode == DomainMode::Pcap {
                    args.domain_mode = DomainMode::Auto;
                }
            }
            "no_dns" => args.no_dns = parse_bool(value)?,
            "include_udp" => args.include_udp = parse_bool(value)?,
            "include_listening" => args.include_listening = parse_bool(value)?,
            "show_ancestry" => args.show_ancestry = parse_bool(value)?,
            "log_file" => args.log_file = Some(PathBuf::from(value)),
            "log_dir" => args.log_dir = Some(PathBuf::from(value)),
            "log_format" => args.log_format = parse_log_format(value)?,
            "once" => args.once = parse_bool(value)?,
            "color" => args.color = parse_color_mode(value)?,
            "sqlite" => args.sqlite_path = value.to_string(),
            "no_sqlite" => args.no_sqlite = parse_bool(value)?,
            "db_batch_size" => {
                args.db_batch_size = parse_usize(value, "db_batch_size")?;
                if args.db_batch_size == 0 {
                    return Err("db_batch_size must be >= 1".to_string());
                }
            }
            "db_flush_ms" => {
                args.db_flush_ms = parse_u64(value, "db_flush_ms")?;
                if args.db_flush_ms == 0 {
                    return Err("db_flush_ms must be >= 1".to_string());
                }
            }
            "db_queue_max" => {
                args.db_queue_max = parse_usize(value, "db_queue_max")?;
                if args.db_queue_max == 0 {
                    return Err("db_queue_max must be >= 1".to_string());
                }
            }
            "pcap_cache_max" => {
                let n = parse_usize(value, "pcap_cache_max")?;
                if n < PCAP_CACHE_MIN_ENTRIES {
                    return Err("pcap_cache_max (--pcap-cache-max) must be >= 100".to_string());
                }
                args.pcap_cache_max = Some(n);
            }
            "pcap_interface" => {
                set_pcap_interface(args, value, "pcap_interface / --pcap-interface")?
            }
            "stats_interval_ms" => args.stats_interval_ms = parse_u64(value, "stats_interval_ms")?,
            "stats_width" => {
                args.stats_width = parse_usize(value, "stats_width")?;
                args.stats_width_set = true;
            }
            "stats_top" => {
                args.stats_top = parse_usize(value, "stats_top")?;
                if args.stats_top == 0 {
                    return Err("stats_top must be >= 1".to_string());
                }
            }
            "stats_view" => {
                push_stats_views(&mut args.stats_views, value)?;
            }
            "stats_cycle_ms" => {
                args.stats_cycle_ms = parse_u64(value, "stats_cycle_ms")?;
            }
            "no_banner" => args.no_banner = parse_bool(value)?,
            "session_name" => args.session_name = Some(value.to_string()),
            "theme" => args.theme = parse_theme(value)?,
            "redact_cmdline" => args.redact_cmdline = parse_redact_mode(value)?,
            "alert_domain" => push_list_value(&mut args.alert.domain_patterns, value),
            "alert_max_connections" => {
                let n = parse_u64(value, "alert_max_connections")?;
                if n == 0 {
                    return Err("alert_max_connections must be >= 1".to_string());
                }
                args.alert.max_connections = Some(n);
            }
            "alert_max_per_provider" => {
                let n = parse_u64(value, "alert_max_per_provider")?;
                if n == 0 {
                    return Err("alert_max_per_provider must be >= 1".to_string());
                }
                args.alert.max_per_provider = Some(n);
            }
            "alert_duration_ms" => {
                let n = parse_u64(value, "alert_duration_ms")?;
                if n == 0 {
                    return Err("alert_duration_ms must be >= 1".to_string());
                }
                args.alert.duration_threshold_ms = Some(n);
            }
            "alert_unknown_domain" => args.alert.alert_unknown_domain = parse_bool(value)?,
            "alert_bell" => args.alert.bell = parse_bool(value)?,
            "alert_cooldown_ms" => args.alert.cooldown_ms = parse_u64(value, "alert_cooldown_ms")?,
            "no_alerts" => args.alert.no_alerts = parse_bool(value)?,
            "retry_threshold" => {
                let n = parse_usize(value, "retry_threshold")?;
                if n == 0 {
                    return Err("retry_threshold must be >= 1".to_string());
                }
                args.retry_threshold = n;
            }
            "retry_window_ms" => {
                let n = parse_u64(value, "retry_window_ms")?;
                if n == 0 {
                    return Err("retry_window_ms must be >= 1".to_string());
                }
                args.retry_window_ms = n;
            }
            _ => return Ok(false),
        }
        Ok(true)
    })();
    parsed.map_err(|error| format!("{key}: {error}"))
}

fn clear_config_list(key: &str, args: &mut MonitorArgs) {
    match key {
        "pattern" => args.patterns.clear(),
        "exclude_pattern" => args.exclude_patterns.clear(),
        "pid" => args.pids.clear(),
        "stats_view" => args.stats_views.clear(),
        "alert_domain" => args.alert.domain_patterns.clear(),
        _ => {}
    }
}

fn record_config_origin(key: &str, origin: &str, args: &mut MonitorArgs) {
    args.config_origins
        .insert(key.to_string(), origin.to_string());
    if matches!(key, "pcap" | "domain_mode") {
        args.config_origins
            .insert("pcap".to_string(), origin.to_string());
        args.config_origins
            .insert("domain_mode".to_string(), origin.to_string());
    }
}

fn print_presets_list(loader: &PresetLoader) {
    let presets = loader.list_presets();
    println!("Available presets:");
    println!();
    for preset in presets {
        let source_note = match preset.source {
            PresetSource::Builtin => String::new(),
            PresetSource::User(ref path) => {
                format!(" (user: {})", display_text(&path.to_string_lossy()))
            }
        };
        let desc = if preset.description.is_empty() {
            String::from("(no description)")
        } else {
            preset.description.clone()
        };
        println!(
            "  {:12} - {}{}",
            display_text(&preset.name),
            display_text(&desc),
            source_note
        );
    }
}

#[derive(Clone, Debug)]
struct MonitorArgs {
    config_sources: Vec<ConfigSource>,
    config_origins: BTreeMap<String, String>,
    provider_matcher: ProviderMatcher,
    warnings: Vec<String>,
    patterns: Vec<String>,
    exclude_patterns: Vec<String>,
    pids: Vec<u32>,
    no_descendants: bool,
    interval_ms: u64,
    json: bool,
    summary_only: bool,
    domain_mode: DomainMode,
    pcap: bool,
    no_dns: bool,
    include_udp: bool,
    include_listening: bool,
    show_ancestry: bool,
    log_file: Option<PathBuf>,
    log_dir: Option<PathBuf>,
    log_format: LogFormat,
    once: bool,
    color: ColorMode,
    sqlite_path: String,
    no_sqlite: bool,
    db_batch_size: usize,
    db_flush_ms: u64,
    db_queue_max: usize,
    /// pcap capture interface (--pcap-interface); None uses libpcap default
    pcap_interface: Option<String>,
    /// pcap DNS/SNI cache cap (--pcap-cache-max); None uses built-in default
    pcap_cache_max: Option<usize>,
    stats_interval_ms: u64,
    stats_width: usize,
    stats_width_set: bool,
    stats_top: usize,
    stats_views: Vec<StatsView>,
    stats_cycle_ms: u64,
    no_banner: bool,
    theme: Theme,
    session_name: Option<String>,
    alert: AlertConfig,
    /// Retry detection threshold (number of connections in window to trigger warning)
    retry_threshold: usize,
    /// Cmdline masking for durable stores (SQLite, log files)
    redact_cmdline: RedactMode,
    /// Retry detection window in milliseconds
    retry_window_ms: u64,
}

/// Configuration for the alert system.
/// Enables active monitoring with thresholds and pattern matching.
#[derive(Clone, Debug)]
struct AlertConfig {
    /// Glob patterns for domain matching (case-insensitive)
    domain_patterns: Vec<String>,
    /// Alert when total active connections exceed this
    max_connections: Option<u64>,
    /// Alert when any single provider exceeds this
    max_per_provider: Option<u64>,
    /// Alert on connections longer than this (milliseconds)
    duration_threshold_ms: Option<u64>,
    /// Alert on connections with unresolved domain
    alert_unknown_domain: bool,
    /// Ring terminal bell on alert
    bell: bool,
    /// Cooldown between duplicate alerts (milliseconds)
    cooldown_ms: u64,
    /// Disable all alerting
    no_alerts: bool,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            domain_patterns: Vec::new(),
            max_connections: None,
            max_per_provider: None,
            duration_threshold_ms: None,
            alert_unknown_domain: false,
            bell: false,
            cooldown_ms: 10_000,
            no_alerts: false,
        }
    }
}

impl AlertConfig {
    fn is_enabled(&self) -> bool {
        if self.no_alerts {
            return false;
        }
        !self.domain_patterns.is_empty()
            || self.max_connections.is_some()
            || self.max_per_provider.is_some()
            || self.duration_threshold_ms.is_some()
            || self.alert_unknown_domain
    }
}

/// Types of alerts that can be triggered.
#[derive(Clone, Debug)]
enum AlertKind {
    /// Domain matched a pattern
    DomainMatch { domain: String, pattern: String },
    /// Total connections exceeded threshold
    MaxConnections { current: u64, threshold: u64 },
    /// Provider connections exceeded threshold
    MaxPerProvider {
        provider: Provider,
        current: u64,
        threshold: u64,
    },
    /// Connection exceeded duration threshold
    LongDuration { duration_ms: u64, threshold_ms: u64 },
    /// Connection to unresolved domain
    UnknownDomain { remote_ip: IpAddr },
}

/// Severity level for alerts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AlertSeverity {
    Warning,  // Yellow - approaching threshold, unknown domain
    Critical, // Red - threshold exceeded, domain match
}

impl AlertSeverity {
    fn label(self) -> &'static str {
        match self {
            AlertSeverity::Warning => "WARNING",
            AlertSeverity::Critical => "CRITICAL",
        }
    }
}

/// Unique signature for deduplication (cooldown).
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
enum AlertSignature {
    DomainMatch { domain: String, pattern: String },
    MaxConnections,
    MaxPerProvider { provider: Provider },
    LongDuration { conn_key: ConnKey },
    UnknownDomain { remote_ip: IpAddr },
}

/// State for tracking alert cooldowns and counts.
#[derive(Debug, Default)]
struct AlertState {
    /// Emitted signatures in lookup and expiration order. Suppression never
    /// extends a cooldown, so each live signature occurs in the queue once.
    cooling: HashSet<Rc<AlertSignature>>,
    emitted: VecDeque<(Instant, Rc<AlertSignature>)>,
    /// Total alerts triggered this session
    alert_count: u64,
    /// Alerts suppressed due to cooldown
    suppressed_count: u64,
}

impl AlertState {
    fn expire(&mut self, now: Instant, cooldown: Duration) {
        while self
            .emitted
            .front()
            .is_some_and(|(time, _)| now.duration_since(*time) >= cooldown)
        {
            let (_, signature) = self.emitted.pop_front().expect("checked front");
            self.cooling.remove(&signature);
        }
    }
}

/// Warning returned when a retry pattern is detected
#[derive(Clone, Debug)]
struct RetryWarning {
    /// Number of connections in the window
    count: usize,
    /// Window duration in seconds
    window_seconds: f64,
    /// The endpoint (remote IP and port)
    endpoint: (IpAddr, u16),
    /// Transport and process identity whose observations triggered the warning.
    proto: Proto,
    process: ProcessIdentity,
}

/// Tracks connection observations by endpoint, transport and stable process identity.
struct RetryTracker {
    recent: HashMap<(IpAddr, u16, Proto, ProcessIdentity), RetryWindow>,
    /// Warning cooldowns use the same identity as the detection window.
    last_warn: HashMap<(IpAddr, u16, Proto, ProcessIdentity), Instant>,
    /// Number of connections that trigger a warning
    threshold: usize,
    /// Time window in milliseconds
    window_ms: u64,
}

#[derive(Default)]
struct RetryWindow {
    // Socket closes from a single poll share one observation time.
    polls: VecDeque<(Instant, usize)>,
    total: usize,
}

impl RetryWindow {
    fn expire(&mut self, now: Instant, window: Duration) {
        while self
            .polls
            .front()
            .is_some_and(|(time, _)| now.duration_since(*time) >= window)
        {
            let (_, count) = self.polls.pop_front().expect("checked front");
            self.total -= count;
        }
    }

    fn record(&mut self, now: Instant) {
        if let Some((time, count)) = self.polls.back_mut()
            && *time == now
        {
            *count += 1;
        } else {
            self.polls.push_back((now, 1));
        }
        self.total += 1;
    }
}

impl RetryTracker {
    fn new(threshold: usize, window_ms: u64) -> Self {
        Self {
            recent: HashMap::new(),
            last_warn: HashMap::new(),
            threshold,
            window_ms,
        }
    }

    #[cfg(test)]
    fn track_connection(
        &mut self,
        remote_ip: IpAddr,
        remote_port: u16,
        proto: Proto,
        process: ProcessIdentity,
    ) -> Option<RetryWarning> {
        self.track_connection_at(remote_ip, remote_port, proto, process, Instant::now())
    }

    fn track_connection_at(
        &mut self,
        remote_ip: IpAddr,
        remote_port: u16,
        proto: Proto,
        process: ProcessIdentity,
        now: Instant,
    ) -> Option<RetryWarning> {
        let key = (remote_ip, remote_port, proto, process);
        let window = Duration::from_millis(self.window_ms);
        if window.is_zero() {
            return None;
        }
        let recent = self.recent.entry(key).or_default();
        recent.expire(now, window);
        recent.record(now);

        // Check if count >= threshold, honoring an endpoint-level cooldown equal to
        // the detection window so sustained storms do not re-warn on every close.
        if recent.total >= self.threshold {
            if let Some(last) = self.last_warn.get(&key) {
                if now.duration_since(*last) < window {
                    return None;
                }
            }
            self.last_warn.insert(key, now);
            Some(RetryWarning {
                count: recent.total,
                window_seconds: self.window_ms as f64 / 1000.0,
                endpoint: (remote_ip, remote_port),
                proto,
                process,
            })
        } else {
            None
        }
    }

    /// Prune old entries from all tracked endpoints (bounds map growth over long sessions).
    fn prune_stale(&mut self) {
        let now = Instant::now();
        let window = Duration::from_millis(self.window_ms);

        self.recent.retain(|_, recent| {
            recent.expire(now, window);
            recent.total != 0
        });
        self.last_warn
            .retain(|_, timestamp| now.duration_since(*timestamp) < window);
    }
}

/// Build the stderr lines shown when the startup banner is suppressed: plain
/// "warning: ..." lines always, plus one structured JSON warning per note in --json mode.
fn suppressed_banner_note_lines(notes: &[String], json_mode: bool) -> Vec<String> {
    let mut lines: Vec<String> = notes
        .iter()
        .map(|n| format!("warning: {}", display_text(n)))
        .collect();
    if json_mode {
        for note in notes {
            lines.push(format!(
                "{{\"type\":\"warning\",\"scope\":\"domain_mode\",\"message\":\"{}\"}}",
                escape_json(note)
            ));
        }
    }
    lines
}

impl Default for MonitorArgs {
    fn default() -> Self {
        Self {
            config_sources: Vec::new(),
            config_origins: BTreeMap::new(),
            provider_matcher: ProviderMatcher::default(),
            warnings: Vec::new(),
            patterns: Vec::new(),
            exclude_patterns: Vec::new(),
            pids: Vec::new(),
            no_descendants: false,
            interval_ms: 1000,
            json: false,
            summary_only: false,
            domain_mode: DomainMode::Auto,
            pcap: false,
            no_dns: false,
            include_udp: true,
            include_listening: false,
            show_ancestry: false,
            log_file: None,
            log_dir: None,
            log_format: LogFormat::Auto,
            once: false,
            color: ColorMode::Auto,
            sqlite_path: "observer.sqlite".to_string(),
            no_sqlite: false,
            db_batch_size: SQLITE_BATCH_SIZE,
            db_flush_ms: SQLITE_FLUSH_INTERVAL_MS,
            db_queue_max: SQLITE_QUEUE_CAPACITY,
            stats_interval_ms: 5000,
            stats_width: 40,
            stats_width_set: false,
            stats_top: 5,
            stats_views: Vec::new(),
            stats_cycle_ms: 0,
            no_banner: false,
            theme: Theme::Vivid,
            session_name: None,
            alert: AlertConfig::default(),
            retry_threshold: 3,
            retry_window_ms: 60000,
            redact_cmdline: RedactMode::Off,
            pcap_interface: None,
            pcap_cache_max: None,
        }
    }
}

#[derive(Clone, Debug)]
struct UpdateCommand {
    version: Option<String>,
    system: bool,
    easy_mode: bool,
    dest: Option<PathBuf>,
    from_source: bool,
    verify: bool,
    quiet: bool,
    no_gum: bool,
    owner: Option<String>,
    repo: Option<String>,
    branch: Option<String>,
}

#[derive(Clone, Debug)]
struct ReportArgs {
    sqlite_path: String,
    latest: bool,
    run_id: Option<String>,
    since: Option<String>,
    until: Option<String>,
    json: bool,
    top: usize,
    color: ColorMode,
}

impl Default for ReportArgs {
    fn default() -> Self {
        Self {
            sqlite_path: "observer.sqlite".to_string(),
            latest: false,
            run_id: None,
            since: None,
            until: None,
            json: false,
            top: 10,
            color: ColorMode::Auto,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExportFormat {
    Csv,
    Jsonl,
}

#[derive(Clone, Debug)]
struct ExportArgs {
    format: ExportFormat,
    sqlite_path: String,
    since: Option<String>,
    until: Option<String>,
    run_id: Option<String>,
    providers: Vec<String>,
    domain_patterns: Vec<String>,
    fields: Option<Vec<String>>,
    no_header: bool,
    output: Option<PathBuf>,
}

impl Default for ExportArgs {
    fn default() -> Self {
        Self {
            format: ExportFormat::Csv,
            sqlite_path: "observer.sqlite".to_string(),
            since: None,
            until: None,
            run_id: None,
            providers: Vec::new(),
            domain_patterns: Vec::new(),
            fields: None,
            no_header: false,
            output: None,
        }
    }
}

/// Arguments for the session diff command.
#[derive(Clone, Debug)]
struct DiffArgs {
    /// Run ID or session name for the older/baseline session
    old_id: String,
    /// Run ID or session name for the newer session
    new_id: String,
    /// SQLite database path
    sqlite_path: String,
    /// Threshold percentage for "significant" count changes
    threshold_pct: f64,
    /// Output in JSON format
    json: bool,
    /// Color mode
    color: ColorMode,
}

impl Default for DiffArgs {
    fn default() -> Self {
        Self {
            old_id: String::new(),
            new_id: String::new(),
            sqlite_path: "observer.sqlite".to_string(),
            threshold_pct: 50.0,
            json: false,
            color: ColorMode::Auto,
        }
    }
}

/// Arguments for the status command (shell prompt integration).
#[derive(Clone, Debug)]
struct StatusArgs {
    /// Output in single-line format for prompt embedding
    one_line: bool,
    /// Custom format template
    format: Option<String>,
    /// SQLite database path
    sqlite_path: String,
}

impl Default for StatusArgs {
    fn default() -> Self {
        Self {
            one_line: false,
            format: None,
            sqlite_path: "observer.sqlite".to_string(),
        }
    }
}

/// Default format for status output
const STATUS_DEFAULT_FORMAT: &str = "{active} active | anthropic:{anthropic} openai:{openai}";

/// Result of comparing two sessions.
#[derive(Clone, Debug)]
struct DiffResult {
    /// Domains present in new session but not in old
    new_domains: Vec<String>,
    /// Domains present in old session but not in new
    removed_domains: Vec<String>,
    /// Domains with count change exceeding threshold: (domain, old_count, new_count)
    changed_domains: Vec<(String, i64, i64)>,
    /// Process names that appeared in new session
    new_processes: Vec<String>,
    /// Process names that were removed from old session
    removed_processes: Vec<String>,
    /// Provider count changes: provider -> (old_count, new_count)
    provider_changes: HashMap<String, (i64, i64)>,
    /// Old session run_id
    old_run_id: String,
    /// New session run_id
    new_run_id: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Proto {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum SocketKind {
    Connection,
    Listener,
    BoundUdp,
}

impl SocketKind {
    fn event(self) -> &'static str {
        match self {
            Self::Connection => "connect",
            Self::Listener => "listen",
            Self::BoundUdp => "bind",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Connection => "endpoint",
            Self::Listener => "listener",
            Self::BoundUdp => "bound_udp",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct ConnKey {
    inode: u64,
    process: ProcessIdentity,
    root: ProcessIdentity,
    provider: Provider,
    provider_origin: Option<ProcessIdentity>,
    proto: Proto,
    socket_kind: SocketKind,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
}

#[derive(Clone, Debug)]
struct ConnInfo {
    pid: u32,
    comm: String,
    cmdline: ObservedCommandLine,
    ownership_json: String,
    socket_owners: Vec<ProcessIdentity>,
    socket_state: String,
    observation_id: String,
    capture_floor: SystemTime,
    domain_evidence: pcap_capture::DomainEvidence,
    provider: Provider,
    domain: Option<String>,
    domain_source: Option<String>,
    ancestry: Option<Vec<String>>,
    ancestry_path: Option<String>,
    opened_at: SystemTime,
    last_seen: SystemTime,
    // The opening row can carry one receipt. Later alerts need their own row.
    alert_recorded: bool,
}

#[derive(Clone, Debug)]
struct NetEntry {
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    inode: u64,
    state: String,
}

fn socket_kind(proto: Proto, entry: &NetEntry, args: &MonitorArgs) -> Option<SocketKind> {
    match proto {
        Proto::Tcp if entry.state == "0A" => args.include_listening.then_some(SocketKind::Listener),
        Proto::Tcp if entry.remote_port != 0 => Some(SocketKind::Connection),
        Proto::Tcp => None,
        Proto::Udp if !args.include_udp => None,
        Proto::Udp if entry.remote_port != 0 => Some(SocketKind::Connection),
        Proto::Udp => Some(SocketKind::BoundUdp),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
enum Provider {
    Anthropic,
    OpenAI,
    Google,
    Unknown,
}

impl Provider {
    fn label(self) -> &'static str {
        match self {
            Provider::Anthropic => "anthropic",
            Provider::OpenAI => "openai",
            Provider::Google => "google",
            Provider::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug)]
struct ProviderMatcher {
    anthropic: Vec<String>,
    openai: Vec<String>,
    google: Vec<String>,
}

impl Default for ProviderMatcher {
    fn default() -> Self {
        Self {
            anthropic: vec!["claude".to_string(), "anthropic".to_string()],
            openai: vec!["codex".to_string(), "openai".to_string()],
            google: vec!["gemini".to_string(), "google".to_string()],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProviderMode {
    Merge,
    Replace,
}

#[derive(Debug, Deserialize)]
struct TomlConfig {
    providers: Option<ProvidersConfig>,
}

#[derive(Debug, Deserialize)]
struct ProvidersConfig {
    mode: Option<String>,
    anthropic: Option<Vec<String>>,
    openai: Option<Vec<String>>,
    google: Option<Vec<String>>,
}

#[derive(Default)]
struct Stats {
    connects: u64,
    listens: u64,
    binds: u64,
    closes: u64,
    socket_active: u64,
    socket_closes: u64,
    active: u64,
    peak_active: u64,
    sqlite_dropped: u64,
    sqlite_enabled: bool,
    sqlite_outcome: SqliteOutcome,
    log_failed: bool,
    stdout_failed: bool,
    observation_errors: u64,
    capture_health: Option<pcap_capture::CaptureHealth>,
    ptr_health: Option<PtrHealth>,
    per_ip: BTreeMap<IpAddr, u64>,
    per_port: BTreeMap<u16, u64>,
    per_domain: BTreeMap<String, u64>,
    per_pid: BTreeMap<u32, u64>,
    per_comm: BTreeMap<String, u64>,
    per_provider: BTreeMap<Provider, u64>,
    active_per_provider: BTreeMap<Provider, u64>,
    per_provider_domains: BTreeMap<Provider, BTreeMap<String, u64>>,
    per_provider_ips: BTreeMap<Provider, HashSet<IpAddr>>,
    duration_ms_total: u64,
    duration_ms_max: u64,
    duration_ms_samples: u64,
}

impl Stats {
    fn observed_open(&mut self, provider: Provider, kind: SocketKind) {
        self.socket_active += 1;
        match kind {
            SocketKind::Connection => {
                self.connects += 1;
                self.active += 1;
                *self.per_provider.entry(provider).or_default() += 1;
                *self.active_per_provider.entry(provider).or_default() += 1;
            }
            SocketKind::Listener => self.listens += 1,
            SocketKind::BoundUdp => self.binds += 1,
        }
    }

    fn observed_close(&mut self, provider: Provider, kind: SocketKind) {
        self.socket_closes += 1;
        self.socket_active = self.socket_active.saturating_sub(1);
        if kind != SocketKind::Connection {
            return;
        }
        self.closes += 1;
        self.active = self.active.saturating_sub(1);
        if let Some(count) = self.active_per_provider.get_mut(&provider) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.active_per_provider.remove(&provider);
            }
        }
    }
}

#[derive(Clone)]
struct RunContext {
    run_id: String,
    start_ts: String,
    host: String,
    user: String,
    patterns: String,
    domain_label: String,
    args_snapshot: String,
    interval_ms: u64,
    stats_interval_ms: u64,
    session_name: String,
    observer: Option<ProcessIdentity>,
}

impl RunContext {
    fn new(args: &MonitorArgs, domain_label: &str, primary_provider: Option<Provider>) -> Self {
        let start_ts = now_rfc3339();
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let run_id = format!("{}-{}", std::process::id(), millis);
        let host = hostname();
        let user = env::var("USER").unwrap_or_else(|_| "unknown".to_string());
        let argv: Vec<_> = env::args().collect();
        let args_snapshot = redact_argv(&argv, args.redact_cmdline);
        let patterns = match args.redact_cmdline {
            RedactMode::Off => args.patterns.join(", "),
            RedactMode::Secrets => args
                .patterns
                .iter()
                .map(|p| mask_token(p))
                .collect::<Vec<_>>()
                .join(", "),
            RedactMode::All => format!("<redacted:{} patterns>", args.patterns.len()),
        };
        // Generate session name or use override
        let session_name = args.session_name.clone().unwrap_or_else(|| {
            let patterns: Vec<_> = args
                .patterns
                .iter()
                .map(|pattern| match args.redact_cmdline {
                    RedactMode::Off => pattern.clone(),
                    RedactMode::Secrets => mask_token(pattern),
                    RedactMode::All => REDACTED_PLACEHOLDER.to_string(),
                })
                .collect();
            generate_session_name(&patterns, primary_provider.unwrap_or(Provider::Unknown))
        });
        let session_name = match args.redact_cmdline {
            RedactMode::Off => session_name,
            RedactMode::Secrets => mask_token(&session_name),
            RedactMode::All => REDACTED_PLACEHOLDER.to_string(),
        };
        Self {
            run_id,
            start_ts,
            host,
            user,
            patterns,
            domain_label: domain_label.to_string(),
            args_snapshot,
            interval_ms: args.interval_ms,
            stats_interval_ms: args.stats_interval_ms,
            session_name,
            observer: read_proc_stat(std::process::id()).map(|stat| stat.identity),
        }
    }
}

/// Generate a human-friendly session name based on time, provider, and pattern.
/// Format: '{time}-{provider}-{pattern}-{date}'
fn generate_session_name(patterns: &[String], primary_provider: Provider) -> String {
    // Get current local time using libc
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as libc::time_t;

    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe {
        libc::localtime_r(&now_secs, &mut tm);
    }

    let hour = tm.tm_hour as u32;

    // Time of day
    let time_of_day = match hour {
        0..=5 => "night",
        6..=11 => "morning",
        12..=17 => "afternoon",
        _ => "evening",
    };

    // Provider label
    let provider_label = match primary_provider {
        Provider::Anthropic => "anthropic",
        Provider::OpenAI => "openai",
        Provider::Google => "google",
        Provider::Unknown => "mixed",
    };

    // First pattern or 'default'
    let pattern = patterns
        .first()
        .map(|p| p.to_lowercase())
        .unwrap_or_else(|| "default".to_string());

    // Date in YYYY-MM-DD format
    let year = tm.tm_year + 1900;
    let month = tm.tm_mon + 1;
    let day = tm.tm_mday;
    let date = format!("{:04}-{:02}-{:02}", year, month, day);

    format!("{}-{}-{}-{}", time_of_day, provider_label, pattern, date)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
enum AnsiColor {
    Red,
    Green,
    Yellow,
    Blue,
    Magenta,
    Cyan,
    White,
    BrightBlack,
    BrightRed,
    BrightGreen,
    BrightYellow,
    BrightBlue,
    BrightMagenta,
    BrightCyan,
    BrightWhite,
}

impl AnsiColor {
    fn code(self) -> &'static str {
        match self {
            AnsiColor::Red => "31",
            AnsiColor::Green => "32",
            AnsiColor::Yellow => "33",
            AnsiColor::Blue => "34",
            AnsiColor::Magenta => "35",
            AnsiColor::Cyan => "36",
            AnsiColor::White => "37",
            AnsiColor::BrightBlack => "90",
            AnsiColor::BrightRed => "91",
            AnsiColor::BrightGreen => "92",
            AnsiColor::BrightYellow => "93",
            AnsiColor::BrightBlue => "94",
            AnsiColor::BrightMagenta => "95",
            AnsiColor::BrightCyan => "96",
            AnsiColor::BrightWhite => "97",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct OutputStyle {
    color: bool,
    theme: Theme,
}

impl OutputStyle {
    fn provider_color(self, provider: Provider) -> Option<AnsiColor> {
        if !self.color || self.theme == Theme::Mono {
            return None;
        }
        // Colorblind theme uses high-contrast, distinguishable colors:
        // Blue/Orange/White are typically safe for most color vision deficiencies
        if self.theme == Theme::Colorblind {
            return Some(match provider {
                Provider::Anthropic => AnsiColor::BrightBlue, // Bright blue
                Provider::OpenAI => AnsiColor::Yellow,        // Orange-ish (yellow in ANSI)
                Provider::Google => AnsiColor::White,         // White/light gray
                Provider::Unknown => AnsiColor::BrightBlack,  // Dark gray
            });
        }
        Some(match provider {
            Provider::Anthropic => AnsiColor::Magenta,
            Provider::OpenAI => AnsiColor::BrightGreen,
            Provider::Google => AnsiColor::BrightBlue,
            Provider::Unknown => AnsiColor::BrightBlack,
        })
    }

    /// Returns a distinctive symbol for each provider (used in colorblind theme)
    fn provider_symbol(self, provider: Provider) -> &'static str {
        match provider {
            Provider::Anthropic => "●", // Filled circle
            Provider::OpenAI => "◆",    // Diamond
            Provider::Google => "▲",    // Triangle
            Provider::Unknown => "○",   // Empty circle
        }
    }

    /// Returns the bar fill character for a provider (used in colorblind theme)
    fn provider_bar_char(self, provider: Provider) -> char {
        if self.theme == Theme::Colorblind {
            match provider {
                Provider::Anthropic => '█', // Solid
                Provider::OpenAI => '▓',    // Dense shade
                Provider::Google => '▒',    // Medium shade
                Provider::Unknown => '░',   // Light shade
            }
        } else {
            '█'
        }
    }

    fn event_color(self, event: &str) -> Option<AnsiColor> {
        if !self.color || self.theme == Theme::Mono {
            return None;
        }
        match event {
            "connect" => Some(AnsiColor::BrightGreen),
            "close" => Some(AnsiColor::BrightYellow),
            _ => Some(AnsiColor::BrightWhite),
        }
    }

    fn accent(self) -> Option<AnsiColor> {
        if !self.color || self.theme == Theme::Mono {
            return None;
        }
        Some(AnsiColor::BrightCyan)
    }
}

struct LogWriter {
    file: Mutex<std::fs::File>,
    format: LogFormat,
    failed: AtomicBool,
}

impl LogWriter {
    fn write_line(&self, line: &str) {
        self.with_file("write", |file| write_log_line(file, line, &RUNNING));
    }

    fn with_file(&self, operation: &str, action: impl FnOnce(&mut fs::File) -> io::Result<()>) {
        if self.failed.load(Ordering::Relaxed) {
            return;
        }
        let mut file = match self.file.lock() {
            Ok(file) => file,
            Err(_) => {
                self.record_failure("file log lock poisoned");
                return;
            }
        };
        // A failed write may leave a partial record. Mark the sink failed while
        // holding its lock, so another producer cannot append to that record.
        if self.failed.load(Ordering::Relaxed) {
            return;
        }
        if let Err(error) = action(&mut file) {
            self.failed.store(true, Ordering::Relaxed);
            drop(file);
            // Diagnostics must not hold the file lock while a display pipe
            // applies backpressure. SQLite can still reconcile its backlog.
            monitor_eprintln!(
                "error: {}",
                display_text(&format!("file log {operation} failed: {error}"))
            );
        }
    }

    fn record_failure(&self, error: &str) {
        if !self.failed.swap(true, Ordering::Relaxed) {
            monitor_eprintln!("error: {}", display_text(error));
        }
    }

    fn flush(&self) {
        self.with_file("flush", Write::flush);
    }

    fn write_record(&self, json: &str, pretty: &str) {
        match self.format {
            LogFormat::Json => self.write_line(json),
            _ => self.write_line(&strip_ansi(pretty)),
        }
    }

    fn warning(&self, message: &str) {
        self.write_record(
            &format!(
                "{{\"type\":\"warning\",\"message\":\"{}\"}}",
                escape_json(message)
            ),
            &display_text(message),
        );
    }
}

/// File logs may be named pipes too. Preserve normal reader backpressure, but
/// let signal shutdown abandon a stalled sink and finalize the SQLite history.
fn write_log_line(file: &mut fs::File, line: &str, running: &AtomicBool) -> io::Result<()> {
    #[cfg(unix)]
    {
        with_cancellable_fd_writer(file, running, |writer| writeln!(writer, "{line}"))
    }
    #[cfg(not(unix))]
    {
        let _ = running;
        writeln!(file, "{line}")
    }
}

/// How aggressively to mask cmdlines in durable stores (SQLite, log files,
/// exports). Attribution and live display always see the original cmdline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum RedactMode {
    #[default]
    Off,
    /// Mask key=value assignments, --flag value secret pairs, token-shaped
    /// and high-entropy arguments.
    Secrets,
    /// Replace the whole cmdline with `<redacted:N args>`.
    All,
}

impl RedactMode {
    fn parse(value: &str) -> Result<Self, String> {
        match value.to_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "secrets" => Ok(Self::Secrets),
            "all" => Ok(Self::All),
            _ => Err("Invalid --redact-cmdline (use off|secrets|all)".to_string()),
        }
    }
}

const REDACTED_PLACEHOLDER: &str = "<redacted>";

/// Flags whose separate value argument is a credential.
fn is_secret_flag(token: &str) -> bool {
    if !token.starts_with('-') || token.contains('=') {
        return false;
    }
    let name = token.trim_start_matches('-').to_ascii_lowercase();
    matches!(
        name.as_str(),
        "api-key"
            | "apikey"
            | "token"
            | "with-token"
            | "access-token"
            | "access_token"
            | "api_key"
            | "auth-token"
            | "api-token"
            | "bearer-token"
            | "refresh-token"
            | "refresh_token"
            | "client-secret"
            | "client_secret"
            | "oauth2-bearer"
            | "password"
            | "passwd"
            | "http-password"
            | "ftp-password"
            | "proxy-password"
            | "secret"
            | "user"
            | "proxy-user"
    )
}

fn looks_like_secret_key(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.contains("KEY")
        || upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("CREDENTIAL")
}

fn high_entropy_token(token: &str) -> bool {
    if token.len() < 20 {
        return false;
    }
    let has_digit = token.chars().any(|c| c.is_ascii_digit());
    let has_alpha = token.chars().any(|c| c.is_ascii_alphabetic());
    let mixed_case =
        token.chars().any(|c| c.is_uppercase()) && token.chars().any(|c| c.is_lowercase());
    has_digit && has_alpha && mixed_case
}

/// Return the option and field name up to the colon, keeping the complete
/// credential value (including spaces, equals signs and newlines) out of it.
fn credential_header_prefix(token: &str) -> Option<&str> {
    // Git accepts HTTP headers as `-c http.extraHeader=Authorization: ...`,
    // including URL-scoped keys. A colon in the scope is not the header's
    // delimiter, and the entire header value must remain masked.
    let header_start = token
        .split_once('=')
        .filter(|(name, _)| {
            let name = name.strip_prefix("-c").unwrap_or(name);
            let name = name.to_ascii_lowercase();
            name.starts_with("http.") && name.ends_with(".extraheader")
        })
        .map_or(0, |(name, _)| name.len() + 1);
    let (prefix, _) = token[header_start..].split_once(':')?;
    let field = prefix.trim_start();
    let field = field
        .strip_prefix("--proxy-header=")
        .or_else(|| field.strip_prefix("--header="))
        .or_else(|| field.strip_prefix("-H"))
        .unwrap_or(field)
        .trim()
        .trim_start_matches(['\'', '"']);
    [
        "Authorization",
        "Proxy-Authorization",
        "Cookie",
        "Set-Cookie",
        "X-API-Key",
        "API-Key",
    ]
    .iter()
    .any(|name| field.eq_ignore_ascii_case(name))
    .then_some(&token[..header_start + prefix.len()])
}

/// Recognize named credentials in URI parameters, including percent-encoded
/// names. Decode names only: a value mentioning a credential key is not itself
/// an authentication parameter, and encoded separators must not create fields.
fn is_credential_url_parameter(name: &str) -> bool {
    let bytes = name.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = (bytes[index + 1] as char).to_digit(16);
            let low = (bytes[index + 2] as char).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                decoded.push((high * 16 + low) as u8);
                index += 3;
                continue;
            }
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    let name = String::from_utf8_lossy(&decoded);
    looks_like_secret_key(&name)
        || matches!(
            name.to_ascii_lowercase().as_str(),
            "auth"
                | "authorization"
                | "code"
                | "signature"
                | "sig"
                | "x-amz-signature"
                | "x-goog-signature"
        )
}

/// Recognize URI userinfo or named query/fragment credentials, including option
/// and environment assignments. Mask the whole URI: retaining a partial URL can
/// otherwise expose another credential in its path, query or fragment.
fn credential_url_prefix(token: &str) -> Option<&str> {
    let scheme_end = token.find("://")?;
    let scheme_start = token[..scheme_end].find('=').map_or(0, |index| index + 1);
    let scheme = &token[scheme_start..scheme_end];
    if !scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        || !scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let uri = &token[scheme_end + 3..];
    let authority = uri.split(['/', '?', '#']).next()?;
    let has_credential = |parameters: &str| {
        parameters.split(['&', ';']).any(|parameter| {
            parameter
                .split_once('=')
                .is_some_and(|(name, _)| is_credential_url_parameter(name))
        })
    };
    let (before_fragment, fragment) = uri
        .split_once('#')
        .map_or((uri, None), |(before, fragment)| (before, Some(fragment)));
    let credential_parameter = before_fragment
        .split_once('?')
        .is_some_and(|(_, query)| has_credential(query))
        || fragment.is_some_and(|fragment| {
            // Fragments can carry OAuth fields directly, or a route followed
            // by its own query. A later '?' within a value remains value data.
            let parameters = fragment
                .split_once('?')
                .filter(|(route, _)| !route.contains('='))
                .map_or(fragment, |(_, parameters)| parameters);
            has_credential(parameters)
        });
    (authority.contains('@') || credential_parameter).then_some(&token[..scheme_start])
}

// A match pattern, session label or shell-command argument may contain several
// words. Whitespace alone cannot tell us where an embedded credential ends.
fn contains_credential_marker(value: &str) -> bool {
    let composite = value.contains(char::is_whitespace);
    let basic_auth_pair = value
        .split_whitespace()
        .zip(value.split_whitespace().skip(1))
        .any(|(option, value)| matches!(option, "-u" | "-U") && value.contains(':'));
    basic_auth_pair
        || value.split_whitespace().any(|word| {
            let (name, is_assignment) = word
                .split_once('=')
                .map_or((word, false), |(name, _)| (name, true));
            credential_header_prefix(word).is_some()
                || credential_url_prefix(word.trim_matches(['\'', '"'])).is_some()
                || word
                    .strip_prefix("-u")
                    .or_else(|| word.strip_prefix("-U"))
                    .is_some_and(|value| value.contains(':'))
                || is_secret_flag(name)
                || ((name.starts_with('-') || (composite && is_assignment))
                    && looks_like_secret_key(name.trim_start_matches('-')))
        })
}

fn mask_token(token: &str) -> String {
    if let Some(prefix) = credential_url_prefix(token) {
        return format!("{prefix}{REDACTED_PLACEHOLDER}");
    }
    if let Some(prefix) = credential_header_prefix(token) {
        return format!("{prefix}: {REDACTED_PLACEHOLDER}");
    }
    if token
        .strip_prefix("-u")
        .or_else(|| token.strip_prefix("-U"))
        .is_some_and(|value| value.contains(':'))
    {
        return format!("{}{REDACTED_PLACEHOLDER}", &token[..2]);
    }
    // KEY=value assignment style
    if let Some(eq) = token.find('=') {
        let name = &token[..eq];
        if !name.contains(char::is_whitespace)
            && (is_secret_flag(name) || looks_like_secret_key(name.trim_start_matches('-')))
        {
            return format!("{name}={REDACTED_PLACEHOLDER}");
        }
    }
    if token.contains(char::is_whitespace) && contains_credential_marker(token) {
        return REDACTED_PLACEHOLDER.to_string();
    }
    // Known credential prefixes
    const PREFIXES: [&str; 4] = ["sk-", "ghp_", "xox", "AKIA"];
    if PREFIXES.iter().any(|p| token.starts_with(p)) && token.len() >= 16 {
        return REDACTED_PLACEHOLDER.to_string();
    }
    // JWT-like three dot-separated base64url segments
    let dots = token.matches('.').count();
    if dots == 2
        && token.len() >= 20
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return REDACTED_PLACEHOLDER.to_string();
    }
    if high_entropy_token(token) {
        return REDACTED_PLACEHOLDER.to_string();
    }
    token.to_string()
}

/// Preserve argument boundaries until masking is complete, then format for storage.
fn redact_argv<S: AsRef<str>>(argv: &[S], mode: RedactMode) -> String {
    match mode {
        RedactMode::Off => return argv.iter().map(AsRef::as_ref).collect::<Vec<_>>().join(" "),
        RedactMode::All => {
            return format!("<redacted:{} args>", argv.len());
        }
        RedactMode::Secrets => {}
    }

    let mut out: Vec<String> = Vec::with_capacity(argv.len());
    let mut i = 0;
    while i < argv.len() {
        let token = argv[i].as_ref();
        let basic_auth_pair = matches!(token, "-u" | "-U")
            && argv
                .get(i + 1)
                .is_some_and(|value| value.as_ref().contains(':'));
        if (is_secret_flag(token) || basic_auth_pair) && i + 1 < argv.len() {
            out.push(token.to_string());
            out.push(REDACTED_PLACEHOLDER.to_string());
            i += 2;
            continue;
        }
        out.push(mask_token(token));
        i += 1;
    }
    out.join(" ")
}

fn parse_redact_mode(value: &str) -> Result<RedactMode, String> {
    RedactMode::parse(value)
}

#[derive(Clone, Debug)]
struct ObservedCommandLine {
    display: Arc<str>,
    durable: Arc<str>,
}

/// An agent can open thousands of sockets with the same large argv. Keep
/// one copy of each live rendering across sockets, polls and SQLite batches.
#[derive(Default)]
struct CommandLinePool {
    strings: HashSet<Arc<str>>,
    this_poll: HashMap<ProcessIdentity, ObservedCommandLine>,
}

impl CommandLinePool {
    fn begin_poll(&mut self) {
        // A process can change argv without changing its PID or start time.
        self.this_poll.clear();
        self.strings.retain(|s| Arc::strong_count(s) > 1);
    }

    fn intern(strings: &mut HashSet<Arc<str>>, value: &str) -> Arc<str> {
        if let Some(existing) = strings.get(value) {
            return Arc::clone(existing);
        }
        let text = Arc::<str>::from(value);
        strings.insert(Arc::clone(&text));
        text
    }

    fn observed(
        &mut self,
        process: ProcessIdentity,
        meta: &PidMeta,
        mode: RedactMode,
    ) -> &ObservedCommandLine {
        self.this_poll.entry(process).or_insert_with(|| {
            let display = Self::intern(&mut self.strings, &meta.cmdline);
            let durable = if mode == RedactMode::Off {
                Arc::clone(&display)
            } else {
                // Equal joined displays can have different argv boundaries.
                Self::intern(&mut self.strings, &redact_argv(&meta.argv, mode))
            };
            ObservedCommandLine { display, durable }
        })
    }
}

#[derive(Clone, Debug)]
struct SqliteEvent {
    ts: String,
    run_id: String,
    event: String,
    key: ConnKey,
    pid: Option<u32>,
    comm: String,
    cmdline: Arc<str>,
    provider: Provider,
    domain: Option<String>,
    domain_source: Option<String>,
    ancestry_path: Option<String>,
    duration_ms: Option<u64>,
    alert: bool,
    alert_json: Option<String>,
    retry_count: Option<usize>,
    ownership_json: Option<String>,
    observation_id: Option<String>,
}

enum SqliteMsg {
    Event(SqliteEvent),
    Poll(SessionPoll),
    DomainUpdate(SqliteDomainUpdate),
    Shutdown {
        run_id: String,
        connects: u64,
        closes: u64,
    },
}

struct SqliteDomainUpdate {
    run_id: String,
    observation_id: String,
    domain: Option<String>,
    domain_source: Option<String>,
    ownership_json: String,
    alert_json: Option<String>,
}

struct SessionPoll {
    run_id: String,
    ts: String,
    active: u64,
    valid: bool,
    domain_mode: String,
}

struct DropState {
    last_warn: SystemTime,
    dropped_since_warn: u64,
}

#[derive(Default)]
struct SqliteOutcome {
    observed: u64,
    persisted: u64,
    queue_lost: u64,
    write_lost: u64,
    metadata_lost: u64,
    failed: bool,
    error: Option<String>,
}

#[derive(Default)]
struct SqliteCounters {
    observed: AtomicU64,
    persisted: AtomicU64,
    queue_lost: AtomicU64,
    write_lost: AtomicU64,
    metadata_lost: AtomicU64,
    failed: AtomicBool,
    error: Mutex<Option<String>>,
    shutdown_deadline: Mutex<Option<Instant>>,
}

impl SqliteCounters {
    fn begin_shutdown(&self, budget: Duration) {
        let mut deadline = self
            .shutdown_deadline
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Set this before enqueueing Shutdown: a full queue must not postpone
        // the budget until every older message has exhausted its own retries.
        deadline.get_or_insert_with(|| Instant::now() + budget);
    }

    fn shutdown_remaining(&self) -> Option<Duration> {
        self.shutdown_deadline
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }

    fn prepare_write(&self, conn: &Connection) -> Result<(), SqliteWriteFailure> {
        if let Some(remaining) = self.shutdown_remaining() {
            if remaining.is_zero() {
                return Err(SqliteWriteFailure::ShutdownDeadline);
            }
            conn.busy_timeout(remaining.min(Duration::from_millis(250)))?;
        }
        Ok(())
    }

    fn retry_pause(&self, delay: Duration) {
        let delay = self
            .shutdown_remaining()
            .map_or(delay, |remaining| remaining.min(delay));
        std::thread::sleep(delay);
    }

    fn has_durability_failure(&self) -> bool {
        // Only known failures invalidate a live heartbeat. `outcome()` also
        // reconciles accepted-but-unwritten events as terminal loss, so it
        // cannot establish health while the writer still has pending work.
        self.failed.load(Ordering::Relaxed)
            || self.queue_lost.load(Ordering::Relaxed) > 0
            || self.write_lost.load(Ordering::Relaxed) > 0
            || self.metadata_lost.load(Ordering::Relaxed) > 0
    }

    fn failure(&self, message: String, log_writer: Option<&Arc<LogWriter>>) {
        let first = !self.failed.swap(true, Ordering::Relaxed);
        {
            let mut error = self
                .error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match error.as_mut() {
                Some(previous) if !previous.contains(&message) => {
                    previous.push_str("; ");
                    previous.push_str(&message);
                }
                None => *error = Some(message.clone()),
                _ => {}
            }
        }
        if first {
            monitor_eprintln!("error: {}", display_text(&message));
            if let Some(writer) = log_writer {
                writer.warning(&message);
            }
        }
    }

    fn outcome(&self) -> SqliteOutcome {
        let observed = self.observed.load(Ordering::Relaxed);
        let persisted = self.persisted.load(Ordering::Relaxed);
        let queue_lost = self.queue_lost.load(Ordering::Relaxed);
        let metadata_lost = self.metadata_lost.load(Ordering::Relaxed);
        // A panicked/disconnected writer may leave accepted events in its queue.
        let write_lost = self.write_lost.load(Ordering::Relaxed).max(
            observed
                .saturating_sub(persisted)
                .saturating_sub(queue_lost),
        );
        SqliteOutcome {
            observed,
            persisted,
            queue_lost,
            write_lost,
            metadata_lost,
            failed: self.failed.load(Ordering::Relaxed)
                || queue_lost > 0
                || write_lost > 0
                || metadata_lost > 0,
            error: self
                .error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone(),
        }
    }
}

struct SqliteWriter {
    sender: SyncSender<SqliteMsg>,
    handle: Option<std::thread::JoinHandle<()>>,
    counters: Arc<SqliteCounters>,
    drop_state: Mutex<DropState>,
    log_writer: Option<Arc<LogWriter>>,
}

impl SqliteWriter {
    fn correct_domain(&self, update: SqliteDomainUpdate) {
        if let Err(error) = self.sender.try_send(SqliteMsg::DomainUpdate(update)) {
            self.counters.metadata_lost.fetch_add(1, Ordering::Relaxed);
            self.counters.failure(
                format!("sqlite hostname correction publication failed: {}", error),
                self.log_writer.as_ref(),
            );
        }
    }

    fn publish_poll(
        &self,
        run_id: &str,
        active: u64,
        valid: bool,
        observed_at: SystemTime,
        domain_mode: &str,
    ) {
        let poll = SessionPoll {
            run_id: run_id.to_string(),
            ts: system_time_to_rfc3339(observed_at),
            active,
            valid: valid && !self.counters.has_durability_failure(),
            domain_mode: domain_mode.to_string(),
        };
        if let Err(error) = self.sender.try_send(SqliteMsg::Poll(poll)) {
            self.counters.metadata_lost.fetch_add(1, Ordering::Relaxed);
            self.counters.failure(
                format!("sqlite poll-state publication failed: {}", error),
                self.log_writer.as_ref(),
            );
        }
    }

    fn enqueue(&self, event: SqliteEvent) {
        self.counters.observed.fetch_add(1, Ordering::Relaxed);
        match self.sender.try_send(SqliteMsg::Event(event)) {
            Ok(_) => {}
            Err(TrySendError::Full(_)) => {
                self.record_drop(1);
            }
            Err(TrySendError::Disconnected(_)) => {
                self.record_drop(1);
                self.counters.failure(
                    "sqlite writer disconnected while enqueueing an event".to_string(),
                    self.log_writer.as_ref(),
                );
            }
        }
    }

    fn shutdown(mut self, run_id: String, connects: u64, closes: u64) -> SqliteOutcome {
        // One grace period covers the entire accepted backlog, including
        // metadata writes. This bounds SQLite contention/retry waits, not an
        // uninterruptible kernel filesystem operation.
        self.counters.begin_shutdown(Duration::from_secs(5));
        if self
            .sender
            .send(SqliteMsg::Shutdown {
                run_id,
                connects,
                closes,
            })
            .is_err()
        {
            self.counters.failure(
                "sqlite writer disconnected before shutdown".to_string(),
                self.log_writer.as_ref(),
            );
        }
        if let Some(handle) = self.handle.take() {
            if let Err(payload) = handle.join() {
                let detail = payload
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| payload.downcast_ref::<&str>().copied())
                    .unwrap_or("non-string panic payload");
                self.counters.failure(
                    format!("sqlite writer thread panicked: {}", detail),
                    self.log_writer.as_ref(),
                );
            }
        }
        self.counters.outcome()
    }

    fn record_drop(&self, count: u64) {
        let total = self.counters.queue_lost.fetch_add(count, Ordering::Relaxed) + count;
        let mut state = match self.drop_state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.dropped_since_warn += count;
        let now = SystemTime::now();
        let warn_due = now
            .duration_since(state.last_warn)
            .map(|d| d >= Duration::from_secs(SQLITE_DROP_WARN_INTERVAL_SECS))
            .unwrap_or(true);
        if warn_due {
            let msg = format!(
                "warning: sqlite queue full, dropped {} events (total {})",
                state.dropped_since_warn, total
            );
            monitor_eprintln!("{}", msg);
            if let Some(writer) = self.log_writer.as_ref() {
                writer.warning(&msg);
            }
            state.last_warn = now;
            state.dropped_since_warn = 0;
        }
    }
}

struct DnsCacheEntry {
    value: Option<String>,
    stored_at: Instant,
}

#[derive(Clone, Default)]
struct PtrHealth {
    requested: u64,
    completed: u64,
    unresolved: u64,
    deferred: u64,
    expired: u64,
    evicted: u64,
    cancelled: u64,
    pending: usize,
    cached: usize,
    oldest_pending_ms: u128,
    failed: bool,
    shutdown_complete: Option<bool>,
}

struct PtrResult {
    value: Option<String>,
}

struct PtrRequest {
    requested_at: Instant,
    task: BlockingTaskHandle,
    result: Arc<Mutex<Option<PtrResult>>>,
    cancel_requested: bool,
}

struct PtrResolver {
    runtime: Option<Runtime>,
    pool: Option<BlockingPoolHandle>,
    lookup: Arc<dyn Fn(IpAddr) -> Option<String> + Send + Sync>,
    pending: HashMap<IpAddr, PtrRequest>,
    cache: HashMap<IpAddr, DnsCacheEntry>,
    health: PtrHealth,
}

impl PtrResolver {
    fn new() -> Self {
        Self::with_lookup(reverse_dns)
    }

    fn with_lookup(lookup: impl Fn(IpAddr) -> Option<String> + Send + Sync + 'static) -> Self {
        // Only the blocking pool performs lookups. Keep the runtime's scheduler
        // and bookkeeping small, and omit an unused native I/O reactor.
        let runtime = RuntimeBuilder::new()
            .worker_threads(1)
            .blocking_threads(0, PTR_WORKERS)
            .blocking_admission_policy(BlockingAdmissionPolicy::Bounded {
                max_queued: NonZeroUsize::new(PTR_QUEUE_CAPACITY)
                    .expect("PTR queue capacity is nonzero"),
            })
            .global_queue_limit(PTR_QUEUE_CAPACITY)
            .storage_bounds(
                RuntimeStorageBounds::new(8, 2, 4, 16)
                    .expect("PTR runtime storage bounds are nonzero"),
            )
            .enable_platform_reactor(false)
            .thread_name_prefix("rano-ptr")
            .build();
        let (runtime, pool) = match runtime {
            Ok(runtime) => {
                let pool = runtime.blocking_handle();
                (Some(runtime), pool)
            }
            Err(error) => {
                monitor_eprintln!("warning: PTR runtime initialization failed: {error}");
                (None, None)
            }
        };
        let health = PtrHealth {
            failed: pool.is_none(),
            ..PtrHealth::default()
        };
        Self {
            runtime,
            pool,
            lookup: Arc::new(lookup),
            pending: HashMap::new(),
            cache: HashMap::new(),
            health,
        }
    }

    fn maintain(&mut self) {
        let now = Instant::now();
        let before = self.cache.len();
        self.cache
            .retain(|_, entry| now.duration_since(entry.stored_at) < PTR_TTL);
        self.health.expired += (before - self.cache.len()) as u64;
        let finished: Vec<_> = self
            .pending
            .iter()
            .filter_map(|(ip, request)| request.task.is_done().then_some(*ip))
            .collect();
        for ip in finished {
            let Some(request) = self.pending.remove(&ip) else {
                continue;
            };
            if request.cancel_requested {
                // A running libc call can still finish after cancellation. Its
                // result belongs to the retired request, not a new observation.
                self.health.cancelled += 1;
                continue;
            }
            // is_done is a retirement barrier: the closure has published its
            // result and dropped its captures. No result means the worker could
            // not run the job or the lookup panicked, not an ordinary NXDOMAIN.
            let Some(result) = request
                .result
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
            else {
                self.health.failed = true;
                continue;
            };
            self.health.completed += 1;
            if now.duration_since(request.requested_at) >= PTR_TTL {
                self.health.expired += 1;
                continue;
            }
            if result.value.is_none() {
                self.health.unresolved += 1;
            }
            if self.cache.len() == PTR_CACHE_MAX {
                let oldest = self
                    .cache
                    .iter()
                    .min_by_key(|(ip, entry)| (entry.stored_at, **ip))
                    .map(|(ip, _)| *ip);
                if let Some(ip) = oldest {
                    self.cache.remove(&ip);
                    self.health.evicted += 1;
                }
            }
            self.cache.insert(
                ip,
                DnsCacheEntry {
                    value: result.value,
                    stored_at: now,
                },
            );
        }
    }

    fn resolve(&mut self, ip: IpAddr) -> Option<String> {
        if let Some(entry) = self.cache.get(&ip) {
            return entry.value.clone();
        }
        if self.pending.contains_key(&ip) || self.health.failed {
            return None;
        }
        // Include the two running requests in the pending limit. A resolver
        // stall cannot grow the queue, pending map or number of worker threads.
        if self.pending.len() >= PTR_QUEUE_CAPACITY + PTR_WORKERS {
            self.health.deferred += 1;
            return None;
        }
        let Some(pool) = &self.pool else {
            return None;
        };
        let requested_at = Instant::now();
        let result = Arc::new(Mutex::new(None));
        let completed_result = Arc::clone(&result);
        let lookup = Arc::clone(&self.lookup);
        match pool.try_spawn(move || {
            let value = if requested_at.elapsed() < PTR_TTL {
                lookup(ip)
            } else {
                None
            };
            *completed_result
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(PtrResult { value });
        }) {
            Ok(task) => {
                self.pending.insert(
                    ip,
                    PtrRequest {
                        requested_at,
                        task,
                        result,
                        cancel_requested: false,
                    },
                );
                self.health.requested += 1;
            }
            Err(error) if error.kind() == BlockingSpawnErrorKind::Saturated => {
                self.health.deferred += 1;
            }
            Err(_) => self.health.failed = true,
        }
        None
    }

    fn shutdown(&mut self) {
        let Some(runtime) = self.runtime.take() else {
            return;
        };
        self.maintain();
        for request in self.pending.values_mut() {
            request.cancel_requested = true;
            request.task.cancel();
        }
        drop(self.pool.take());
        // libc getnameinfo cannot be interrupted safely. The runtime closes
        // admission immediately and retains still-running work on its reaper;
        // false reports incomplete retirement without delaying durable sinks.
        self.health.shutdown_complete = Some(runtime.shutdown_timeout(Duration::from_millis(100)));
        self.maintain();
    }

    fn health(&self) -> PtrHealth {
        let mut health = self.health.clone();
        health.pending = self.pending.len();
        health.cached = self.cache.len();
        health.oldest_pending_ms = self
            .pending
            .values()
            .map(|request| request.requested_at.elapsed().as_millis())
            .max()
            .unwrap_or(0);
        health
    }
}

impl Drop for PtrResolver {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct ProcessIdentity {
    pid: u32,
    start_time: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ProcStat {
    identity: ProcessIdentity,
    ppid: u32,
    comm: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParentLink {
    Root,
    Missing(u32),
    Observed(ProcessIdentity),
    Inconsistent(ProcessIdentity),
}

/// Linux start times are monotonic ticks since boot: an ancestor cannot be born
/// after its descendant. Equal ticks are common for a quick fork and are valid.
/// Darwin identities use wall time, whose ordering can change with the clock.
fn ancestor_start_is_possible(ancestor: ProcessIdentity, descendant: ProcessIdentity) -> bool {
    !cfg!(target_os = "linux") || ancestor.start_time <= descendant.start_time
}

#[derive(Default)]
struct ProcessSnapshot {
    stat: HashMap<u32, ProcStat>,
    meta: HashMap<u32, PidMeta>,
    unreadable_arguments: HashSet<u32>,
    enumeration_error: Option<String>,
}

impl ProcessSnapshot {
    fn parent_link(&self, child: &ProcStat) -> ParentLink {
        if child.ppid == 0 {
            return ParentLink::Root;
        }
        let Some(parent) = self.stat.get(&child.ppid) else {
            return ParentLink::Missing(child.ppid);
        };
        if ancestor_start_is_possible(parent.identity, child.identity) {
            ParentLink::Observed(parent.identity)
        } else {
            // A numeric PPID can outlive that generation in a sequential /proc
            // snapshot. Never attach the child to its parent's replacement.
            ParentLink::Inconsistent(parent.identity)
        }
    }
}

struct AncestryEntry {
    chain: Vec<(u32, String)>,
    identities: Vec<ProcessIdentity>,
    stored_at: Instant,
}

struct AncestryCache {
    cache: HashMap<u32, AncestryEntry>,
    ttl: Duration,
}

impl AncestryCache {
    fn new(ttl: Duration) -> Self {
        Self {
            cache: HashMap::new(),
            ttl,
        }
    }

    fn get_or_compute(&mut self, pid: u32, snapshot: &ProcessSnapshot) -> Vec<(u32, String)> {
        let now = Instant::now();
        let identities = ancestry_identities(pid, snapshot);
        let chain: Vec<_> = identities
            .iter()
            .filter_map(|id| {
                snapshot
                    .stat
                    .get(&id.pid)
                    .map(|stat| (id.pid, stat.comm.clone()))
            })
            .collect();
        if let Some(entry) = self.cache.get(&pid) {
            let expired = now.duration_since(entry.stored_at) >= self.ttl;
            if !expired && entry.identities == identities && entry.chain == chain {
                return entry.chain.clone();
            }
        }
        self.cache.insert(
            pid,
            AncestryEntry {
                chain: chain.clone(),
                identities,
                stored_at: now,
            },
        );
        chain
    }

    fn retain_live(&mut self, snapshot: &ProcessSnapshot) {
        let now = Instant::now();
        self.cache.retain(|pid, entry| {
            now.duration_since(entry.stored_at) < self.ttl
                && snapshot.stat.get(pid).map(|stat| stat.identity)
                    == entry.identities.last().copied()
        });
    }
}

fn ancestry_identities(pid: u32, snapshot: &ProcessSnapshot) -> Vec<ProcessIdentity> {
    let mut chain = Vec::new();
    let mut current = pid;
    let mut seen: HashSet<u32> = HashSet::new();

    loop {
        if !seen.insert(current) {
            break;
        }
        let Some(stat) = snapshot.stat.get(&current) else {
            break;
        };
        chain.push(stat.identity);
        let ParentLink::Observed(parent) = snapshot.parent_link(stat) else {
            break;
        };
        current = parent.pid;
    }

    chain.reverse();
    chain
}

#[allow(dead_code)]
fn format_ancestry(chain: &[(u32, String)]) -> String {
    let list = format_ancestry_list(chain);
    truncate_ancestry_list(&list).join(" \u{2192} ")
}

fn format_ancestry_list(chain: &[(u32, String)]) -> Vec<String> {
    if chain.is_empty() {
        return Vec::new();
    }
    chain
        .iter()
        .map(|(pid, comm)| format!("{}({})", comm, pid))
        .collect()
}

fn truncate_ancestry_list(list: &[String]) -> Vec<String> {
    if list.is_empty() {
        return Vec::new();
    }
    if list.len() <= 1 {
        return vec![list[0].clone()];
    }
    if list.len() > 5 {
        let tail = list[list.len().saturating_sub(2)..].to_vec();
        return vec![String::from("..."), tail[0].clone(), tail[1].clone()];
    }
    list.to_vec()
}

fn ancestry_chain_to_path(chain: &[(u32, String)]) -> String {
    let mut out = Vec::with_capacity(chain.len());
    for (pid, comm) in chain {
        let comm = comm
            .replace('%', "%25")
            .replace(',', "%2c")
            .replace(':', "%3a")
            .replace('\n', "%0a")
            .replace('\r', "%0d");
        out.push(format!("{}:{}", comm, pid));
    }
    out.join(",")
}

fn check_monitor_backend(
    platform: &str,
    proc_root: &Path,
    include_udp: bool,
) -> Result<(), String> {
    match platform {
        "linux" => {}
        #[cfg(target_os = "macos")]
        "macos" => return darwin_backend::check_backend(),
        _ => {
            return Err(format!(
                "Native monitoring requires Linux /proc or macOS libproc; platform '{platform}' has no observation backend. Use Linux, macOS, WSL2 or a Linux VM. History and configuration commands do not require this backend."
            ));
        }
    }
    let unavailable = |path: &Path, detail: String| {
        format!(
            "Linux /proc monitoring unavailable at {}: {detail}. Mount a readable procfs for this process and network namespace; history/config commands do not require it.",
            path.display()
        )
    };
    let stat_path = proc_root.join("self/stat");
    let content = fs::read(&stat_path)
        .map_err(|error| unavailable(&stat_path, format!("{:?}: {error}", error.kind())))?;
    let stat = parse_proc_stat(&String::from_utf8_lossy(&content))
        .ok_or_else(|| unavailable(&stat_path, "invalid Linux process identity".to_string()))?;
    if stat.identity.pid != std::process::id() {
        return Err(unavailable(
            &stat_path,
            "procfs process identity does not match this observer".to_string(),
        ));
    }
    let fd_path = proc_root.join("self/fd");
    fs::read_dir(&fd_path)
        .and_then(|mut entries| entries.next().transpose())
        .map_err(|error| unavailable(&fd_path, format!("{:?}: {error}", error.kind())))?;
    let namespace_path = proc_root.join("self/ns/net");
    fs::read_link(&namespace_path)
        .map_err(|error| unavailable(&namespace_path, format!("{:?}: {error}", error.kind())))?;
    let tables: &[&str] = if include_udp {
        &["tcp", "tcp6", "udp", "udp6"]
    } else {
        &["tcp", "tcp6"]
    };
    for table in tables {
        let path = proc_root.join("net").join(table);
        open_socket_table(&path, table.ends_with('6'))
            .map_err(|error| unavailable(&path, error))?;
    }
    Ok(())
}

/// IPv6 tables do not exist when the kernel has no IPv6 support loaded. Only
/// their absence is optional: unreadable or malformed tables remain failures,
/// because missing evidence must never manufacture socket closes.
fn open_socket_table(
    path: &Path,
    optional_ipv6: bool,
) -> Result<Option<BufReader<fs::File>>, String> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if optional_ipv6 && error.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => {
            return Err(format!(
                "cannot observe {}: {:?}: {}",
                path.display(),
                error.kind(),
                error
            ));
        }
    };
    let mut reader = BufReader::new(file);
    let mut header = String::new();
    reader
        .read_line(&mut header)
        .map_err(|error| format!("cannot read {}: {}", path.display(), error))?;
    if !header.ends_with('\n')
        || !header
            .split_ascii_whitespace()
            .any(|word| word == "local_address")
        || !header.split_ascii_whitespace().any(|word| word == "inode")
    {
        return Err(format!(
            "invalid Linux socket-table header in {}",
            path.display()
        ));
    }
    Ok(Some(reader))
}

fn main() {
    let cli = match parse_cli() {
        Ok(cli) => cli,
        Err(err) => {
            eprintln!("error: {}", display_text(&err));
            eprintln!("Run `rano --help` for usage.");
            std::process::exit(1);
        }
    };

    if let Some(command) = cli.command {
        match command {
            Command::Update(update) => {
                if let Err(err) = self_update(update) {
                    eprintln!("rano update failed: {}", display_text(&err.to_string()));
                    std::process::exit(1);
                }
                return;
            }
            Command::Report(report_args) => {
                if let Err(err) = run_report(report_args) {
                    eprintln!("error: {}", display_text(&err));
                    std::process::exit(1);
                }
                return;
            }
            Command::Export(export_args) => {
                if let Err(err) = run_export(export_args) {
                    RUNNING.store(false, Ordering::SeqCst);
                    write_monitor_diagnostic(format_args!("error: {}", display_text(&err)));
                    std::process::exit(1);
                }
                return;
            }
            Command::Config(config_args) => {
                let exit_code = run_config(config_args);
                std::process::exit(exit_code);
            }
            Command::Diff(diff_args) => {
                if let Err(err) = run_diff(diff_args) {
                    eprintln!("error: {}", display_text(&err));
                    std::process::exit(1);
                }
                return;
            }
            Command::Status(status_args) => {
                if let Err(err) = run_status(status_args) {
                    eprintln!("error: {}", display_text(&err));
                    std::process::exit(1);
                }
                return;
            }
        }
    }

    let args = cli.monitor;
    if let Err(error) = check_monitor_backend(env::consts::OS, Path::new("/proc"), args.include_udp)
    {
        if args.json {
            eprintln!(
                "{{\"type\":\"backend_unavailable\",\"message\":\"{}\"}}",
                escape_json(&error)
            );
        } else {
            eprintln!("error: {error}");
        }
        std::process::exit(1);
    }
    let provider_matcher = args.provider_matcher.clone();

    let color_enabled = resolve_color_mode(args.color);
    let style = OutputStyle {
        color: color_enabled,
        theme: args.theme,
    };

    let (mut domain_mode, domain_note) = resolve_domain_mode(&args);
    let mut domain_notes: Vec<String> = Vec::new();
    if let Some(note) = domain_note {
        domain_notes.push(note);
    }

    setup_signal_handler();

    let mut pcap_handle: Option<pcap_capture::PcapHandle> = None;
    if domain_mode == DomainMode::Pcap {
        match pcap_capture::start_pcap_capture(pcap_options_from_args(&args)) {
            Ok(handle) => {
                pcap_handle = Some(handle);
            }
            Err(err) => {
                domain_notes.push(format!("pcap capture unavailable: {}", err));
                if let Some(hint) = pcap_permission_hint(&err) {
                    domain_notes.push(hint.to_string());
                }
                domain_mode = DomainMode::Ptr;
            }
        }
    }

    let ptr_enabled = !args.no_dns;
    if args.no_dns {
        domain_notes.push("PTR lookups disabled (--no-dns); PTR fallback disabled.".to_string());
    }
    let mut domain_label = if domain_mode == DomainMode::Pcap {
        "pcap"
    } else if ptr_enabled {
        "ptr"
    } else {
        "disabled"
    };

    let mut dns_cache = ptr_enabled.then(PtrResolver::new);
    let mut domain_cache = pcap_handle.as_ref().map(|_| {
        pcap_capture::DomainCache::with_max_entries(
            args.pcap_cache_max
                .unwrap_or(pcap_capture::DEFAULT_CACHE_MAX_ENTRIES),
        )
    });
    let mut ancestry_cache = AncestryCache::new(Duration::from_secs(ANCESTRY_CACHE_TTL_SECS));

    let mut active: HashMap<ConnKey, ConnInfo> = HashMap::new();
    let mut command_lines = CommandLinePool::default();
    let mut stats = Stats::default();
    let mut alert_state = AlertState::default();
    let mut retry_tracker = RetryTracker::new(args.retry_threshold, args.retry_window_ms);

    let resolved_log_format = log_format_for_output(args.json, args.log_format);
    let run_ctx = RunContext::new(&args, domain_label, None);
    let log_writer =
        match open_log_writer(&args, &domain_label, resolved_log_format, &run_ctx.run_id) {
            Ok(writer) => writer,
            Err(err) => {
                monitor_eprintln!("error: {}", display_text(&err));
                if args.json {
                    monitor_println!(
                        "{{\"type\":\"error\",\"message\":\"{}\"}}",
                        escape_json(&err)
                    );
                }
                std::process::exit(1);
            }
        };
    for warning in &args.warnings {
        monitor_eprintln!("{}", display_text(warning));
        if let Some(writer) = &log_writer {
            writer.warning(warning);
        }
    }

    stats.sqlite_enabled = !args.no_sqlite;
    let sqlite_writer = if args.no_sqlite {
        None
    } else {
        match start_sqlite_writer(&args, run_ctx.clone(), log_writer.clone()) {
            Ok(writer) => Some(writer),
            Err(err) => {
                monitor_eprintln!("error: {}", display_text(&err));
                if let Some(writer) = &log_writer {
                    writer.warning(&err);
                }
                stats.sqlite_outcome.failed = true;
                stats.sqlite_outcome.error = Some(err);
                None
            }
        }
    };

    if !args.no_banner {
        banner(&args, domain_label, &domain_notes, style, &log_writer);
    } else {
        // Banner suppressed: domain-mode notes (pcap fallback, PTR disabled) would be
        // invisible. Emit them on stderr so degradation is never silent; stdout stays a
        // pure event stream.
        for line in suppressed_banner_note_lines(&domain_notes, args.json) {
            monitor_eprintln!("{}", line);
        }
        if let Some(writer) = &log_writer {
            for note in &domain_notes {
                writer.warning(&format!("warning: {}", note));
            }
        }
    }

    let mut last_stats = SystemTime::now();
    let mut last_cycle = SystemTime::now();
    let mut stats_view_index: usize = 0;
    let mut reported_observation_errors = HashSet::new();
    // A requested PID that has never been seen is still an unsatisfied target.
    // Once its identity has been observed, a definite exit is a valid empty sample.
    let mut unseen_requested: HashSet<u32> = args.pids.iter().copied().collect();
    let mut previous_poll_started = UNIX_EPOCH;

    loop {
        if !RUNNING.load(Ordering::SeqCst) {
            break;
        }

        if let (Some(handle), Some(cache)) = (pcap_handle.as_ref(), domain_cache.as_mut()) {
            handle.drain_into(cache, || RUNNING.load(Ordering::SeqCst));
        }
        if !RUNNING.load(Ordering::SeqCst) {
            break;
        }
        if let Some(handle) = &pcap_handle {
            let health = handle.health();
            if health.unhealthy()
                && stats.capture_health.as_ref().is_none_or(|previous| {
                    previous.mapping_lost != health.mapping_lost
                        || previous.kernel_dropped != health.kernel_dropped
                        || previous.interface_dropped != health.interface_dropped
                        || previous.error != health.error
                })
            {
                let message = format!(
                    "pcap capture degraded: mapping_lost={} kernel_dropped={} interface_dropped={} error={}; falling back to {}",
                    health.mapping_lost,
                    health.kernel_dropped,
                    health.interface_dropped,
                    health.error.as_deref().unwrap_or("none"),
                    if ptr_enabled {
                        "PTR"
                    } else {
                        "unresolved hostnames"
                    }
                );
                if args.json {
                    monitor_eprintln!(
                        "{{\"type\":\"warning\",\"message\":\"{}\"}}",
                        escape_json(&message)
                    );
                } else {
                    monitor_eprintln!("warning: {}", display_text(&message));
                }
                if let Some(writer) = &log_writer {
                    writer.warning(&message);
                }
                handle.stop_capture();
                domain_cache = None;
                domain_label = if ptr_enabled { "ptr" } else { "disabled" };
            }
            stats.capture_health = Some(health);
        }

        let poll_started = SystemTime::now();
        command_lines.begin_poll();
        if let Some(resolver) = &mut dns_cache {
            resolver.maintain();
        }
        retry_tracker.prune_stale();
        alert_state.expire(
            Instant::now(),
            Duration::from_millis(args.alert.cooldown_ms),
        );
        let capture_floor = previous_poll_started;
        previous_poll_started = poll_started;
        let snapshot = collect_process_snapshot_for_scope(&provider_matcher, &args);
        ancestry_cache.retain_live(&snapshot);
        let excluded = excluded_processes(&args.exclude_patterns, &snapshot);
        let roots = find_root_pids(&args.patterns, &excluded, &args.pids, &snapshot);
        let monitored_roots = monitored_roots(&roots, args.no_descendants, &snapshot, &excluded);
        let targets: HashSet<_> = monitored_roots.keys().copied().collect();
        let SocketScan {
            owners: inode_owners,
            errors: inode_errors,
            entries,
        } = if let Some(error) = &snapshot.enumeration_error {
            SocketScan {
                owners: HashMap::new(),
                entries: Err(error.clone()),
                errors: Vec::new(),
            }
        } else {
            scan_sockets(&targets, &snapshot, args.include_udp)
        };
        let mut unobservable: HashSet<_> = inode_errors.iter().map(|(pid, _)| *pid).collect();
        let mut observation_errors: Vec<_> =
            inode_errors.into_iter().map(|(_, error)| error).collect();
        let pid_meta = resolve_provider_meta(&monitored_roots, &snapshot);
        let active_processes = active
            .keys()
            .map(|key| (key.process, key.root, key.provider_origin));
        let selected_processes = monitored_roots.iter().filter_map(|(pid, root)| {
            Some((
                snapshot.stat.get(pid)?.identity,
                *root,
                pid_meta.get(pid)?.provider_origin,
            ))
        });
        for (pid, error) in unobservable_processes(
            active_processes.chain(selected_processes),
            &snapshot,
            &targets,
            (!args.exclude_patterns.is_empty()).then_some(&excluded),
            process_exists,
        ) {
            unobservable.insert(pid);
            observation_errors.push(error);
        }
        for pid in &args.pids {
            if snapshot.stat.contains_key(pid) {
                unseen_requested.remove(pid);
            } else if !excluded.contains(pid)
                && (unseen_requested.contains(pid) || process_exists(*pid))
            {
                unobservable.insert(*pid);
                observation_errors.push(format!("cannot observe requested PID {}: process absent, unreadable or changed during poll", pid));
            }
        }
        let mut seen_keys = preserve_unobservable_keys(active.keys(), &unobservable, &snapshot);
        // A visible co-owner must not open a second episode for a socket whose
        // previous primary owner is temporarily unobservable.
        let preserved_sockets: HashSet<_> = seen_keys
            .iter()
            .map(|key| {
                (
                    key.inode,
                    key.proto,
                    key.local_ip,
                    key.local_port,
                    key.remote_ip,
                    key.remote_port,
                )
            })
            .collect();
        let mut table_failed = false;
        let entries = match entries {
            Ok(entries) => entries,
            Err(error) => {
                table_failed = true;
                observation_errors.push(error);
                Vec::new()
            }
        };
        let poll_valid = observation_errors.is_empty();
        stats.observation_errors += observation_errors.len() as u64;
        for error in new_observation_errors(&mut reported_observation_errors, observation_errors) {
            if args.json {
                monitor_eprintln!(
                    "{{\"type\":\"observation_error\",\"message\":\"{}\"}}",
                    escape_json(&error)
                );
            } else {
                monitor_eprintln!("warning: {}", display_text(&error));
            }
            if let Some(writer) = &log_writer {
                writer.warning(&error);
            }
        }
        if table_failed {
            // Missing evidence cannot establish that an earlier socket closed.
            if let Some(writer) = &sqlite_writer {
                writer.publish_poll(
                    &run_ctx.run_id,
                    stats.active,
                    false,
                    poll_started,
                    domain_label,
                );
            }
            break;
        }
        let now = SystemTime::now();
        // Keep the previous socket generations independent of entry order.
        // A delayed capture may not have created a cache inode binding before
        // its old socket disappears and another inode reuses the same tuple.
        let prior_tcp_inodes = if domain_cache.is_some() {
            observed_tcp_inodes(active.iter().map(|(key, info)| (key, info.capture_floor)))
        } else {
            HashMap::new()
        };

        for (proto, entry) in entries {
            let Some(kind) = socket_kind(proto, &entry, &args) else {
                continue;
            };
            if preserved_sockets.contains(&(
                entry.inode,
                proto,
                entry.local_ip,
                entry.local_port,
                entry.remote_ip,
                entry.remote_port,
            )) {
                continue;
            }

            let owners = match inode_owners.get(&entry.inode) {
                Some(owners) if !owners.is_empty() => owners,
                None => continue,
                _ => continue,
            };
            // Lowest PID is the deterministic primary owner of an inherited/shared fd.
            let identity = owners[0];
            let pid = identity.pid;
            if !targets.contains(&pid) || unobservable.contains(&pid) {
                continue;
            }
            let Some(meta) = pid_meta.get(&pid) else {
                continue;
            };

            let key = ConnKey {
                inode: entry.inode,
                process: identity,
                root: monitored_roots[&pid],
                provider: meta.provider,
                provider_origin: meta.provider_origin,
                proto,
                socket_kind: kind,
                local_ip: entry.local_ip,
                local_port: entry.local_port,
                remote_ip: entry.remote_ip,
                remote_port: entry.remote_port,
            };

            seen_keys.insert(key.clone());
            let new_capture_floor =
                new_socket_capture_floor(&key, &prior_tcp_inodes, capture_floor, now);

            let mut domain_evidence = match active.get(&key) {
                Some(info)
                    if kind != SocketKind::Connection
                        || (domain_cache.is_none() && (!ptr_enabled || info.domain.is_some())) =>
                {
                    info.domain_evidence.clone()
                }
                Some(info) => resolve_observed_domain(
                    &key,
                    Some(&info.domain_evidence),
                    domain_cache.as_mut(),
                    &mut dns_cache,
                    ptr_enabled,
                    info.capture_floor,
                ),
                None => resolve_observed_domain(
                    &key,
                    None,
                    domain_cache.as_mut(),
                    &mut dns_cache,
                    ptr_enabled,
                    new_capture_floor,
                ),
            };
            if kind != SocketKind::Connection {
                domain_evidence.scope = "not-applicable";
            }
            let domain = domain_evidence.hostname.clone();
            let domain_source = domain_evidence
                .source
                .map(pcap_capture::DomainSource::label);
            let evidence_json = format_domain_evidence_json(&domain_evidence);

            if !active.contains_key(&key) {
                let observation_id = format!(
                    "{}:{}",
                    run_ctx.run_id,
                    stats.connects + stats.listens + stats.binds
                );
                let (ancestry, ancestry_path) = if args.show_ancestry {
                    let chain = ancestry_cache.get_or_compute(pid, &snapshot);
                    (
                        Some(format_ancestry_list(&chain)),
                        Some(ancestry_chain_to_path(&chain)),
                    )
                } else {
                    (None, None)
                };

                // Durable sinks get the masked cmdline; display keeps the original.
                let cmdline = command_lines.observed(identity, meta, args.redact_cmdline);
                let ownership_json = format_socket_ownership_json(
                    entry.inode,
                    identity,
                    monitored_roots[&pid],
                    owners,
                    meta.provider_origin,
                    kind,
                    &entry.state,
                    Some(&evidence_json),
                    Some(&observation_id),
                );

                let info = ConnInfo {
                    pid,
                    comm: meta.comm.clone(),
                    cmdline: cmdline.clone(),
                    ownership_json: ownership_json.clone(),
                    socket_owners: owners.to_vec(),
                    socket_state: entry.state.clone(),
                    observation_id: observation_id.clone(),
                    capture_floor: new_capture_floor,
                    domain_evidence,
                    provider: meta.provider,
                    domain: domain.clone(),
                    domain_source: domain_source.map(str::to_string),
                    ancestry: ancestry.clone(),
                    ancestry_path: ancestry_path.clone(),
                    opened_at: now,
                    last_seen: now,
                    alert_recorded: false,
                };

                active.insert(key.clone(), info);

                let ts = now_rfc3339();
                if !args.summary_only {
                    emit_event(
                        &ts,
                        kind.event(),
                        &run_ctx.run_id,
                        &key,
                        pid,
                        &meta.comm,
                        &cmdline.display,
                        Some(&cmdline.durable),
                        meta.provider,
                        domain.as_deref(),
                        domain_source,
                        ancestry.as_deref(),
                        None,
                        Some(&ownership_json),
                        domain_label,
                        args.json,
                        style,
                        resolved_log_format,
                        log_writer.as_ref(),
                    );
                }

                stats.observed_open(meta.provider, kind);
                if kind == SocketKind::Connection {
                    *stats.per_ip.entry(entry.remote_ip).or_insert(0) += 1;
                    *stats.per_port.entry(entry.remote_port).or_insert(0) += 1;
                }
                *stats.per_pid.entry(pid).or_insert(0) += 1;
                *stats.per_comm.entry(meta.comm.clone()).or_insert(0) += 1;
                if let Some(name) = &domain {
                    *stats
                        .per_provider_domains
                        .entry(meta.provider)
                        .or_default()
                        .entry(name.clone())
                        .or_default() += 1;
                }
                if kind == SocketKind::Connection {
                    stats
                        .per_provider_ips
                        .entry(meta.provider)
                        .or_default()
                        .insert(entry.remote_ip);
                }
                if let Some(name) = domain.clone() {
                    *stats.per_domain.entry(name).or_insert(0) += 1;
                }

                // Single decision point for connection-level alerts: consults
                // AlertState cooldowns so suppressed alerts never flag the row.
                let conn_alert = match active.get_mut(&key) {
                    Some(conn_info) if kind == SocketKind::Connection => {
                        let receipt = check_connection_alerts(
                            &args.alert,
                            &mut alert_state,
                            &key,
                            conn_info,
                            args.json,
                            style,
                            log_writer.as_ref(),
                        );
                        conn_info.alert_recorded = receipt.is_some();
                        receipt
                    }
                    _ => None,
                };

                if stats.sqlite_enabled {
                    stats.sqlite_outcome.observed += 1;
                }

                if let Some(writer) = sqlite_writer.as_ref() {
                    writer.enqueue(SqliteEvent {
                        ts: ts.clone(),
                        run_id: run_ctx.run_id.clone(),
                        event: kind.event().to_string(),
                        key: key.clone(),
                        cmdline: Arc::clone(&cmdline.durable),
                        pid: Some(pid),
                        comm: meta.comm.clone(),
                        provider: meta.provider,
                        domain: domain.clone(),
                        domain_source: domain_source.map(str::to_string),
                        ancestry_path: ancestry_path.clone(),
                        duration_ms: None,
                        alert: conn_alert.is_some(),
                        alert_json: conn_alert.map(|receipt| receipt.json),
                        retry_count: None,
                        ownership_json: Some(ownership_json),
                        observation_id: Some(observation_id),
                    });
                }
            } else if let Some(info) = active.get_mut(&key) {
                info.last_seen = now;
                info.socket_owners.clone_from(owners);
                info.socket_state.clone_from(&entry.state);
                let association_changed =
                    apply_domain_evidence(&key, info, domain_evidence, &mut stats);
                if args.show_ancestry {
                    let chain = ancestry_cache.get_or_compute(pid, &snapshot);
                    info.ancestry = Some(format_ancestry_list(&chain));
                    info.ancestry_path = Some(ancestry_chain_to_path(&chain));
                }
                if association_changed {
                    publish_domain_correction(
                        &args,
                        &run_ctx.run_id,
                        &key,
                        info,
                        &mut stats,
                        &mut alert_state,
                        domain_label,
                        style,
                        resolved_log_format,
                        log_writer.as_ref(),
                        sqlite_writer.as_ref(),
                    );
                }
            }
        }

        let stale_keys: Vec<ConnKey> = active
            .keys()
            .filter(|k| !seen_keys.contains(*k))
            .cloned()
            .collect();
        // Attribution changes create new episodes for a socket that may still
        // be open. Only this poll's retained/observed keys can establish that
        // continuity; `active` also contains other stale attribution episodes.
        let seen_sockets: HashSet<_> = if stale_keys.is_empty() {
            HashSet::new()
        } else {
            seen_keys.iter().map(observed_socket_key).collect()
        };
        // Losing a pattern/root match ends an attribution episode without
        // observing the process's descriptors. Do not turn that missing
        // evidence into a network retry. Resolve exit/visibility once per
        // process generation, even when it owns many stale sockets.
        let observable_closures: HashSet<_> = stale_keys
            .iter()
            .map(|key| key.process)
            .collect::<HashSet<_>>()
            .into_iter()
            .filter(|process| {
                socket_close_is_observable(
                    *process,
                    &targets,
                    &unobservable,
                    &snapshot,
                    process_exists,
                )
            })
            .collect();
        let close_observed_at = Instant::now();
        if !stale_keys.is_empty() {
            if let Some(resolver) = &mut dns_cache {
                // A lookup may finish while process/socket enumeration runs.
                // Collect it before retiring the last observation that needs it.
                resolver.maintain();
            }
        }
        for key in stale_keys {
            if let Some(mut info) = active.remove(&key) {
                let captured_changed = reconcile_captured_observation(
                    &key,
                    &mut info,
                    domain_cache.as_ref(),
                    &mut stats,
                );
                let ptr_changed = reconcile_closed_ptr(
                    &key,
                    &mut info,
                    dns_cache.as_ref(),
                    ptr_enabled,
                    &mut stats,
                );
                if captured_changed || ptr_changed {
                    publish_domain_correction(
                        &args,
                        &run_ctx.run_id,
                        &key,
                        &mut info,
                        &mut stats,
                        &mut alert_state,
                        domain_label,
                        style,
                        resolved_log_format,
                        log_writer.as_ref(),
                        sqlite_writer.as_ref(),
                    );
                }
                let socket_continues = seen_sockets.contains(&observed_socket_key(&key));
                retire_socket_capture(&key, socket_continues, domain_cache.as_mut(), now);
                let duration_ms = now
                    .duration_since(info.opened_at)
                    .map(|d| d.as_millis() as u64)
                    .ok();

                let ts = now_rfc3339();
                // A closed attribution episode is not a retry when the same
                // sampled socket is still present under another owner/provider,
                // or when a live process simply left the monitored scope.
                let retry_warning = (key.socket_kind == SocketKind::Connection
                    && !socket_continues
                    && observable_closures.contains(&key.process))
                .then(|| {
                    retry_tracker.track_connection_at(
                        key.remote_ip,
                        key.remote_port,
                        key.proto,
                        key.process,
                        close_observed_at,
                    )
                })
                .flatten();
                let retry_count = retry_warning.as_ref().map(|w| w.count);

                // Emit retry warning if detected
                if let Some(ref warning) = retry_warning {
                    if !args.summary_only {
                        let ip_str = key.remote_ip.to_string();
                        let domain_str = info.domain.as_deref().unwrap_or(&ip_str);
                        let msg = format!(
                            "\u{26A0} Retry pattern: {} {} connections to {}:{} in {}s (pid={} start_time={})",
                            warning.count,
                            match warning.proto {
                                Proto::Tcp => "tcp",
                                Proto::Udp => "udp",
                            },
                            display_text(domain_str),
                            key.remote_port,
                            warning.window_seconds,
                            warning.process.pid,
                            warning.process.start_time
                        );
                        let json = format_json_retry_warning(warning);
                        if args.json {
                            // JSON retry warnings join alert/event objects on stdout so
                            // machine consumers read one stream; stderr stays human-only.
                            monitor_println!("{}", json);
                        } else {
                            let styled_msg = if style.color {
                                format!("\x1b[33m{}\x1b[0m", msg)
                            } else {
                                msg.clone()
                            };
                            monitor_eprintln!("{}", styled_msg);
                        }
                        if let Some(ref writer) = log_writer {
                            writer.write_record(&json, &msg);
                        }
                    }
                }

                // Durable sinks get the masked cmdline; display keeps the original.
                if !args.summary_only {
                    emit_event(
                        &ts,
                        "close",
                        &run_ctx.run_id,
                        &key,
                        info.pid,
                        &info.comm,
                        &info.cmdline.display,
                        Some(&info.cmdline.durable),
                        info.provider,
                        info.domain.as_deref(),
                        info.domain_source.as_deref(),
                        info.ancestry.as_deref(),
                        duration_ms,
                        Some(&info.ownership_json),
                        domain_label,
                        args.json,
                        style,
                        resolved_log_format,
                        log_writer.as_ref(),
                    );
                }
                stats.observed_close(info.provider, key.socket_kind);

                // Single decision point for duration alerts: consults AlertState
                // cooldowns so suppressed alerts never flag the row.
                let mut close_alert = None;
                if let Some(ms) = duration_ms.filter(|_| key.socket_kind == SocketKind::Connection)
                {
                    stats.duration_ms_samples += 1;
                    stats.duration_ms_total = stats.duration_ms_total.saturating_add(ms);
                    stats.duration_ms_max = stats.duration_ms_max.max(ms);

                    close_alert = check_duration_alert(
                        &args.alert,
                        &mut alert_state,
                        &key,
                        &info,
                        ms,
                        args.json,
                        style,
                        log_writer.as_ref(),
                    );
                }

                if stats.sqlite_enabled {
                    stats.sqlite_outcome.observed += 1;
                }
                if let Some(writer) = sqlite_writer.as_ref() {
                    writer.enqueue(SqliteEvent {
                        ts: ts.clone(),
                        run_id: run_ctx.run_id.clone(),
                        event: "close".to_string(),
                        key: key.clone(),
                        pid: Some(info.pid),
                        comm: info.comm.clone(),
                        cmdline: Arc::clone(&info.cmdline.durable),
                        provider: info.provider,
                        domain: info.domain.clone(),
                        domain_source: info.domain_source.clone(),
                        ancestry_path: info.ancestry_path.clone(),
                        duration_ms,
                        alert: close_alert.is_some(),
                        alert_json: close_alert.map(|receipt| receipt.json),
                        retry_count,
                        ownership_json: Some(info.ownership_json.clone()),
                        observation_id: Some(info.observation_id.clone()),
                    });
                }
            }
        }

        // Unreadable processes retain their previous episodes until a later
        // poll can reconcile them. Combining those stale sockets with newly
        // observed ones cannot establish concurrency or a new peak. Leave
        // cooldowns untouched until a complete poll supplies that evidence.
        let threshold_rows = if poll_valid {
            stats.peak_active = stats.peak_active.max(stats.active);
            check_threshold_alerts(
                &args.alert,
                &mut alert_state,
                &stats,
                &run_ctx.run_id,
                args.json,
                style,
                log_writer.as_ref(),
            )
        } else {
            Vec::new()
        };
        if stats.sqlite_enabled {
            stats.sqlite_outcome.observed += threshold_rows.len() as u64;
        }
        if let Some(writer) = sqlite_writer.as_ref() {
            for row in threshold_rows {
                writer.enqueue(row);
            }
        }

        if let Some(writer) = &sqlite_writer {
            writer.publish_poll(
                &run_ctx.run_id,
                stats.active,
                poll_valid,
                poll_started,
                domain_label,
            );
        }

        if args.stats_interval_ms > 0 && !args.json {
            if let Ok(elapsed) = now.duration_since(last_stats) {
                if elapsed >= Duration::from_millis(args.stats_interval_ms) {
                    if args.stats_cycle_ms > 0 && args.stats_views.len() > 1 && !args.summary_only {
                        let cycle_due = now
                            .duration_since(last_cycle)
                            .map(|d| d >= Duration::from_millis(args.stats_cycle_ms))
                            .unwrap_or(true);
                        if cycle_due {
                            stats_view_index = (stats_view_index + 1) % args.stats_views.len();
                            last_cycle = now;
                        }
                    }

                    let width = resolve_stats_width(&args);
                    let view = args
                        .stats_views
                        .get(stats_view_index)
                        .copied()
                        .unwrap_or(StatsView::Provider);
                    print_stats(&stats, width, args.stats_top, style, view);
                    last_stats = now;
                }
            }
        }

        if args.once {
            break;
        }
        wait_for_next_poll(Duration::from_millis(args.interval_ms), &RUNNING);
    }

    finish_domain_observations(
        &args,
        &run_ctx.run_id,
        &mut active,
        &mut pcap_handle,
        &mut domain_cache,
        &mut dns_cache,
        &mut stats,
        &mut alert_state,
        domain_label,
        style,
        resolved_log_format,
        log_writer.as_ref(),
        sqlite_writer.as_ref(),
    );
    if let Some(writer) = sqlite_writer {
        stats.sqlite_outcome =
            writer.shutdown(run_ctx.run_id.clone(), stats.connects, stats.closes);
        stats.sqlite_dropped = stats.sqlite_outcome.queue_lost + stats.sqlite_outcome.write_lost;
    } else if stats.sqlite_enabled {
        stats.sqlite_outcome.write_lost = stats.sqlite_outcome.observed;
        stats.sqlite_dropped = stats.sqlite_outcome.write_lost;
    }

    summary(
        &mut stats,
        args.json,
        args.stats_top,
        style,
        domain_label,
        log_writer.as_ref(),
        alert_state.alert_count,
        alert_state.suppressed_count,
    );
    if stats.sqlite_outcome.failed
        || stats.log_failed
        || stats.stdout_failed
        || stats.observation_errors > 0
        || stats
            .capture_health
            .as_ref()
            .is_some_and(pcap_capture::CaptureHealth::unhealthy)
    {
        std::process::exit(1);
    }
}

/// Keep the configured polling interval while noticing shutdown between short
/// waits. A signal alone does not end `thread::sleep`: it resumes the remaining
/// sleep, which would otherwise delay sink finalization by a whole poll interval.
fn wait_for_next_poll(interval: Duration, running: &AtomicBool) {
    let started = Instant::now();
    while running.load(Ordering::SeqCst) {
        let Some(remaining) = interval.checked_sub(started.elapsed()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

fn parse_cli() -> Result<Cli, String> {
    let args: Vec<String> = env::args().collect();
    if args.len() <= 1 {
        return Ok(Cli {
            command: None,
            monitor: load_monitor_args(&[])?,
        });
    }

    match args[1].as_str() {
        "-h" | "--help" => {
            print_help();
            std::process::exit(0);
        }
        "-V" | "--version" => {
            print_version();
            std::process::exit(0);
        }
        "update" => {
            let update = parse_update_args(&args[2..])?;
            Ok(Cli {
                command: Some(Command::Update(update)),
                monitor: MonitorArgs::default(),
            })
        }
        "report" => {
            let report = parse_report_args(&args[2..])?;
            Ok(Cli {
                command: Some(Command::Report(report)),
                monitor: MonitorArgs::default(),
            })
        }
        "export" => {
            let export = parse_export_args(&args[2..])?;
            Ok(Cli {
                command: Some(Command::Export(export)),
                monitor: MonitorArgs::default(),
            })
        }
        "config" => {
            let config = parse_config_args(&args[2..])?;
            Ok(Cli {
                command: Some(Command::Config(config)),
                monitor: MonitorArgs::default(),
            })
        }
        "diff" => {
            let diff = parse_diff_args(&args[2..])?;
            Ok(Cli {
                command: Some(Command::Diff(diff)),
                monitor: MonitorArgs::default(),
            })
        }
        "status" => {
            let status = parse_status_args(&args[2..])?;
            Ok(Cli {
                command: Some(Command::Status(status)),
                monitor: MonitorArgs::default(),
            })
        }
        _ => Ok(Cli {
            command: None,
            monitor: load_monitor_args(&args[1..])?,
        }),
    }
}

fn load_monitor_args(argv: &[String]) -> Result<MonitorArgs, String> {
    for index in monitor_option_indices(argv) {
        let arg = &argv[index];
        if arg == "-h" || arg == "--help" {
            print_help();
            std::process::exit(0);
        }
        if arg == "-V" || arg == "--version" {
            print_version();
            std::process::exit(0);
        }
        if arg == "--list-presets" {
            let loader = PresetLoader::new();
            print_presets_list(&loader);
            std::process::exit(0);
        }
    }

    let config = find_config_flag(argv);
    let mut args = MonitorArgs::default();
    if let Some(path) = selected_config_path(&config)? {
        apply_config_file(&path, &mut args)?;
    }

    // Load presets (in order specified on CLI)
    let preset_names = find_preset_flags(argv);
    if !preset_names.is_empty() {
        let loader = PresetLoader::new();
        for name in preset_names {
            let values = loader.load_preset(&name)?;
            apply_preset_values(&values, &mut args)?;
            let path = loader
                .user_preset_dirs
                .iter()
                .map(|dir| dir.join(format!("{name}.conf")))
                .find(|path| path.exists());
            let origin = path.as_ref().map_or_else(
                || format!("builtin:{name}"),
                |path| path.display().to_string(),
            );
            let mut keys: Vec<_> = values.iter().map(|(key, _)| key.clone()).collect();
            keys.sort();
            keys.dedup();
            for key in &keys {
                if config_validation::KNOWN_CONFIG_KEYS.contains(&key.as_str()) {
                    record_config_origin(key, &origin, &mut args);
                }
            }
            args.config_sources.push(ConfigSource {
                kind: if path.is_some() {
                    "user_preset"
                } else {
                    "builtin_preset"
                },
                origin,
                keys,
                provider_mode: None,
            });
        }
    }

    let mut args = apply_monitor_cli(argv, args)?;
    let providers = load_provider_matcher(&config)?;
    args.provider_matcher = providers.matcher;
    args.warnings.extend(providers.notes);
    args.config_sources.extend(providers.sources);
    Ok(args)
}

fn apply_monitor_cli(argv: &[String], mut args: MonitorArgs) -> Result<MonitorArgs, String> {
    let mut i = 0;
    let mut cli_keys = HashSet::new();
    while i < argv.len() {
        let arg = &argv[i];
        let key = match arg.as_str() {
            "--no-udp" => "include_udp".to_string(),
            "--no-color" => "color".to_string(),
            other => other.trim_start_matches('-').replace('-', "_"),
        };
        if config_validation::KNOWN_CONFIG_KEYS.contains(&key.as_str()) {
            if cli_keys.insert(key.clone()) {
                clear_config_list(&key, &mut args);
            }
            record_config_origin(&key, "cli", &mut args);
        }
        match arg.as_str() {
            "--pattern" => {
                i += 1;
                let value = require_value(argv, i, "--pattern")?;
                apply_config_value("pattern", value, &mut args)?;
                i += 1;
            }
            "--exclude-pattern" => {
                i += 1;
                let value = require_value(argv, i, "--exclude-pattern")?;
                apply_config_value("exclude_pattern", value, &mut args)?;
                i += 1;
            }
            "--pid" => {
                i += 1;
                let value = require_value(argv, i, "--pid")?;
                apply_config_value("pid", value, &mut args)?;
                i += 1;
            }
            "--no-descendants" => {
                apply_config_value("no_descendants", "true", &mut args)?;
                i += 1;
            }
            "--interval-ms" => {
                i += 1;
                let value = require_value(argv, i, "--interval-ms")?;
                apply_config_value("interval_ms", value, &mut args)?;
                i += 1;
            }
            "--json" => {
                apply_config_value("json", "true", &mut args)?;
                i += 1;
            }
            "--summary-only" => {
                apply_config_value("summary_only", "true", &mut args)?;
                i += 1;
            }
            "--domain-mode" => {
                i += 1;
                let value = require_value(argv, i, "--domain-mode")?;
                apply_config_value("domain_mode", value, &mut args)?;
                i += 1;
            }
            "--pcap" => {
                apply_config_value("pcap", "true", &mut args)?;
                i += 1;
            }
            "--no-dns" => {
                apply_config_value("no_dns", "true", &mut args)?;
                i += 1;
            }
            "--include-udp" => {
                apply_config_value("include_udp", "true", &mut args)?;
                i += 1;
            }
            "--no-udp" => {
                apply_config_value("include_udp", "false", &mut args)?;
                i += 1;
            }
            "--include-listening" => {
                apply_config_value("include_listening", "true", &mut args)?;
                i += 1;
            }
            "--show-ancestry" => {
                apply_config_value("show_ancestry", "true", &mut args)?;
                i += 1;
            }
            "--redact-cmdline" => {
                // Optional value: --redact-cmdline [off|secrets|all]; bare flag = secrets
                let next = argv.get(i + 1).map(|s| s.as_str());
                let (value, consumed) = match next {
                    Some(v @ ("off" | "secrets" | "all")) => (v, 1),
                    _ => ("secrets", 0),
                };
                apply_config_value("redact_cmdline", value, &mut args)?;
                i += 1 + consumed;
            }
            "--log-file" => {
                i += 1;
                let value = require_value(argv, i, "--log-file")?;
                apply_config_value("log_file", value, &mut args)?;
                i += 1;
            }
            "--theme" => {
                i += 1;
                let value = require_value(argv, i, "--theme")?;
                apply_config_value("theme", value, &mut args)?;
                i += 1;
            }
            "--log-dir" => {
                i += 1;
                let value = require_value(argv, i, "--log-dir")?;
                apply_config_value("log_dir", value, &mut args)?;
                i += 1;
            }
            "--log-format" => {
                i += 1;
                let value = require_value(argv, i, "--log-format")?;
                apply_config_value("log_format", value, &mut args)?;
                i += 1;
            }
            "--once" => {
                apply_config_value("once", "true", &mut args)?;
                i += 1;
            }
            "--color" => {
                i += 1;
                let value = require_value(argv, i, "--color")?;
                apply_config_value("color", value, &mut args)?;
                i += 1;
            }
            "--no-color" => {
                apply_config_value("color", "never", &mut args)?;
                i += 1;
            }
            "--sqlite" => {
                i += 1;
                let value = require_value(argv, i, "--sqlite")?;
                apply_config_value("sqlite", value, &mut args)?;
                i += 1;
            }
            "--no-sqlite" => {
                apply_config_value("no_sqlite", "true", &mut args)?;
                i += 1;
            }
            "--db-batch-size" => {
                i += 1;
                let value = require_value(argv, i, "--db-batch-size")?;
                apply_config_value("db_batch_size", value, &mut args)?;
                i += 1;
            }
            "--db-flush-ms" => {
                i += 1;
                let value = require_value(argv, i, "--db-flush-ms")?;
                apply_config_value("db_flush_ms", value, &mut args)?;
                i += 1;
            }
            "--db-queue-max" => {
                i += 1;
                let value = require_value(argv, i, "--db-queue-max")?;
                apply_config_value("db_queue_max", value, &mut args)?;
                i += 1;
            }
            "--stats-interval-ms" => {
                i += 1;
                let value = require_value(argv, i, "--stats-interval-ms")?;
                apply_config_value("stats_interval_ms", value, &mut args)?;
                i += 1;
            }
            "--pcap-cache-max" => {
                i += 1;
                let value = require_value(argv, i, "--pcap-cache-max")?;
                apply_config_value("pcap_cache_max", value, &mut args)?;
                i += 1;
            }
            "--pcap-interface" => {
                i += 1;
                let value = require_value(argv, i, "--pcap-interface")?;
                apply_config_value("pcap_interface", value, &mut args)?;
                i += 1;
            }
            "--stats-top" => {
                i += 1;
                let value = require_value(argv, i, "--stats-top")?;
                apply_config_value("stats_top", value, &mut args)?;
                i += 1;
            }
            "--stats-view" => {
                i += 1;
                let value = require_value(argv, i, "--stats-view")?;
                apply_config_value("stats_view", value, &mut args)?;
                i += 1;
            }
            "--stats-width" => {
                i += 1;
                let value = require_value(argv, i, "--stats-width")?;
                apply_config_value("stats_width", value, &mut args)?;
                i += 1;
            }
            "--stats-cycle-ms" => {
                i += 1;
                let value = require_value(argv, i, "--stats-cycle-ms")?;
                apply_config_value("stats_cycle_ms", value, &mut args)?;
                i += 1;
            }
            "--no-banner" => {
                apply_config_value("no_banner", "true", &mut args)?;
                i += 1;
            }
            "--session-name" => {
                i += 1;
                let value = require_value(argv, i, "--session-name")?;
                apply_config_value("session_name", value, &mut args)?;
                i += 1;
            }
            "--alert-domain" => {
                i += 1;
                let value = require_value(argv, i, "--alert-domain")?;
                apply_config_value("alert_domain", value, &mut args)?;
                i += 1;
            }
            "--alert-max-connections" => {
                i += 1;
                let value = require_value(argv, i, "--alert-max-connections")?;
                apply_config_value("alert_max_connections", value, &mut args)?;
                i += 1;
            }
            "--alert-max-per-provider" => {
                i += 1;
                let value = require_value(argv, i, "--alert-max-per-provider")?;
                apply_config_value("alert_max_per_provider", value, &mut args)?;
                i += 1;
            }
            "--alert-duration-ms" => {
                i += 1;
                let value = require_value(argv, i, "--alert-duration-ms")?;
                apply_config_value("alert_duration_ms", value, &mut args)?;
                i += 1;
            }
            "--alert-unknown-domain" => {
                apply_config_value("alert_unknown_domain", "true", &mut args)?;
                i += 1;
            }
            "--alert-bell" => {
                apply_config_value("alert_bell", "true", &mut args)?;
                i += 1;
            }
            "--alert-cooldown-ms" => {
                i += 1;
                let value = require_value(argv, i, "--alert-cooldown-ms")?;
                apply_config_value("alert_cooldown_ms", value, &mut args)?;
                i += 1;
            }
            "--no-alerts" => {
                apply_config_value("no_alerts", "true", &mut args)?;
                i += 1;
            }
            "--retry-threshold" => {
                i += 1;
                let value = require_value(argv, i, "--retry-threshold")?;
                apply_config_value("retry_threshold", value, &mut args)?;
                i += 1;
            }
            "--retry-window-ms" => {
                i += 1;
                let value = require_value(argv, i, "--retry-window-ms")?;
                apply_config_value("retry_window_ms", value, &mut args)?;
                i += 1;
            }
            "--preset" => {
                i += 1;
                let _ = require_value(argv, i, "--preset")?;
                i += 1;
            }
            "--list-presets" => {
                // Already handled in early check
                i += 1;
            }
            "--config" => {
                i += 1;
                let _ = require_value(argv, i, "--config")?;
                i += 1;
            }
            "--config-toml" => {
                i += 1;
                let _ = require_value(argv, i, "--config-toml")?;
                i += 1;
            }
            "--no-config" => {
                i += 1;
            }
            other => {
                if other.starts_with('-') {
                    return Err(format!("Unknown flag: {}", other));
                }
                return Err(format!("Unexpected argument: {}", other));
            }
        }
    }

    if args.patterns.is_empty() && args.pids.is_empty() {
        args.patterns = default_patterns();
    }
    if args.stats_views.is_empty() {
        args.stats_views.push(StatsView::Provider);
    }
    if !cli_keys.is_empty() {
        let mut keys: Vec<_> = cli_keys.into_iter().collect();
        keys.sort();
        args.config_sources.push(ConfigSource {
            kind: "cli",
            origin: "cli".to_string(),
            keys,
            provider_mode: None,
        });
    }

    Ok(args)
}

fn parse_update_args(argv: &[String]) -> Result<UpdateCommand, String> {
    for arg in argv {
        if arg == "-h" || arg == "--help" {
            print_update_help();
            std::process::exit(0);
        }
        // --version selects an installer release here; only -V displays rano's version.
        if arg == "-V" {
            print_version();
            std::process::exit(0);
        }
    }

    let mut cmd = UpdateCommand {
        version: None,
        system: false,
        easy_mode: false,
        dest: None,
        from_source: false,
        verify: false,
        quiet: false,
        no_gum: false,
        owner: None,
        repo: None,
        branch: None,
    };

    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        match arg.as_str() {
            "--version" => {
                i += 1;
                let value = require_value(argv, i, "--version")?;
                cmd.version = Some(value.to_string());
                i += 1;
            }
            "--system" => {
                cmd.system = true;
                i += 1;
            }
            "--easy-mode" => {
                cmd.easy_mode = true;
                i += 1;
            }
            "--dest" => {
                i += 1;
                let value = require_value(argv, i, "--dest")?;
                cmd.dest = Some(PathBuf::from(value));
                i += 1;
            }
            "--from-source" => {
                cmd.from_source = true;
                i += 1;
            }
            "--verify" => {
                cmd.verify = true;
                i += 1;
            }
            "--quiet" => {
                cmd.quiet = true;
                i += 1;
            }
            "--no-gum" => {
                cmd.no_gum = true;
                i += 1;
            }
            "--owner" => {
                i += 1;
                let value = require_value(argv, i, "--owner")?;
                cmd.owner = Some(value.to_string());
                i += 1;
            }
            "--repo" => {
                i += 1;
                let value = require_value(argv, i, "--repo")?;
                cmd.repo = Some(value.to_string());
                i += 1;
            }
            "--branch" => {
                i += 1;
                let value = require_value(argv, i, "--branch")?;
                cmd.branch = Some(value.to_string());
                i += 1;
            }
            other => {
                if other.starts_with('-') {
                    return Err(format!("Unknown update flag: {}", other));
                }
                return Err(format!("Unexpected update argument: {}", other));
            }
        }
    }

    Ok(cmd)
}

fn parse_report_args(argv: &[String]) -> Result<ReportArgs, String> {
    for arg in argv {
        if arg == "-h" || arg == "--help" {
            print_report_help();
            std::process::exit(0);
        }
        if arg == "-V" || arg == "--version" {
            print_version();
            std::process::exit(0);
        }
    }

    let mut args = ReportArgs::default();

    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        match arg.as_str() {
            "--sqlite" => {
                i += 1;
                let value = require_value(argv, i, "--sqlite")?;
                args.sqlite_path = value.to_string();
                i += 1;
            }
            "--latest" => {
                args.latest = true;
                i += 1;
            }
            "--run-id" => {
                i += 1;
                let value = require_value(argv, i, "--run-id")?;
                args.run_id = Some(value.to_string());
                i += 1;
            }
            "--since" => {
                i += 1;
                let value = require_value(argv, i, "--since")?;
                args.since = Some(value.to_string());
                i += 1;
            }
            "--until" => {
                i += 1;
                let value = require_value(argv, i, "--until")?;
                args.until = Some(value.to_string());
                i += 1;
            }
            "--json" => {
                args.json = true;
                i += 1;
            }
            "--top" => {
                i += 1;
                let value = require_value(argv, i, "--top")?;
                args.top = parse_usize(value, "--top")?;
                i += 1;
            }
            "--color" => {
                i += 1;
                let value = require_value(argv, i, "--color")?;
                args.color = parse_color_mode(value)?;
                i += 1;
            }
            "--no-color" => {
                args.color = ColorMode::Never;
                i += 1;
            }
            other => {
                if other.starts_with('-') {
                    return Err(format!("Unknown report flag: {}", other));
                }
                return Err(format!("Unexpected report argument: {}", other));
            }
        }
    }

    if args.latest && args.run_id.is_some() {
        return Err("--latest and --run-id are mutually exclusive".to_string());
    }

    Ok(args)
}

/// Validate option syntax without opening sources or starting an observer.
fn parse_config_check_args(argv: &[String]) -> Result<ConfigArgs, String> {
    apply_monitor_cli(argv, MonitorArgs::default())?;
    Ok(ConfigArgs {
        subcommand: ConfigSubcommand::Check {
            options: argv.to_vec(),
        },
    })
}

fn parse_config_args(argv: &[String]) -> Result<ConfigArgs, String> {
    if argv
        .first()
        .is_some_and(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        print_config_help();
        std::process::exit(0);
    }
    if argv
        .first()
        .is_some_and(|arg| matches!(arg.as_str(), "-V" | "--version"))
    {
        print_version();
        std::process::exit(0);
    }
    for index in monitor_option_indices(argv.get(1..).unwrap_or_default()) {
        let arg = &argv[index + 1];
        if arg == "-h" || arg == "--help" {
            print_config_help();
            std::process::exit(0);
        }
        if arg == "-V" || arg == "--version" {
            print_version();
            std::process::exit(0);
        }
    }

    if argv.is_empty() {
        print_config_help();
        std::process::exit(0);
    }

    let subcommand = match argv[0].as_str() {
        "check" => parse_config_check_args(&argv[1..])?.subcommand,
        "show" => {
            let mut json = false;
            let mut options = Vec::new();
            let tail = &argv[1..];
            let positions: HashSet<_> = monitor_option_indices(tail).into_iter().collect();
            let mut monitor_tail = false;
            for (index, arg) in tail.iter().enumerate() {
                if arg == "--" && positions.contains(&index) && !monitor_tail {
                    monitor_tail = true;
                } else if arg == "--json" && positions.contains(&index) && !monitor_tail {
                    json = true;
                } else {
                    options.push(arg.clone());
                }
            }
            apply_monitor_cli(&options, MonitorArgs::default())?;
            ConfigSubcommand::Show { json, options }
        }
        "paths" => {
            if argv.len() > 1 {
                return Err(format!(
                    "Unexpected argument for 'rano config paths': '{}'. Use 'rano config --help' for usage.",
                    argv[1]
                ));
            }
            ConfigSubcommand::Paths
        }
        other => {
            return Err(format!(
                "Unknown config subcommand: '{}'. Use 'rano config --help' for usage.",
                other
            ));
        }
    };

    Ok(ConfigArgs { subcommand })
}

fn parse_export_args(argv: &[String]) -> Result<ExportArgs, String> {
    for arg in argv {
        if arg == "-h" || arg == "--help" {
            print_export_help();
            std::process::exit(0);
        }
        if arg == "-V" || arg == "--version" {
            print_version();
            std::process::exit(0);
        }
    }

    let mut args = ExportArgs::default();
    let mut format_set = false;

    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        match arg.as_str() {
            "--format" => {
                i += 1;
                let value = require_value(argv, i, "--format")?;
                args.format = parse_export_format(value)?;
                format_set = true;
                i += 1;
            }
            "--sqlite" => {
                i += 1;
                let value = require_value(argv, i, "--sqlite")?;
                args.sqlite_path = value.to_string();
                i += 1;
            }
            "--since" => {
                i += 1;
                let value = require_value(argv, i, "--since")?;
                args.since = Some(value.to_string());
                i += 1;
            }
            "--until" => {
                i += 1;
                let value = require_value(argv, i, "--until")?;
                args.until = Some(value.to_string());
                i += 1;
            }
            "--run-id" => {
                i += 1;
                let value = require_value(argv, i, "--run-id")?;
                args.run_id = Some(value.to_string());
                i += 1;
            }
            "--provider" => {
                i += 1;
                let value = require_value(argv, i, "--provider")?;
                args.providers.push(value.to_string());
                i += 1;
            }
            "--domain" => {
                i += 1;
                let value = require_value(argv, i, "--domain")?;
                args.domain_patterns.push(value.to_string());
                i += 1;
            }
            "--fields" => {
                i += 1;
                let value = require_value(argv, i, "--fields")?;
                args.fields = Some(parse_fields_list(value)?);
                i += 1;
            }
            "--no-header" => {
                args.no_header = true;
                i += 1;
            }
            "--output" | "-o" => {
                i += 1;
                let value = require_value(argv, i, "--output")?;
                args.output = Some(PathBuf::from(value));
                i += 1;
            }
            other => {
                if other.starts_with('-') {
                    return Err(format!("Unknown export flag: {}", other));
                }
                return Err(format!("Unexpected export argument: {}", other));
            }
        }
    }

    if !format_set {
        return Err("--format is required (use csv or jsonl)".to_string());
    }

    Ok(args)
}

fn parse_diff_args(argv: &[String]) -> Result<DiffArgs, String> {
    for arg in argv {
        if arg == "-h" || arg == "--help" {
            print_diff_help();
            std::process::exit(0);
        }
        if arg == "-V" || arg == "--version" {
            print_version();
            std::process::exit(0);
        }
    }

    let mut args = DiffArgs::default();
    let mut old_set = false;
    let mut new_set = false;

    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        match arg.as_str() {
            "--old" => {
                i += 1;
                let value = require_value(argv, i, "--old")?;
                args.old_id = value.to_string();
                old_set = true;
                i += 1;
            }
            "--new" => {
                i += 1;
                let value = require_value(argv, i, "--new")?;
                args.new_id = value.to_string();
                new_set = true;
                i += 1;
            }
            "--sqlite" => {
                i += 1;
                let value = require_value(argv, i, "--sqlite")?;
                args.sqlite_path = value.to_string();
                i += 1;
            }
            "--threshold" => {
                i += 1;
                let value = require_value(argv, i, "--threshold")?;
                args.threshold_pct = value
                    .parse::<f64>()
                    .map_err(|_| "Invalid --threshold value".to_string())?;
                if !args.threshold_pct.is_finite() || !(0.0..=100.0).contains(&args.threshold_pct) {
                    return Err("--threshold must be finite and between 0 and 100".to_string());
                }
                i += 1;
            }
            "--json" => {
                args.json = true;
                i += 1;
            }
            "--color" => {
                i += 1;
                let value = require_value(argv, i, "--color")?;
                args.color = parse_color_mode(value)?;
                i += 1;
            }
            "--no-color" => {
                args.color = ColorMode::Never;
                i += 1;
            }
            other => {
                if other.starts_with('-') {
                    return Err(format!("Unknown diff flag: {}", other));
                }
                return Err(format!("Unexpected diff argument: {}", other));
            }
        }
    }

    if !old_set {
        return Err("--old <run-id> is required".to_string());
    }
    if !new_set {
        return Err("--new <run-id> is required".to_string());
    }

    Ok(args)
}

fn parse_status_args(argv: &[String]) -> Result<StatusArgs, String> {
    for arg in argv {
        if arg == "-h" || arg == "--help" {
            print_status_help();
            std::process::exit(0);
        }
        if arg == "-V" || arg == "--version" {
            print_version();
            std::process::exit(0);
        }
    }

    let mut args = StatusArgs::default();
    // Default to one_line since this is the primary use case
    args.one_line = true;

    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        match arg.as_str() {
            "--one-line" => {
                args.one_line = true;
                i += 1;
            }
            "--format" => {
                i += 1;
                let value = require_value(argv, i, "--format")?;
                args.format = Some(value.to_string());
                i += 1;
            }
            "--sqlite" => {
                i += 1;
                let value = require_value(argv, i, "--sqlite")?;
                args.sqlite_path = value.to_string();
                i += 1;
            }
            other => {
                if other.starts_with('-') {
                    return Err(format!("Unknown status flag: {}", other));
                }
                return Err(format!("Unexpected status argument: {}", other));
            }
        }
    }

    Ok(args)
}

/// Minimum accepted value for --pcap-cache-max / `pcap_cache_max` config key.
const PCAP_CACHE_MIN_ENTRIES: usize = 100;

/// Validate and store a pcap interface name from CLI or config sources.
fn set_pcap_interface(args: &mut MonitorArgs, value: &str, source: &str) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{source} must be a non-empty interface name"));
    }
    args.pcap_interface = Some(trimmed.to_string());
    Ok(())
}
/// Build pcap capture options from parsed monitor arguments.
fn pcap_options_from_args(args: &MonitorArgs) -> pcap_capture::PcapOptions {
    pcap_capture::PcapOptions {
        interface: args.pcap_interface.clone(),
    }
}

fn require_value<'a>(argv: &'a [String], index: usize, flag: &str) -> Result<&'a str, String> {
    argv.get(index)
        .map(|v| v.as_str())
        .ok_or_else(|| format!("Missing value for {}", flag))
}

fn parse_u64(value: &str, flag: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .map_err(|_| format!("'{flag}' must be a non-negative integer"))
}

fn parse_usize(value: &str, flag: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .map_err(|_| format!("'{flag}' must be a non-negative integer"))
}

fn parse_domain_mode(value: &str) -> Result<DomainMode, String> {
    match value.to_lowercase().as_str() {
        "auto" => Ok(DomainMode::Auto),
        "ptr" => Ok(DomainMode::Ptr),
        "pcap" => Ok(DomainMode::Pcap),
        _ => Err("domain_mode must be one of [auto, ptr, pcap]".to_string()),
    }
}

fn parse_color_mode(value: &str) -> Result<ColorMode, String> {
    match value.to_lowercase().as_str() {
        "auto" => Ok(ColorMode::Auto),
        "always" => Ok(ColorMode::Always),
        "never" => Ok(ColorMode::Never),
        _ => Err("Invalid --color (use auto|always|never)".to_string()),
    }
}

fn parse_log_format(value: &str) -> Result<LogFormat, String> {
    match value.to_lowercase().as_str() {
        "auto" => Ok(LogFormat::Auto),
        "pretty" => Ok(LogFormat::Pretty),
        "json" => Ok(LogFormat::Json),
        _ => Err("Invalid --log-format (use auto|pretty|json)".to_string()),
    }
}

fn parse_export_format(value: &str) -> Result<ExportFormat, String> {
    match value.to_lowercase().as_str() {
        "csv" => Ok(ExportFormat::Csv),
        "jsonl" => Ok(ExportFormat::Jsonl),
        _ => Err("Invalid --format (use csv|jsonl)".to_string()),
    }
}

fn parse_theme(value: &str) -> Result<Theme, String> {
    match value.to_lowercase().as_str() {
        "vivid" => Ok(Theme::Vivid),
        "mono" => Ok(Theme::Mono),
        "colorblind" => Ok(Theme::Colorblind),
        _ => Err("Invalid --theme (use vivid|mono|colorblind)".to_string()),
    }
}

fn parse_fields_list(value: &str) -> Result<Vec<String>, String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for part in value.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lowered = trimmed.to_lowercase();
        if seen.insert(lowered.clone()) {
            out.push(lowered);
        }
    }
    if out.is_empty() {
        return Err("--fields must include at least one field".to_string());
    }
    Ok(out)
}

fn parse_stats_view(value: &str) -> Result<StatsView, String> {
    match value.to_lowercase().as_str() {
        "provider" => Ok(StatsView::Provider),
        "domain" => Ok(StatsView::Domain),
        "port" => Ok(StatsView::Port),
        "process" => Ok(StatsView::Process),
        _ => Err(
            "stats_view contains invalid value (valid: provider, domain, port, process)"
                .to_string(),
        ),
    }
}

fn find_config_flag(argv: &[String]) -> ConfigPaths {
    let mut config_path = None;
    let mut toml_path = None;
    let mut use_config = true;
    for i in monitor_option_indices(argv) {
        match argv[i].as_str() {
            "--config" => {
                if let Some(path) = argv.get(i + 1) {
                    config_path = Some(PathBuf::from(path));
                }
            }
            "--config-toml" => {
                if let Some(path) = argv.get(i + 1) {
                    toml_path = Some(PathBuf::from(path));
                }
            }
            "--no-config" => {
                use_config = false;
            }
            _ => {}
        }
    }
    ConfigPaths {
        kv_path: config_path,
        toml_path,
        use_config,
    }
}

fn find_preset_flags(argv: &[String]) -> Vec<String> {
    let mut presets = Vec::new();
    for i in monitor_option_indices(argv) {
        if argv[i] == "--preset" {
            if let Some(name) = argv.get(i + 1) {
                presets.push(name.to_string());
            }
        }
    }
    presets
}

fn monitor_option_indices(argv: &[String]) -> Vec<usize> {
    let mut indices = Vec::new();
    let mut index = 0;
    while index < argv.len() {
        indices.push(index);
        let flag = argv[index].as_str();
        let bare = matches!(
            flag,
            "-h" | "--help"
                | "-V"
                | "--version"
                | "--list-presets"
                | "--no-config"
                | "--no-descendants"
                | "--json"
                | "--summary-only"
                | "--pcap"
                | "--no-dns"
                | "--include-udp"
                | "--no-udp"
                | "--include-listening"
                | "--show-ancestry"
                | "--once"
                | "--no-color"
                | "--no-sqlite"
                | "--no-banner"
                | "--alert-unknown-domain"
                | "--alert-bell"
                | "--no-alerts"
        );
        let consumes_value = if flag == "--redact-cmdline" {
            argv.get(index + 1)
                .is_some_and(|value| matches!(value.as_str(), "off" | "secrets" | "all"))
        } else {
            flag.starts_with('-') && !bare
        };
        index += if consumes_value { 2 } else { 1 };
    }
    indices
}

fn default_config_path() -> Option<PathBuf> {
    xdg_config_home().map(|dir| dir.join("rano/config.conf"))
}

fn selected_config_path(config: &ConfigPaths) -> Result<Option<PathBuf>, String> {
    if !config.use_config {
        return Ok(None);
    }
    let selected = if let Some(path) = &config.kv_path {
        Some((path.clone(), "--config"))
    } else if let Ok(value) = env::var("RANO_CONFIG") {
        if value.trim().is_empty() {
            return Err("RANO_CONFIG is set but empty".to_string());
        }
        Some((PathBuf::from(value.trim()), "RANO_CONFIG"))
    } else {
        None
    };
    if let Some((path, source)) = selected {
        if !path.is_file() {
            return Err(format!(
                "{source} path not found or not a regular file: {}",
                path.display()
            ));
        }
        return Ok(Some(path));
    }
    Ok(default_config_path().filter(|path| path.exists()))
}

fn apply_config_file(path: &Path, args: &mut MonitorArgs) -> Result<(), String> {
    let contents = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read config {}: {}", path.display(), e))?;
    let mut keys = HashSet::new();
    for (idx, line) in contents.lines().enumerate() {
        let raw = line.split('#').next().unwrap_or("").trim();
        if raw.is_empty() {
            continue;
        }
        let mut parts = raw.splitn(2, '=');
        let key = parts.next().unwrap_or("").trim();
        let value = parts.next().unwrap_or("").trim();
        if key.is_empty() {
            return Err(format!("{}:{}: missing key", path.display(), idx + 1));
        }
        if value.is_empty() {
            return Err(format!(
                "Config parse error at line {}: missing value for '{}'",
                idx + 1,
                key
            ));
        }
        if keys.insert(key.to_string()) {
            clear_config_list(key, args);
        }
        if !apply_config_value(key, value, args)
            .map_err(|error| format!("{}:{}: {error}", path.display(), idx + 1))?
        {
            args.warnings.push(format!(
                "unknown key '{}' in config {}",
                key,
                path.display()
            ));
        } else {
            record_config_origin(key, &path.display().to_string(), args);
        }
    }
    let mut keys: Vec<_> = keys.into_iter().collect();
    keys.sort();
    args.config_sources.push(ConfigSource {
        kind: "kv",
        origin: path.display().to_string(),
        keys,
        provider_mode: None,
    });
    Ok(())
}

fn push_list_value(target: &mut Vec<String>, value: &str) {
    for part in value.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            target.push(trimmed.to_string());
        }
    }
}

fn push_stats_views(target: &mut Vec<StatsView>, value: &str) -> Result<(), String> {
    for part in value.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let view = parse_stats_view(trimmed)?;
        target.push(view);
    }
    Ok(())
}

fn parse_bool(value: &str) -> Result<bool, String> {
    match value.to_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err("must be a boolean (true/false/yes/no/on/off/1/0)".to_string()),
    }
}

fn load_provider_matcher(config: &ConfigPaths) -> Result<ProviderResolution, String> {
    let mut notes = Vec::new();
    let mut sources = Vec::new();
    if !config.use_config {
        return Ok(ProviderResolution {
            matcher: ProviderMatcher::default(),
            notes,
            sources,
        });
    }

    let (paths, mut path_notes) = provider_config_paths(config);
    if !path_notes.is_empty() {
        return Err(path_notes.join("; "));
    }
    notes.append(&mut path_notes);

    let mut matcher = ProviderMatcher::default();
    for path in paths {
        let contents = fs::read_to_string(&path).map_err(|error| {
            format!(
                "provider config: failed to read {}: {error}",
                path.display()
            )
        })?;
        let validation = config_validation::validate_toml_contents(&path, &contents);
        if !validation.is_valid() {
            return Err(validation
                .errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; "));
        }
        notes.extend(validation.warnings.iter().map(ToString::to_string));
        let parsed: TomlConfig = toml::from_str(&contents)
            .map_err(|_| format!("TOML parse error in {}", path.display()))?;

        let Some(providers) = parsed.providers else {
            sources.push(ConfigSource {
                kind: "providers",
                origin: path.display().to_string(),
                keys: Vec::new(),
                provider_mode: None,
            });
            continue;
        };

        let mode = providers
            .mode
            .as_deref()
            .map(parse_provider_mode)
            .transpose()?
            .unwrap_or(ProviderMode::Merge);
        let mut keys = Vec::new();
        if providers
            .mode
            .as_deref()
            .is_some_and(|mode| mode.eq_ignore_ascii_case("replace"))
        {
            keys.extend(
                [
                    "providers.anthropic",
                    "providers.openai",
                    "providers.google",
                ]
                .map(str::to_string),
            );
        } else {
            if providers.anthropic.is_some() {
                keys.push("providers.anthropic".to_string());
            }
            if providers.openai.is_some() {
                keys.push("providers.openai".to_string());
            }
            if providers.google.is_some() {
                keys.push("providers.google".to_string());
            }
        }
        apply_provider_config(&mut matcher, providers)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        sources.push(ConfigSource {
            kind: "providers",
            origin: path.display().to_string(),
            keys,
            provider_mode: Some(mode),
        });
    }

    Ok(ProviderResolution {
        matcher,
        notes,
        sources,
    })
}

fn provider_config_paths(config: &ConfigPaths) -> (Vec<PathBuf>, Vec<String>) {
    let mut notes = Vec::new();
    let mut paths = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    for candidate in default_provider_config_paths() {
        if candidate.exists() {
            push_unique_path(&mut paths, &mut seen, candidate);
        }
    }

    if let Some(path) = config.toml_path.as_ref() {
        if path.exists() {
            push_unique_path(&mut paths, &mut seen, path.clone());
        } else {
            notes.push(format!(
                "provider config: --config-toml path not found: {}",
                path.display()
            ));
        }
    }

    if let Ok(env_path) = env::var("RANO_CONFIG_TOML") {
        let trimmed = env_path.trim();
        if trimmed.is_empty() {
            notes.push("provider config: RANO_CONFIG_TOML is set but empty".to_string());
        } else {
            let candidate = PathBuf::from(trimmed);
            if candidate.exists() {
                push_unique_path(&mut paths, &mut seen, candidate);
            } else {
                notes.push(format!(
                    "provider config: RANO_CONFIG_TOML path not found: {}",
                    candidate.display()
                ));
            }
        }
    }

    (paths, notes)
}

fn default_provider_config_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(home) = home_dir() {
        paths.push(home.join(".rano.toml"));
    }
    if let Some(config_dir) = xdg_config_home() {
        paths.push(config_dir.join("rano").join("rano.toml"));
    }
    if let Ok(cwd) = env::current_dir() {
        paths.push(cwd.join("rano.toml"));
    }
    paths
}

fn push_unique_path(paths: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>, path: PathBuf) {
    if !seen.insert(path.clone()) {
        paths.retain(|previous| previous != &path);
    }
    paths.push(path);
}

fn xdg_config_home() -> Option<PathBuf> {
    if let Ok(path) = env::var("XDG_CONFIG_HOME") {
        if !path.trim().is_empty() {
            return Some(PathBuf::from(path));
        }
    }
    home_dir().map(|home| home.join(".config"))
}

fn home_dir() -> Option<PathBuf> {
    env::var("HOME").ok().map(PathBuf::from)
}

fn apply_provider_config(
    matcher: &mut ProviderMatcher,
    config: ProvidersConfig,
) -> Result<(), String> {
    let mode = match config.mode.as_deref() {
        Some(value) => parse_provider_mode(value)?,
        None => ProviderMode::Merge,
    };

    if mode == ProviderMode::Replace {
        *matcher = ProviderMatcher {
            anthropic: Vec::new(),
            openai: Vec::new(),
            google: Vec::new(),
        };
    }

    if let Some(patterns) = config.anthropic {
        let normalized = normalize_patterns(patterns);
        matcher.anthropic = merge_patterns(matcher.anthropic.clone(), normalized, mode);
    }
    if let Some(patterns) = config.openai {
        let normalized = normalize_patterns(patterns);
        matcher.openai = merge_patterns(matcher.openai.clone(), normalized, mode);
    }
    if let Some(patterns) = config.google {
        let normalized = normalize_patterns(patterns);
        matcher.google = merge_patterns(matcher.google.clone(), normalized, mode);
    }

    Ok(())
}

fn merge_patterns(mut base: Vec<String>, mut add: Vec<String>, mode: ProviderMode) -> Vec<String> {
    if mode == ProviderMode::Replace {
        return add;
    }
    let mut seen: HashSet<String> = base.iter().cloned().collect();
    for item in add.drain(..) {
        if seen.insert(item.clone()) {
            base.push(item);
        }
    }
    base
}

fn normalize_patterns(input: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in input {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lowered = trimmed.to_lowercase();
        if seen.insert(lowered.clone()) {
            out.push(lowered);
        }
    }
    out
}

fn parse_provider_mode(value: &str) -> Result<ProviderMode, String> {
    match value.to_lowercase().as_str() {
        "merge" => Ok(ProviderMode::Merge),
        "replace" => Ok(ProviderMode::Replace),
        _ => Err("Invalid providers.mode: must be one of [merge, replace]".to_string()),
    }
}

fn top_level_help_text() -> &'static str {
    "rano - AI CLI network observer\n\n\
USAGE:\n  rano [options]\n  rano report [options]\n  rano export [options]\n  rano diff --old <id> --new <id> [options]\n  rano status [options]\n  rano config <subcommand>\n  rano update [options]\n\n\
COMMANDS:\n  report    Query SQLite event history (use --help for details)\n  export    Export SQLite event history\n  diff      Compare two monitoring sessions\n  status    One-line status for shell prompt integration\n  config    Validate and inspect configuration\n  update    Update the rano binary\n\n\
OPTIONS:\n\
  --pattern <str>           Process name or cmdline substring to match (repeatable)\n\
  --exclude-pattern <str>   Exclude processes matching substring (repeatable)\n\
  --pid <pid>               Monitor a specific PID (repeatable)\n\
  --no-descendants          Do not include descendant processes\n\
  --interval-ms <ms>        Poll interval (default: 1000)\n\
  --json                    Emit JSON lines to stdout\n\
  --summary-only            Suppress live events, show summary only\n\
  --domain-mode <mode>      auto|ptr|pcap (default: auto)\n\
  --pcap                    Force pcap mode (falls back with warning)\n\
  --pcap-interface <name>   Capture interface for pcap mode (default: auto)\n\
  --pcap-cache-max <n>      DNS/SNI cache cap, >= 100 (default: 10000)\n\
  --no-dns                  Disable PTR lookups\n\
  --include-udp             Include UDP sockets (default: true)\n\
  --no-udp                  Disable UDP sockets\n\
  --include-listening       Include listening TCP sockets\n\
  --show-ancestry           Include process ancestry chain in output\n\
  --log-file <path>         Append output to log file\n\
  --log-dir <path>          Write per-run log files into directory\n\
  --log-format <fmt>        auto|pretty|json for log files (default: auto)\n\
  --once                    Emit a single poll and exit\n\
  --color <mode>            auto|always|never (default: auto)\n\
  --no-color                Disable ANSI color\n\
  --theme <name>            vivid|mono|colorblind (default: vivid)\n\
  --sqlite <path>           SQLite file for persistent logging\n\
  --no-sqlite               Disable SQLite logging\n\
  --db-batch-size <n>       SQLite batch size (events per transaction)\n\
  --db-flush-ms <ms>        SQLite flush interval in ms\n\
  --db-queue-max <n>        SQLite queue capacity (events)\n\
  --stats-interval-ms <ms>  Live stats interval (0 disables)\n\
  --stats-width <n>         ASCII bar width\n\
  --stats-top <n>           Top-N domains/IPs in stats/summary\n\
  --stats-view <name>       Stats view: provider|domain|port|process (repeatable)\n\
  --stats-cycle-ms <ms>     Rotate stats views at this interval (0 disables)\n\
  --session-name <name>     Override auto-generated session name\n\
  --no-banner               Suppress startup banner\n\n\
ALERT OPTIONS:\n\
  --alert-domain <pattern>       Alert on domains matching glob pattern (repeatable)\n\
  --alert-max-connections <n>    Alert when total active connections reach N\n\
  --alert-max-per-provider <n>   Alert when any provider reaches N connections\n\
  --alert-duration-ms <ms>       Alert on connections lasting longer than N ms\n\
  --alert-unknown-domain         Alert on connections to unresolved domains\n\
  --alert-bell                   Ring terminal bell on alerts\n\
  --alert-cooldown-ms <ms>       Suppress duplicate alerts within window (default: 10000)\n\
  --no-alerts                    Disable all alerting\n\n\
RETRY DETECTION:\n\
  --retry-threshold <n>          Connections in window to trigger warning (default: 3)\n\
  --retry-window-ms <ms>         Retry detection window in ms (default: 60000)\n\n\
SECRETS & PRIVACY:\n\
  --redact-cmdline [mode]        Mask cmdlines in durable stores (SQLite, log\n\
                                 files, exports): off|secrets|all (bare flag\n\
                                 = secrets; default: off). Attribution and\n\
                                 live display always see the original.\n\n\
  --preset <name>           Load named preset (repeatable, merged in order)\n\
  --list-presets            List available presets and exit\n\
  --config <path>           Load config file (key=value format)\n\
  --config-toml <path>      Load provider config (TOML)\n\
  --no-config               Ignore config files\n\
  -h, --help                Show this help\n\
  -V, --version             Show version\n\n\
EXAMPLES:\n\
  rano --preset audit                                   # Use audit preset\n\
  rano --preset quiet --preset audit                    # Merge presets\n\
  rano --alert-domain '*.evil.com' --alert-max-connections 100\n\
  rano --pattern claude --alert-unknown-domain\n"
}

fn print_help() {
    println!("{}", top_level_help_text());
}

fn print_update_help() {
    println!(
        "rano update - update the binary\n\nUSAGE:\n  rano update [options]\n\nOPTIONS:\n  --version <v>     Install a specific version (e.g., v0.2.0)\n  --system          Install system-wide (/usr/local/bin)\n  --easy-mode       Auto-update PATH in shell rc files\n  --dest <path>     Install destination directory\n  --from-source     Build from source instead of downloading binaries\n  --verify          Verify installation after update\n  --quiet           Suppress non-error output\n  --no-gum          Disable gum formatting in installer\n  --owner <owner>   GitHub owner/org override\n  --repo <repo>     GitHub repo override\n  --branch <name>   GitHub branch (default: main)\n  -h, --help        Show this help\n  -V, --version     Show version\n"
    );
}

fn print_report_help() {
    println!(
        "rano report - query SQLite event history\n\n\
USAGE:\n  rano report [options]\n\n\
OPTIONS:\n\
  --sqlite <path>   SQLite database path (default: observer.sqlite)\n\
  --latest          Report on most recent session\n\
  --run-id <id>     Report on specific session by run_id\n\
  --since <ts>      Start of time range (RFC3339, date, or relative like 1h/24h/7d)\n\
  --until <ts>      End of time range (RFC3339, exclusive)\n\
  --json            Output as JSON\n\
  --top <n>         Limit top-N entries (default: 10)\n\
  --color <mode>    Color output: auto|always|never (default: auto)\n\
  --no-color        Disable color output\n\
  -h, --help        Show this help\n\
  -V, --version     Show version\n\n\
EXAMPLES:\n\
  rano report --latest                # Most recent session\n\
  rano report --since 24h             # Last 24 hours\n\
  rano report --run-id xyz --json     # Specific session as JSON\n"
    );
}

fn print_export_help() {
    println!(
        "rano export - export SQLite event history\n\n\
USAGE:\n  rano export [options]\n\n\
OPTIONS:\n\
  --format <fmt>    Output format: csv|jsonl (required)\n\
  --sqlite <path>   SQLite database path (default: observer.sqlite)\n\
  --since <ts>      Start of time range (RFC3339, date, or relative like 1h/24h/7d)\n\
  --until <ts>      End of time range (RFC3339, exclusive)\n\
  --run-id <id>     Export specific session by run_id\n\
  --provider <name> Filter by provider (repeatable)\n\
  --domain <glob>   Filter by domain glob pattern (repeatable)\n\
  --fields <list>   Comma-separated field list override\n\
  --no-header       Omit header row (CSV only)\n\
  --output <path>   Output file (default: stdout)\n\
  -o <path>         Shorthand for --output\n\
  -h, --help        Show this help\n\
  -V, --version     Show version\n\n\
EXAMPLES:\n\
  rano export --format csv\n\
  rano export --format jsonl --since 24h\n\
  rano export --format csv --fields ts,provider,remote_ip,domain\n"
    );
}

fn print_config_help() {
    println!(
        "rano config - validate and inspect configuration\n\n\
USAGE:\n  rano config <subcommand> [options]\n\n\
SUBCOMMANDS:\n\
  check [options]    Validate all configuration sources\n\
    Monitor options are accepted, including --config, --config-toml,\n\
    ordered --preset flags and --no-config. Selected source errors fail.\n\
  show [--json] [monitor options]  Display effective settings and origins\n\
    --json formats this output; use -- --json to inspect JSON monitoring.\n\
  paths              Show config file search locations\n\n\
OPTIONS:\n\
  -h, --help        Show this help\n\
  -V, --version     Show version\n\n\
EXAMPLES:\n\
  rano config check                # Validate all config files\n\
  rano config check --config-toml custom.toml  # Check the same merged sources\n\
  rano config show                 # Show resolved config\n\
  rano config show --json          # Show config as JSON\n\
  rano config show --json --preset live --interval-ms 100  # Inspect overrides\n\
  rano config paths                # List config search paths\n"
    );
}

fn print_diff_help() {
    println!(
        "rano diff - compare two monitoring sessions\n\n\
USAGE:\n  rano diff --old <id> --new <id> [options]\n\n\
OPTIONS:\n\
  --old <id>        Run ID or session name for baseline session (required)\n\
  --new <id>        Run ID or session name for comparison session (required)\n\
  --sqlite <path>   SQLite database path (default: observer.sqlite)\n\
  --threshold <N>   Percentage change threshold for 'significant' (default: 50)\n\
  --json            Output in JSON format\n\
  --color <mode>    Color output: auto|always|never (default: auto)\n\
  --no-color        Disable color output\n\
  -h, --help        Show this help\n\
  -V, --version     Show version\n\n\
OUTPUT SECTIONS:\n\
  New domains       Domains in new session but not in old\n\
  Removed domains   Domains in old session but not in new\n\
  Changed domains   Domains with count change exceeding threshold\n\
  New processes     Process names that appeared in new session\n\
  Provider changes  Significant count changes per provider\n\n\
EXAMPLES:\n\
  rano diff --old abc123 --new def456\n\
  rano diff --old morning-claude-audit-2026-01-20 --new afternoon-claude-audit-2026-01-20\n\
  rano diff --old abc123 --new def456 --threshold 25 --json\n"
    );
}

fn print_status_help() {
    println!(
        "rano status - one-line status for shell prompt integration\n\n\
USAGE:\n  rano status [options]\n\n\
OPTIONS:\n\
  --one-line        Output compact format for prompt embedding (default)\n\
  --format <tpl>    Custom format template string\n\
  --sqlite <path>   SQLite database path (default: observer.sqlite)\n\
  -h, --help        Show this help\n\
  -V, --version     Show version\n\n\
TEMPLATE VARIABLES:\n\
  {{active}}        Fresh observed endpoint count (zero when unavailable)\n\
  {{state}}         fresh/ended/stale/degraded/unverified/unavailable\n\
  {{total}}         Historical connection observations this session\n\
  {{anthropic}}     Historical Anthropic connection observations\n\
  {{openai}}        Historical OpenAI connection observations\n\
  {{google}}        Historical Google connection observations\n\
  {{session_name}}  Current session name (if available)\n\n\
DEFAULT FORMAT:\n\
  {}\n\n\
EXAMPLES:\n\
  rano status                              # Default one-line format\n\
  rano status --format '{{active}}/{{total}}'    # Custom format\n\
  rano status --sqlite /tmp/rano.sqlite    # Custom database\n\n\
SHELL INTEGRATION:\n\
  # Bash PS1:\n\
  PS1='$(rano status 2>/dev/null) \\$ '\n\
  # Starship/Zsh:\n\
  RPROMPT='$(rano status 2>/dev/null)'\n",
        STATUS_DEFAULT_FORMAT
    );
}

fn print_version() {
    println!("rano {}", env!("CARGO_PKG_VERSION"));
}

fn resolve_color_mode(mode: ColorMode) -> bool {
    match mode {
        ColorMode::Auto => stdout_is_tty(),
        ColorMode::Always => true,
        ColorMode::Never => false,
    }
}

fn resolve_stats_width(args: &MonitorArgs) -> usize {
    if args.stats_width_set {
        return args.stats_width.max(1);
    }
    if stdout_is_tty() {
        if let Ok(columns) = env::var("COLUMNS") {
            if let Ok(cols) = columns.trim().parse::<usize>() {
                let width = cols.saturating_sub(40).clamp(20, 80);
                return width.max(1);
            }
        }
    }
    args.stats_width.max(1)
}

fn stdout_is_tty() -> bool {
    #[cfg(unix)]
    unsafe {
        libc::isatty(libc::STDOUT_FILENO) == 1
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn paint(text: &str, color: Option<AnsiColor>, bold: bool, dim: bool, enabled: bool) -> String {
    if !enabled {
        return text.to_string();
    }
    let mut codes: Vec<&str> = Vec::new();
    if let Some(c) = color {
        codes.push(c.code());
    }
    if bold {
        codes.push("1");
    }
    if dim {
        codes.push("2");
    }
    if codes.is_empty() {
        return text.to_string();
    }
    format!("\x1b[{}m{}\x1b[0m", codes.join(";"), text)
}

/// Render an external value as one literal display field. Escape before adding
/// our own terminal styling, leaving the original value intact in SQLite/JSON.
/// Bidi controls and Unicode line separators can also forge the visible record
/// order even though Rust does not classify them as control characters.
fn display_text(value: &str) -> std::borrow::Cow<'_, str> {
    fn unsafe_display_char(ch: char) -> bool {
        ch.is_control()
            || matches!(
                ch,
                '\\' | '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            )
    }
    if !value.chars().any(unsafe_display_char) {
        return std::borrow::Cow::Borrowed(value);
    }
    use std::fmt::Write as _;

    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            ch if unsafe_display_char(ch) => {
                // Writing into a String cannot fail.
                let _ = write!(escaped, "\\u{{{:x}}}", ch as u32);
            }
            ch => escaped.push(ch),
        }
    }
    std::borrow::Cow::Owned(escaped)
}

fn default_patterns() -> Vec<String> {
    vec![
        "claude".to_string(),
        "codex".to_string(),
        "gemini".to_string(),
    ]
}

fn resolve_domain_mode(args: &MonitorArgs) -> (DomainMode, Option<String>) {
    let wants_pcap = args.pcap || matches!(args.domain_mode, DomainMode::Pcap);
    if wants_pcap {
        if !pcap_capture::pcap_supported() {
            return (
                DomainMode::Ptr,
                Some("pcap feature not enabled; falling back to PTR.".to_string()),
            );
        }
        return (DomainMode::Pcap, None);
    }

    match args.domain_mode {
        DomainMode::Auto => (DomainMode::Ptr, None),
        DomainMode::Ptr => (DomainMode::Ptr, None),
        DomainMode::Pcap => (
            // Reaching this arm means the caller wanted pcap but capture init failed
            // upstream; degrade to PTR with an explanation rather than silently.
            DomainMode::Ptr,
            Some("pcap capture requested; falling back to PTR.".to_string()),
        ),
    }
}

fn pcap_permission_hint(err: &str) -> Option<&'static str> {
    let lower = err.to_lowercase();
    if lower.contains("permission")
        || lower.contains("denied")
        || lower.contains("not permitted")
        // libpcap words unprivileged socket-creation failures this way instead of
        // EPERM-style: "Attempt to create packet socket failed - CAP_NET_RAW may
        // be required".
        || lower.contains("cap_net_raw")
    {
        Some("pcap capture requires elevated privileges (sudo or CAP_NET_RAW).")
    } else {
        None
    }
}

fn setup_signal_handler() {
    #[cfg(unix)]
    unsafe {
        extern "C" fn handle(_sig: i32) {
            RUNNING.store(false, Ordering::SeqCst);
        }
        libc::signal(libc::SIGINT, handle as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle as *const () as libc::sighandler_t);
    }
}

fn hostname() -> String {
    if let Ok(name) = env::var("HOSTNAME") {
        if !name.trim().is_empty() {
            return name;
        }
    }
    if let Ok(contents) = fs::read_to_string("/etc/hostname") {
        let trimmed = contents.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    // macOS has no /etc/hostname.
    let mut name = [0u8; 256];
    // SAFETY: `name` provides `name.len()` writable bytes; gethostname NUL-terminates
    // a name that fits.
    if unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len()) } == 0 {
        if let Ok(name) = CStr::from_bytes_until_nul(&name) {
            let name = name.to_string_lossy();
            if !name.trim().is_empty() {
                return name.trim().to_string();
            }
        }
    }
    "unknown".to_string()
}

fn now_rfc3339() -> String {
    system_time_to_rfc3339(SystemTime::now())
}

fn system_time_to_rfc3339(t: SystemTime) -> String {
    let dur = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let raw: libc::time_t = dur.as_secs() as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    #[cfg(unix)]
    unsafe {
        libc::gmtime_r(&raw, &mut tm);
    }
    #[cfg(not(unix))]
    unsafe {
        libc::gmtime_s(&mut tm, &raw);
    }
    let year = tm.tm_year + 1900;
    let mon = tm.tm_mon + 1;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec
    )
}

fn banner(
    args: &MonitorArgs,
    domain_label: &str,
    notes: &[String],
    style: OutputStyle,
    log_writer: &Option<Arc<LogWriter>>,
) {
    let patterns = if args.patterns.is_empty() {
        "claude, codex, gemini".to_string()
    } else {
        args.patterns.join(", ")
    };
    let headline = paint("rano", style.accent(), true, false, style.color);
    let line = format!(
        "{} patterns=[{}] interval={}ms json={} domain={} udp={} listening={} once={} sqlite={} stats={}ms log_file={} log_dir={}",
        headline,
        display_text(&patterns),
        args.interval_ms,
        args.json,
        domain_label,
        args.include_udp,
        args.include_listening,
        args.once,
        display_text(if args.no_sqlite {
            "disabled"
        } else {
            &args.sqlite_path
        }),
        args.stats_interval_ms,
        display_text(
            &args
                .log_file
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "-".to_string())
        ),
        display_text(
            &args
                .log_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "-".to_string())
        ),
    );

    if args.json {
        monitor_eprintln!("{}", strip_ansi(&line));
    } else {
        monitor_println!("{}", line);
    }

    for note in notes {
        let warning = format!("warning: {}", display_text(note));
        if args.json {
            monitor_eprintln!("{}", warning);
        } else {
            monitor_println!(
                "{}",
                paint(
                    &warning,
                    Some(AnsiColor::BrightYellow),
                    true,
                    false,
                    style.color
                )
            );
        }
        if let Some(writer) = log_writer.as_ref() {
            writer.warning(&format!("warning: {}", note));
        }
    }
}

fn log_format_for_output(json_mode: bool, log_format: LogFormat) -> LogFormat {
    match log_format {
        LogFormat::Auto => {
            if json_mode {
                LogFormat::Json
            } else {
                LogFormat::Pretty
            }
        }
        other => other,
    }
}

// --- Alert System Functions ---

/// Check if an alert should be emitted (respecting cooldown).
fn should_emit_alert(state: &mut AlertState, sig: &AlertSignature, cooldown_ms: u64) -> bool {
    let now = Instant::now();
    state.expire(now, Duration::from_millis(cooldown_ms));
    if cooldown_ms > 0 {
        if state.cooling.contains(sig) {
            state.suppressed_count += 1;
            return false;
        }
        let signature = Rc::new(sig.clone());
        state.cooling.insert(Rc::clone(&signature));
        state.emitted.push_back((now, signature));
    }
    state.alert_count += 1;
    true
}

/// Simple glob pattern match (supports * and ?).
fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern = pattern.to_lowercase();
    let text = text.to_lowercase();
    glob_match_impl(pattern.as_bytes(), text.as_bytes())
}

fn glob_match_impl(pattern: &[u8], text: &[u8]) -> bool {
    let mut p_idx = 0;
    let mut t_idx = 0;
    let mut star_p_idx: Option<usize> = None;
    let mut star_t_idx: usize = 0;

    while t_idx < text.len() {
        if p_idx < pattern.len() && (pattern[p_idx] == b'?' || pattern[p_idx] == text[t_idx]) {
            p_idx += 1;
            t_idx += 1;
        } else if p_idx < pattern.len() && pattern[p_idx] == b'*' {
            star_p_idx = Some(p_idx);
            star_t_idx = t_idx;
            p_idx += 1;
        } else if let Some(sp) = star_p_idx {
            p_idx = sp + 1;
            star_t_idx += 1;
            t_idx = star_t_idx;
        } else {
            return false;
        }
    }

    while p_idx < pattern.len() && pattern[p_idx] == b'*' {
        p_idx += 1;
    }
    p_idx == pattern.len()
}

/// Check domain against alert patterns.
fn check_domain_patterns(domain: Option<&str>, patterns: &[String]) -> Option<String> {
    let domain = domain?;
    for pattern in patterns {
        if glob_match(pattern, domain) {
            return Some(pattern.clone());
        }
    }
    None
}

/// The exact emitted payload is also the durable receipt. Keep it separate from
/// mutable connection attribution, which may be corrected on later polls.
#[derive(Clone, Debug)]
struct AlertReceipt {
    ts: String,
    json: String,
}

/// Emit an alert to stderr (and optionally ring bell), returning its receipt.
fn emit_alert(
    kind: &AlertKind,
    severity: AlertSeverity,
    conn_key: Option<&ConnKey>,
    conn_info: Option<&ConnInfo>,
    bell: bool,
    json_mode: bool,
    style: OutputStyle,
    log_writer: Option<&Arc<LogWriter>>,
) -> AlertReceipt {
    let ts = now_rfc3339();
    let json = format_json_alert(&ts, kind, severity, conn_key, conn_info);
    let line = format_pretty_alert(&ts, kind, severity, conn_key, conn_info, style);

    if json_mode {
        monitor_println!("{}", json);
    } else {
        monitor_eprintln!("{}", line);
    }
    if let Some(writer) = log_writer {
        writer.write_record(&json, &line);
    }

    if bell {
        write_monitor_stderr(format_args!("\x07"));
    }
    AlertReceipt { ts, json }
}

fn format_json_alert(
    ts: &str,
    kind: &AlertKind,
    severity: AlertSeverity,
    conn_key: Option<&ConnKey>,
    conn_info: Option<&ConnInfo>,
) -> String {
    let mut parts = vec![
        format!("\"ts\":\"{}\"", escape_json(ts)),
        "\"type\":\"alert\"".to_string(),
    ];

    let (kind_str, extra) = match kind {
        AlertKind::DomainMatch { domain, pattern } => (
            "domain_match",
            format!(
                ",\"pattern\":\"{}\",\"domain\":\"{}\"",
                escape_json(pattern),
                escape_json(domain)
            ),
        ),
        AlertKind::MaxConnections { current, threshold } => (
            "max_connections",
            format!(",\"threshold\":{},\"actual\":{}", threshold, current),
        ),
        AlertKind::MaxPerProvider {
            provider,
            current,
            threshold,
        } => (
            "max_per_provider",
            format!(
                ",\"provider\":\"{}\",\"threshold\":{},\"actual\":{}",
                provider.label(),
                threshold,
                current
            ),
        ),
        AlertKind::LongDuration {
            duration_ms,
            threshold_ms,
        } => (
            "long_duration",
            format!(
                ",\"duration_ms\":{},\"threshold_ms\":{}",
                duration_ms, threshold_ms
            ),
        ),
        AlertKind::UnknownDomain { remote_ip } => (
            "unknown_domain",
            format!(",\"remote_ip\":\"{}\"", remote_ip),
        ),
    };

    parts.push(format!("\"kind\":\"{}\"", kind_str));
    parts.push(format!(
        "\"severity\":\"{}\"",
        severity.label().to_lowercase()
    ));

    if let Some(key) = conn_key {
        let proto = match key.proto {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        };
        parts.push(format!("\"proto\":\"{}\"", proto));
        parts.push(format!("\"local\":\"{}:{}\"", key.local_ip, key.local_port));
        parts.push(format!(
            "\"remote\":\"{}:{}\"",
            key.remote_ip, key.remote_port
        ));
    }

    if let Some(info) = conn_info {
        parts.push(format!("\"pid\":{}", info.pid));
        parts.push(format!("\"comm\":\"{}\"", escape_json(&info.comm)));
        parts.push(format!(
            "\"observation_id\":\"{}\"",
            escape_json(&info.observation_id)
        ));
        if !matches!(kind, AlertKind::MaxPerProvider { .. }) {
            parts.push(format!("\"provider\":\"{}\"", info.provider.label()));
        }
        if !matches!(kind, AlertKind::DomainMatch { .. }) {
            if let Some(domain) = &info.domain {
                parts.push(format!("\"domain\":\"{}\"", escape_json(domain)));
            }
        }
        if let Some(source) = &info.domain_source {
            parts.push(format!("\"domain_source\":\"{}\"", escape_json(source)));
        }
    }

    format!("{{{}{}}}", parts.join(","), extra)
}

fn format_pretty_alert(
    ts: &str,
    kind: &AlertKind,
    severity: AlertSeverity,
    conn_key: Option<&ConnKey>,
    conn_info: Option<&ConnInfo>,
    style: OutputStyle,
) -> String {
    let alert_prefix = if style.color {
        "\x1b[31m[ALERT]\x1b[0m"
    } else {
        "[ALERT]"
    };

    let severity_str = match (severity, style.color) {
        (AlertSeverity::Critical, true) => "\x1b[1;31mCRITICAL\x1b[0m",
        (AlertSeverity::Warning, true) => "\x1b[1;33mWARNING\x1b[0m",
        (_, false) => severity.label(),
    };

    let kind_str = match kind {
        AlertKind::DomainMatch { domain, pattern } => {
            format!(
                "domain_match | {} matched {}",
                display_text(domain),
                display_text(pattern)
            )
        }
        AlertKind::MaxConnections { current, threshold } => {
            format!(
                "max_connections | {}/{} active connections",
                current, threshold
            )
        }
        AlertKind::MaxPerProvider {
            provider,
            current,
            threshold,
        } => {
            format!(
                "max_per_provider | {}: {}/{} connections",
                provider.label(),
                current,
                threshold
            )
        }
        AlertKind::LongDuration {
            duration_ms,
            threshold_ms,
        } => {
            format!("long_duration | {}ms > {}ms", duration_ms, threshold_ms)
        }
        AlertKind::UnknownDomain { remote_ip } => {
            format!("unknown_domain | unresolved: {}", remote_ip)
        }
    };

    let conn_str = if let (Some(key), Some(info)) = (conn_key, conn_info) {
        let proto = match key.proto {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        };
        format!(
            " | pid={} | {} | {} | {}:{} -> {}:{}",
            info.pid,
            display_text(&info.comm),
            proto,
            key.local_ip,
            key.local_port,
            key.remote_ip,
            key.remote_port
        )
    } else {
        String::new()
    };

    format!(
        "{} {} | {} | {}{}",
        alert_prefix,
        display_text(ts),
        severity_str,
        kind_str,
        conn_str
    )
}

/// A connection-level alert condition resolved without consulting cooldown state.
enum ConnectionAlertTrigger {
    DomainPattern { domain: String, pattern: String },
    UnknownDomain { remote_ip: std::net::IpAddr },
}

/// Pure predicate: which connection-level alert (if any) applies to this
/// connection. The single decision point in `check_connection_alerts` consumes
/// this before consulting `AlertState`.
fn connection_alert_trigger(
    alert_config: &AlertConfig,
    domain: Option<&str>,
    remote_ip: std::net::IpAddr,
) -> Option<ConnectionAlertTrigger> {
    if !alert_config.is_enabled() {
        return None;
    }

    // Check domain patterns
    if let Some(pattern) = check_domain_patterns(domain, &alert_config.domain_patterns) {
        return Some(ConnectionAlertTrigger::DomainPattern {
            domain: domain.unwrap_or_default().to_string(),
            pattern,
        });
    }

    // Check unknown domain
    if alert_config.alert_unknown_domain && domain.is_none() {
        return Some(ConnectionAlertTrigger::UnknownDomain { remote_ip });
    }

    None
}

/// Check connection-level alerts (domain pattern, unknown domain). Only emitted
/// alerts return receipts; cooldown suppression creates no durable alert.
fn check_connection_alerts(
    alert_config: &AlertConfig,
    alert_state: &mut AlertState,
    key: &ConnKey,
    info: &ConnInfo,
    json_mode: bool,
    style: OutputStyle,
    log_writer: Option<&Arc<LogWriter>>,
) -> Option<AlertReceipt> {
    let trigger = connection_alert_trigger(alert_config, info.domain.as_deref(), key.remote_ip)?;

    match trigger {
        ConnectionAlertTrigger::DomainPattern { domain, pattern } => {
            let sig = AlertSignature::DomainMatch {
                domain: domain.clone(),
                pattern: pattern.clone(),
            };
            if should_emit_alert(alert_state, &sig, alert_config.cooldown_ms) {
                Some(emit_alert(
                    &AlertKind::DomainMatch { domain, pattern },
                    AlertSeverity::Critical,
                    Some(key),
                    Some(info),
                    alert_config.bell,
                    json_mode,
                    style,
                    log_writer,
                ))
            } else {
                None
            }
        }
        ConnectionAlertTrigger::UnknownDomain { remote_ip } => {
            let sig = AlertSignature::UnknownDomain { remote_ip };
            if should_emit_alert(alert_state, &sig, alert_config.cooldown_ms) {
                Some(emit_alert(
                    &AlertKind::UnknownDomain { remote_ip },
                    AlertSeverity::Warning,
                    Some(key),
                    Some(info),
                    alert_config.bell,
                    json_mode,
                    style,
                    log_writer,
                ))
            } else {
                None
            }
        }
    }
}

/// Check threshold-level alerts (max connections, max per provider). Returns one
/// synthesized `event='alert'` row per emitted breach so threshold kinds are
/// queryable via `WHERE alert=1` alongside connect/close flags.
fn check_threshold_alerts(
    alert_config: &AlertConfig,
    alert_state: &mut AlertState,
    stats: &Stats,
    run_id: &str,
    json_mode: bool,
    style: OutputStyle,
    log_writer: Option<&Arc<LogWriter>>,
) -> Vec<SqliteEvent> {
    if !alert_config.is_enabled() {
        return Vec::new();
    }

    let mut rows = Vec::new();

    // Check max connections threshold
    if let Some(threshold) = alert_config.max_connections {
        if stats.active >= threshold {
            let sig = AlertSignature::MaxConnections;
            if should_emit_alert(alert_state, &sig, alert_config.cooldown_ms) {
                let receipt = emit_alert(
                    &AlertKind::MaxConnections {
                        current: stats.active,
                        threshold,
                    },
                    AlertSeverity::Warning,
                    None,
                    None,
                    alert_config.bell,
                    json_mode,
                    style,
                    log_writer,
                );
                rows.push(synthesized_alert_event(run_id, Provider::Unknown, receipt));
            }
        }
    }

    // Check max per provider threshold
    if let Some(threshold) = alert_config.max_per_provider {
        for (provider, count) in &stats.active_per_provider {
            if *count >= threshold {
                let sig = AlertSignature::MaxPerProvider {
                    provider: *provider,
                };
                if should_emit_alert(alert_state, &sig, alert_config.cooldown_ms) {
                    let receipt = emit_alert(
                        &AlertKind::MaxPerProvider {
                            provider: *provider,
                            current: *count,
                            threshold,
                        },
                        AlertSeverity::Warning,
                        None,
                        None,
                        alert_config.bell,
                        json_mode,
                        style,
                        log_writer,
                    );
                    rows.push(synthesized_alert_event(run_id, *provider, receipt));
                }
            }
        }
    }

    rows
}

/// Threshold breaches have no natural per-connection row; synthesize one carrying
/// `alert=1` with NULL pid and zeroed endpoint columns.
fn synthesized_alert_event(run_id: &str, provider: Provider, receipt: AlertReceipt) -> SqliteEvent {
    SqliteEvent {
        ts: receipt.ts,
        run_id: run_id.to_string(),
        event: "alert".to_string(),
        key: ConnKey {
            inode: 0,
            process: ProcessIdentity::default(),
            root: ProcessIdentity::default(),
            provider,
            provider_origin: None,
            proto: Proto::Tcp,
            socket_kind: SocketKind::Connection,
            local_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            local_port: 0,
            remote_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            remote_port: 0,
        },
        pid: None,
        comm: String::new(),
        cmdline: Arc::default(),
        provider,
        domain: None,
        domain_source: None,
        ancestry_path: None,
        duration_ms: None,
        alert: true,
        alert_json: Some(receipt.json),
        retry_count: None,
        ownership_json: None,
        observation_id: None,
    }
}

/// Attach the first late alert to the original opening row. A later alert for
/// the same observation gets its own associated row, preserving the earlier
/// receipt even as the connection's current hostname changes.
fn domain_update_with_alert(
    run_id: &str,
    key: &ConnKey,
    info: &mut ConnInfo,
    receipt: Option<AlertReceipt>,
) -> (SqliteDomainUpdate, Option<SqliteEvent>) {
    let mut update = SqliteDomainUpdate {
        run_id: run_id.to_string(),
        observation_id: info.observation_id.clone(),
        domain: info.domain.clone(),
        domain_source: info.domain_source.clone(),
        ownership_json: info.ownership_json.clone(),
        alert_json: None,
    };
    let additional = receipt.and_then(|receipt| {
        if info.alert_recorded {
            Some(SqliteEvent {
                ts: receipt.ts,
                run_id: run_id.to_string(),
                event: "alert".to_string(),
                key: key.clone(),
                pid: Some(info.pid),
                comm: info.comm.clone(),
                cmdline: Arc::clone(&info.cmdline.durable),
                provider: info.provider,
                domain: info.domain.clone(),
                domain_source: info.domain_source.clone(),
                ancestry_path: info.ancestry_path.clone(),
                duration_ms: None,
                alert: true,
                alert_json: Some(receipt.json),
                retry_count: None,
                ownership_json: Some(info.ownership_json.clone()),
                observation_id: Some(info.observation_id.clone()),
            })
        } else {
            info.alert_recorded = true;
            update.alert_json = Some(receipt.json);
            None
        }
    });
    (update, additional)
}

/// Check if a close event would trigger a duration alert (without emitting).
fn would_trigger_duration_alert(alert_config: &AlertConfig, duration_ms: Option<u64>) -> bool {
    if !alert_config.is_enabled() {
        return false;
    }

    if let (Some(threshold_ms), Some(ms)) = (alert_config.duration_threshold_ms, duration_ms) {
        return ms > threshold_ms;
    }

    false
}

/// Check duration alerts on connection close and return only emitted receipts.
fn check_duration_alert(
    alert_config: &AlertConfig,
    alert_state: &mut AlertState,
    key: &ConnKey,
    info: &ConnInfo,
    duration_ms: u64,
    json_mode: bool,
    style: OutputStyle,
    log_writer: Option<&Arc<LogWriter>>,
) -> Option<AlertReceipt> {
    if !would_trigger_duration_alert(alert_config, Some(duration_ms)) {
        return None;
    }

    let threshold_ms = alert_config.duration_threshold_ms?;

    let sig = AlertSignature::LongDuration {
        conn_key: key.clone(),
    };
    if should_emit_alert(alert_state, &sig, alert_config.cooldown_ms) {
        Some(emit_alert(
            &AlertKind::LongDuration {
                duration_ms,
                threshold_ms,
            },
            AlertSeverity::Warning,
            Some(key),
            Some(info),
            alert_config.bell,
            json_mode,
            style,
            log_writer,
        ))
    } else {
        None
    }
}

fn format_json_retry_warning(warning: &RetryWarning) -> String {
    format!(
        r#"{{"type":"retry_warning","count":{},"endpoint":"{}:{}","window_seconds":{},"proto":"{}","pid":{},"process_start_time":"{}"}}"#,
        warning.count,
        warning.endpoint.0,
        warning.endpoint.1,
        warning.window_seconds,
        match warning.proto {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        },
        warning.process.pid,
        warning.process.start_time
    )
}

fn emit_event(
    ts: &str,
    event: &str,
    run_id: &str,
    key: &ConnKey,
    pid: u32,
    comm: &str,
    cmdline: &str,
    log_cmdline: Option<&str>,
    provider: Provider,
    domain: Option<&str>,
    domain_source: Option<&str>,
    ancestry: Option<&[String]>,
    duration_ms: Option<u64>,
    ownership_json: Option<&str>,
    domain_mode: &str,
    json_mode: bool,
    style: OutputStyle,
    log_format: LogFormat,
    log_writer: Option<&Arc<LogWriter>>,
) {
    // Cmdline shown on stdout; the durable file line may use a masked variant.
    let cmdline_for_log = log_cmdline.unwrap_or(cmdline);

    let proto = match key.proto {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    };
    let local = format!("{}:{}", key.local_ip, key.local_port);
    let remote = if key.socket_kind == SocketKind::Connection {
        format!("{}:{}", key.remote_ip, key.remote_port)
    } else {
        "none".to_string()
    };
    let dom = domain.unwrap_or("unknown");

    if json_mode {
        let line = format_json_event(
            ts,
            run_id,
            event,
            pid,
            comm,
            cmdline,
            provider.label(),
            proto,
            &local,
            &remote,
            dom,
            domain_source,
            domain_mode,
            ancestry,
            duration_ms,
            ownership_json,
        );
        monitor_println!("{}", line);
    }

    let line_plain = format_pretty_event(
        ts,
        event,
        pid,
        comm,
        proto,
        &local,
        &remote,
        dom,
        provider,
        ancestry,
        duration_ms,
        None,
    );

    let line_colored = format_pretty_event(
        ts,
        event,
        pid,
        comm,
        proto,
        &local,
        &remote,
        dom,
        provider,
        ancestry,
        duration_ms,
        Some(style),
    );

    if !json_mode {
        monitor_println!("{}", line_colored);
    }

    if let Some(writer) = log_writer {
        let output = match log_format {
            LogFormat::Json => format_json_event(
                ts,
                run_id,
                event,
                pid,
                comm,
                cmdline_for_log,
                provider.label(),
                proto,
                &local,
                &remote,
                dom,
                domain_source,
                domain_mode,
                ancestry,
                duration_ms,
                ownership_json,
            ),
            _ => strip_ansi(&line_plain),
        };
        writer.write_line(&output);
    }
}
fn format_pretty_event(
    ts: &str,
    event: &str,
    pid: u32,
    comm: &str,
    proto: &str,
    local: &str,
    remote: &str,
    domain: &str,
    provider: Provider,
    ancestry: Option<&[String]>,
    duration_ms: Option<u64>,
    style: Option<OutputStyle>,
) -> String {
    let style = style.unwrap_or(OutputStyle {
        color: false,
        theme: Theme::Mono,
    });

    let event_label = match event {
        "connect" => "+ connect",
        "listen" => "+ listen",
        "bind" => "+ bind",
        "close" => "- close",
        _ => event,
    };

    let event_text = paint(
        &display_text(event_label),
        style.event_color(event),
        true,
        false,
        style.color,
    );
    let provider_text = paint(
        provider.label(),
        style.provider_color(provider),
        true,
        false,
        style.color,
    );
    let pid_text = paint(
        &format!("pid={}", pid),
        Some(AnsiColor::BrightCyan),
        true,
        false,
        style.color,
    );
    let comm_text = paint(
        &display_text(comm),
        Some(AnsiColor::BrightWhite),
        true,
        false,
        style.color,
    );
    let proto_text = paint(
        &display_text(proto),
        Some(AnsiColor::BrightMagenta),
        true,
        false,
        style.color,
    );
    let domain_text = if domain == "unknown" {
        paint(
            &display_text(domain),
            Some(AnsiColor::BrightBlack),
            false,
            true,
            style.color,
        )
    } else {
        paint(
            &display_text(domain),
            Some(AnsiColor::BrightWhite),
            false,
            false,
            style.color,
        )
    };
    let ts_text = if style.color {
        paint(
            &display_text(ts),
            Some(AnsiColor::BrightBlack),
            false,
            true,
            style.color,
        )
    } else {
        display_text(ts).into_owned()
    };

    let duration_text = duration_ms
        .map(|ms| format!(" dur={}ms", ms))
        .unwrap_or_default();
    let process_text = if let Some(chain) = ancestry {
        if chain.is_empty() {
            format!("{} | {}", pid_text, comm_text)
        } else {
            let display = truncate_ancestry_list(chain);
            let joined = display_text(&display.join(" \u{2192} ")).into_owned();
            paint(
                &joined,
                Some(AnsiColor::BrightWhite),
                true,
                false,
                style.color,
            )
        }
    } else {
        format!("{} | {}", pid_text, comm_text)
    };

    format!(
        "{} | {} | {} | {} | {} | {} <-> {} | domain={}{}",
        ts_text,
        event_text,
        provider_text,
        process_text,
        proto_text,
        display_text(local),
        display_text(remote),
        domain_text,
        duration_text,
    )
}
fn format_json_event(
    ts: &str,
    run_id: &str,
    event: &str,
    pid: u32,
    comm: &str,
    cmdline: &str,
    provider: &str,
    proto: &str,
    local: &str,
    remote: &str,
    domain: &str,
    domain_source: Option<&str>,
    domain_mode: &str,
    ancestry: Option<&[String]>,
    duration_ms: Option<u64>,
    ownership_json: Option<&str>,
) -> String {
    let mut out = String::new();
    out.push('{');
    push_json_str(&mut out, "ts", ts, true);
    push_json_str(&mut out, "run_id", run_id, false);
    push_json_str(&mut out, "event", event, false);
    push_json_num(&mut out, "pid", pid as i64, false);
    push_json_str(&mut out, "comm", comm, false);
    push_json_str(&mut out, "cmdline", cmdline, false);
    if let Some(ownership) = ownership_json {
        push_json_str(&mut out, "ownership_json", ownership, false);
    }
    push_json_str(&mut out, "provider", provider, false);
    push_json_str(&mut out, "proto", proto, false);
    push_json_str(&mut out, "local", local, false);
    push_json_str(&mut out, "remote", remote, false);
    push_json_str(&mut out, "domain", domain, false);
    if let Some(source) = domain_source {
        push_json_str(&mut out, "domain_source", source, false);
    }
    push_json_str(&mut out, "domain_mode", domain_mode, false);
    if let Some(list) = ancestry {
        push_json_array(&mut out, "ancestry", list, false);
    }
    if let Some(ms) = duration_ms {
        push_json_num(&mut out, "duration_ms", ms as i64, false);
    }
    out.push('}');
    out
}

fn summary(
    stats: &mut Stats,
    json_mode: bool,
    stats_top: usize,
    style: OutputStyle,
    domain_mode: &str,
    log_writer: Option<&Arc<LogWriter>>,
    alert_count: u64,
    suppressed_count: u64,
) {
    if let Some(writer) = log_writer {
        writer.flush();
        stats.log_failed = writer.failed.load(Ordering::Relaxed);
    }
    stats.stdout_failed = MONITOR_STDOUT.failed.load(Ordering::Relaxed);
    if let Some(writer) = log_writer {
        writer.write_record(
            &format_json_summary(stats, domain_mode, alert_count, suppressed_count),
            &format!(
                "summary connects={} closes={} active={} peak_active={} sqlite_dropped={} alerts={} suppressed={} sqlite_observed={} sqlite_persisted={} sqlite_queue_lost={} sqlite_write_lost={} sqlite_metadata_lost={} sqlite_failed={} log_failed={} stdout_failed={} listens={} binds={} observation_errors={} socket_active={} socket_closes={} capture_health={} ptr_health={}",
                stats.connects,
                stats.closes,
                stats.active,
                stats.peak_active,
                stats.sqlite_dropped,
                alert_count,
                suppressed_count,
                stats.sqlite_outcome.observed, stats.sqlite_outcome.persisted,
                stats.sqlite_outcome.queue_lost, stats.sqlite_outcome.write_lost,
                stats.sqlite_outcome.metadata_lost,
                stats.sqlite_outcome.failed, stats.log_failed, stats.stdout_failed, stats.listens, stats.binds, stats.observation_errors, stats.socket_active, stats.socket_closes,
                stats.capture_health.as_ref().map(format_capture_health_json).unwrap_or_else(|| "null".to_string()),
                stats.ptr_health.as_ref().map(format_ptr_health_json).unwrap_or_else(|| "null".to_string())
            ),
        );
        writer.flush();
        stats.log_failed = writer.failed.load(Ordering::Relaxed);
    }
    print_summary(
        stats,
        json_mode,
        stats_top,
        style,
        domain_mode,
        alert_count,
        suppressed_count,
    );
    let failed_before_summary = stats.stdout_failed;
    stats.stdout_failed = MONITOR_STDOUT.failed.load(Ordering::Relaxed);
    if stats.stdout_failed && !failed_before_summary {
        // File-first ordering lets stdout report a file error first encountered
        // while writing the summary. Conversely, a new stdout summary failure
        // needs a distinct trailing file record, not a second summary.
        if let Some(writer) = log_writer {
            let message = format!(
                "stdout write failed: {}",
                MONITOR_STDOUT
                    .error
                    .get()
                    .map(String::as_str)
                    .unwrap_or("unknown output error")
            );
            writer.write_record(
                &format!(
                    "{{\"type\":\"stdout_error\",\"stdout_failed\":true,\"message\":\"{}\"}}",
                    escape_json(&message)
                ),
                &format!("error: {message}"),
            );
            writer.flush();
            stats.log_failed = writer.failed.load(Ordering::Relaxed);
        }
    }
}

fn print_summary(
    stats: &Stats,
    json_mode: bool,
    stats_top: usize,
    style: OutputStyle,
    domain_mode: &str,
    alert_count: u64,
    suppressed_count: u64,
) {
    if json_mode {
        let line = format_json_summary(stats, domain_mode, alert_count, suppressed_count);
        monitor_println!("{}", line);
        return;
    }

    monitor_println!(
        "{}",
        paint("Summary", style.accent(), true, false, style.color)
    );
    monitor_println!(
        "  {} {}",
        paint(
            "connects",
            Some(AnsiColor::BrightWhite),
            true,
            false,
            style.color
        ),
        paint(
            &stats.connects.to_string(),
            Some(AnsiColor::BrightGreen),
            true,
            false,
            style.color
        )
    );
    monitor_println!(
        "  {} {}",
        paint(
            "closes",
            Some(AnsiColor::BrightWhite),
            true,
            false,
            style.color
        ),
        paint(
            &stats.closes.to_string(),
            Some(AnsiColor::BrightYellow),
            true,
            false,
            style.color
        )
    );
    monitor_println!(
        "  {} {} (peak={})",
        paint(
            "active",
            Some(AnsiColor::BrightWhite),
            true,
            false,
            style.color
        ),
        paint(
            &stats.active.to_string(),
            Some(AnsiColor::BrightCyan),
            true,
            false,
            style.color
        ),
        stats.peak_active
    );
    if stats.sqlite_dropped > 0 {
        monitor_println!(
            "  {} {}",
            paint(
                "sqlite_dropped",
                Some(AnsiColor::BrightWhite),
                true,
                false,
                style.color
            ),
            paint(
                &stats.sqlite_dropped.to_string(),
                Some(AnsiColor::BrightRed),
                true,
                false,
                style.color
            )
        );
    }
    if stats.sqlite_enabled {
        monitor_println!(
            "  sqlite observed={} persisted={} queue_lost={} write_lost={} metadata_lost={} failed={}",
            stats.sqlite_outcome.observed,
            stats.sqlite_outcome.persisted,
            stats.sqlite_outcome.queue_lost,
            stats.sqlite_outcome.write_lost,
            stats.sqlite_outcome.metadata_lost,
            stats.sqlite_outcome.failed
        );
    }
    if stats.log_failed {
        monitor_println!("  file log failed");
    }
    if let Some(health) = &stats.capture_health {
        monitor_println!("  pcap {}", format_capture_health_json(health));
    }
    if let Some(health) = &stats.ptr_health {
        monitor_println!("  ptr {}", format_ptr_health_json(health));
    }
    monitor_println!(
        "  listens={} binds={} observation_errors={}",
        stats.listens,
        stats.binds,
        stats.observation_errors
    );

    if alert_count > 0 || suppressed_count > 0 {
        let alert_text = if suppressed_count > 0 {
            format!("{} ({} suppressed)", alert_count, suppressed_count)
        } else {
            alert_count.to_string()
        };
        monitor_println!(
            "  {} {}",
            paint(
                "alerts",
                Some(AnsiColor::BrightWhite),
                true,
                false,
                style.color
            ),
            paint(
                &alert_text,
                Some(AnsiColor::BrightRed),
                true,
                false,
                style.color
            )
        );
    }

    if stats.duration_ms_samples > 0 {
        let avg = stats
            .duration_ms_total
            .checked_div(stats.duration_ms_samples)
            .unwrap_or(0);
        monitor_println!(
            "  {} {}ms (max={}ms)",
            paint(
                "avg_duration",
                Some(AnsiColor::BrightWhite),
                true,
                false,
                style.color
            ),
            paint(
                &avg.to_string(),
                Some(AnsiColor::BrightCyan),
                true,
                false,
                style.color
            ),
            stats.duration_ms_max
        );
    }

    if !stats.per_provider.is_empty() {
        monitor_println!(
            "{}",
            paint("  Providers", style.accent(), true, false, style.color)
        );
        for (provider, count) in stats.per_provider.iter() {
            let name = paint(
                provider.label(),
                style.provider_color(*provider),
                true,
                false,
                style.color,
            );
            monitor_println!("    {} {}", count, name);
        }
    }

    if !stats.per_domain.is_empty() {
        monitor_println!(
            "{}",
            paint("  Top Domains", style.accent(), true, false, style.color)
        );
        for (name, count) in top_n_string(&stats.per_domain, stats_top) {
            monitor_println!("    {} {}", count, display_text(&name));
        }
    }

    if !stats.per_ip.is_empty() {
        monitor_println!(
            "{}",
            paint("  Top IPs", style.accent(), true, false, style.color)
        );
        for (ip, count) in top_n_string(&stats.per_ip, stats_top) {
            monitor_println!("    {} {}", count, ip);
        }
    }

    if !stats.per_comm.is_empty() {
        monitor_println!(
            "{}",
            paint("  Top Processes", style.accent(), true, false, style.color)
        );
        for (comm, count) in top_n_string(&stats.per_comm, stats_top) {
            monitor_println!("    {} {}", count, display_text(&comm));
        }
    }
}

fn format_ptr_health_json(health: &PtrHealth) -> String {
    format!(
        "{{\"requested\":{},\"completed\":{},\"unresolved\":{},\"deferred\":{},\"expired\":{},\"evicted\":{},\"cancelled\":{},\"pending\":{},\"cached\":{},\"oldest_pending_ms\":{},\"failed\":{},\"shutdown_complete\":{},\"cache_max\":{},\"queue_capacity\":{},\"workers\":{},\"runtime_workers\":1}}",
        health.requested,
        health.completed,
        health.unresolved,
        health.deferred,
        health.expired,
        health.evicted,
        health.cancelled,
        health.pending,
        health.cached,
        health.oldest_pending_ms,
        health.failed,
        health
            .shutdown_complete
            .map(|complete| complete.to_string())
            .unwrap_or_else(|| "null".to_string()),
        PTR_CACHE_MAX,
        PTR_QUEUE_CAPACITY,
        PTR_WORKERS
    )
}

fn format_capture_health_json(health: &pcap_capture::CaptureHealth) -> String {
    let mut out = format!(
        "{{\"state\":\"{}\",\"offline\":{},\"packets\":{},\"rejected_frames\":{},\"mappings\":{},\"delivered\":{},\"drained\":{},\"mapping_lost\":{},\"kernel_dropped\":{},\"interface_dropped\":{},\"idle_polls\":{},\"unhealthy\":{}",
        health.state,
        health.offline,
        health.packets,
        health.rejected_frames,
        health.mappings,
        health.delivered,
        health.drained,
        health.mapping_lost,
        health.kernel_dropped,
        health.interface_dropped,
        health.idle_polls,
        health.unhealthy()
    );
    if let Some(error) = &health.error {
        push_json_str(&mut out, "error", error, false);
    }
    out.push('}');
    out
}

fn format_json_summary(
    stats: &Stats,
    domain_mode: &str,
    alert_count: u64,
    suppressed_count: u64,
) -> String {
    let mut out = String::new();
    out.push('{');
    out.push_str("\"summary\":{");
    push_json_num(&mut out, "connects", stats.connects as i64, true);
    push_json_num(&mut out, "listens", stats.listens as i64, false);
    push_json_num(&mut out, "binds", stats.binds as i64, false);
    push_json_num(&mut out, "socket_active", stats.socket_active as i64, false);
    push_json_num(&mut out, "socket_closes", stats.socket_closes as i64, false);
    push_json_num(
        &mut out,
        "observation_errors",
        stats.observation_errors as i64,
        false,
    );
    push_json_num(&mut out, "closes", stats.closes as i64, false);
    push_json_num(&mut out, "active", stats.active as i64, false);
    push_json_num(&mut out, "peak_active", stats.peak_active as i64, false);
    push_json_num(
        &mut out,
        "sqlite_dropped",
        stats.sqlite_dropped as i64,
        false,
    );
    out.push_str(",\"sqlite\":{");
    out.push_str(&format!("\"enabled\":{},\"observed\":{},\"persisted\":{},\"queue_lost\":{},\"write_lost\":{},\"metadata_lost\":{},\"failed\":{}",
        stats.sqlite_enabled, stats.sqlite_outcome.observed, stats.sqlite_outcome.persisted,
        stats.sqlite_outcome.queue_lost, stats.sqlite_outcome.write_lost, stats.sqlite_outcome.metadata_lost, stats.sqlite_outcome.failed));
    if let Some(error) = &stats.sqlite_outcome.error {
        push_json_str(&mut out, "error", error, false);
    }
    out.push('}');
    out.push_str(&format!(",\"log_failed\":{}", stats.log_failed));
    out.push_str(&format!(",\"stdout_failed\":{}", stats.stdout_failed));
    if let Some(health) = &stats.capture_health {
        out.push_str(",\"pcap\":");
        out.push_str(&format_capture_health_json(health));
    }
    if let Some(health) = &stats.ptr_health {
        out.push_str(",\"ptr\":");
        out.push_str(&format_ptr_health_json(health));
    }
    push_json_num(&mut out, "alerts", alert_count as i64, false);
    push_json_num(
        &mut out,
        "alerts_suppressed",
        suppressed_count as i64,
        false,
    );
    if stats.duration_ms_samples > 0 {
        let avg = stats
            .duration_ms_total
            .checked_div(stats.duration_ms_samples)
            .unwrap_or(0);
        push_json_num(&mut out, "avg_duration_ms", avg as i64, false);
        push_json_num(
            &mut out,
            "max_duration_ms",
            stats.duration_ms_max as i64,
            false,
        );
    }
    push_json_map_ip(&mut out, "per_ip", &stats.per_ip, false);
    push_json_map_str(&mut out, "per_domain", &stats.per_domain, false);
    push_json_map_u32(&mut out, "per_pid", &stats.per_pid, false);
    push_json_map_str(&mut out, "per_comm", &stats.per_comm, false);
    push_json_map_provider(&mut out, "per_provider", &stats.per_provider, false);
    push_json_map_provider(
        &mut out,
        "active_per_provider",
        &stats.active_per_provider,
        false,
    );
    push_json_str(&mut out, "domain_mode", domain_mode, false);
    out.push('}');
    out.push('}');
    out
}

fn top_n_string<K: ToString + Ord>(map: &BTreeMap<K, u64>, n: usize) -> Vec<(String, u64)> {
    let mut items: Vec<(String, u64)> = map.iter().map(|(k, v)| (k.to_string(), *v)).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.truncate(n);
    items
}

fn print_stats(stats: &Stats, width: usize, top: usize, style: OutputStyle, view: StatsView) {
    match view {
        StatsView::Provider => print_provider_stats(stats, width, style),
        StatsView::Domain => {
            let items = top_n_string(&stats.per_domain, top);
            print_stats_list("domain", &items, width, style, 48);
        }
        StatsView::Port => {
            let items = top_n_string(&stats.per_port, top);
            print_stats_list("port", &items, width, style, 8);
        }
        StatsView::Process => {
            let items = top_n_string(&stats.per_comm, top);
            print_stats_list("process", &items, width, style, 24);
        }
    }
}

fn print_provider_stats(stats: &Stats, width: usize, style: OutputStyle) {
    let total = stats
        .per_provider
        .values()
        .copied()
        .max()
        .unwrap_or(0)
        .max(1);
    let providers = [
        Provider::Anthropic,
        Provider::OpenAI,
        Provider::Google,
        Provider::Unknown,
    ];
    monitor_println!(
        "{}",
        paint(
            "Live Stats [provider]",
            style.accent(),
            true,
            false,
            style.color
        )
    );
    for provider in providers {
        let count = *stats.per_provider.get(&provider).unwrap_or(&0);
        // `total` is `.max(1)`'d at its binding site so division is safe,
        // but clamp bar_len to width to guarantee the repeat allocation
        // stays bounded even if future callers drop that invariant or
        // `count > total` via a stale snapshot between reads.
        let bar_len = ((count as f64 / total as f64) * width as f64).round() as usize;
        let bar_len = bar_len.min(width);
        let bar_char = style.provider_bar_char(provider);
        let bar_plain = format!(
            "{:width$}",
            bar_char.to_string().repeat(bar_len),
            width = width
        );
        let bar = if style.color {
            paint(
                &bar_plain,
                style.provider_color(provider),
                false,
                false,
                style.color,
            )
        } else {
            bar_plain
        };
        // Include symbol prefix for colorblind theme
        let symbol = if style.theme == Theme::Colorblind {
            format!("{} ", style.provider_symbol(provider))
        } else {
            String::new()
        };
        let label = paint(
            provider.label(),
            style.provider_color(provider),
            true,
            false,
            style.color,
        );
        let domains = stats
            .per_provider_domains
            .get(&provider)
            .map(|s| s.len())
            .unwrap_or(0);
        let ips = stats
            .per_provider_ips
            .get(&provider)
            .map(|s| s.len())
            .unwrap_or(0);
        monitor_println!(
            "  {}{:<10} | {} {} (domains={}, ips={})",
            symbol,
            label,
            bar,
            count,
            domains,
            ips
        );
    }
    monitor_println!(
        "  active={} peak={} avg_dur={}ms",
        stats.active,
        stats.peak_active,
        stats
            .duration_ms_total
            .checked_div(stats.duration_ms_samples)
            .unwrap_or(0)
    );
}

fn print_stats_list(
    title: &str,
    items: &[(String, u64)],
    width: usize,
    style: OutputStyle,
    label_width: usize,
) {
    monitor_println!(
        "{}",
        paint(
            &format!("Live Stats [{}]", title),
            style.accent(),
            true,
            false,
            style.color
        )
    );
    if items.is_empty() {
        monitor_println!("  (no data)");
        return;
    }
    let max = items
        .iter()
        .map(|(_, count)| *count)
        .max()
        .unwrap_or(1)
        .max(1);
    for (label, count) in items {
        let bar = render_stats_bar(*count, max, width, style);
        let label = truncate_ascii(label, label_width);
        monitor_println!("  {:>6} {} {}", count, bar, label);
    }
}

fn render_stats_bar(count: u64, max: u64, width: usize, style: OutputStyle) -> String {
    if width == 0 {
        return String::new();
    }
    // Guard against max == 0: without this, `count / 0` is infinity (or
    // NaN when count is also 0), `(inf).round() as usize` saturates to
    // `usize::MAX` on current stable Rust, and `"█".repeat(usize::MAX)`
    // then tries to allocate ~3 × usize::MAX bytes and aborts the
    // process. The single in-tree caller already `.max(1)`s before
    // passing, so this is defense in depth — but any future caller that
    // forgets that invariant shouldn't be able to crash the binary.
    if max == 0 {
        return " ".repeat(width);
    }
    let bar_len = ((count as f64 / max as f64) * width as f64).round() as usize;
    // Clamp bar_len to width. `f64::round() as usize` can saturate to
    // `usize::MAX` on non-finite inputs (count == 0 && max == 0 was
    // handled above, but infinities from transitional arithmetic on
    // oddly-shaped callers are still possible), and it would
    // additionally be nonsensical to render a bar longer than the
    // total width even for sane inputs where count > max.
    let bar_len = bar_len.min(width);
    let bar_plain = format!("{:width$}", "█".repeat(bar_len), width = width);
    paint(&bar_plain, style.accent(), false, false, style.color)
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            for next in chars.by_ref() {
                if next == 'm' {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn open_log_writer(
    args: &MonitorArgs,
    domain_label: &str,
    resolved_format: LogFormat,
    run_id: &str,
) -> Result<Option<Arc<LogWriter>>, String> {
    if args.log_file.is_none() && args.log_dir.is_none() {
        return Ok(None);
    }
    let generated = args.log_file.is_none();
    let ext = match resolved_format {
        LogFormat::Json => "jsonl",
        _ => "log",
    };

    // Protect the requested input even if capture later falls back to PTR.
    // Keep the same whitespace/empty-value handling as start_pcap_capture.
    let capture_input = if args.pcap || matches!(args.domain_mode, DomainMode::Pcap) {
        env::var("RANO_PCAP_FILE")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    } else {
        None
    };

    // A directory promises one file per run. PID/time identities make ordinary
    // names distinct; exclusive creation is still required for clock rollback,
    // restored archives, existing symlinks and concurrent opens of the same ID.
    // Explicit --log-file remains an append destination selected by the user.
    for collision in 0..1000 {
        let path = if let Some(file) = &args.log_file {
            file.clone()
        } else {
            let suffix = if collision == 0 {
                String::new()
            } else {
                format!("-{collision}")
            };
            args.log_dir
                .as_ref()
                .expect("a log file or directory was selected")
                .join(format!("rano-{run_id}-{domain_label}{suffix}.{ext}"))
        };

        // Reject conflicting sinks before creating either file or appending any
        // startup diagnostics. Protect offline input as well as SQLite's files.
        validate_monitor_log_destination(args, &path, None, capture_input.as_deref())?;
        if generated {
            if let Some(dir) = &args.log_dir {
                fs::create_dir_all(dir).map_err(|err| {
                    format!("cannot create log directory {}: {}", dir.display(), err)
                })?;
            }
        }
        let mut options = OpenOptions::new();
        if generated {
            options.write(true).create_new(true);
        } else {
            options.create(true).append(true);
        }
        let file = match open_output_file(&mut options, &path) {
            Ok(file) => file,
            Err(error) if generated && error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "cannot open requested log {}: {}",
                    path.display(),
                    error
                ));
            }
        };
        // Check the descriptor too: a hard link or a changed symlink must not
        // bypass the pre-open path check. No bytes have been appended yet.
        validate_monitor_log_destination(args, &path, Some(&file), capture_input.as_deref())?;

        return Ok(Some(Arc::new(LogWriter {
            file: Mutex::new(file),
            format: resolved_format,
            failed: AtomicBool::new(false),
        })));
    }
    Err(
        "cannot create a separate log file after 1000 name collisions; choose another --log-dir"
            .to_string(),
    )
}

/// Resolve planned sink names without creating them, including missing parent
/// directories and dangling symlinks. An invalid SQLite parent remains invalid
/// for SQLite startup; identifying its name here does not create or open it.
fn resolve_monitor_sink_path(path: &Path) -> io::Result<PathBuf> {
    fn resolve(path: &Path, followed: &mut usize) -> io::Result<PathBuf> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                if *followed >= 40 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "too many symbolic links in sink path",
                    ));
                }
                *followed += 1;
                let target = fs::read_link(path)?;
                let target = if target.is_absolute() {
                    target
                } else {
                    path.parent().unwrap_or_else(|| Path::new(".")).join(target)
                };
                resolve(&target, followed)
            }
            Ok(_) => fs::canonicalize(path),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                let name = path.file_name().ok_or(error)?;
                let parent = path
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                Ok(resolve(parent, followed)?.join(name))
            }
            Err(error) => Err(error),
        }
    }
    resolve(path, &mut 0)
}

fn validate_monitor_log_destination(
    args: &MonitorArgs,
    path: &Path,
    opened: Option<&fs::File>,
    capture_input: Option<&Path>,
) -> Result<(), String> {
    if let Some(input) = capture_input {
        let input = resolve_monitor_sink_path(input)
            .map_err(|error| format!("cannot identify offline pcap input: {error}"))?;
        validate_monitor_log_paths(args, path, opened, &[input], "offline pcap input")?;
    }
    if args.no_sqlite || args.sqlite_path.is_empty() || args.sqlite_path == ":memory:" {
        return Ok(());
    }
    // rusqlite enables SQLITE_OPEN_URI. A URI may select a VFS or an escaped
    // filename, so treating it as a literal path would leave an alias bypass.
    // Avoid inventing a second SQLite URI parser for this safety boundary.
    if args.sqlite_path.starts_with("file:") {
        return Err(
            "cannot combine file logging with a SQLite URI; use a filesystem path for --sqlite"
                .to_string(),
        );
    }
    let database = resolve_monitor_sink_path(Path::new(&args.sqlite_path))
        .map_err(|error| format!("cannot identify SQLite log protection path: {error}"))?;
    let mut protected = vec![database.clone()];
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = database.as_os_str().to_os_string();
        name.push(suffix);
        protected.push(
            resolve_monitor_sink_path(Path::new(&name))
                .map_err(|error| format!("cannot identify SQLite journal path: {error}"))?,
        );
    }
    validate_monitor_log_paths(
        args,
        path,
        opened,
        &protected,
        "SQLite database or journal files",
    )
}

fn validate_monitor_log_paths(
    args: &MonitorArgs,
    path: &Path,
    opened: Option<&fs::File>,
    protected: &[PathBuf],
    description: &str,
) -> Result<(), String> {
    let refused = || {
        format!(
            "refusing to use {description} as a log: {}; choose a separate --log-file or --log-dir",
            path.display()
        )
    };
    let destination = resolve_monitor_sink_path(path)
        .map_err(|error| format!("cannot resolve requested log {}: {error}", path.display()))?;
    if protected
        .iter()
        .any(|source| destination.starts_with(source))
    {
        return Err(refused());
    }
    if args.log_file.is_none() {
        if let Some(directory) = &args.log_dir {
            let directory = resolve_monitor_sink_path(directory)
                .map_err(|error| format!("cannot resolve requested log directory: {error}"))?;
            if protected.iter().any(|source| directory.starts_with(source)) {
                return Err(refused());
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let output = match opened {
            Some(file) => file.metadata(),
            None => fs::metadata(path),
        };
        match output {
            Ok(output) => {
                for source in protected {
                    match fs::metadata(source) {
                        Ok(input) if input.dev() == output.dev() && input.ino() == output.ino() => {
                            return Err(refused());
                        }
                        Ok(_) => {}
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                            ) => {}
                        Err(error) => {
                            return Err(format!(
                                "cannot identify protected {description}: {error}"
                            ));
                        }
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && opened.is_none() => {}
            Err(error) => return Err(format!("cannot identify requested log: {error}")),
        }
    }
    #[cfg(not(unix))]
    let _ = opened;
    Ok(())
}

fn start_sqlite_writer(
    args: &MonitorArgs,
    run_ctx: RunContext,
    log_writer: Option<Arc<LogWriter>>,
) -> Result<SqliteWriter, String> {
    let queue_max = args.db_queue_max;
    let batch_size = args.db_batch_size;
    let flush_ms = args.db_flush_ms;
    let (sender, receiver) = mpsc::sync_channel(queue_max);
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let counters = Arc::new(SqliteCounters::default());
    let counters_clone = counters.clone();
    let log_clone = log_writer.clone();
    let path = args.sqlite_path.to_string();
    let handle = std::thread::spawn(move || {
        sqlite_writer_loop(
            path,
            run_ctx,
            receiver,
            ready_tx,
            log_clone,
            batch_size,
            flush_ms,
            counters_clone,
        );
    });

    let start_result = match ready_rx.recv() {
        Ok(result) => result,
        Err(_) => Err("sqlite writer failed to start".to_string()),
    };

    if let Err(err) = start_result {
        if handle.join().is_err() {
            return Err(format!("{}; sqlite writer thread panicked", err));
        }
        return Err(err);
    }

    let last_warn = SystemTime::now()
        .checked_sub(Duration::from_secs(SQLITE_DROP_WARN_INTERVAL_SECS))
        .unwrap_or_else(SystemTime::now);

    Ok(SqliteWriter {
        sender,
        handle: Some(handle),
        counters,
        drop_state: Mutex::new(DropState {
            last_warn,
            dropped_since_warn: 0,
        }),
        log_writer,
    })
}

fn sqlite_writer_loop(
    sqlite_path: String,
    run_ctx: RunContext,
    receiver: Receiver<SqliteMsg>,
    ready_tx: SyncSender<Result<(), String>>,
    log_writer: Option<Arc<LogWriter>>,
    batch_size: usize,
    flush_ms: u64,
    counters: Arc<SqliteCounters>,
) {
    let mut conn = match Connection::open(&sqlite_path) {
        Ok(conn) => conn,
        Err(err) => {
            let _ = ready_tx.send(Err(format!("sqlite open failed: {}", err)));
            return;
        }
    };

    if let Err(err) = init_sqlite(&mut conn) {
        let _ = ready_tx.send(Err(format!("sqlite init failed: {}", err)));
        return;
    }

    if let Err(err) = insert_session(&mut conn, &run_ctx) {
        let _ = ready_tx.send(Err(format!("sqlite session insert failed: {}", err)));
        return;
    }

    if let Err(err) = conn.busy_timeout(Duration::from_millis(250)) {
        let _ = ready_tx.send(Err(format!("sqlite retry policy setup failed: {}", err)));
        return;
    }

    let _ = ready_tx.send(Ok(()));

    let mut batch: Vec<SqliteEvent> = Vec::with_capacity(batch_size);
    let mut last_flush = SystemTime::now();
    let flush_interval = Duration::from_millis(flush_ms);
    let mut shutdown: Option<(String, u64, u64)> = None;

    loop {
        match receiver.recv_timeout(flush_interval) {
            Ok(SqliteMsg::Event(event)) => {
                batch.push(event);
            }
            Ok(SqliteMsg::Poll(poll)) => {
                flush_sqlite_batch(&mut conn, &batch, &counters, log_writer.as_ref());
                batch.clear();
                publish_session_poll(&mut conn, &poll, &counters, log_writer.as_ref());
                last_flush = SystemTime::now();
            }
            Ok(SqliteMsg::DomainUpdate(update)) => {
                flush_sqlite_batch(&mut conn, &batch, &counters, log_writer.as_ref());
                batch.clear();
                write_domain_update(&mut conn, &update, &counters, log_writer.as_ref());
                last_flush = SystemTime::now();
            }
            Ok(SqliteMsg::Shutdown {
                run_id,
                connects,
                closes,
            }) => {
                shutdown = Some((run_id, connects, closes));
                break;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        let now = SystemTime::now();
        if batch.len() >= batch_size
            || now
                .duration_since(last_flush)
                .map(|d| d >= flush_interval)
                .unwrap_or(true)
        {
            flush_sqlite_batch(&mut conn, &batch, &counters, log_writer.as_ref());
            batch.clear();
            last_flush = now;
        }
    }

    while let Ok(msg) = receiver.try_recv() {
        match msg {
            SqliteMsg::Event(event) => batch.push(event),
            SqliteMsg::Poll(poll) => {
                flush_sqlite_batch(&mut conn, &batch, &counters, log_writer.as_ref());
                batch.clear();
                publish_session_poll(&mut conn, &poll, &counters, log_writer.as_ref());
            }
            SqliteMsg::DomainUpdate(update) => {
                flush_sqlite_batch(&mut conn, &batch, &counters, log_writer.as_ref());
                batch.clear();
                write_domain_update(&mut conn, &update, &counters, log_writer.as_ref());
            }
            SqliteMsg::Shutdown {
                run_id,
                connects,
                closes,
            } => {
                shutdown = Some((run_id, connects, closes));
            }
        }
    }

    flush_sqlite_batch(&mut conn, &batch, &counters, log_writer.as_ref());

    if let Some((run_id, connects, closes)) = shutdown {
        // Even after the retry budget expires, attempt finalization without
        // another busy wait. A released lock can still permit an honest end
        // marker; an unavailable sink remains an explicit terminal failure.
        if let Some(remaining) = counters.shutdown_remaining() {
            if let Err(err) = conn.busy_timeout(remaining.min(Duration::from_millis(250))) {
                counters.failure(
                    format!("sqlite finalization retry policy failed: {}", err),
                    log_writer.as_ref(),
                );
            }
        }
        if let Err(err) =
            finalize_session(&mut conn, &run_id, connects, closes, &counters.outcome())
        {
            counters.failure(
                format!("sqlite finalize failed: {}", err),
                log_writer.as_ref(),
            );
        }
    }
}

fn write_domain_update(
    conn: &mut Connection,
    update: &SqliteDomainUpdate,
    counters: &SqliteCounters,
    log_writer: Option<&Arc<LogWriter>>,
) {
    let mut failure = String::new();
    for attempt in 0..3 {
        if let Err(error) = counters.prepare_write(conn) {
            if !failure.is_empty() {
                failure.push_str("; ");
            }
            failure.push_str(&error.to_string());
            break;
        }
        let result = conn.execute("UPDATE events SET domain=?1,domain_source=?2,ownership_json=?3,alert=CASE WHEN ?4 IS NOT NULL THEN 1 ELSE alert END,alert_json=COALESCE(alert_json,?4) WHERE run_id=?5 AND observation_id=?6 AND event='connect'",
            params![update.domain.as_deref().unwrap_or("unknown"), update.domain_source, update.ownership_json,
                update.alert_json, update.run_id, update.observation_id]);
        match result {
            Ok(1) => return,
            Ok(count) => {
                failure = format!(
                    "hostname correction expected one socket observation, found {}",
                    count
                );
                break;
            }
            Err(error) => {
                let retryable = matches!(&error, rusqlite::Error::SqliteFailure(code, _) if matches!(code.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked));
                failure = error.to_string();
                if !retryable || attempt == 2 {
                    break;
                }
                counters.retry_pause(Duration::from_millis(25 * (attempt + 1)));
            }
        }
    }
    counters.metadata_lost.fetch_add(1, Ordering::Relaxed);
    counters.failure(
        format!("sqlite hostname correction failed: {}", failure),
        log_writer,
    );
}

fn publish_session_poll(
    conn: &mut Connection,
    poll: &SessionPoll,
    counters: &SqliteCounters,
    log_writer: Option<&Arc<LogWriter>>,
) {
    let mut failure = None;
    for attempt in 0..3 {
        if let Err(error) = counters.prepare_write(conn) {
            failure = Some(match failure {
                Some(previous) => format!("{}; {}", previous, error),
                None => error.to_string(),
            });
            break;
        }
        let result = conn.execute(
            "UPDATE sessions SET last_poll_ts=?1, active_at_poll=?2, poll_valid=?3, domain_mode=?5 WHERE run_id=?4",
            params![
                poll.ts,
                poll.active as i64,
                poll.valid && !counters.has_durability_failure(),
                poll.run_id,
                poll.domain_mode
            ],
        );
        match result {
            Ok(1) => return,
            Ok(_) => {
                failure =
                    Some("monitoring session missing during poll-state publication".to_string());
                break;
            }
            Err(error) => {
                let retryable = matches!(&error, rusqlite::Error::SqliteFailure(code, _) if matches!(code.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked));
                failure = Some(error.to_string());
                if !retryable || attempt == 2 {
                    break;
                }
                counters.retry_pause(Duration::from_millis(25 * (attempt + 1)));
            }
        }
    }
    counters.metadata_lost.fetch_add(1, Ordering::Relaxed);
    counters.failure(
        format!(
            "sqlite poll-state write failed: {}",
            failure.unwrap_or_else(|| "unknown failure".to_string())
        ),
        log_writer,
    );
}

fn flush_sqlite_batch(
    conn: &mut Connection,
    batch: &[SqliteEvent],
    counters: &SqliteCounters,
    log_writer: Option<&Arc<LogWriter>>,
) {
    if batch.is_empty() {
        return;
    }
    let mut previous_error = None;
    for attempt in 0..3 {
        match write_sqlite_batch_checked(conn, batch, |conn| counters.prepare_write(conn)) {
            Ok(()) => {
                counters
                    .persisted
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
                return;
            }
            Err(err) => {
                let retriable = matches!(
                    &err,
                    SqliteWriteFailure::Database(error)
                        if matches!(error.sqlite_error_code(), Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked))
                );
                if retriable && attempt < 2 {
                    previous_error = Some(err.to_string());
                    counters.retry_pause(Duration::from_millis(25 * (attempt + 1)));
                    continue;
                }
                counters
                    .write_lost
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
                let message = if matches!(err, SqliteWriteFailure::ShutdownDeadline) {
                    match previous_error {
                        Some(previous) => format!(
                            "sqlite batch write failed during shutdown: {}; {}",
                            previous, err
                        ),
                        None => format!("sqlite batch write failed during shutdown: {}", err),
                    }
                } else {
                    format!(
                        "sqlite batch write failed after {} attempt(s): {}",
                        attempt + 1,
                        err
                    )
                };
                counters.failure(message, log_writer);
                return;
            }
        }
    }
}

#[derive(Debug)]
enum SqliteWriteFailure {
    Database(rusqlite::Error),
    ShutdownDeadline,
}

impl From<rusqlite::Error> for SqliteWriteFailure {
    fn from(error: rusqlite::Error) -> Self {
        Self::Database(error)
    }
}

impl std::fmt::Display for SqliteWriteFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(error) => error.fmt(formatter),
            Self::ShutdownDeadline => formatter.write_str("sqlite shutdown retry budget exhausted"),
        }
    }
}

#[cfg(test)]
fn write_sqlite_batch(conn: &mut Connection, batch: &[SqliteEvent]) -> rusqlite::Result<()> {
    write_sqlite_batch_checked(conn, batch, |_| Ok(()))
}

fn write_sqlite_batch_checked<E: From<rusqlite::Error>>(
    conn: &mut Connection,
    batch: &[SqliteEvent],
    mut before_write: impl FnMut(&Connection) -> Result<(), E>,
) -> Result<(), E> {
    if batch.is_empty() {
        return Ok(());
    }
    before_write(conn)?;
    conn.execute_batch("BEGIN")?;
    for event in batch {
        let result =
            before_write(conn).and_then(|()| log_sqlite_event(conn, event).map_err(E::from));
        if let Err(err) = result {
            let _ = conn.execute_batch("ROLLBACK");
            return Err(err);
        }
    }
    if let Err(err) =
        before_write(conn).and_then(|()| conn.execute_batch("COMMIT").map_err(E::from))
    {
        let _ = conn.execute_batch("ROLLBACK");
        return Err(err);
    }
    Ok(())
}

fn self_update(update: UpdateCommand) -> Result<(), Box<dyn std::error::Error>> {
    let (owner, repo) = resolve_repo(&update)?;
    let branch = update
        .branch
        .clone()
        .or_else(|| env::var("RANO_BRANCH").ok())
        .unwrap_or_else(|| "main".to_string());

    self_update_unix(&update, &owner, &repo, &branch)
}

fn resolve_repo(update: &UpdateCommand) -> Result<(String, String), Box<dyn std::error::Error>> {
    const DEFAULT_OWNER: &str = "Dicklesworthstone";
    const DEFAULT_REPO: &str = "rano";

    if update.owner.is_some() || update.repo.is_some() {
        let owner = update.owner.clone().ok_or_else(
            || "Missing --owner (both --owner and --repo are required when overriding).",
        )?;
        let repo = update.repo.clone().ok_or_else(
            || "Missing --repo (both --owner and --repo are required when overriding).",
        )?;
        return Ok((owner, repo));
    }
    if let (Ok(owner), Ok(repo)) = (env::var("RANO_OWNER"), env::var("RANO_REPO")) {
        return Ok((owner, repo));
    }
    if let Some((owner, repo)) = repo_from_git() {
        return Ok((owner, repo));
    }
    eprintln!(
        "Using default update repo {}/{} (set RANO_OWNER/RANO_REPO to override).",
        DEFAULT_OWNER, DEFAULT_REPO
    );
    Ok((DEFAULT_OWNER.to_string(), DEFAULT_REPO.to_string()))
}

fn repo_from_git() -> Option<(String, String)> {
    let output = ProcessCommand::new("git")
        .arg("config")
        .arg("--get")
        .arg("remote.origin.url")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let url = String::from_utf8_lossy(&output.stdout).trim().to_string();
    parse_github_repo(&url)
}

fn parse_github_repo(url: &str) -> Option<(String, String)> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(stripped) = trimmed.strip_prefix("git@github.com:") {
        return split_owner_repo(stripped);
    }
    if let Some(stripped) = trimmed.strip_prefix("https://github.com/") {
        return split_owner_repo(stripped);
    }
    if let Some(stripped) = trimmed.strip_prefix("ssh://git@github.com/") {
        return split_owner_repo(stripped);
    }
    None
}

fn split_owner_repo(input: &str) -> Option<(String, String)> {
    let trimmed = input.trim_end_matches(".git").trim_matches('/');
    let mut iter = trimmed.splitn(2, '/');
    let owner = iter.next()?.to_string();
    let repo = iter.next()?.to_string();
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some((owner, repo))
}

fn update_installer_command(update: &UpdateCommand, owner: &str, repo: &str) -> ProcessCommand {
    let mut args: Vec<String> = Vec::new();

    if let Some(version) = &update.version {
        args.push("--version".to_string());
        args.push(version.clone());
    }
    if update.system {
        args.push("--system".to_string());
    }
    if update.easy_mode {
        args.push("--easy-mode".to_string());
    }
    if let Some(dest) = &update.dest {
        args.push("--dest".to_string());
        args.push(dest.to_string_lossy().into_owned());
    }
    if update.from_source {
        args.push("--from-source".to_string());
    }
    if update.verify {
        args.push("--verify".to_string());
    }
    if update.quiet {
        args.push("--quiet".to_string());
    }
    if update.no_gum {
        args.push("--no-gum".to_string());
    }

    let mut command = ProcessCommand::new("bash");
    command
        .args(["-s", "--"])
        .args(&args)
        .env("OWNER", owner)
        .env("REPO", repo)
        .stdin(std::process::Stdio::piped());
    command
}

fn self_update_unix(
    update: &UpdateCommand,
    owner: &str,
    repo: &str,
    branch: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let script_url = format!(
        "https://raw.githubusercontent.com/{}/{}/{}/install.sh",
        owner, repo, branch
    );
    // Finish and verify the transport before starting an installer. A pipeline
    // can otherwise hide curl's failure behind a successful empty bash process.
    let download = ProcessCommand::new("curl")
        .args([
            "-fsSL",
            "--user-agent",
            concat!(
                "rano-updater/",
                env!("CARGO_PKG_VERSION"),
                " (+https://github.com/Dicklesworthstone/rano)"
            ),
            "--url",
            &script_url,
        ])
        .output()?;
    if !download.status.success() {
        return Err(format!(
            "Installer download failed with status {}: {}",
            download.status,
            String::from_utf8_lossy(&download.stderr).trim()
        )
        .into());
    }
    if download.stdout.is_empty() {
        return Err("Installer download was empty; refusing execution".into());
    }
    let mut installer = update_installer_command(update, owner, repo).spawn()?;
    let write_result = match installer.stdin.take() {
        Some(mut input) => input.write_all(&download.stdout),
        None => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "Installer input pipe unavailable",
        )),
    };
    let status = installer.wait()?;
    write_result?;
    if !status.success() {
        return Err(format!("Installer failed with status {status}").into());
    }
    Ok(())
}

fn reverse_dns(ip: IpAddr) -> Option<String> {
    unsafe {
        let mut host = [0 as libc::c_char; libc::NI_MAXHOST as usize];
        let flags = libc::NI_NAMEREQD;
        match ip {
            IpAddr::V4(v4) => {
                let octets = v4.octets();
                // BSD-derived systems (macOS, FreeBSD, etc.) have sin_len field and u8 sin_family
                #[cfg(any(
                    target_os = "macos",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "netbsd",
                    target_os = "dragonfly"
                ))]
                let addr = libc::sockaddr_in {
                    sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
                    sin_family: libc::AF_INET as u8,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(octets),
                    },
                    sin_zero: [0; 8],
                };
                // Linux and other POSIX systems use u16 sin_family and no sin_len
                #[cfg(not(any(
                    target_os = "macos",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "netbsd",
                    target_os = "dragonfly"
                )))]
                let addr = libc::sockaddr_in {
                    sin_family: libc::AF_INET as u16,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(octets),
                    },
                    sin_zero: [0; 8],
                };
                let ret = libc::getnameinfo(
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                    host.as_mut_ptr(),
                    host.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    flags,
                );
                if ret == 0 {
                    return Some(CStr::from_ptr(host.as_ptr()).to_string_lossy().to_string());
                }
            }
            IpAddr::V6(v6) => {
                // BSD-derived systems have sin6_len field and u8 sin6_family
                #[cfg(any(
                    target_os = "macos",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "netbsd",
                    target_os = "dragonfly"
                ))]
                let addr = libc::sockaddr_in6 {
                    sin6_len: std::mem::size_of::<libc::sockaddr_in6>() as u8,
                    sin6_family: libc::AF_INET6 as u8,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.octets(),
                    },
                    sin6_scope_id: 0,
                };
                // Linux and other POSIX systems
                #[cfg(not(any(
                    target_os = "macos",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "netbsd",
                    target_os = "dragonfly"
                )))]
                let addr = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as u16,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.octets(),
                    },
                    sin6_scope_id: 0,
                };
                let ret = libc::getnameinfo(
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as u32,
                    host.as_mut_ptr(),
                    host.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    flags,
                );
                if ret == 0 {
                    return Some(CStr::from_ptr(host.as_ptr()).to_string_lossy().to_string());
                }
            }
        }
    }
    None
}

#[derive(Clone, Debug)]
struct PidMeta {
    comm: String,
    cmdline: String,
    argv: Vec<String>,
    provider: Provider,
    provider_origin: Option<ProcessIdentity>,
}

fn find_root_pids(
    patterns: &[String],
    excluded: &HashSet<u32>,
    explicit_pids: &[u32],
    snapshot: &ProcessSnapshot,
) -> Vec<u32> {
    // The observer's own argv contains every --pattern value, and its PTR
    // workers create real UDP sockets. Neither an argv match nor an explicit
    // PID may turn that observer traffic into a monitored workload.
    let observer_pid = std::process::id();
    let lowered: Vec<String> = patterns.iter().map(|p| p.to_lowercase()).collect();
    let mut roots = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();

    for pid in explicit_pids {
        if *pid != observer_pid
            && snapshot.stat.contains_key(pid)
            && !excluded.contains(pid)
            && seen.insert(*pid)
        {
            roots.push(*pid);
        }
    }

    if lowered.is_empty() {
        return roots;
    }

    for (&pid, meta) in &snapshot.meta {
        if pid != observer_pid
            && !excluded.contains(&pid)
            && matches_process(meta, &lowered)
            && seen.insert(pid)
        {
            roots.push(pid);
        }
    }
    roots.sort_unstable();
    roots
}

fn matches_process(meta: &PidMeta, patterns: &[String]) -> bool {
    let comm = meta.comm.to_lowercase();
    let cmdline = meta.cmdline.to_lowercase();
    patterns
        .iter()
        .any(|pattern| comm.contains(pattern) || cmdline.contains(pattern))
}

fn excluded_processes(patterns: &[String], snapshot: &ProcessSnapshot) -> HashSet<u32> {
    if patterns.is_empty() {
        return HashSet::new();
    }
    let lowered: Vec<_> = patterns.iter().map(|p| p.to_lowercase()).collect();
    let roots: Vec<_> = snapshot
        .meta
        .iter()
        .filter_map(|(&pid, meta)| matches_process(meta, &lowered).then_some(pid))
        .collect();
    collect_descendants(&roots, snapshot)
}

fn collect_descendants(roots: &[u32], snapshot: &ProcessSnapshot) -> HashSet<u32> {
    let mut parent_map: HashMap<u32, Vec<u32>> = HashMap::new();
    for (&pid, stat) in &snapshot.stat {
        if let ParentLink::Observed(parent) = snapshot.parent_link(stat) {
            parent_map.entry(parent.pid).or_default().push(pid);
        }
    }

    let mut set: HashSet<u32> = HashSet::new();
    let mut stack: Vec<u32> = roots.to_vec();
    while let Some(pid) = stack.pop() {
        if !set.insert(pid) {
            continue;
        }
        if let Some(children) = parent_map.get(&pid) {
            for child in children {
                stack.push(*child);
            }
        }
    }
    set
}

fn monitored_roots(
    roots: &[u32],
    no_descendants: bool,
    snapshot: &ProcessSnapshot,
    excluded: &HashSet<u32>,
) -> HashMap<u32, ProcessIdentity> {
    let observer_pid = std::process::id();
    let root_set: HashSet<_> = roots
        .iter()
        .copied()
        .filter(|pid| *pid != observer_pid)
        .collect();
    let candidates = if no_descendants {
        root_set.clone()
    } else {
        collect_descendants(&root_set.iter().copied().collect::<Vec<_>>(), snapshot)
    };
    let mut result = HashMap::new();
    for pid in candidates {
        // A monitored AI process can launch rano itself. Omit only this PID;
        // its parent, siblings and other descendants remain observable.
        if pid == observer_pid || excluded.contains(&pid) {
            continue;
        }
        let mut current = pid;
        let mut seen = HashSet::new();
        while seen.insert(current) {
            let Some(stat) = snapshot.stat.get(&current) else {
                break;
            };
            if root_set.contains(&current) {
                result.insert(pid, stat.identity);
                break;
            }
            let ParentLink::Observed(parent) = snapshot.parent_link(stat) else {
                break;
            };
            current = parent.pid;
        }
    }
    result
}

/// Report each continuous failure once, re-arming it after a recovered poll.
/// Retain only current diagnostics, not every PID/fd error in a long session.
fn new_observation_errors(previous: &mut HashSet<String>, errors: Vec<String>) -> Vec<String> {
    let mut current = HashSet::new();
    let mut newly_reported = Vec::new();
    for error in errors {
        let is_new = !previous.contains(&error);
        if current.insert(error.clone()) && is_new {
            newly_reported.push(error);
        }
    }
    // Replacing the set also releases an unusually large previous poll's
    // allocation. An empty healthy poll must reset diagnostic suppression.
    *previous = current;
    newly_reported
}

fn preserve_unobservable_keys<'a>(
    keys: impl Iterator<Item = &'a ConnKey>,
    unobservable: &HashSet<u32>,
    snapshot: &ProcessSnapshot,
) -> HashSet<ConnKey> {
    keys.filter(|key| {
        unobservable.contains(&key.process.pid)
            && ancestor_start_is_possible(key.root, key.process)
            && key
                .provider_origin
                .is_none_or(|origin| ancestor_start_is_possible(origin, key.process))
            && [Some(key.process), Some(key.root), key.provider_origin]
                .into_iter()
                .flatten()
                .all(|identity| {
                    snapshot
                        .stat
                        .get(&identity.pid)
                        .is_none_or(|stat| stat.identity == identity)
                })
    })
    .cloned()
    .collect()
}

/// Missing process evidence cannot establish that a held socket closed or that
/// its provider changed. Include pattern-selected processes and the monitored
/// ancestor path, which can extend above the nearest selected root.
/// With exclusion patterns, every ancestor can affect selection; `exclusions`
/// contains the PIDs already excluded by readable evidence. `None` means no
/// exclusion patterns are configured, so unmonitored ancestors are irrelevant.
fn unobservable_processes(
    identities: impl Iterator<Item = (ProcessIdentity, ProcessIdentity, Option<ProcessIdentity>)>,
    snapshot: &ProcessSnapshot,
    targets: &HashSet<u32>,
    exclusions: Option<&HashSet<u32>>,
    mut exists: impl FnMut(u32) -> bool,
) -> Vec<(u32, String)> {
    let mut errors = BTreeMap::new();
    // A process may own thousands of sockets. Inspect its ancestry once for
    // each distinct attribution, rather than once per connection.
    for (process, root, provider_origin) in identities.collect::<HashSet<_>>() {
        if exclusions.is_some_and(|excluded| excluded.contains(&process.pid)) {
            // A definite exclusion takes effect even if a more distant
            // ancestor is unreadable; it must not preserve an active episode.
            continue;
        }
        if [Some(process), Some(root), provider_origin]
            .into_iter()
            .flatten()
            .any(|identity| {
                snapshot
                    .stat
                    .get(&identity.pid)
                    .is_some_and(|stat| stat.identity != identity)
            })
        {
            // A new generation cannot retain an old process's attribution.
            continue;
        }
        let mut current = process.pid;
        let mut seen = HashSet::new();
        let mut reached_root = false;
        let mut reached_origin = provider_origin.is_none();
        while current != 0 {
            if !seen.insert(current) {
                errors.entry(process.pid).or_insert_with(|| {
                    format!(
                        "cannot attribute tracked PID {}: cyclic process snapshot; preserving prior socket observations",
                        process.pid
                    )
                });
                break;
            }
            if snapshot.unreadable_arguments.contains(&current) {
                errors.entry(process.pid).or_insert_with(|| {
                    format!(
                        "cannot attribute tracked PID {}: arguments of live PID {} are unreadable; preserving prior socket observations",
                        process.pid, current
                    )
                });
                break;
            }
            let Some(stat) = snapshot.stat.get(&current) else {
                if exists(current) {
                    errors.entry(process.pid).or_insert_with(|| {
                        format!(
                            "cannot observe tracked PID {}: live PID {} is missing from the process snapshot; preserving prior socket observations",
                            process.pid, current
                        )
                    });
                }
                break;
            };
            reached_root |= stat.identity == root;
            reached_origin |= Some(stat.identity) == provider_origin;
            if exclusions.is_none()
                && reached_root
                && reached_origin
                && !targets.contains(&stat.ppid)
            {
                break;
            }
            match snapshot.parent_link(stat) {
                ParentLink::Root => break,
                ParentLink::Missing(parent_pid) => current = parent_pid,
                ParentLink::Observed(parent) => current = parent.pid,
                ParentLink::Inconsistent(parent) => {
                    errors.entry(process.pid).or_insert_with(|| {
                        format!(
                            "cannot attribute tracked PID {}: parent PID {} started after child PID {}; process snapshot inconsistent; preserving prior socket observations",
                            process.pid, parent.pid, stat.identity.pid
                        )
                    });
                    break;
                }
            }
        }
    }
    errors.into_iter().collect()
}

/// One poll's socket evidence for the target processes: which processes own each
/// socket, the TCP/UDP endpoints (an `Err` means the endpoint evidence is missing, so
/// earlier sockets cannot be closed), and per-PID visibility failures.
struct SocketScan {
    owners: HashMap<u64, Vec<ProcessIdentity>>,
    entries: Result<Vec<(Proto, NetEntry)>, String>,
    errors: Vec<(u32, String)>,
}

#[cfg(not(target_os = "macos"))]
fn scan_sockets(
    targets: &HashSet<u32>,
    snapshot: &ProcessSnapshot,
    include_udp: bool,
) -> SocketScan {
    let InodeScan { owners, errors } = map_inodes(targets, snapshot);
    let entries = gather_net_entries(include_udp, |inode| owners.contains_key(&inode));
    SocketScan {
        owners,
        entries,
        errors,
    }
}

#[cfg(not(target_os = "macos"))]
fn process_exists(pid: u32) -> bool {
    let Some(pid) = libc::pid_t::try_from(pid).ok().filter(|pid| *pid > 0) else {
        return false;
    };
    // /proc can hide a live process with ENOENT. Signal 0 checks existence
    // without delivering a signal; only ESRCH establishes that it exited.
    // SAFETY: pid is a positive process ID and signal 0 changes no process state.
    let status = unsafe { libc::kill(pid, 0) };
    status == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(not(target_os = "macos"))]
struct InodeScan {
    owners: HashMap<u64, Vec<ProcessIdentity>>,
    errors: Vec<(u32, String)>,
}

#[cfg(not(target_os = "macos"))]
fn map_inodes(targets: &HashSet<u32>, snapshot: &ProcessSnapshot) -> InodeScan {
    let mut map: HashMap<u64, Vec<ProcessIdentity>> = HashMap::new();
    let mut errors = Vec::new();
    let own_namespace = fs::read_link("/proc/self/ns/net");
    for pid in targets {
        let Some(stat) = snapshot.stat.get(pid) else {
            continue;
        };
        if read_proc_stat(*pid).as_ref() != Some(stat) {
            if process_exists(*pid) {
                errors.push((*pid, format!("PID {} identity/topology changed or became unreadable before fd scan; poll snapshot rejected", pid)));
            }
            continue;
        }
        let process_dir = PathBuf::from(format!("/proc/{pid}"));
        let (process_inodes, task_errors) =
            scan_process_task_inodes(&process_dir, *pid, &own_namespace);
        if read_proc_stat(*pid).as_ref() != Some(stat) {
            if process_exists(*pid) {
                errors.push((*pid, format!("PID {} identity/topology changed or became unreadable during fd scan; socket ownership rejected", pid)));
            }
            continue;
        }
        errors.extend(task_errors.into_iter().map(|error| (*pid, error)));
        for inode in process_inodes {
            map.entry(inode).or_default().push(stat.identity);
        }
    }
    canonicalize_inode_owners(&mut map);
    InodeScan {
        owners: map,
        errors,
    }
}

/// A selected process owns the union of its tasks' descriptor tables. Threads
/// normally share files, but close_range(CLOSE_RANGE_UNSHARE) can separate them
/// without creating a descendant process. Explicit nonleader TIDs retain their
/// narrower task scope instead of inheriting another thread's descriptors.
#[cfg(not(target_os = "macos"))]
fn process_task_ids(process_dir: &Path, pid: u32) -> Result<Vec<u32>, String> {
    let status_path = process_dir.join("status");
    let status = fs::read_to_string(&status_path)
        .map_err(|error| format!("cannot inspect {}: {}", status_path.display(), error))?;
    let tgid = status
        .lines()
        .find_map(|line| line.strip_prefix("Tgid:"))
        .and_then(|value| value.trim().parse::<u32>().ok())
        .filter(|tgid| *tgid > 0)
        .ok_or_else(|| format!("invalid thread group identity in {}", status_path.display()))?;
    if tgid != pid {
        return Ok(vec![pid]);
    }
    let task_dir = process_dir.join("task");
    let entries = fs::read_dir(&task_dir)
        .map_err(|error| format!("cannot inspect {}: {}", task_dir.display(), error))?;
    let mut tasks = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|error| format!("cannot enumerate {}: {}", task_dir.display(), error))?;
        if let Some(tid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
            .filter(|tid| *tid > 0)
        {
            tasks.push(tid);
        }
    }
    tasks.sort_unstable();
    if !tasks.contains(&pid) {
        return Err(format!(
            "PID {pid} task enumeration omitted its selected identity; socket observations incomplete"
        ));
    }
    Ok(tasks)
}

#[cfg(not(target_os = "macos"))]
fn read_task_stat(task_dir: &Path, tid: u32) -> Option<ProcStat> {
    let content = fs::read(task_dir.join("stat")).ok()?;
    let stat = parse_proc_stat(&String::from_utf8_lossy(&content))?;
    (stat.identity.pid == tid).then_some(stat)
}

#[cfg(not(target_os = "macos"))]
fn scan_process_task_inodes(
    process_dir: &Path,
    pid: u32,
    own_namespace: &io::Result<PathBuf>,
) -> (HashSet<u64>, Vec<String>) {
    let mut inodes = HashSet::new();
    let mut errors = Vec::new();
    let tasks = match process_task_ids(process_dir, pid) {
        Ok(tasks) => tasks,
        Err(error) => return (inodes, vec![error]),
    };
    let mut observed_tasks = Vec::new();
    for tid in &tasks {
        let task_dir = process_dir.join("task").join(tid.to_string());
        let Some(before) = read_task_stat(&task_dir, *tid) else {
            errors.push(format!(
                "PID {pid} task {tid} changed or became unreadable before fd scan; socket observations incomplete"
            ));
            continue;
        };
        observed_tasks.push((task_dir.clone(), before.identity));
        match (
            own_namespace.as_ref(),
            fs::read_link(task_dir.join("ns/net")),
        ) {
            (Ok(ours), Ok(theirs))
                if ours.as_os_str().is_empty() || theirs.as_os_str().is_empty() =>
            {
                errors.push(format!(
                    "cannot inspect network namespace for PID {pid} task {tid}: inaccessible namespace link"
                ));
                continue;
            }
            (Ok(ours), Ok(theirs)) if *ours == theirs => {}
            (Ok(_), Ok(_)) => {
                errors.push(format!(
                    "PID {pid} task {tid} is in another network namespace; this /proc backend cannot observe its endpoints"
                ));
                continue;
            }
            (ours, theirs) => {
                errors.push(format!(
                    "cannot inspect network namespace for PID {pid} task {tid}: {:?}, {:?}",
                    ours.err(),
                    theirs.err()
                ));
                continue;
            }
        }
        let fd_dir = task_dir.join("fd");
        let entries = match fs::read_dir(&fd_dir) {
            Ok(entries) => entries,
            Err(error) => {
                errors.push(format!("cannot inspect {}: {}", fd_dir.display(), error));
                continue;
            }
        };
        let mut task_inodes = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    errors.push(format!("cannot enumerate {}: {}", fd_dir.display(), error));
                    continue;
                }
            };
            match fs::read_link(entry.path()) {
                Ok(link) => {
                    if let Some(inode) = parse_socket_inode(&link.to_string_lossy()) {
                        task_inodes.push(inode);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => errors.push(format!(
                    "cannot inspect {}: {}",
                    entry.path().display(),
                    error
                )),
            }
        }
        if read_task_stat(&task_dir, *tid).map(|stat| stat.identity) != Some(before.identity) {
            errors.push(format!(
                "PID {pid} task {tid} identity changed or became unreadable during fd scan; socket ownership rejected"
            ));
            continue;
        }
        inodes.extend(task_inodes);
    }
    // A vanished or newly created task may have transferred descriptors to a
    // private table that this traversal did not see. Let the next stable poll
    // establish a closure rather than treating task churn as an empty owner.
    match process_task_ids(process_dir, pid) {
        Ok(after) if after == tasks => {}
        Ok(_) => errors.push(format!(
            "PID {pid} tasks changed during fd scan; socket observations incomplete"
        )),
        Err(error) => errors.push(error),
    }
    for (task_dir, before) in observed_tasks {
        if read_task_stat(&task_dir, before.pid).map(|stat| stat.identity) != Some(before) {
            errors.push(format!(
                "PID {pid} task {} changed before fd scan completed; socket observations incomplete",
                before.pid
            ));
        }
    }
    (inodes, errors)
}

fn canonicalize_inode_owners(map: &mut HashMap<u64, Vec<ProcessIdentity>>) {
    for owners in map.values_mut() {
        owners.sort_unstable();
        owners.dedup();
    }
}

#[cfg(not(target_os = "macos"))]
fn collect_process_snapshot(matcher: &ProviderMatcher) -> ProcessSnapshot {
    let mut snapshot = ProcessSnapshot::default();
    match list_pids(Path::new("/proc")) {
        Ok(pids) => {
            for pid in pids {
                snapshot_process(pid, matcher, &mut snapshot);
            }
        }
        Err(error) => snapshot.enumeration_error = Some(error),
    }
    snapshot
}

fn collect_process_snapshot_for_scope(
    matcher: &ProviderMatcher,
    args: &MonitorArgs,
) -> ProcessSnapshot {
    if !args.patterns.is_empty() || args.pids.is_empty() {
        let mut snapshot = collect_process_snapshot(matcher);
        populate_explicit_processes(&mut snapshot, &args.pids, |pid, snapshot| {
            snapshot_process(pid, matcher, snapshot)
        });
        return snapshot;
    }
    if !args.no_descendants {
        // Descendant discovery needs every process's compact identity/topology,
        // but not every unrelated process's argv. Retain that topology so a
        // previously tracked child that reparents out of scope is distinguishable
        // from one whose identity has become unreadable.
        let mut topology = collect_process_topology();
        populate_explicit_processes(&mut topology, &args.pids, |pid, snapshot| {
            let stat = read_proc_stat(pid)?;
            let parent = stat.ppid;
            snapshot.stat.insert(pid, stat);
            Some(parent)
        });
        #[cfg(target_os = "macos")]
        return darwin_backend::collect_process_scope(topology, &args.pids, matcher);
        #[cfg(not(target_os = "macos"))]
        return populate_process_scope(topology, &args.pids, |pid, snapshot| {
            // The topology pass supplies the before-argv identity; the scoped
            // merger compares this after-argv record against that exact value.
            let argv = read_argv(pid);
            if let Some(stat) = read_proc_stat(pid) {
                if argv.is_none() {
                    snapshot.unreadable_arguments.insert(pid);
                }
                record_process(stat, argv.unwrap_or_default(), matcher, snapshot);
            }
        });
    }
    // An explicit PID without descendants needs only its own identity and the
    // ancestor chains used by exclusions/ancestry. Scanning every unrelated
    // process can delay a poll past the existing status freshness boundary.
    let mut snapshot = ProcessSnapshot::default();
    populate_explicit_processes(&mut snapshot, &args.pids, |pid, snapshot| {
        snapshot_process(pid, matcher, snapshot)
    });
    snapshot
}

/// Linux exposes /proc/<tid> for explicitly addressed nonleader tasks without
/// listing those IDs in /proc. Sample missing requested identities and their
/// ancestors before selecting roots; do not replace already sampled records or
/// read unrelated arguments. Descendant mode first adds only stat records, so
/// its later argv phase still rejects identity/topology changes.
fn populate_explicit_processes(
    snapshot: &mut ProcessSnapshot,
    roots: &[u32],
    mut read_process: impl FnMut(u32, &mut ProcessSnapshot) -> Option<u32>,
) {
    if snapshot.enumeration_error.is_some() {
        return;
    }
    let mut pending = roots.to_vec();
    let mut seen = HashSet::new();
    while let Some(pid) = pending.pop() {
        if pid != 0 && seen.insert(pid) {
            let parent = snapshot
                .stat
                .get(&pid)
                .map(|stat| stat.ppid)
                .or_else(|| read_process(pid, snapshot));
            if let Some(parent) = parent {
                pending.push(parent);
            }
        }
    }
}

fn collect_process_topology() -> ProcessSnapshot {
    let mut snapshot = ProcessSnapshot::default();
    #[cfg(not(target_os = "macos"))]
    match list_pids(Path::new("/proc")) {
        Ok(pids) => {
            for pid in pids {
                if let Some(stat) = read_proc_stat(pid) {
                    snapshot.stat.insert(pid, stat);
                }
            }
        }
        Err(error) => snapshot.enumeration_error = Some(error),
    }
    #[cfg(target_os = "macos")]
    {
        snapshot.stat = darwin_backend::process_table();
        if snapshot.stat.is_empty() {
            snapshot.enumeration_error = Some(
                "cannot enumerate macOS process table; process snapshot unavailable".to_string(),
            );
        }
    }
    snapshot
}

fn process_scope_ids(topology: &ProcessSnapshot, roots: &[u32]) -> HashSet<u32> {
    let mut scope = collect_descendants(roots, topology);
    let mut pending: Vec<_> = scope.iter().copied().collect();
    while let Some(pid) = pending.pop() {
        if let Some(stat) = topology.stat.get(&pid) {
            // Exclusions and requested ancestry also inspect unselected
            // ancestors. Follow each numeric parent once, including inconsistent
            // links, so the existing visibility checks can diagnose them.
            if stat.ppid != 0 && scope.insert(stat.ppid) {
                pending.push(stat.ppid);
            }
        }
    }
    scope
}

fn populate_process_scope(
    mut topology: ProcessSnapshot,
    roots: &[u32],
    mut read_process: impl FnMut(u32, &mut ProcessSnapshot),
) -> ProcessSnapshot {
    if topology.enumeration_error.is_some() {
        return topology;
    }
    let scope = process_scope_ids(&topology, roots);
    let mut observed = ProcessSnapshot::default();
    for pid in scope {
        let Some(expected) = topology.stat.get(&pid) else {
            continue;
        };
        read_process(pid, &mut observed);
        if observed.stat.get(&pid) != Some(expected) {
            // A new identity or parent cannot borrow the first phase's scope.
            // Missing records cause the normal incomplete-poll path to retain
            // prior observations until a coherent later poll resolves them.
            topology.stat.remove(&pid);
            observed.stat.remove(&pid);
            observed.meta.remove(&pid);
            observed.unreadable_arguments.remove(&pid);
        }
    }
    topology.meta = observed.meta;
    topology.unreadable_arguments = observed.unreadable_arguments;
    topology
}

fn snapshot_process(
    pid: u32,
    matcher: &ProviderMatcher,
    snapshot: &mut ProcessSnapshot,
) -> Option<u32> {
    let before = read_proc_stat(pid)?;
    let argv = read_argv(pid);
    let after = read_proc_stat(pid)?;
    if before != after {
        return None;
    }
    if argv.is_none() {
        snapshot.unreadable_arguments.insert(pid);
    }
    Some(record_process(
        after,
        argv.unwrap_or_default(),
        matcher,
        snapshot,
    ))
}

/// Adds a process whose identity did not change while its arguments were read;
/// returns its parent PID.
fn record_process(
    stat: ProcStat,
    argv: Vec<String>,
    matcher: &ProviderMatcher,
    snapshot: &mut ProcessSnapshot,
) -> u32 {
    let pid = stat.identity.pid;
    let comm = stat.comm.clone();
    let cmdline = argv.join(" ");
    let provider = provider_from_text(&comm, &cmdline, matcher);
    let provider_origin = (provider != Provider::Unknown).then_some(stat.identity);
    let parent = stat.ppid;
    snapshot.stat.insert(pid, stat);
    snapshot.meta.insert(
        pid,
        PidMeta {
            comm,
            cmdline,
            argv,
            provider,
            provider_origin,
        },
    );
    parent
}

fn provider_from_text(comm: &str, cmdline: &str, matcher: &ProviderMatcher) -> Provider {
    let text = format!("{} {}", comm.to_lowercase(), cmdline.to_lowercase());
    let matches: Vec<_> = [
        (Provider::Anthropic, &matcher.anthropic),
        (Provider::OpenAI, &matcher.openai),
        (Provider::Google, &matcher.google),
    ]
    .into_iter()
    .filter_map(|(provider, patterns)| {
        patterns
            .iter()
            .any(|pattern| text.contains(pattern))
            .then_some(provider)
    })
    .collect();
    if matches.len() == 1 {
        matches[0]
    } else {
        Provider::Unknown
    }
}

fn resolve_provider_meta(
    monitored: &HashMap<u32, ProcessIdentity>,
    snapshot: &ProcessSnapshot,
) -> HashMap<u32, PidMeta> {
    let mut resolved = HashMap::new();
    for &pid in monitored.keys() {
        let Some(original) = snapshot.meta.get(&pid) else {
            continue;
        };
        let mut meta = original.clone();
        if meta.provider == Provider::Unknown {
            let mut current = pid;
            let mut seen = HashSet::from([pid]);
            while let Some(stat) = snapshot.stat.get(&current) {
                let ParentLink::Observed(parent) = snapshot.parent_link(stat) else {
                    break;
                };
                if !monitored.contains_key(&parent.pid) || !seen.insert(parent.pid) {
                    break;
                }
                if let Some(ancestor) = snapshot.meta.get(&parent.pid) {
                    if ancestor.provider != Provider::Unknown {
                        meta.provider = ancestor.provider;
                        meta.provider_origin = Some(parent);
                        break;
                    }
                }
                current = parent.pid;
            }
        }
        resolved.insert(pid, meta);
    }
    resolved
}

#[cfg(not(target_os = "macos"))]
fn parse_socket_inode(link: &str) -> Option<u64> {
    let inode = link.strip_prefix("socket:[")?.strip_suffix(']')?;
    if !inode.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    inode.parse().ok()
}

#[cfg(not(target_os = "macos"))]
fn list_pids(proc_root: &Path) -> Result<Vec<u32>, String> {
    let mut pids = Vec::new();
    let unavailable = |error| {
        format!(
            "cannot enumerate process table at {}: {}; process snapshot unavailable",
            proc_root.display(),
            error
        )
    };
    let entries = fs::read_dir(proc_root).map_err(unavailable)?;
    for entry in entries {
        let entry = entry.map_err(unavailable)?;
        if let Some(name) = entry.file_name().to_str() {
            if let Ok(pid) = name.parse::<u32>() {
                pids.push(pid);
            }
        }
    }
    Ok(pids)
}

fn decode_argv(data: &[u8]) -> Vec<String> {
    if data.is_empty() {
        return Vec::new();
    }
    let data = data.strip_suffix(&[0]).unwrap_or(data);
    data.split(|b| *b == 0)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

#[cfg(not(target_os = "macos"))]
fn read_argv(pid: u32) -> Option<Vec<String>> {
    let path = format!("/proc/{}/cmdline", pid);
    let mut data = Vec::new();
    if let Ok(mut file) = fs::File::open(path) {
        if file.read_to_end(&mut data).is_ok() {
            return Some(decode_argv(&data));
        }
    }
    None
}

#[cfg(not(target_os = "macos"))]
fn read_proc_stat(pid: u32) -> Option<ProcStat> {
    let path = format!("/proc/{}/stat", pid);
    let content = fs::read(path).ok()?;
    let stat = parse_proc_stat(&String::from_utf8_lossy(&content))?;
    (stat.identity.pid == pid).then_some(stat)
}

fn parse_proc_stat(content: &str) -> Option<ProcStat> {
    let (pid, rest) = content.split_once(' ')?;
    let pid = pid.parse::<u32>().ok()?;
    let rest = rest.strip_prefix('(')?;
    let end = rest.rfind(')')?;
    let comm = rest[..end].to_string();
    if !rest[end + 1..].starts_with(' ') {
        return None;
    }
    let fields: Vec<_> = rest[end + 1..].split_ascii_whitespace().collect();
    if fields.first()?.len() != 1 || !fields[0].as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    let ppid = fields.get(1)?.parse().ok()?;
    let start_time = fields.get(19)?.parse().ok()?;
    Some(ProcStat {
        identity: ProcessIdentity { pid, start_time },
        ppid,
        comm,
    })
}

fn format_ownership_json(
    inode: u64,
    process: ProcessIdentity,
    root: ProcessIdentity,
    owners: &[ProcessIdentity],
    provider_origin: Option<ProcessIdentity>,
) -> String {
    let owners: Vec<_> = owners
        .iter()
        .map(|owner| {
            format!(
                "{{\"pid\":{},\"start_time\":\"{}\"}}",
                owner.pid, owner.start_time
            )
        })
        .collect();
    let origin = provider_origin
        .map(|origin| {
            format!(
                "{{\"pid\":{},\"start_time\":\"{}\",\"kind\":\"{}\"}}",
                origin.pid,
                origin.start_time,
                if origin == process {
                    "direct"
                } else {
                    "ancestor"
                }
            )
        })
        .unwrap_or_else(|| "null".to_string());
    format!(
        "{{\"inode\":\"{}\",\"pid\":{},\"start_time\":\"{}\",\"root_pid\":{},\"root_start_time\":\"{}\",\"owners\":[{}],\"provider_origin\":{}}}",
        inode,
        process.pid,
        process.start_time,
        root.pid,
        root.start_time,
        owners.join(","),
        origin
    )
}

fn socket_flow(key: &ConnKey) -> pcap_capture::FlowKey {
    pcap_capture::FlowKey {
        local_ip: key.local_ip,
        local_port: key.local_port,
        remote_ip: key.remote_ip,
        remote_port: key.remote_port,
    }
}

fn canonical_socket_flow(key: &ConnKey) -> pcap_capture::FlowKey {
    pcap_capture::FlowKey {
        local_ip: key.local_ip.to_canonical(),
        remote_ip: key.remote_ip.to_canonical(),
        ..socket_flow(key)
    }
}

fn retire_socket_capture(
    key: &ConnKey,
    socket_continues: bool,
    cache: Option<&mut pcap_capture::DomainCache>,
    observed_at: SystemTime,
) {
    if key.proto == Proto::Tcp && key.socket_kind == SocketKind::Connection && !socket_continues {
        if let Some(cache) = cache {
            cache.retire_flow(socket_flow(key), key.inode, observed_at);
        }
    }
}

type TcpInodesByFlow = HashMap<pcap_capture::FlowKey, HashMap<u64, SystemTime>>;

fn observed_tcp_inodes<'a>(
    observations: impl IntoIterator<Item = (&'a ConnKey, SystemTime)>,
) -> TcpInodesByFlow {
    let mut prior = TcpInodesByFlow::new();
    for (key, capture_floor) in observations {
        if key.proto == Proto::Tcp && key.socket_kind == SocketKind::Connection {
            prior
                .entry(canonical_socket_flow(key))
                .or_default()
                .entry(key.inode)
                .and_modify(|floor| *floor = (*floor).max(capture_floor))
                .or_insert(capture_floor);
        }
    }
    prior
}

/// A newly observed inode cannot claim an earlier tuple user's captures. The
/// active socket snapshot supplies this guard even when the bounded SNI cache
/// never bound the old inode, or evicted that binding under pressure.
/// Same-inode attribution changes cannot weaken an earlier reuse boundary.
fn new_socket_capture_floor(
    key: &ConnKey,
    prior_tcp_inodes: &TcpInodesByFlow,
    capture_floor: SystemTime,
    observed_at: SystemTime,
) -> SystemTime {
    if key.proto == Proto::Tcp && key.socket_kind == SocketKind::Connection {
        if let Some(inodes) = prior_tcp_inodes.get(&canonical_socket_flow(key)) {
            return capture_floor.max(inodes.get(&key.inode).copied().unwrap_or(observed_at));
        }
    }
    capture_floor
}

fn observed_socket_key(key: &ConnKey) -> (u64, Proto, SocketKind, pcap_capture::FlowKey) {
    (
        key.inode,
        key.proto,
        key.socket_kind,
        canonical_socket_flow(key),
    )
}

/// Whether absence from this poll's socket observations can establish a close
/// for this process generation. Scope changes and inaccessible live processes
/// supply no descriptor evidence; an observed replacement or confirmed exit
/// does establish that the old process no longer owns the socket.
fn socket_close_is_observable(
    process: ProcessIdentity,
    targets: &HashSet<u32>,
    unobservable: &HashSet<u32>,
    snapshot: &ProcessSnapshot,
    mut exists: impl FnMut(u32) -> bool,
) -> bool {
    match snapshot.stat.get(&process.pid) {
        Some(current) if current.identity != process => true,
        Some(_) => targets.contains(&process.pid) && !unobservable.contains(&process.pid),
        None => !exists(process.pid),
    }
}

fn copy_domain_primary(
    evidence: &mut pcap_capture::DomainEvidence,
    previous: &pcap_capture::DomainEvidence,
) {
    evidence.hostname.clone_from(&previous.hostname);
    evidence.source = previous.source;
    evidence.scope = previous.scope;
    evidence.captured_at = previous.captured_at;
    evidence.offline = previous.offline;
}

/// Cache expiry or eviction limits new DNS associations; it does not erase a
/// hostname already observed on this same socket episode. Keep the original
/// evidence time and scope while exposing current cache uncertainty. An actual
/// conflicting candidate or TLS conflict still invalidates the old selection.
fn retain_observed_dns_evidence(
    previous: Option<&pcap_capture::DomainEvidence>,
    evidence: &mut pcap_capture::DomainEvidence,
) {
    let Some(previous) =
        previous.filter(|previous| previous.source == Some(pcap_capture::DomainSource::Dns))
    else {
        return;
    };
    let Some(hostname) = &previous.hostname else {
        return;
    };
    if evidence.hostname.is_none()
        && !evidence.sni_ambiguous
        && evidence.dns_candidate_count <= 1
        && evidence
            .dns_candidates
            .iter()
            .all(|candidate| candidate == hostname)
    {
        copy_domain_primary(evidence, previous);
    }
}

/// The bounded cache is only a recent view of a socket's evidence. Retain the
/// observation's newer SNI and conflict timestamp independently of the primary
/// DNS/PTR fallback, so cache eviction cannot reorder or resolve that history.
fn merge_sni_evidence(
    previous: Option<&pcap_capture::DomainEvidence>,
    mut evidence: pcap_capture::DomainEvidence,
    dns_fallback: impl FnOnce() -> pcap_capture::DomainEvidence,
) -> pcap_capture::DomainEvidence {
    let candidate_sni = evidence.source == Some(pcap_capture::DomainSource::Sni);
    let candidate_at = evidence
        .sni_captured_at
        .or(evidence.captured_at.filter(|_| candidate_sni));
    evidence.sni_captured_at = candidate_at;
    let Some(previous) = previous else {
        return evidence;
    };
    let previous_sni = previous.source == Some(pcap_capture::DomainSource::Sni);
    let previous_at = previous
        .sni_captured_at
        .or(previous.captured_at.filter(|_| previous_sni));
    if previous_sni
        && !previous.sni_ambiguous
        && matches!((candidate_at, previous_at), (Some(candidate), Some(known)) if candidate < known)
    {
        copy_domain_primary(&mut evidence, previous);
        evidence.sni_captured_at = previous_at;
        evidence.sni_ambiguous = false;
        return evidence;
    }
    let strictly_newer =
        matches!((candidate_at, previous_at), (Some(candidate), Some(known)) if candidate > known);
    let equal_time_conflict = previous_sni
        && candidate_sni
        && previous_at.is_some()
        && previous_at == candidate_at
        && previous.hostname != evidence.hostname;
    let conflict_time_unknown = (previous.sni_ambiguous && previous_at.is_none())
        || (evidence.sni_ambiguous && candidate_at.is_none());
    if evidence.sni_ambiguous || (previous.sni_ambiguous && !strictly_newer) || equal_time_conflict
    {
        if candidate_sni {
            evidence = dns_fallback();
        }
        evidence.sni_ambiguous = true;
        evidence.sni_captured_at = if conflict_time_unknown {
            None
        } else {
            previous_at.max(candidate_at)
        };
    } else if previous_sni && !candidate_sni {
        // Preserve the earlier proven name but keep current DNS candidates and
        // cache-pressure uncertainty from the new observation.
        copy_domain_primary(&mut evidence, previous);
        evidence.sni_captured_at = previous_at;
    } else {
        evidence.sni_captured_at = candidate_at.or(previous_at);
    }
    evidence
}

fn resolve_observed_domain(
    key: &ConnKey,
    previous: Option<&pcap_capture::DomainEvidence>,
    mut cache: Option<&mut pcap_capture::DomainCache>,
    dns: &mut Option<PtrResolver>,
    ptr_enabled: bool,
    not_before: SystemTime,
) -> pcap_capture::DomainEvidence {
    if key.socket_kind != SocketKind::Connection {
        return pcap_capture::DomainEvidence::default();
    }
    let mut evidence = cache
        .as_mut()
        .map(|cache| match key.proto {
            Proto::Tcp => cache.lookup(socket_flow(key), key.inode, not_before),
            Proto::Udp => cache.lookup_dns(key.remote_ip),
        })
        .unwrap_or_default();
    if key.proto == Proto::Tcp {
        evidence = merge_sni_evidence(previous, evidence, || {
            cache
                .as_mut()
                .map(|cache| cache.lookup_dns(key.remote_ip))
                .unwrap_or_default()
        });
    }
    retain_observed_dns_evidence(previous, &mut evidence);
    if evidence.hostname.is_none() && ptr_enabled {
        evidence.hostname = dns
            .as_mut()
            .and_then(|resolver| resolver.resolve(key.remote_ip));
        if evidence.hostname.is_none() {
            // Cache pressure/expiry must not erase a PTR name actually observed
            // on this same held socket while its refresh is still unresolved.
            // Preserve current DNS/SNI ambiguity; the old name remains reverse-IP
            // evidence, never promoted to a captured flow hostname.
            evidence.hostname = previous
                .filter(|previous| previous.source == Some(pcap_capture::DomainSource::Ptr))
                .and_then(|previous| previous.hostname.clone());
        }
        if evidence.hostname.is_some() {
            evidence.source = Some(pcap_capture::DomainSource::Ptr);
            evidence.scope = "reverse-ip";
            evidence.captured_at = None;
            evidence.offline = false;
        }
    }
    evidence
}

fn apply_domain_evidence(
    key: &ConnKey,
    info: &mut ConnInfo,
    evidence: pcap_capture::DomainEvidence,
    stats: &mut Stats,
) -> bool {
    let source = evidence.source.map(pcap_capture::DomainSource::label);
    let changed = info.domain != evidence.hostname
        || info.domain_source.as_deref() != source
        || info.domain_evidence.dns_candidates != evidence.dns_candidates
        || info.domain_evidence.dns_candidate_count != evidence.dns_candidate_count
        || info.domain_evidence.dns_incomplete != evidence.dns_incomplete
        || info.domain_evidence.sni_ambiguous != evidence.sni_ambiguous;
    if changed {
        if let Some(previous) = &info.domain {
            if let Some(count) = stats.per_domain.get_mut(previous) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    stats.per_domain.remove(previous);
                }
            }
            if let Some(names) = stats.per_provider_domains.get_mut(&info.provider) {
                if let Some(count) = names.get_mut(previous) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        names.remove(previous);
                    }
                }
            }
        }
        if let Some(current) = &evidence.hostname {
            *stats.per_domain.entry(current.clone()).or_default() += 1;
            *stats
                .per_provider_domains
                .entry(info.provider)
                .or_default()
                .entry(current.clone())
                .or_default() += 1;
        }
    }
    info.domain.clone_from(&evidence.hostname);
    info.domain_source = source.map(str::to_string);
    info.domain_evidence = evidence;
    info.ownership_json = format_socket_ownership_json(
        key.inode,
        key.process,
        key.root,
        &info.socket_owners,
        key.provider_origin,
        key.socket_kind,
        &info.socket_state,
        Some(&format_domain_evidence_json(&info.domain_evidence)),
        Some(&info.observation_id),
    );
    changed
}

/// Recover captures delivered after the last socket sample without observing a
/// new socket generation. The cache lookup is read-only and bounded by the
/// interval in which this observation actually existed.
fn reconcile_captured_observation(
    key: &ConnKey,
    info: &mut ConnInfo,
    cache: Option<&pcap_capture::DomainCache>,
    stats: &mut Stats,
) -> bool {
    let first_observed = info.opened_at.max(info.capture_floor);
    if key.socket_kind != SocketKind::Connection
        || first_observed > info.last_seen
        || info.last_seen > SystemTime::now()
    {
        return false;
    }
    let Some(cache) = cache else {
        return false;
    };
    let mut evidence = match key.proto {
        Proto::Tcp => {
            cache.lookup_observed(socket_flow(key), key.inode, first_observed, info.last_seen)
        }
        Proto::Udp => cache.lookup_dns_observed(key.remote_ip, info.last_seen),
    };
    let previous = &info.domain_evidence;
    if key.proto == Proto::Tcp {
        evidence = merge_sni_evidence(Some(previous), evidence, || {
            cache.lookup_dns_observed(key.remote_ip, info.last_seen)
        });
    }
    retain_observed_dns_evidence(Some(previous), &mut evidence);
    if previous.source == Some(pcap_capture::DomainSource::Ptr) && evidence.hostname.is_none() {
        copy_domain_primary(&mut evidence, previous);
    }
    apply_domain_evidence(key, info, evidence, stats)
}

/// Stop accepting capture work, collect completed lookups, and reconcile the
/// last observed endpoints while their durable writer is still available. This
/// does not resample sockets, create closing events, or extend their lifetime.
fn finish_domain_observations(
    args: &MonitorArgs,
    run_id: &str,
    active: &mut HashMap<ConnKey, ConnInfo>,
    pcap_handle: &mut Option<pcap_capture::PcapHandle>,
    domain_cache: &mut Option<pcap_capture::DomainCache>,
    dns_cache: &mut Option<PtrResolver>,
    stats: &mut Stats,
    alert_state: &mut AlertState,
    domain_label: &str,
    style: OutputStyle,
    log_format: LogFormat,
    log_writer: Option<&Arc<LogWriter>>,
    sqlite_writer: Option<&SqliteWriter>,
) {
    if let Some(handle) = pcap_handle.take() {
        stats.capture_health = Some(handle.shutdown(domain_cache.as_mut()));
    }
    if let Some(resolver) = dns_cache {
        resolver.shutdown();
        stats.ptr_health = Some(resolver.health());
    }
    let capture_usable = stats
        .capture_health
        .as_ref()
        .is_none_or(|health| !health.unhealthy());
    for (key, info) in active {
        let captured_changed = reconcile_captured_observation(
            key,
            info,
            domain_cache.as_ref().filter(|_| capture_usable),
            stats,
        );
        let ptr_changed = reconcile_closed_ptr(key, info, dns_cache.as_ref(), !args.no_dns, stats);
        if captured_changed || ptr_changed {
            publish_domain_correction(
                args,
                run_id,
                key,
                info,
                stats,
                alert_state,
                domain_label,
                style,
                log_format,
                log_writer,
                sqlite_writer,
            );
        }
    }
}

/// A completed reverse-IP lookup remains useful after the socket disappears.
/// Do not start another request or consult the mutating SNI lookup: a vanished
/// inode cannot establish ownership of packets from a possibly reused tuple.
/// Captured names and the last observed ambiguity metadata remain intact.
fn reconcile_closed_ptr(
    key: &ConnKey,
    info: &mut ConnInfo,
    resolver: Option<&PtrResolver>,
    ptr_enabled: bool,
    stats: &mut Stats,
) -> bool {
    if !ptr_enabled
        || key.socket_kind != SocketKind::Connection
        || info.domain.is_some()
        || info.domain_evidence.hostname.is_some()
    {
        return false;
    }
    let Some(hostname) = resolver
        .and_then(|resolver| resolver.cache.get(&key.remote_ip))
        .filter(|entry| entry.stored_at.elapsed() < PTR_TTL)
        .and_then(|entry| entry.value.as_ref())
    else {
        return false;
    };
    let mut evidence = info.domain_evidence.clone();
    evidence.hostname = Some(hostname.clone());
    evidence.source = Some(pcap_capture::DomainSource::Ptr);
    evidence.scope = "reverse-ip";
    evidence.captured_at = None;
    evidence.offline = false;
    apply_domain_evidence(key, info, evidence, stats)
}

fn publish_domain_correction(
    args: &MonitorArgs,
    run_id: &str,
    key: &ConnKey,
    info: &mut ConnInfo,
    stats: &mut Stats,
    alert_state: &mut AlertState,
    domain_label: &str,
    style: OutputStyle,
    log_format: LogFormat,
    log_writer: Option<&Arc<LogWriter>>,
    sqlite_writer: Option<&SqliteWriter>,
) {
    if !args.summary_only {
        emit_event(
            &now_rfc3339(),
            "domain_update",
            run_id,
            key,
            info.pid,
            &info.comm,
            &info.cmdline.display,
            Some(&info.cmdline.durable),
            info.provider,
            info.domain.as_deref(),
            info.domain_source.as_deref(),
            info.ancestry.as_deref(),
            None,
            Some(&info.ownership_json),
            domain_label,
            args.json,
            style,
            log_format,
            log_writer,
        );
    }
    let alert = check_connection_alerts(
        &args.alert,
        alert_state,
        key,
        info,
        args.json,
        style,
        log_writer,
    );
    let (update, alert_row) = domain_update_with_alert(run_id, key, info, alert);
    if stats.sqlite_enabled && alert_row.is_some() {
        stats.sqlite_outcome.observed += 1;
    }
    if let Some(writer) = sqlite_writer {
        writer.correct_domain(update);
        if let Some(row) = alert_row {
            writer.enqueue(row);
        }
    }
}

fn format_domain_evidence_json(evidence: &pcap_capture::DomainEvidence) -> String {
    let mut json = String::from("{");
    push_json_str(&mut json, "scope", evidence.scope, true);
    push_json_str(
        &mut json,
        "capture_kind",
        if evidence.captured_at.is_none() {
            "none"
        } else if evidence.offline {
            "offline"
        } else {
            "live"
        },
        false,
    );
    if let Some(time) = evidence
        .captured_at
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
    {
        if let Ok(seconds) = i64::try_from(time.as_secs()) {
            if let Ok(timestamp) = format_utc_seconds(seconds, time.subsec_nanos()) {
                push_json_str(&mut json, "captured_at", &timestamp, false);
            }
        }
    }
    json.push_str(&format!(
        ",\"dns_ambiguous\":{},\"dns_incomplete\":{},\"sni_ambiguous\":{},\"dns_candidate_count\":{},\"dns_candidates\":[{}]}}",
        evidence.dns_candidate_count > 1,
        evidence.dns_incomplete,
        evidence.sni_ambiguous,
        evidence.dns_candidate_count,
        evidence
            .dns_candidates
            .iter()
            .map(|name| format!("\"{}\"", escape_json(name)))
            .collect::<Vec<_>>()
            .join(",")
    ));
    json
}

fn format_socket_ownership_json(
    inode: u64,
    process: ProcessIdentity,
    root: ProcessIdentity,
    owners: &[ProcessIdentity],
    provider_origin: Option<ProcessIdentity>,
    kind: SocketKind,
    state: &str,
    domain_evidence: Option<&str>,
    observation_id: Option<&str>,
) -> String {
    let mut json = format_ownership_json(inode, process, root, owners, provider_origin);
    json.pop();
    json.push_str(&format!(",\"socket_kind\":\"{}\",\"kernel_state\":\"{}\",\"direction\":\"unknown\",\"remote_present\":{}}}",
        kind.label(), escape_json(state), kind == SocketKind::Connection));
    json.pop();
    if let Some(evidence) = domain_evidence {
        json.push_str(",\"domain_evidence\":");
        json.push_str(evidence);
    }
    if let Some(id) = observation_id {
        push_json_str(&mut json, "observation_id", id, false);
    }
    json.push('}');
    json
}

#[cfg(not(target_os = "macos"))]
fn gather_net_entries(
    include_udp: bool,
    selected: impl Fn(u64) -> bool,
) -> Result<Vec<(Proto, NetEntry)>, String> {
    let mut entries = Vec::new();
    for (path, proto, ipv6) in [
        ("/proc/net/tcp", Proto::Tcp, false),
        ("/proc/net/tcp6", Proto::Tcp, true),
        ("/proc/net/udp", Proto::Udp, false),
        ("/proc/net/udp6", Proto::Udp, true),
    ] {
        if proto == Proto::Udp && !include_udp {
            continue;
        }
        scan_net_file(path, ipv6, |entry| {
            if selected(entry.inode) {
                entries.push((proto, entry));
            }
        })?;
    }
    Ok(entries)
}

#[cfg(not(target_os = "macos"))]
fn scan_net_file(path: &str, ipv6: bool, mut visit: impl FnMut(NetEntry)) -> Result<(), String> {
    let Some(mut reader) = open_socket_table(Path::new(path), ipv6)? else {
        return Ok(());
    };
    let mut line = String::new();
    for line_number in 2usize.. {
        line.clear();
        if reader
            .read_line(&mut line)
            .map_err(|error| format!("cannot read {}: {}", path, error))?
            == 0
        {
            break;
        }
        if !line.ends_with('\n') {
            return Err(format!(
                "unterminated socket row in {path} at line {line_number}"
            ));
        }
        let entry = parse_net_entry(&line, ipv6)
            .ok_or_else(|| format!("malformed socket row in {path} at line {line_number}"))?;
        visit(entry);
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn parse_net_entry(line: &str, ipv6: bool) -> Option<NetEntry> {
    let mut fields = line.split_ascii_whitespace();
    let (local_ip, local_port) = parse_addr_port(fields.nth(1)?, ipv6)?;
    let (remote_ip, remote_port) = parse_addr_port(fields.next()?, ipv6)?;
    let state = fields.next()?;
    if state.len() != 2 || !state.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    // Queue sizes, timer, retransmits, uid and timeout precede the inode.
    let inode = fields.nth(5)?.parse().ok()?;
    Some(NetEntry {
        local_ip,
        local_port,
        remote_ip,
        remote_port,
        inode,
        state: state.to_ascii_uppercase(),
    })
}

#[cfg(not(target_os = "macos"))]
fn parse_addr_port(s: &str, ipv6: bool) -> Option<(IpAddr, u16)> {
    let mut iter = s.split(':');
    let addr_hex = iter.next()?;
    let port_hex = iter.next()?;
    if iter.next().is_some() || port_hex.len() != 4 {
        return None;
    }
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if ipv6 {
        IpAddr::V6(parse_ipv6(addr_hex)?)
    } else {
        IpAddr::V4(parse_ipv4(addr_hex)?)
    };
    Some((ip, port))
}

#[cfg(not(target_os = "macos"))]
fn parse_ipv4(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let raw = u32::from_str_radix(hex, 16).ok()?;
    let bytes = raw.to_le_bytes();
    Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
}

#[cfg(not(target_os = "macos"))]
fn parse_ipv6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let part = &hex[i * 8..(i + 1) * 8];
        let raw = u32::from_str_radix(part, 16).ok()?;
        let chunk = raw.to_le_bytes();
        bytes[i * 4..i * 4 + 4].copy_from_slice(&chunk);
    }
    Some(Ipv6Addr::from(bytes))
}

// ============================================================================
// macOS Observation Backend
// ============================================================================

#[cfg(target_os = "macos")]
use darwin_backend::{
    collect_process_snapshot, process_exists, read_argv, read_proc_stat, scan_sockets,
};

/// Native macOS observer (#45). Processes come from `proc_listallpids` and
/// `sysctl(KERN_PROC_PID)`, arguments from `KERN_PROCARGS2`, and each target's
/// TCP/UDP sockets from `proc_pidinfo(PROC_PIDLISTFDS)` plus
/// `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`. Sockets become the same `NetEntry` rows the
/// Linux tables produce: the kernel's opaque socket handle stands in for the inode,
/// and TCP states use the Linux codes. Process start times are microseconds since
/// the Unix epoch.
#[cfg(target_os = "macos")]
mod darwin_backend {
    use super::{
        NetEntry, ProcStat, ProcessIdentity, ProcessSnapshot, Proto, ProviderMatcher, SocketScan,
        canonicalize_inode_owners, decode_argv, populate_process_scope, process_scope_ids,
        record_process,
    };
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_int;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::fd::AsRawFd;
    use std::ptr;

    // libc declares proc_pidfdinfo but neither this flavor, `struct socket_fdinfo` nor
    // `struct kinfo_proc`, so both records are decoded at their xnu offsets
    // (`sys/proc_info.h`, `sys/sysctl.h`). `check_backend` proves the socket offsets on
    // the running kernel before a monitor starts: a changed layout fails closed
    // instead of reporting zero sockets.
    const PROC_PIDFDSOCKETINFO: c_int = 3;
    /// `struct socket_fdinfo`: a 24-byte `proc_fileinfo`, then `struct socket_info`.
    const SOCKET_INFO: usize = 24;
    const SOI_SO: usize = SOCKET_INFO + 136;
    const SOI_PROTOCOL: usize = SOCKET_INFO + 156;
    const SOI_FAMILY: usize = SOCKET_INFO + 160;
    const SOI_KIND: usize = SOCKET_INFO + 232;
    /// `soi_proto`: an `in_sockinfo`, or a `tcp_sockinfo` that starts with one.
    const SOI_PROTO: usize = SOCKET_INFO + 240;
    const INSI_FPORT: usize = SOI_PROTO;
    const INSI_LPORT: usize = SOI_PROTO + 4;
    const INSI_VFLAG: usize = SOI_PROTO + 24;
    const INSI_FADDR: usize = SOI_PROTO + 32;
    const INSI_LADDR: usize = SOI_PROTO + 48;
    const TCPSI_STATE: usize = SOI_PROTO + 80;
    /// Every field above lies in this prefix (`tcp_sockinfo` is 120 bytes).
    const SOCKET_RECORD_MIN: usize = SOI_PROTO + 120;
    /// Larger than any `socket_fdinfo` (792 bytes on macOS 14 to 27).
    const SOCKET_RECORD_CAPACITY: usize = 2048;
    const SOCKINFO_IN: c_int = 1;
    const SOCKINFO_TCP: c_int = 2;
    const INI_IPV4: u8 = 0x1;
    const INI_IPV6: u8 = 0x2;
    /// `struct kinfo_proc` (64-bit): `kp_proc` (`extern_proc`), then `kp_eproc` at 296.
    const KINFO_PROC_SIZE: usize = 648;
    const KP_START_SEC: usize = 0;
    const KP_START_USEC: usize = 8;
    const KP_PID: usize = 40;
    const KP_COMM: usize = 243;
    const KP_COMM_LEN: usize = 17;
    const KP_PPID: usize = 296 + 264;

    fn ne_i32(record: &[u8], at: usize) -> Option<i32> {
        Some(i32::from_ne_bytes(record.get(at..at + 4)?.try_into().ok()?))
    }

    fn ne_u64(record: &[u8], at: usize) -> Option<u64> {
        Some(u64::from_ne_bytes(record.get(at..at + 8)?.try_into().ok()?))
    }

    fn os_pid(pid: u32) -> Option<c_int> {
        c_int::try_from(pid).ok().filter(|pid| *pid > 0)
    }

    /// Runs a libproc call that returns 0 both on failure (errno set) and for an
    /// empty result (errno untouched).
    fn libproc_call(call: impl FnOnce() -> c_int) -> io::Result<usize> {
        // SAFETY: __error returns this thread's errno slot.
        unsafe { *libc::__error() = 0 };
        let result = call();
        let error = io::Error::last_os_error();
        match usize::try_from(result) {
            Ok(bytes) if bytes > 0 || error.raw_os_error() == Some(0) => Ok(bytes),
            _ => Err(error),
        }
    }

    /// Every process except the kernel (PID 0), from one `sysctl(KERN_PROC_ALL)`.
    /// A `KERN_PROC_PID` lookup walks the whole process list, so per-PID records
    /// would make a full snapshot quadratic (about 1 s for 2,500 processes).
    pub(super) fn process_table() -> HashMap<u32, ProcStat> {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ALL];
        // The table can grow between the size query and the read.
        for _ in 0..4 {
            let mut size = 0;
            // SAFETY: a null buffer only asks for the table size in bytes.
            let status = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    3,
                    ptr::null_mut(),
                    &mut size,
                    ptr::null_mut(),
                    0,
                )
            };
            if status != 0 {
                return HashMap::new();
            }
            size += size / 8 + 64 * KINFO_PROC_SIZE;
            let mut table = vec![0u8; size];
            // SAFETY: `table` provides `size` writable bytes, and sysctl stores the
            // number it wrote back into `size`.
            let status = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    3,
                    table.as_mut_ptr().cast(),
                    &mut size,
                    ptr::null_mut(),
                    0,
                )
            };
            if status != 0 {
                if io::Error::last_os_error().raw_os_error() == Some(libc::ENOMEM) {
                    continue;
                }
                return HashMap::new();
            }
            return table[..size]
                .as_chunks::<KINFO_PROC_SIZE>()
                .0
                .iter()
                .filter_map(|record| {
                    let pid = u32::try_from(ne_i32(record, KP_PID)?)
                        .ok()
                        .filter(|pid| *pid != 0)?;
                    Some((pid, decode_kinfo_proc(record, pid)?))
                })
                .collect();
        }
        HashMap::new()
    }

    /// Every process whose identity was the same before and after its arguments
    /// were read, as the Linux snapshot requires per process.
    pub(super) fn collect_process_snapshot(matcher: &ProviderMatcher) -> ProcessSnapshot {
        let before = process_table();
        let mut reader = ArgumentReader::new();
        let arguments: Vec<_> = before.keys().map(|pid| (*pid, reader.read(*pid))).collect();
        let after = process_table();
        let mut snapshot = ProcessSnapshot::default();
        if before.is_empty() || after.is_empty() {
            snapshot.enumeration_error = Some(
                "cannot enumerate macOS process table; process snapshot unavailable".to_string(),
            );
            return snapshot;
        }
        for (pid, argv) in arguments {
            if let Some(stat) = before
                .get(&pid)
                .filter(|stat| after.get(&pid) == Some(stat))
            {
                if argv.is_none() {
                    snapshot.unreadable_arguments.insert(pid);
                }
                record_process(
                    stat.clone(),
                    argv.unwrap_or_default(),
                    matcher,
                    &mut snapshot,
                );
            }
        }
        snapshot
    }

    pub(super) fn collect_process_scope(
        mut topology: ProcessSnapshot,
        roots: &[u32],
        matcher: &ProviderMatcher,
    ) -> ProcessSnapshot {
        if topology.enumeration_error.is_some() {
            return topology;
        }
        let mut reader = ArgumentReader::new();
        let mut arguments: HashMap<_, _> = process_scope_ids(&topology, roots)
            .into_iter()
            .filter(|pid| topology.stat.contains_key(pid))
            .map(|pid| (pid, reader.read(pid)))
            .collect();
        // Preserve the native backend's bulk identity validation. Per-PID
        // sysctl lookups here would repeatedly walk the entire process table.
        let after = process_table();
        if after.is_empty() {
            topology.enumeration_error = Some(
                "cannot enumerate macOS process table; process snapshot unavailable".to_string(),
            );
            return topology;
        }
        topology
            .stat
            .retain(|pid, stat| after.get(pid) == Some(stat));
        populate_process_scope(topology, roots, |pid, snapshot| {
            if let Some(stat) = after.get(&pid) {
                let argv = arguments.remove(&pid).flatten();
                if argv.is_none() {
                    snapshot.unreadable_arguments.insert(pid);
                }
                record_process(stat.clone(), argv.unwrap_or_default(), matcher, snapshot);
            }
        })
    }

    pub(super) fn process_exists(pid: u32) -> bool {
        let Some(pid) = os_pid(pid) else {
            return false;
        };
        // SAFETY: signal 0 performs only the existence and permission checks.
        let status = unsafe { libc::kill(pid, 0) };
        status == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    pub(super) fn read_proc_stat(pid: u32) -> Option<ProcStat> {
        let mut mib = [
            libc::CTL_KERN,
            libc::KERN_PROC,
            libc::KERN_PROC_PID,
            os_pid(pid)?,
        ];
        let mut record = [0u8; KINFO_PROC_SIZE];
        let mut size = record.len();
        // SAFETY: `record` provides `size` writable bytes, and sysctl stores the
        // number it wrote back into `size`.
        let status = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                4,
                record.as_mut_ptr().cast(),
                &mut size,
                ptr::null_mut(),
                0,
            )
        };
        // An absent PID succeeds with zero bytes.
        if status != 0 || size != KINFO_PROC_SIZE {
            return None;
        }
        decode_kinfo_proc(&record, pid)
    }

    fn decode_kinfo_proc(record: &[u8], pid: u32) -> Option<ProcStat> {
        if u32::try_from(ne_i32(record, KP_PID)?).ok()? != pid {
            return None;
        }
        let seconds = u64::try_from(ne_u64(record, KP_START_SEC)? as i64).ok()?;
        let micros = u64::try_from(ne_i32(record, KP_START_USEC)?).ok()?;
        let comm = record.get(KP_COMM..KP_COMM + KP_COMM_LEN)?;
        let comm = &comm[..comm
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(comm.len())];
        Some(ProcStat {
            identity: ProcessIdentity {
                pid,
                start_time: seconds.checked_mul(1_000_000)?.checked_add(micros)?,
            },
            ppid: u32::try_from(ne_i32(record, KP_PPID)?).ok()?,
            comm: String::from_utf8_lossy(comm).into_owned(),
        })
    }

    pub(super) fn read_argv(pid: u32) -> Option<Vec<String>> {
        ArgumentReader::new().read(pid)
    }

    /// Reads `KERN_PROCARGS2` with one sysctl per process into a reused buffer of
    /// `kern.argmax` bytes, the exec limit: it holds any argument area, and the
    /// kernel rejects larger buffers with EINVAL.
    struct ArgumentReader {
        buffer: Vec<u8>,
    }

    impl ArgumentReader {
        fn new() -> Self {
            let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
            let mut argmax: c_int = 0;
            let mut size = size_of::<c_int>();
            // SAFETY: `argmax` provides `size` writable bytes.
            let status = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    2,
                    (&raw mut argmax).cast(),
                    &mut size,
                    ptr::null_mut(),
                    0,
                )
            };
            let argmax = usize::try_from(argmax)
                .ok()
                .filter(|_| status == 0)
                .unwrap_or(1 << 20);
            Self {
                buffer: vec![0; argmax],
            }
        }

        fn read(&mut self, pid: u32) -> Option<Vec<String>> {
            let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, os_pid(pid)?];
            let mut size = self.buffer.len();
            // SAFETY: `buffer` provides `size` writable bytes, and sysctl stores the
            // number it wrote back into `size`.
            let status = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    3,
                    self.buffer.as_mut_ptr().cast(),
                    &mut size,
                    ptr::null_mut(),
                    0,
                )
            };
            if status != 0 {
                return None;
            }
            parse_procargs2(self.buffer.get(..size)?)
        }
    }

    /// `KERN_PROCARGS2`: native-endian `argc`, the executable path, NUL padding, then
    /// `argc` NUL-terminated arguments followed by the environment.
    fn parse_procargs2(data: &[u8]) -> Option<Vec<String>> {
        let argc = usize::try_from(ne_i32(data, 0)?).ok()?;
        if argc == 0 {
            return Some(Vec::new());
        }
        let strings = data.get(4..)?;
        let path_end = strings.iter().position(|byte| *byte == 0)?;
        let args_start = path_end + strings[path_end..].iter().position(|byte| *byte != 0)?;
        let args = &strings[args_start..];
        let mut end = 0;
        for _ in 0..argc {
            end += args.get(end..)?.iter().position(|byte| *byte == 0)? + 1;
        }
        Some(decode_argv(&args[..end]))
    }

    /// The descriptors of `pid` that are sockets.
    fn socket_descriptors(pid: c_int) -> io::Result<Vec<i32>> {
        let record = size_of::<libc::proc_fdinfo>();
        // SAFETY: a null buffer only asks for the descriptor table size in bytes.
        let estimate = libproc_call(|| unsafe {
            libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, ptr::null_mut(), 0)
        })?;
        let mut capacity = estimate / record + 32;
        loop {
            let mut fds = vec![
                libc::proc_fdinfo {
                    proc_fd: 0,
                    proc_fdtype: 0,
                };
                capacity
            ];
            let bytes = c_int::try_from(capacity * record)
                .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
            // SAFETY: `fds` owns `bytes` writable bytes of `proc_fdinfo` records.
            let written = libproc_call(|| unsafe {
                libc::proc_pidinfo(
                    pid,
                    libc::PROC_PIDLISTFDS,
                    0,
                    fds.as_mut_ptr().cast(),
                    bytes,
                )
            })?;
            let count = written / record;
            // A full buffer may have truncated the table.
            if count < capacity {
                fds.truncate(count);
                return Ok(fds
                    .into_iter()
                    .filter(|fd| fd.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32)
                    .map(|fd| fd.proc_fd)
                    .collect());
            }
            capacity *= 2;
        }
    }

    /// The TCP or UDP endpoint behind socket descriptor `fd` of `pid`; `None` for other
    /// socket families/protocols, closed TCP sockets and descriptors closed since
    /// they were listed.
    fn socket_entry(pid: c_int, fd: i32) -> io::Result<Option<(Proto, NetEntry)>> {
        let mut record = [0u8; SOCKET_RECORD_CAPACITY];
        // SAFETY: `record` provides SOCKET_RECORD_CAPACITY writable bytes.
        let received = match libproc_call(|| unsafe {
            libc::proc_pidfdinfo(
                pid,
                fd,
                PROC_PIDFDSOCKETINFO,
                record.as_mut_ptr().cast(),
                SOCKET_RECORD_CAPACITY as c_int,
            )
        }) {
            Ok(0) => return Ok(None),
            Ok(received) => received,
            // Closed, or reused by a non-socket, since the descriptor list was read.
            Err(error) if matches!(error.raw_os_error(), Some(libc::EBADF | libc::ENOTSOCK)) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if received < SOCKET_RECORD_MIN {
            return Err(io::Error::other(format!(
                "{received}-byte socket record is shorter than the {SOCKET_RECORD_MIN}-byte xnu layout"
            )));
        }
        Ok(decode_socket_record(&record[..received]))
    }

    fn decode_socket_record(record: &[u8]) -> Option<(Proto, NetEntry)> {
        let family = ne_i32(record, SOI_FAMILY)?;
        if family != libc::AF_INET && family != libc::AF_INET6 {
            return None;
        }
        let proto = match (ne_i32(record, SOI_KIND)?, ne_i32(record, SOI_PROTOCOL)?) {
            (SOCKINFO_TCP, libc::IPPROTO_TCP) => Proto::Tcp,
            (SOCKINFO_IN, libc::IPPROTO_UDP) => Proto::Udp,
            _ => return None,
        };
        let vflag = *record.get(INSI_VFLAG)?;
        let remote_port = network_port(ne_i32(record, INSI_FPORT)?);
        let state = match proto {
            Proto::Tcp => linux_tcp_state(ne_i32(record, TCPSI_STATE)?)?,
            // /proc/net/udp reports connected UDP as ESTABLISHED and the rest as CLOSE.
            Proto::Udp if remote_port != 0 => "01",
            Proto::Udp => "07",
        };
        Some((
            proto,
            NetEntry {
                local_ip: socket_address(record, INSI_LADDR, family, vflag)?,
                local_port: network_port(ne_i32(record, INSI_LPORT)?),
                remote_ip: socket_address(record, INSI_FADDR, family, vflag)?,
                remote_port,
                inode: ne_u64(record, SOI_SO)?,
                state: state.to_string(),
            },
        ))
    }

    /// `in_sockinfo` keeps a port in network byte order in the low 16 bits of an int.
    fn network_port(raw: i32) -> u16 {
        u16::from_be(raw as u16)
    }

    /// An `in4in6_addr`/`in6_addr` union. An AF_INET6 socket carrying IPv4 traffic
    /// (only INI_IPV4 set) is reported as IPv4-mapped IPv6, as Linux tcp6/udp6 do.
    fn socket_address(record: &[u8], at: usize, family: c_int, vflag: u8) -> Option<IpAddr> {
        let bytes: [u8; 16] = record.get(at..at + 16)?.try_into().ok()?;
        let ipv4 = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
        Some(
            if vflag & INI_IPV6 != 0 || (vflag & INI_IPV4 == 0 && family == libc::AF_INET6) {
                IpAddr::V6(Ipv6Addr::from(bytes))
            } else if family == libc::AF_INET6 {
                IpAddr::V6(ipv4.to_ipv6_mapped())
            } else {
                IpAddr::V4(ipv4)
            },
        )
    }

    /// xnu `TSI_S_*` to the Linux `tcp_states.h` code used in /proc/net/tcp. A CLOSED
    /// socket is not an endpoint (Linux lists none).
    fn linux_tcp_state(state: c_int) -> Option<&'static str> {
        Some(match state {
            1 => "0A",  // LISTEN
            2 => "02",  // SYN_SENT
            3 => "03",  // SYN_RECEIVED
            4 => "01",  // ESTABLISHED
            5 => "08",  // CLOSE_WAIT
            6 => "04",  // FIN_WAIT_1
            7 => "0B",  // CLOSING
            8 => "09",  // LAST_ACK
            9 => "05",  // FIN_WAIT_2
            10 => "06", // TIME_WAIT
            _ => return None,
        })
    }

    pub(super) fn scan_sockets(
        targets: &HashSet<u32>,
        snapshot: &ProcessSnapshot,
        include_udp: bool,
    ) -> SocketScan {
        let mut owners: HashMap<u64, Vec<ProcessIdentity>> = HashMap::new();
        let mut entries: HashMap<u64, (Proto, NetEntry)> = HashMap::new();
        let mut errors = Vec::new();
        // Each target's identity must match the poll snapshot before and after its
        // descriptors are read; one process table on each side covers every target.
        let before = if targets.is_empty() {
            HashMap::new()
        } else {
            process_table()
        };
        let mut scanned = Vec::new();
        for pid in targets {
            let (Some(stat), Some(os_pid)) = (snapshot.stat.get(pid), os_pid(*pid)) else {
                continue;
            };
            if before.get(pid) != Some(stat) {
                if process_exists(*pid) {
                    errors.push((*pid, format!("PID {} identity/topology changed or became unreadable before socket scan; poll snapshot rejected", pid)));
                }
                continue;
            }
            let descriptors = match socket_descriptors(os_pid) {
                Ok(descriptors) => descriptors,
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => continue,
                Err(error) => {
                    errors.push((
                        *pid,
                        format!("cannot list descriptors of PID {}: {}", pid, error),
                    ));
                    continue;
                }
            };
            let mut process_sockets = Vec::new();
            for fd in descriptors {
                match socket_entry(os_pid, fd) {
                    Ok(Some(socket)) => process_sockets.push(socket),
                    Ok(None) => {}
                    // The process exited; the identity check below rejects it.
                    Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
                    Err(error) => errors.push((
                        *pid,
                        format!(
                            "cannot inspect socket descriptor {} of PID {}: {}",
                            fd, pid, error
                        ),
                    )),
                }
            }
            scanned.push((*pid, stat, process_sockets));
        }
        let after = if scanned.is_empty() {
            HashMap::new()
        } else {
            process_table()
        };
        for (pid, stat, process_sockets) in scanned {
            if after.get(&pid) != Some(stat) {
                if process_exists(pid) {
                    errors.push((pid, format!("PID {} identity/topology changed or became unreadable during socket scan; socket ownership rejected", pid)));
                }
                continue;
            }
            for (proto, entry) in process_sockets {
                if proto == Proto::Udp && !include_udp {
                    continue;
                }
                owners.entry(entry.inode).or_default().push(stat.identity);
                entries.entry(entry.inode).or_insert((proto, entry));
            }
        }
        canonicalize_inode_owners(&mut owners);
        let mut entries: Vec<_> = entries.into_values().collect();
        entries.sort_unstable_by_key(|(_, entry)| entry.inode);
        SocketScan {
            owners,
            entries: Ok(entries),
            errors,
        }
    }

    /// Proves on the running kernel, before a monitor starts, that this observer's
    /// process record decodes (PID and parent) and that a loopback UDP socket
    /// connected to 127.0.0.1:9 decodes with its family, kind, protocol, addresses,
    /// ports and handle. No datagram is sent.
    pub(super) fn check_backend() -> Result<(), String> {
        let unavailable = |detail: String| {
            format!(
                "macOS libproc monitoring unavailable: {detail}. History and configuration commands do not require this backend."
            )
        };
        let pid = std::process::id();
        let own = read_proc_stat(pid).ok_or_else(|| {
            unavailable("cannot read this observer's sysctl KERN_PROC_PID record".to_string())
        })?;
        // SAFETY: getppid has no preconditions.
        let parent = unsafe { libc::getppid() };
        if u32::try_from(parent).ok() != Some(own.ppid) {
            return Err(unavailable(format!(
                "process record reports parent {} but getppid() returned {}",
                own.ppid, parent
            )));
        }
        let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|socket| socket.connect((Ipv4Addr::LOCALHOST, 9)).map(|()| socket))
            .map_err(|error| {
                unavailable(format!("cannot create the loopback probe socket: {error}"))
            })?;
        let local_port = probe
            .local_addr()
            .map_err(|error| unavailable(format!("cannot read the probe socket address: {error}")))?
            .port();
        let os_pid = os_pid(pid).ok_or_else(|| unavailable(format!("PID {pid} out of range")))?;
        let fd = probe.as_raw_fd();
        let descriptors = socket_descriptors(os_pid).map_err(|error| {
            unavailable(format!("cannot list this observer's descriptors: {error}"))
        })?;
        if !descriptors.contains(&fd) {
            return Err(unavailable(format!(
                "the descriptor list omits probe socket {fd}"
            )));
        }
        let observed = socket_entry(os_pid, fd)
            .map_err(|error| unavailable(format!("cannot read probe socket {fd}: {error}")))?;
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        match &observed {
            Some((Proto::Udp, entry))
                if entry.local_ip == loopback
                    && entry.local_port == local_port
                    && entry.remote_ip == loopback
                    && entry.remote_port == 9
                    && entry.inode != 0
                    && entry.state == "01" =>
            {
                Ok(())
            }
            _ => Err(unavailable(format!(
                "probe socket 127.0.0.1:{local_port}->127.0.0.1:9 decoded as {observed:?}; this kernel's socket_fdinfo layout differs from the one rano was built for"
            ))),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::{MonitorArgs, SocketKind, socket_kind};
        use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
        use std::time::{SystemTime, UNIX_EPOCH};

        fn own_snapshot() -> (ProcessSnapshot, HashSet<u32>, ProcStat) {
            let pid = std::process::id();
            let stat = read_proc_stat(pid).unwrap();
            let mut snapshot = ProcessSnapshot::default();
            snapshot.stat.insert(pid, stat.clone());
            (snapshot, HashSet::from([pid]), stat)
        }

        /// This process's rows touching `port`; other tests' sockets share the process.
        fn rows_on_port(scan: &SocketScan, port: u16) -> Vec<(Proto, NetEntry)> {
            scan.entries
                .as_ref()
                .unwrap()
                .iter()
                .filter(|(_, entry)| entry.local_port == port || entry.remote_port == port)
                .cloned()
                .collect()
        }

        fn endpoints(rows: &[(Proto, NetEntry)], state: &str) -> Vec<(SocketAddr, SocketAddr)> {
            let mut endpoints: Vec<_> = rows
                .iter()
                .filter(|(proto, entry)| *proto == Proto::Tcp && entry.state == state)
                .map(|(_, entry)| {
                    (
                        SocketAddr::new(entry.local_ip, entry.local_port),
                        SocketAddr::new(entry.remote_ip, entry.remote_port),
                    )
                })
                .collect();
            endpoints.sort();
            endpoints
        }

        /// Issue #45's fixture in-process: a listener, a client connected to it and
        /// the accepted peer are one LISTEN and two ESTABLISHED endpoints owned by
        /// this process, with the kernel's own addresses and ports.
        #[test]
        fn issue_45_fixture_reports_the_listener_and_both_established_endpoints() {
            let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let server_addr = server.local_addr().unwrap();
            let client = TcpStream::connect(server_addr).unwrap();
            let (peer, client_addr) = server.accept().unwrap();
            assert_eq!(client.local_addr().unwrap(), client_addr);
            let (snapshot, targets, stat) = own_snapshot();
            let scan = scan_sockets(&targets, &snapshot, true);
            assert!(scan.errors.is_empty(), "{:?}", scan.errors);
            let rows = rows_on_port(&scan, server_addr.port());
            let unspecified = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            assert_eq!(endpoints(&rows, "0A"), [(server_addr, unspecified)]);
            let mut established = vec![(client_addr, server_addr), (server_addr, client_addr)];
            established.sort();
            assert_eq!(endpoints(&rows, "01"), established);
            assert_eq!(rows.len(), 3, "{rows:?}");
            for (_, entry) in &rows {
                assert_ne!(entry.inode, 0);
                assert_eq!(scan.owners[&entry.inode], [stat.identity]);
            }
            let args = MonitorArgs {
                include_listening: true,
                ..MonitorArgs::default()
            };
            let mut kinds: Vec<_> = rows
                .iter()
                .filter_map(|(proto, entry)| socket_kind(*proto, entry, &args))
                .map(SocketKind::event)
                .collect();
            kinds.sort_unstable();
            assert_eq!(kinds, ["connect", "connect", "listen"]);
            drop((client, peer, server));
        }

        #[test]
        fn ipv6_and_ipv4_mapped_endpoints_keep_their_addresses() {
            let server6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
            let server6_addr = server6.local_addr().unwrap();
            let client6 = TcpStream::connect(server6_addr).unwrap();
            let (peer6, client6_addr) = server6.accept().unwrap();
            // An AF_INET6 client of an IPv4 listener, through the IPv4-mapped address.
            let server4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port4 = server4.local_addr().unwrap().port();
            let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
            let client_mapped = TcpStream::connect((mapped, port4)).unwrap();
            let (peer4, _) = server4.accept().unwrap();
            let mapped_local = client_mapped.local_addr().unwrap();
            assert_eq!(mapped_local.ip(), mapped);
            let (snapshot, targets, _) = own_snapshot();
            let scan = scan_sockets(&targets, &snapshot, true);
            assert!(scan.errors.is_empty(), "{:?}", scan.errors);
            let rows6 = rows_on_port(&scan, server6_addr.port());
            let unspecified6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
            assert_eq!(endpoints(&rows6, "0A"), [(server6_addr, unspecified6)]);
            let mut established6 = vec![(client6_addr, server6_addr), (server6_addr, client6_addr)];
            established6.sort();
            assert_eq!(endpoints(&rows6, "01"), established6);
            let rows4 = rows_on_port(&scan, port4);
            assert!(
                endpoints(&rows4, "01").contains(&(mapped_local, SocketAddr::new(mapped, port4))),
                "{rows4:?}"
            );
            drop((client6, peer6, server6, client_mapped, peer4, server4));
        }

        #[test]
        fn udp_sockets_use_linux_state_codes_and_follow_include_udp() {
            let bound = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let connected = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            connected.connect((Ipv4Addr::LOCALHOST, 9)).unwrap();
            let bound_addr = bound.local_addr().unwrap();
            let connected_addr = connected.local_addr().unwrap();
            let (snapshot, targets, _) = own_snapshot();
            let scan = scan_sockets(&targets, &snapshot, true);
            let udp = |addr: SocketAddr| {
                scan.entries
                    .as_ref()
                    .unwrap()
                    .iter()
                    .find(|(proto, entry)| {
                        *proto == Proto::Udp
                            && SocketAddr::new(entry.local_ip, entry.local_port) == addr
                    })
                    .map(|(_, entry)| (entry.remote_ip, entry.remote_port, entry.state.clone()))
            };
            assert_eq!(
                udp(bound_addr),
                Some((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, "07".to_string()))
            );
            assert_eq!(
                udp(connected_addr),
                Some((IpAddr::V4(Ipv4Addr::LOCALHOST), 9, "01".to_string()))
            );
            let without = scan_sockets(&targets, &snapshot, false);
            assert!(
                !without
                    .entries
                    .unwrap()
                    .iter()
                    .any(|(proto, _)| *proto == Proto::Udp)
            );
            drop((bound, connected));
        }

        #[test]
        fn socket_scan_rejects_stale_process_generation_and_topology() {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let (mut snapshot, targets, actual) = own_snapshot();
            assert_eq!(
                rows_on_port(&scan_sockets(&targets, &snapshot, true), port).len(),
                1
            );
            let mut stale_generation = actual.clone();
            stale_generation.identity.start_time += 1;
            let mut stale_parent = actual.clone();
            stale_parent.ppid = stale_parent.ppid.saturating_add(1);
            let mut stale_comm = actual;
            stale_comm.comm.push_str("-changed");
            for stale in [stale_generation, stale_parent, stale_comm] {
                snapshot.stat.insert(std::process::id(), stale);
                let rejected = scan_sockets(&targets, &snapshot, true);
                assert!(rejected.owners.is_empty());
                assert!(rejected.entries.unwrap().is_empty());
                assert!(!rejected.errors.is_empty());
            }
            drop(listener);
        }

        #[test]
        fn another_users_process_is_an_observation_error_not_an_empty_result() {
            // SAFETY: geteuid has no preconditions.
            if unsafe { libc::geteuid() } == 0 {
                return; // root may inspect launchd's descriptors
            }
            let launchd = read_proc_stat(1).unwrap();
            assert_eq!(launchd.ppid, 0);
            let mut snapshot = ProcessSnapshot::default();
            snapshot.stat.insert(1, launchd);
            let scan = scan_sockets(&HashSet::from([1]), &snapshot, true);
            assert!(scan.owners.is_empty());
            assert_eq!(scan.errors.len(), 1);
            assert!(
                scan.errors[0]
                    .1
                    .contains("cannot list descriptors of PID 1")
            );
        }

        #[test]
        fn process_records_describe_the_running_process() {
            let pid = std::process::id();
            let stat = read_proc_stat(pid).unwrap();
            assert_eq!(stat.identity.pid, pid);
            // SAFETY: getppid has no preconditions.
            assert_eq!(
                u32::try_from(unsafe { libc::getppid() }).ok(),
                Some(stat.ppid)
            );
            let exe = std::env::current_exe().unwrap();
            let name = exe.file_name().unwrap().to_string_lossy().into_owned();
            assert!(
                !stat.comm.is_empty() && name.starts_with(&stat.comm),
                "{stat:?} {name}"
            );
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_micros();
            let started = u128::from(stat.identity.start_time);
            assert!(started <= now && now - started < 3_600_000_000, "{stat:?}");
            assert_eq!(read_proc_stat(pid), Some(stat.clone()));
            assert_eq!(
                read_argv(pid).unwrap(),
                std::env::args().collect::<Vec<_>>()
            );
            // The whole-table records equal the per-PID ones, other users' included.
            let table = process_table();
            assert_eq!(table.get(&pid), Some(&stat));
            assert_eq!(table.get(&1), read_proc_stat(1).as_ref());
            assert!(table.contains_key(&stat.ppid) && !table.contains_key(&0));
            let snapshot = collect_process_snapshot(&ProviderMatcher::default());
            assert_eq!(snapshot.stat.get(&pid), Some(&stat));
            assert_eq!(
                snapshot.meta[&pid].argv,
                std::env::args().collect::<Vec<_>>()
            );
            assert!(snapshot.stat.contains_key(&1) && snapshot.stat.contains_key(&stat.ppid));
            assert!(process_exists(pid) && process_exists(1));
            assert!(!process_exists(0) && !process_exists(u32::MAX));
            assert!(read_proc_stat(0).is_none() && read_proc_stat(u32::MAX).is_none());
            check_backend().unwrap();
        }

        #[test]
        fn session_host_names_this_mac_without_etc_hostname() {
            assert_ne!(crate::hostname(), "unknown");
        }

        #[test]
        fn procargs2_keeps_argument_boundaries_and_rejects_truncation() {
            let record = |argc: i32, strings: &[u8]| {
                let mut raw = argc.to_ne_bytes().to_vec();
                raw.extend_from_slice(strings);
                raw
            };
            let full = record(
                3,
                b"/usr/bin/claude\0\0\0\0\0claude\0\0--model opus\0HOME=/x\0",
            );
            assert_eq!(
                parse_procargs2(&full).unwrap(),
                ["claude", "", "--model opus"]
            );
            assert!(parse_procargs2(&record(0, b"")).unwrap().is_empty());
            assert!(
                parse_procargs2(&record(3, b"/usr/bin/claude\0\0claude\0\0--model o")).is_none()
            );
            assert!(parse_procargs2(&record(-1, b"/bin/x\0\0x\0")).is_none());
            assert!(parse_procargs2(b"\x01\0").is_none());
        }
    }
}

// ============================================================================
// Export Subcommand
// ============================================================================

const EXPORT_FIELDS: &[&str] = &[
    "ts",
    "run_id",
    "event",
    "provider",
    "pid",
    "comm",
    "cmdline",
    "proto",
    "local_ip",
    "local_port",
    "remote_ip",
    "remote_port",
    "domain",
    "domain_source",
    "ancestry_path",
    "duration_ms",
    "alert",
    "alert_json",
    "retry_count",
    "ownership_json",
];

const PROVIDER_LABELS: &[&str] = &["anthropic", "openai", "google", "unknown"];

#[derive(Clone, Copy)]
enum FieldType {
    String,
    Integer,
}

#[derive(Clone, Debug, PartialEq)]
enum FieldValue {
    String(String),
    Integer(i64),
    Null,
}

// ============================================================================
// Config subcommand implementation
// ============================================================================

fn run_config(args: ConfigArgs) -> i32 {
    match args.subcommand {
        ConfigSubcommand::Check { options } => run_config_check(&options),
        ConfigSubcommand::Show { json, options } => run_config_show(json, &options),
        ConfigSubcommand::Paths => run_config_paths(),
    }
}

#[derive(Clone)]
struct ExportFilter {
    run_id: Option<String>,
    since: Option<String>,
    until: Option<String>,
    providers: Vec<String>,
    domain_patterns: Vec<String>,
}

fn redact_config_text(value: &str) -> String {
    // Free text has no argv boundaries. Once a header is found, its value
    // may consume the rest of the string, including whitespace and newlines.
    if credential_header_prefix(value).is_some()
        || credential_url_prefix(value).is_some()
        || contains_credential_marker(value)
    {
        return REDACTED_PLACEHOLDER.to_string();
    }
    let mut result = String::new();
    for part in value.split_inclusive(char::is_whitespace) {
        let token = part.trim_end_matches(char::is_whitespace);
        if Path::new(token).is_absolute() || token.starts_with("./") || token.starts_with("../") {
            result.push_str(token);
        } else {
            result.push_str(&mask_token(token));
        }
        result.push_str(&part[token.len()..]);
    }
    result
}

fn config_json_text(value: &str) -> String {
    format!("\"{}\"", escape_json(&redact_config_text(value)))
}

fn config_json_path(value: &str) -> String {
    format!("\"{}\"", escape_json(value))
}

fn config_json_list(values: &[String]) -> String {
    format!(
        "[{}]",
        values
            .iter()
            .map(|value| config_json_text(value))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn effective_config_values(args: &MonitorArgs) -> BTreeMap<&'static str, String> {
    fn optional(value: Option<String>) -> String {
        value.map_or_else(|| "null".to_string(), |value| config_json_text(&value))
    }
    fn optional_path(value: Option<&Path>) -> String {
        value.map_or_else(
            || "null".to_string(),
            |value| config_json_path(&value.to_string_lossy()),
        )
    }
    let stats_views: Vec<_> = args
        .stats_views
        .iter()
        .map(|view| format!("{view:?}").to_lowercase())
        .collect();
    BTreeMap::from([
        ("pattern", config_json_list(&args.patterns)),
        ("exclude_pattern", config_json_list(&args.exclude_patterns)),
        (
            "pid",
            format!(
                "[{}]",
                args.pids
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        ),
        ("no_descendants", args.no_descendants.to_string()),
        ("interval_ms", args.interval_ms.to_string()),
        ("json", args.json.to_string()),
        ("summary_only", args.summary_only.to_string()),
        (
            "domain_mode",
            config_json_text(&format!("{:?}", args.domain_mode).to_lowercase()),
        ),
        ("pcap", args.pcap.to_string()),
        ("no_dns", args.no_dns.to_string()),
        ("include_udp", args.include_udp.to_string()),
        ("include_listening", args.include_listening.to_string()),
        ("show_ancestry", args.show_ancestry.to_string()),
        ("log_file", optional_path(args.log_file.as_deref())),
        ("log_dir", optional_path(args.log_dir.as_deref())),
        (
            "log_format",
            config_json_text(&format!("{:?}", args.log_format).to_lowercase()),
        ),
        ("once", args.once.to_string()),
        (
            "color",
            config_json_text(&format!("{:?}", args.color).to_lowercase()),
        ),
        ("sqlite", config_json_path(&args.sqlite_path)),
        ("no_sqlite", args.no_sqlite.to_string()),
        ("db_batch_size", args.db_batch_size.to_string()),
        ("db_flush_ms", args.db_flush_ms.to_string()),
        ("db_queue_max", args.db_queue_max.to_string()),
        ("pcap_interface", optional(args.pcap_interface.clone())),
        (
            "pcap_cache_max",
            args.pcap_cache_max
                .unwrap_or(pcap_capture::DEFAULT_CACHE_MAX_ENTRIES)
                .to_string(),
        ),
        ("stats_interval_ms", args.stats_interval_ms.to_string()),
        ("stats_width", args.stats_width.to_string()),
        ("stats_top", args.stats_top.to_string()),
        ("stats_view", config_json_list(&stats_views)),
        ("stats_cycle_ms", args.stats_cycle_ms.to_string()),
        ("no_banner", args.no_banner.to_string()),
        (
            "theme",
            config_json_text(&format!("{:?}", args.theme).to_lowercase()),
        ),
        ("session_name", optional(args.session_name.clone())),
        (
            "alert_domain",
            config_json_list(&args.alert.domain_patterns),
        ),
        (
            "alert_max_connections",
            args.alert
                .max_connections
                .map_or_else(|| "null".to_string(), |value| value.to_string()),
        ),
        (
            "alert_max_per_provider",
            args.alert
                .max_per_provider
                .map_or_else(|| "null".to_string(), |value| value.to_string()),
        ),
        (
            "alert_duration_ms",
            args.alert
                .duration_threshold_ms
                .map_or_else(|| "null".to_string(), |value| value.to_string()),
        ),
        (
            "alert_unknown_domain",
            args.alert.alert_unknown_domain.to_string(),
        ),
        ("alert_bell", args.alert.bell.to_string()),
        ("alert_cooldown_ms", args.alert.cooldown_ms.to_string()),
        ("no_alerts", args.alert.no_alerts.to_string()),
        (
            "redact_cmdline",
            config_json_text(&format!("{:?}", args.redact_cmdline).to_lowercase()),
        ),
        ("retry_threshold", args.retry_threshold.to_string()),
        ("retry_window_ms", args.retry_window_ms.to_string()),
    ])
}

fn format_effective_config_json(args: &MonitorArgs) -> String {
    let effective = effective_config_values(args);
    let entries: Vec<_> = effective
        .iter()
        .map(|(key, value)| format!("{}:{value}", config_json_text(key)))
        .collect();
    let mut origins: Vec<_> = effective
        .keys()
        .map(|key| {
            format!(
                "{}:{}",
                config_json_text(key),
                config_json_path(
                    args.config_origins
                        .get(*key)
                        .map_or("defaults", String::as_str)
                )
            )
        })
        .collect();
    let mut provider_origins = BTreeMap::from([
        ("providers.anthropic", vec!["defaults".to_string()]),
        ("providers.openai", vec!["defaults".to_string()]),
        ("providers.google", vec!["defaults".to_string()]),
    ]);
    for source in &args.config_sources {
        if source.provider_mode == Some(ProviderMode::Replace) {
            for values in provider_origins.values_mut() {
                values.clear();
            }
        }
        for key in &source.keys {
            if let Some(values) = provider_origins.get_mut(key.as_str()) {
                values.push(source.origin.clone());
            }
        }
    }
    origins.extend(provider_origins.into_iter().map(|(key, values)| {
        format!(
            "{}:[{}]",
            config_json_text(key),
            values
                .iter()
                .map(|value| config_json_path(value))
                .collect::<Vec<_>>()
                .join(",")
        )
    }));
    let mut sources = vec!["{\"kind\":\"defaults\",\"origin\":\"defaults\"}".to_string()];
    sources.extend(args.config_sources.iter().map(|source| {
        format!(
            "{{\"kind\":{},\"origin\":{},\"keys\":{},\"provider_mode\":{}}}",
            config_json_text(source.kind),
            config_json_path(&source.origin),
            config_json_list(&source.keys),
            source.provider_mode.map_or_else(
                || "null".to_string(),
                |mode| config_json_text(&format!("{mode:?}").to_lowercase())
            )
        )
    }));
    format!(
        "{{\"effective\":{{{}}},\"origins\":{{{}}},\"providers\":{{\"anthropic\":{},\"openai\":{},\"google\":{}}},\"sources\":[{}],\"warnings\":{},\"introspection_redacted\":true,\"pcap_supported\":{}}}",
        entries.join(","),
        origins.join(","),
        config_json_list(&args.provider_matcher.anthropic),
        config_json_list(&args.provider_matcher.openai),
        config_json_list(&args.provider_matcher.google),
        sources.join(","),
        config_json_list(&args.warnings),
        pcap_capture::pcap_supported()
    )
}

fn run_config_show(json: bool, options: &[String]) -> i32 {
    let args = match load_monitor_args(options) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("error: {}", display_text(&redact_config_text(&error)));
            return 1;
        }
    };
    if json {
        println!("{}", format_effective_config_json(&args));
    } else {
        println!("Effective configuration (credential masking applies):");
        for (key, value) in effective_config_values(&args) {
            println!(
                "{key}={value} (origin={})",
                config_json_path(
                    args.config_origins
                        .get(key)
                        .map_or("defaults", String::as_str)
                )
            );
        }
        println!(
            "Provider matcher: anthropic={} openai={} google={}",
            config_json_list(&args.provider_matcher.anthropic),
            config_json_list(&args.provider_matcher.openai),
            config_json_list(&args.provider_matcher.google)
        );
        for source in &args.config_sources {
            println!(
                "Source {}: {}",
                source.kind,
                config_json_path(&source.origin)
            );
        }
        for warning in &args.warnings {
            println!("{}", config_json_text(warning));
        }
    }
    0
}

fn run_config_paths() -> i32 {
    println!("Configuration file search locations:\n");

    if let Some(kv_path) = default_config_path() {
        let exists = kv_path.exists();
        let marker = if exists { "[found]" } else { "[not found]" };
        println!("  {} {}", display_text(&kv_path.to_string_lossy()), marker);
    }

    println!();

    // TOML provider config paths
    println!("TOML provider config (rano.toml):");
    for toml_path in default_provider_config_paths() {
        let exists = toml_path.exists();
        let marker = if exists { "[found]" } else { "[not found]" };
        println!(
            "  {} {}",
            display_text(&toml_path.to_string_lossy()),
            marker
        );
    }

    println!();

    // Environment variables
    println!("Environment variables:");
    println!("  RANO_CONFIG       Override key-value config path");
    println!("  RANO_CONFIG_TOML  Override TOML config path");
    0
}

/// Validate every configured source: the default discovery paths plus any
/// explicit `--config` / `--config-toml` overrides and `RANO_CONFIG_TOML`,
/// mirroring what a monitor run actually loads.
fn run_config_check(options: &[String]) -> i32 {
    match load_monitor_args(options) {
        Ok(args) => {
            println!("Configuration is valid.");
            for source in &args.config_sources {
                println!(
                    "  [ok] {} {}",
                    source.kind,
                    config_json_text(&source.origin)
                );
            }
            for warning in &args.warnings {
                println!("warning: {}", display_text(&redact_config_text(warning)));
            }
            0
        }
        Err(error) => {
            eprintln!("error: {}", display_text(&redact_config_text(&error)));
            1
        }
    }
}

fn run_export(args: ExportArgs) -> Result<(), String> {
    let path = Path::new(&args.sqlite_path);
    if !path.exists() {
        return Err(format!("SQLite file not found: {}", args.sqlite_path));
    }

    let mut conn = open_history(path)?;

    let has_events = table_exists(&conn, "events")?;
    if !has_events {
        return Err(format!(
            "Database does not contain rano event data (missing events table). {}",
            schema_hint(&args.sqlite_path)
        ));
    }

    let fields = match args.fields.clone() {
        Some(fields) => fields,
        None => default_export_fields(),
    };
    validate_fields(&fields)?;

    let since = parse_time_filter(&args.since)?;
    let until = parse_time_filter(&args.until)?;
    validate_time_range(&since, &until)?;

    let providers = normalize_providers(&args.providers)?;
    let domain_patterns = normalize_domain_patterns(&args.domain_patterns)?;

    setup_signal_handler();
    configure_export_cancellation(&mut conn, || RUNNING.load(Ordering::SeqCst))
        .map_err(|error| format!("Failed to configure export cancellation: {error}"))?;
    ensure_export_running(&RUNNING)?;

    let snapshot = conn
        .transaction()
        .map_err(|error| format!("Failed to start export snapshot: {error}"))?;
    let conn = &snapshot;
    let filter = ExportFilter {
        run_id: args
            .run_id
            .as_ref()
            .map(|reference| resolve_session_reference(&conn, reference))
            .transpose()?,
        since,
        until,
        providers,
        domain_patterns,
    };

    let projection = export_projection(conn, &fields)?;
    let (sql, params) = build_export_query(&filter, &projection);

    ensure_export_running(&RUNNING)?;

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("Query error: {}", e))?;
    let params_refs: Vec<&dyn rusqlite::ToSql> =
        params.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
    let mut rows = stmt
        .query(params_refs.as_slice())
        .map_err(|e| format!("Query error: {}", e))?;

    // Do not replace an existing destination after cancellation has already
    // been requested. A signal during streaming must leave a failed export,
    // never a successful but incomplete archive.
    ensure_export_running(&RUNNING)?;
    let mut writer = open_export_output(&args.output, path)?;
    write_export_rows(
        &mut rows,
        &fields,
        args.format,
        args.no_header,
        &mut writer,
        &RUNNING,
    )
}

fn ensure_export_running(running: &AtomicBool) -> Result<(), String> {
    if running.load(Ordering::SeqCst) {
        Ok(())
    } else {
        Err("Export interrupted; output may be partial".to_string())
    }
}

fn export_write_error(error: io::Error, running: &AtomicBool) -> String {
    ensure_export_running(running)
        .err()
        .unwrap_or_else(|| format!("Write error: {error}"))
}

/// Check the SQLite VM as well as the row-writing loop: filtered-out rows and
/// sorting can otherwise do substantial work before returning even one row.
fn configure_export_cancellation(
    conn: &mut Connection,
    running: impl Fn() -> bool + Send + 'static,
) -> rusqlite::Result<()> {
    conn.progress_handler(1000, Some(move || !running()))
}

fn write_export_rows(
    rows: &mut rusqlite::Rows<'_>,
    fields: &[String],
    format: ExportFormat,
    no_header: bool,
    writer: &mut impl Write,
    running: &AtomicBool,
) -> Result<(), String> {
    let result: Result<(), String> = (|| {
        ensure_export_running(running)?;
        if format == ExportFormat::Csv && !no_header {
            writer
                .write_all(format_csv_header(fields).as_bytes())
                .map_err(|error| export_write_error(error, running))?;
        }

        let mut row_count: usize = 0;
        loop {
            ensure_export_running(running)?;
            let next = rows.next().map_err(|error| {
                ensure_export_running(running)
                    .err()
                    .unwrap_or_else(|| format!("Failed to read row: {error}"))
            })?;
            ensure_export_running(running)?;
            let Some(row) = next else {
                break;
            };
            let values = row_to_values(row, fields)
                .map_err(|error| format!("Failed to read row: {error}"))?;
            let line = match format {
                ExportFormat::Csv => format_csv_row(&values),
                ExportFormat::Jsonl => format_jsonl_row(&values),
            };
            writer
                .write_all(line.as_bytes())
                .map_err(|error| export_write_error(error, running))?;
            row_count += 1;
            #[allow(clippy::manual_is_multiple_of)]
            if row_count % 1000 == 0 {
                writer
                    .flush()
                    .map_err(|error| export_write_error(error, running))?;
            }
        }
        Ok(())
    })();

    // Flush already formatted records when the destination is writable. A
    // stalled destination must not prevent cancellation; its final record may
    // be partial, and the export must still return failure to its consumer.
    let flushed = writer
        .flush()
        .map_err(|error| export_write_error(error, running));
    result?;
    ensure_export_running(running)?;
    flushed
}

fn default_export_fields() -> Vec<String> {
    EXPORT_FIELDS.iter().map(|f| f.to_string()).collect()
}

/// Preserve the usual missing-value representation for old archives without
/// changing their schema. JSON metadata is exported as an encoded string.
fn export_projection(conn: &Connection, fields: &[String]) -> Result<Vec<String>, String> {
    let mut projection = fields.to_vec();
    for field in &mut projection {
        if matches!(
            field.as_str(),
            "run_id"
                | "domain_source"
                | "retry_count"
                | "alert"
                | "alert_json"
                | "duration_ms"
                | "ancestry_path"
                | "ownership_json"
        ) && !column_exists(conn, "events", field)?
        {
            *field = "NULL".to_string();
        }
    }
    Ok(projection)
}

fn validate_fields(fields: &[String]) -> Result<(), String> {
    if fields.is_empty() {
        return Err("At least one field must be selected".to_string());
    }
    for field in fields {
        if !EXPORT_FIELDS.contains(&field.as_str()) {
            return Err(format!(
                "Unknown field '{}'. Valid fields: {}",
                field,
                EXPORT_FIELDS.join(", ")
            ));
        }
    }
    Ok(())
}

fn normalize_providers(values: &[String]) -> Result<Vec<String>, String> {
    if values.is_empty() {
        return Ok(Vec::new());
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for value in values {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err("Invalid --provider value (empty)".to_string());
        }
        let lowered = trimmed.to_lowercase();
        if !PROVIDER_LABELS.contains(&lowered.as_str()) {
            return Err(format!(
                "Invalid provider '{}'. Use: {}",
                trimmed,
                PROVIDER_LABELS.join(", ")
            ));
        }
        if seen.insert(lowered.clone()) {
            out.push(lowered);
        }
    }
    Ok(out)
}

fn normalize_domain_patterns(values: &[String]) -> Result<Vec<String>, String> {
    if values.is_empty() {
        return Ok(Vec::new());
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for value in values {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err("Invalid --domain value (empty)".to_string());
        }
        let lowered = trimmed.to_lowercase();
        if seen.insert(lowered.clone()) {
            out.push(lowered);
        }
    }
    Ok(out)
}

fn field_type(field: &str) -> FieldType {
    match field {
        "pid" | "local_port" | "remote_port" | "duration_ms" | "retry_count" | "alert" => {
            FieldType::Integer
        }
        _ => FieldType::String,
    }
}

fn row_to_values(
    row: &rusqlite::Row<'_>,
    fields: &[String],
) -> rusqlite::Result<Vec<(String, FieldValue)>> {
    let mut out = Vec::with_capacity(fields.len());
    for (idx, field) in fields.iter().enumerate() {
        let value = match field_type(field.as_str()) {
            FieldType::String => {
                let raw: Option<String> = row.get(idx)?;
                raw.map(FieldValue::String).unwrap_or(FieldValue::Null)
            }
            FieldType::Integer => {
                let raw: Option<i64> = row.get(idx)?;
                raw.map(FieldValue::Integer).unwrap_or(FieldValue::Null)
            }
        };
        out.push((field.clone(), value));
    }
    Ok(out)
}

fn format_csv_header(fields: &[String]) -> String {
    let mut line = fields.join(",");
    line.push_str("\r\n");
    line
}

fn format_csv_row(values: &[(String, FieldValue)]) -> String {
    let mut parts = Vec::with_capacity(values.len());
    for (_, value) in values {
        let text = match value {
            FieldValue::String(s) => s.clone(),
            FieldValue::Integer(n) => n.to_string(),
            FieldValue::Null => String::new(),
        };
        parts.push(csv_escape(&text));
    }
    let mut line = parts.join(",");
    line.push_str("\r\n");
    line
}

fn csv_escape(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let needs_quotes =
        value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r');
    if needs_quotes {
        let escaped = value.replace('"', "\"\"");
        format!("\"{}\"", escaped)
    } else {
        value.to_string()
    }
}

fn format_jsonl_row(values: &[(String, FieldValue)]) -> String {
    let mut map: BTreeMap<&str, &FieldValue> = BTreeMap::new();
    for (name, value) in values {
        map.insert(name.as_str(), value);
    }

    let mut parts: Vec<String> = Vec::new();
    for (name, value) in map {
        let json_value = match value {
            FieldValue::String(s) => Some(format!("\"{}\"", escape_json(s))),
            FieldValue::Integer(n) => Some(n.to_string()),
            FieldValue::Null => None,
        };
        if let Some(value_str) = json_value {
            parts.push(format!("\"{}\":{}", name, value_str));
        }
    }

    let mut line = String::from("{");
    line.push_str(&parts.join(","));
    line.push('}');
    line.push('\n');
    line
}

fn build_export_query(filter: &ExportFilter, fields: &[String]) -> (String, Vec<String>) {
    let field_list = fields.join(", ");
    let mut sql = format!("SELECT {} FROM events WHERE 1=1", field_list);
    let mut params: Vec<String> = Vec::new();

    if let Some(ref run_id) = filter.run_id {
        sql.push_str(" AND run_id = ?");
        params.push(run_id.clone());
    }
    if let Some(ref since) = filter.since {
        sql.push_str(" AND rano_utc(ts) >= rano_utc(?)");
        params.push(since.clone());
    }
    if let Some(ref until) = filter.until {
        sql.push_str(" AND rano_utc(ts) < rano_utc(?)");
        params.push(until.clone());
    }

    if !filter.providers.is_empty() {
        let placeholders: Vec<&str> = filter.providers.iter().map(|_| "?").collect();
        sql.push_str(&format!(
            " AND LOWER(provider) IN ({})",
            placeholders.join(",")
        ));
        params.extend(filter.providers.clone());
    }

    if !filter.domain_patterns.is_empty() {
        let conditions: Vec<String> = filter
            .domain_patterns
            .iter()
            .map(|_| "LOWER(domain) LIKE ? ESCAPE '\\'".to_string())
            .collect();
        sql.push_str(&format!(" AND ({})", conditions.join(" OR ")));
        for pattern in &filter.domain_patterns {
            params.push(glob_to_sql_like(pattern));
        }
    }

    sql.push_str(" ORDER BY rano_utc(ts) ASC, id ASC");
    (sql, params)
}

fn glob_to_sql_like(pattern: &str) -> String {
    let mut out = String::new();
    for ch in pattern.chars() {
        match ch {
            '%' | '_' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            '*' => out.push('%'),
            '?' => out.push('_'),
            _ => out.push(ch),
        }
    }
    out
}

/// Resolve a destination even when the final file does not yet exist. In
/// particular, a dangling symlink must not create a new SQLite sidecar before
/// the file-identity check can reject it.
fn resolve_export_output_path(path: &Path) -> io::Result<PathBuf> {
    let mut path = path.to_path_buf();
    for _ in 0..40 {
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                let target = fs::read_link(&path)?;
                path = if target.is_absolute() {
                    target
                } else {
                    path.parent().unwrap_or_else(|| Path::new(".")).join(target)
                };
            }
            Ok(_) => return fs::canonicalize(path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let name = path.file_name().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "output has no file name")
                })?;
                let parent = path
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                return Ok(fs::canonicalize(parent)?.join(name));
            }
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "too many symbolic links in output path",
    ))
}

/// Own the destination while borrowing its descriptor only for each write.
/// Pipes receive individual formatted records directly: combining small rows
/// in a BufWriter would lose their PIPE_BUF atomicity during cancellation.
/// Retain the first failure so later flushes or cleanup cannot resume a failed
/// destination, and a descriptor-restoration error remains observable.
struct ExportOutput<'a> {
    file: Option<fs::File>,
    running: &'a AtomicBool,
    failure: Option<(io::ErrorKind, String)>,
}

impl Write for ExportOutput<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some((kind, message)) = &self.failure {
            return Err(io::Error::new(*kind, message.clone()));
        }
        let mut accepted = 0;
        #[cfg(unix)]
        let result = match &self.file {
            Some(file) => with_cancellable_fd_writer(file, self.running, |writer| {
                writer.write(bytes).map(|count| accepted = count)
            }),
            None => with_output_lock(|| {
                let stdout = io::stdout().lock();
                with_cancellable_fd_writer(&stdout, self.running, |writer| {
                    writer.write(bytes).map(|count| accepted = count)
                })
            }),
        };
        #[cfg(not(unix))]
        let result = {
            // Cancellation is checked between rows on these platforms. Keep
            // already buffered regular-file records flushable after a signal.
            let _ = self.running;
            match &mut self.file {
                Some(file) => file.write(bytes),
                None => io::stdout().write(bytes),
            }
        }
        .map(|count| accepted = count);
        if let Err(error) = result {
            self.failure = Some((error.kind(), error.to_string()));
            if accepted == 0 {
                return Err(error);
            }
            // Descriptor restoration can fail after a successful write. Honor
            // Write's consumed-byte contract, then surface that retained error
            // on the next write or explicit final flush.
        }
        Ok(accepted)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some((kind, message)) = &self.failure {
            return Err(io::Error::new(*kind, message.clone()));
        }
        // Unix writes above go directly to the descriptor, with no hidden
        // stream buffer that could retry a cancelled write during Drop.
        #[cfg(unix)]
        let result: io::Result<()> = Ok(());
        #[cfg(not(unix))]
        let result = match &mut self.file {
            Some(file) => file.flush(),
            None => io::stdout().flush(),
        };
        if let Err(error) = &result {
            self.failure = Some((error.kind(), error.to_string()));
        }
        result
    }
}

fn open_export_output(
    path: &Option<PathBuf>,
    sqlite_path: &Path,
) -> Result<Box<dyn Write>, String> {
    let Some(output_path) = path else {
        return Ok(Box::new(ExportOutput {
            file: None,
            running: &RUNNING,
            failure: None,
        }));
    };
    let database = fs::canonicalize(sqlite_path)
        .map_err(|error| format!("Failed to identify SQLite input: {error}"))?;
    let mut protected = vec![database.clone()];
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = database.as_os_str().to_os_string();
        name.push(suffix);
        protected.push(PathBuf::from(name));
    }
    let refused = || {
        format!(
            "Refusing to overwrite SQLite input or its journal files with an export: {}",
            output_path.display()
        )
    };
    let resolved = resolve_export_output_path(output_path)
        .map_err(|error| format!("Failed to resolve output file: {error}"))?;
    if protected.contains(&resolved) {
        return Err(refused());
    }

    let mut options = OpenOptions::new();
    options.write(true);
    // Linux/macOS can check the opened descriptor's device/inode. Other
    // platforms conservatively create a new destination instead of replacing
    // one whose identity cannot be checked here.
    #[cfg(unix)]
    options.create(true).truncate(false);
    #[cfg(not(unix))]
    options.create_new(true);
    let file = open_output_file(&mut options, output_path)
        .map_err(|error| format!("Failed to open output file: {error}"))?;
    let output = file
        .metadata()
        .map_err(|error| format!("Failed to identify output file: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        // Compare the opened handle, not just path spellings: hard links and
        // a symlink changed between resolution and open must remain safe.
        for source in &protected {
            match fs::metadata(source) {
                Ok(input) if input.dev() == output.dev() && input.ino() == output.ino() => {
                    return Err(refused());
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound && source != &database => {}
                Err(error) => {
                    return Err(format!("Failed to identify protected SQLite file: {error}"));
                }
            }
        }
    }
    if output.is_file() {
        file.set_len(0)
            .map_err(|error| format!("Failed to replace output file: {error}"))?;
    }
    let writer = ExportOutput {
        file: Some(file),
        running: &RUNNING,
        failure: None,
    };
    if output.is_file() {
        Ok(Box::new(BufWriter::new(writer)))
    } else {
        Ok(Box::new(writer))
    }
}

// ============================================================================
// Diff Subcommand
// ============================================================================

fn run_diff(args: DiffArgs) -> Result<(), String> {
    let path = Path::new(&args.sqlite_path);
    if !path.exists() {
        return Err(format!("SQLite file not found: {}", args.sqlite_path));
    }

    let conn = open_history(path)?;

    let has_events = table_exists(&conn, "events")?;
    if !has_events {
        return Err(format!(
            "Database does not contain rano event data (missing events table). {}",
            schema_hint(&args.sqlite_path)
        ));
    }

    // Compute the diff
    let result = compute_session_diff(&conn, &args.old_id, &args.new_id, args.threshold_pct)?;

    // Output
    let color_enabled = resolve_color_mode(args.color);
    if args.json {
        output_diff_json(&result)?;
    } else {
        output_diff_pretty(&result, color_enabled)?;
    }

    Ok(())
}

/// Compute a diff between two sessions identified by run_id.
fn compute_session_diff(
    conn: &Connection,
    old_id: &str,
    new_id: &str,
    threshold_pct: f64,
) -> Result<DiffResult, String> {
    if !threshold_pct.is_finite() || !(0.0..=100.0).contains(&threshold_pct) {
        return Err("diff threshold must be finite and between 0 and 100".to_string());
    }
    // Resolve both sessions and aggregate their domains, processes and
    // providers from the same read snapshot while the monitor keeps writing.
    let snapshot = conn
        .unchecked_transaction()
        .map_err(|error| format!("Failed to start diff snapshot: {error}"))?;
    let conn: &Connection = &snapshot;
    let old_id = resolve_session_reference(conn, old_id)?;
    let new_id = resolve_session_reference(conn, new_id)?;

    // Get domain counts for each session
    let old_domains = get_session_domain_counts(conn, &old_id)?;
    let new_domains = get_session_domain_counts(conn, &new_id)?;

    // Get process names for each session
    let old_processes = get_session_processes(conn, &old_id)?;
    let new_processes = get_session_processes(conn, &new_id)?;

    // Get provider counts for each session
    let old_providers = get_session_provider_counts(conn, &old_id)?;
    let new_providers = get_session_provider_counts(conn, &new_id)?;

    // Compute domain diffs
    let old_domain_set: HashSet<&String> = old_domains.keys().collect();
    let new_domain_set: HashSet<&String> = new_domains.keys().collect();

    let mut added_domains: Vec<String> = new_domain_set
        .difference(&old_domain_set)
        .filter_map(|d| {
            // Filter out empty/null domains
            if d.is_empty() || *d == "unknown" {
                None
            } else {
                Some((*d).clone())
            }
        })
        .collect();

    let mut removed_domains: Vec<String> = old_domain_set
        .difference(&new_domain_set)
        .filter_map(|d| {
            if d.is_empty() || *d == "unknown" {
                None
            } else {
                Some((*d).clone())
            }
        })
        .collect();

    // Find domains with significant count changes
    let mut changed_domains = Vec::new();
    for domain in old_domain_set.intersection(&new_domain_set) {
        let old_count = *old_domains.get(*domain).unwrap_or(&0);
        let new_count = *new_domains.get(*domain).unwrap_or(&0);
        if old_count > 0 {
            let change_pct =
                ((new_count as f64 - old_count as f64) / old_count as f64).abs() * 100.0;
            if old_count != new_count && change_pct >= threshold_pct {
                changed_domains.push(((*domain).clone(), old_count, new_count));
            }
        } else if new_count > 0 {
            // Old was 0, new is non-zero -> 100% change
            changed_domains.push(((*domain).clone(), old_count, new_count));
        }
    }
    changed_domains.sort_by(|a, b| {
        let a_diff = (a.2 - a.1).abs();
        let b_diff = (b.2 - b.1).abs();
        b_diff.cmp(&a_diff).then_with(|| a.0.cmp(&b.0))
    });

    // Compute process diffs
    let mut added_processes: Vec<String> =
        new_processes.difference(&old_processes).cloned().collect();
    let mut removed_processes: Vec<String> =
        old_processes.difference(&new_processes).cloned().collect();
    added_domains.sort();
    removed_domains.sort();
    added_processes.sort();
    removed_processes.sort();

    // Compute provider changes
    let mut provider_changes: HashMap<String, (i64, i64)> = HashMap::new();
    let all_providers: HashSet<&String> =
        old_providers.keys().chain(new_providers.keys()).collect();
    for provider in all_providers {
        let old_count = *old_providers.get(provider).unwrap_or(&0);
        let new_count = *new_providers.get(provider).unwrap_or(&0);
        if old_count != new_count {
            provider_changes.insert(provider.clone(), (old_count, new_count));
        }
    }

    Ok(DiffResult {
        new_domains: added_domains,
        removed_domains,
        changed_domains,
        new_processes: added_processes,
        removed_processes,
        provider_changes,
        old_run_id: old_id.to_string(),
        new_run_id: new_id.to_string(),
    })
}

fn resolve_session_reference(conn: &Connection, reference: &str) -> Result<String, String> {
    let has_sessions = table_exists(conn, "sessions")?;
    if has_sessions {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions WHERE run_id=?)",
                [reference],
                |row| row.get(0),
            )
            .map_err(|error| format!("Failed to query session metadata: {}", error))?;
        if exists {
            return Ok(reference.to_string());
        }
    }
    if table_exists(conn, "events")? {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM events WHERE run_id=?)",
                [reference],
                |row| row.get(0),
            )
            .map_err(|error| format!("Failed to query session events: {}", error))?;
        if exists {
            return Ok(reference.to_string());
        }
    }
    if has_sessions && column_exists(conn, "sessions", "session_name")? {
        let mut stmt = conn
            .prepare("SELECT run_id FROM sessions WHERE session_name=? ORDER BY run_id LIMIT 2")
            .map_err(|error| format!("Failed to prepare session-name query: {}", error))?;
        let matches: Vec<String> = stmt
            .query_map([reference], |row| row.get(0))
            .map_err(|error| format!("Failed to query session names: {}", error))?
            .collect::<rusqlite::Result<_>>()
            .map_err(|error| format!("Failed to read session names: {}", error))?;
        match matches.as_slice() {
            [id] => return Ok(id.clone()),
            [first, second] => {
                return Err(format!(
                    "Ambiguous session name '{}': at least '{}' and '{}' match; use an exact run ID",
                    reference, first, second
                ));
            }
            _ => {}
        }
    }
    Err(format!(
        "Session '{}' not found; use a stored run ID or an unambiguous session name",
        reference
    ))
}

fn get_session_domain_counts(
    conn: &Connection,
    run_id: &str,
) -> Result<HashMap<String, i64>, String> {
    let endpoint = report_endpoint_predicate(conn)?;
    let sql = format!(
        "SELECT domain,COUNT(*) FROM events WHERE run_id=? AND domain IS NOT NULL \
         AND domain NOT IN ('','unknown') AND ({endpoint}) GROUP BY domain"
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("Failed to prepare query: {}", e))?;

    let rows = stmt
        .query_map([run_id], |row| {
            let domain: String = row.get(0)?;
            let count: i64 = row.get(1)?;
            Ok((domain, count))
        })
        .map_err(|e| format!("Failed to query domains: {}", e))?;

    let mut result = HashMap::new();
    for row in rows {
        let (domain, count) = row.map_err(|e| format!("Failed to read row: {}", e))?;
        result.insert(domain, count);
    }
    Ok(result)
}

fn get_session_processes(conn: &Connection, run_id: &str) -> Result<HashSet<String>, String> {
    let sql = "SELECT DISTINCT COALESCE(comm, 'unknown') FROM events WHERE run_id = ?";
    let mut stmt = conn
        .prepare(sql)
        .map_err(|e| format!("Failed to prepare query: {}", e))?;

    let rows = stmt
        .query_map([run_id], |row| row.get::<_, String>(0))
        .map_err(|e| format!("Failed to query processes: {}", e))?;

    let mut result = HashSet::new();
    for row in rows {
        let comm = row.map_err(|e| format!("Failed to read row: {}", e))?;
        if !comm.is_empty() && comm != "unknown" {
            result.insert(comm);
        }
    }
    Ok(result)
}

fn get_session_provider_counts(
    conn: &Connection,
    run_id: &str,
) -> Result<HashMap<String, i64>, String> {
    let sql = "SELECT COALESCE(provider, 'unknown'), COUNT(*) FROM events WHERE run_id = ? GROUP BY provider";
    let mut stmt = conn
        .prepare(sql)
        .map_err(|e| format!("Failed to prepare query: {}", e))?;

    let rows = stmt
        .query_map([run_id], |row| {
            let provider: String = row.get(0)?;
            let count: i64 = row.get(1)?;
            Ok((provider, count))
        })
        .map_err(|e| format!("Failed to query providers: {}", e))?;

    let mut result = HashMap::new();
    for row in rows {
        let (provider, count) = row.map_err(|e| format!("Failed to read row: {}", e))?;
        result.insert(provider, count);
    }
    Ok(result)
}

fn output_diff_pretty(result: &DiffResult, color_enabled: bool) -> Result<(), String> {
    let green = if color_enabled { "\x1b[32m" } else { "" };
    let red = if color_enabled { "\x1b[31m" } else { "" };
    let yellow = if color_enabled { "\x1b[33m" } else { "" };
    let cyan = if color_enabled { "\x1b[36m" } else { "" };
    let bold = if color_enabled { "\x1b[1m" } else { "" };
    let reset = if color_enabled { "\x1b[0m" } else { "" };

    println!(
        "{}Session Diff{}\n  old: {}\n  new: {}\n",
        bold,
        reset,
        display_text(&result.old_run_id),
        display_text(&result.new_run_id)
    );

    // Provider changes
    if !result.provider_changes.is_empty() {
        println!("{}Provider Changes:{}", cyan, reset);
        let mut sorted_providers: Vec<_> = result.provider_changes.iter().collect();
        sorted_providers.sort_by(|a, b| a.0.cmp(b.0));
        for (provider, (old, new)) in sorted_providers {
            let diff = new - old;
            let sign = if diff > 0 { "+" } else { "" };
            let color = if diff > 0 { green } else { red };
            println!(
                "  {}: {} → {} ({}{}{}{})",
                display_text(provider),
                old,
                new,
                color,
                sign,
                diff,
                reset
            );
        }
        println!();
    }

    // New domains
    if !result.new_domains.is_empty() {
        println!(
            "{}New Domains:{} ({} added)",
            green,
            reset,
            result.new_domains.len()
        );
        for domain in &result.new_domains {
            println!("  {}+{} {}", green, reset, display_text(domain));
        }
        println!();
    }

    // Removed domains
    if !result.removed_domains.is_empty() {
        println!(
            "{}Removed Domains:{} ({} removed)",
            red,
            reset,
            result.removed_domains.len()
        );
        for domain in &result.removed_domains {
            println!("  {}-{} {}", red, reset, display_text(domain));
        }
        println!();
    }

    // Changed domains (significant count changes)
    if !result.changed_domains.is_empty() {
        println!("{}Changed Domains:{} (count changes)", yellow, reset);
        for (domain, old, new) in &result.changed_domains {
            let diff = new - old;
            let sign = if diff > 0 { "+" } else { "" };
            let color = if diff > 0 { green } else { red };
            println!(
                "  {}: {} → {} ({}{}{}{})",
                display_text(domain),
                old,
                new,
                color,
                sign,
                diff,
                reset
            );
        }
        println!();
    }

    // New processes
    if !result.new_processes.is_empty() {
        println!(
            "{}New Processes:{} ({} appeared)",
            green,
            reset,
            result.new_processes.len()
        );
        for proc in &result.new_processes {
            println!("  {}+{} {}", green, reset, display_text(proc));
        }
        println!();
    }

    // Removed processes
    if !result.removed_processes.is_empty() {
        println!(
            "{}Removed Processes:{} ({} disappeared)",
            red,
            reset,
            result.removed_processes.len()
        );
        for proc in &result.removed_processes {
            println!("  {}-{} {}", red, reset, display_text(proc));
        }
        println!();
    }

    // Summary
    let has_changes = !result.new_domains.is_empty()
        || !result.removed_domains.is_empty()
        || !result.changed_domains.is_empty()
        || !result.new_processes.is_empty()
        || !result.removed_processes.is_empty()
        || !result.provider_changes.is_empty();

    if !has_changes {
        println!("{}No significant differences found.{}", cyan, reset);
    }

    Ok(())
}

fn output_diff_json(result: &DiffResult) -> Result<(), String> {
    // Manually construct JSON to avoid adding serde_json dependency
    let mut json = String::from("{\n");

    json.push_str(&format!(
        "  \"old_run_id\": \"{}\",\n",
        escape_json(&result.old_run_id)
    ));
    json.push_str(&format!(
        "  \"new_run_id\": \"{}\",\n",
        escape_json(&result.new_run_id)
    ));

    // new_domains array
    json.push_str("  \"new_domains\": [");
    for (i, domain) in result.new_domains.iter().enumerate() {
        if i > 0 {
            json.push_str(", ");
        }
        json.push_str(&format!("\"{}\"", escape_json(domain)));
    }
    json.push_str("],\n");

    // removed_domains array
    json.push_str("  \"removed_domains\": [");
    for (i, domain) in result.removed_domains.iter().enumerate() {
        if i > 0 {
            json.push_str(", ");
        }
        json.push_str(&format!("\"{}\"", escape_json(domain)));
    }
    json.push_str("],\n");

    // changed_domains array of objects
    json.push_str("  \"changed_domains\": [");
    for (i, (domain, old, new)) in result.changed_domains.iter().enumerate() {
        if i > 0 {
            json.push_str(", ");
        }
        json.push_str(&format!(
            "{{\"domain\": \"{}\", \"old_count\": {}, \"new_count\": {}}}",
            escape_json(domain),
            old,
            new
        ));
    }
    json.push_str("],\n");

    // new_processes array
    json.push_str("  \"new_processes\": [");
    for (i, proc) in result.new_processes.iter().enumerate() {
        if i > 0 {
            json.push_str(", ");
        }
        json.push_str(&format!("\"{}\"", escape_json(proc)));
    }
    json.push_str("],\n");

    // removed_processes array
    json.push_str("  \"removed_processes\": [");
    for (i, proc) in result.removed_processes.iter().enumerate() {
        if i > 0 {
            json.push_str(", ");
        }
        json.push_str(&format!("\"{}\"", escape_json(proc)));
    }
    json.push_str("],\n");

    // provider_changes object
    json.push_str("  \"provider_changes\": {");
    let mut sorted_providers: Vec<_> = result.provider_changes.iter().collect();
    sorted_providers.sort_by(|a, b| a.0.cmp(b.0));
    for (i, (provider, (old, new))) in sorted_providers.iter().enumerate() {
        if i > 0 {
            json.push_str(", ");
        }
        json.push_str(&format!(
            "\"{}\": {{\"old_count\": {}, \"new_count\": {}}}",
            escape_json(provider),
            old,
            new
        ));
    }
    json.push_str("}\n");

    json.push_str("}\n");

    print!("{}", json);
    Ok(())
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

// ============================================================================
// Status Subcommand (shell prompt integration)
// ============================================================================

/// Status data retrieved from SQLite for template expansion.
#[derive(Default)]
struct StatusData {
    active: i64,
    total: i64,
    anthropic: i64,
    openai: i64,
    google: i64,
    session_name: Option<String>,
    state: Option<&'static str>,
}

fn run_status(args: StatusArgs) -> Result<(), String> {
    let path = Path::new(&args.sqlite_path);

    // If no database exists yet, output zeros quietly
    if !path.exists() {
        let data = StatusData::default();
        let format = args.format.as_deref().unwrap_or(STATUS_DEFAULT_FORMAT);
        let output = expand_status_template(format, &data);
        println!("{}", output);
        return Ok(());
    }

    let conn = open_history(path)?;

    // Check if events table exists
    let has_events = table_exists(&conn, "events")?;
    if !has_events {
        let data = StatusData::default();
        let format = args.format.as_deref().unwrap_or(STATUS_DEFAULT_FORMAT);
        let output = expand_status_template(format, &data);
        println!("{}", output);
        return Ok(());
    }

    // Get the latest session's data
    let data = get_status_data(&conn)?;

    // Expand template and output
    let format = args.format.as_deref().unwrap_or(STATUS_DEFAULT_FORMAT);
    let output = expand_status_template(format, &data);
    println!("{}", output);

    Ok(())
}

/// Query SQLite for the latest session's status data.
fn get_status_data(conn: &Connection) -> Result<StatusData, String> {
    // Counts, name and published activity must come from one SQLite snapshot
    // while the monitor continues committing new events and poll metadata.
    let snapshot = conn
        .unchecked_transaction()
        .map_err(|error| format!("Failed to begin status read snapshot: {}", error))?;
    let conn: &Connection = &snapshot;
    let mut data = StatusData::default();

    let run_id = match find_latest_session(conn)? {
        Some(id) => id,
        None => return Ok(data), // No events yet
    };

    let (active, state) = current_session_activity(conn, &run_id)?;
    data.active = active;
    data.state = Some(state);

    // Get per-provider counts (connect events only)
    let provider_sql = "SELECT COALESCE(provider, 'unknown'), COUNT(*) FROM events \
                        WHERE run_id = ? AND event = 'connect' GROUP BY provider";
    let mut stmt = conn
        .prepare(provider_sql)
        .map_err(|error| format!("Failed to prepare provider status: {}", error))?;
    let rows = stmt
        .query_map([&run_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .map_err(|error| format!("Failed to query provider status: {}", error))?;
    for row in rows {
        let (provider, count) =
            row.map_err(|error| format!("Failed to read provider status: {}", error))?;
        data.total += count;
        match provider.to_lowercase().as_str() {
            "anthropic" => data.anthropic += count,
            "openai" => data.openai += count,
            "google" => data.google += count,
            _ => {}
        }
    }

    // Try to get session name from sessions table (if it exists)
    if table_exists(conn, "sessions")? && column_exists(conn, "sessions", "session_name")? {
        data.session_name = conn
            .query_row(
                "SELECT session_name FROM sessions WHERE run_id = ?",
                [&run_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()
            .map_err(|error| format!("Failed to query status session name: {}", error))?
            .flatten();
    }

    Ok(data)
}

struct SessionActivity {
    host: Option<String>,
    pid: Option<i64>,
    start: Option<String>,
    poll: Option<String>,
    active: Option<i64>,
    valid: Option<bool>,
    interval_ms: Option<i64>,
}

fn current_session_activity(
    conn: &Connection,
    run_id: &str,
) -> Result<(i64, &'static str), String> {
    if !table_exists(conn, "sessions")? {
        return Ok((0, "unverified"));
    }
    if column_exists(conn, "sessions", "end_ts")? {
        let end: Option<Option<String>> = conn
            .query_row(
                "SELECT end_ts FROM sessions WHERE run_id=?",
                [run_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| format!("Failed to query session completion: {}", error))?;
        if end.flatten().is_some() {
            return Ok((0, "ended"));
        }
    }
    for column in [
        "host",
        "observer_pid",
        "observer_start_time",
        "last_poll_ts",
        "active_at_poll",
        "poll_valid",
        "interval_ms",
    ] {
        if !column_exists(conn, "sessions", column)? {
            return Ok((0, "unverified"));
        }
    }
    let activity = conn.query_row("SELECT host,observer_pid,observer_start_time,last_poll_ts,active_at_poll,poll_valid,interval_ms FROM sessions WHERE run_id=?", [run_id], |row| {
        Ok(SessionActivity { host: row.get(0)?, pid: row.get(1)?, start: row.get(2)?, poll: row.get(3)?, active: row.get(4)?, valid: row.get(5)?, interval_ms: row.get(6)? })
    }).optional().map_err(|error| format!("Failed to query current session proof: {}", error))?;
    let Some(activity) = activity else {
        return Ok((0, "unverified"));
    };
    if activity.valid == Some(false) {
        return Ok((0, "degraded"));
    }
    let (Some(pid), Some(start), Some(poll), Some(active), Some(interval)) = (
        activity.pid,
        activity.start,
        activity.poll,
        activity.active,
        activity.interval_ms,
    ) else {
        return Ok((0, "unverified"));
    };
    if activity.valid != Some(true) {
        return Ok((0, "unverified"));
    }
    if active < 0 || interval < 0 {
        return Err("Invalid negative session activity/interval".to_string());
    }
    let pid =
        u32::try_from(pid).map_err(|_| "Invalid observer PID in session metadata".to_string())?;
    let start = start
        .parse::<u64>()
        .map_err(|_| "Invalid observer start time in session metadata".to_string())?;
    if activity.host.as_deref() != Some(hostname().as_str())
        || read_proc_stat(pid).map(|stat| stat.identity)
            != Some(ProcessIdentity {
                pid,
                start_time: start,
            })
    {
        return Ok((0, "stale"));
    }
    let (seconds, nanos) = parse_utc_timestamp(&poll)?;
    let timestamp = i128::from(seconds) * 1_000_000_000 + i128::from(nanos);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("Cannot establish current UTC time: {}", error))?;
    let age = now.as_nanos() as i128 - timestamp;
    let freshness_ms = (interval as u64).saturating_mul(3).max(5000);
    if age < 0 || age > i128::from(freshness_ms) * 1_000_000 {
        return Ok((0, "stale"));
    }
    Ok((active, "fresh"))
}

/// Expand a status template string with data values.
/// Template variables: {active}, {state}, {total}, {anthropic}, {openai}, {google}, {session_name}
fn expand_status_template(template: &str, data: &StatusData) -> String {
    let mut result = template.to_string();

    result = result.replace("{active}", &data.active.to_string());
    result = result.replace("{total}", &data.total.to_string());
    result = result.replace("{anthropic}", &data.anthropic.to_string());
    result = result.replace("{openai}", &data.openai.to_string());
    result = result.replace("{google}", &data.google.to_string());
    result = result.replace("{state}", data.state.unwrap_or("unavailable"));
    result = result.replace(
        "{session_name}",
        &display_text(data.session_name.as_deref().unwrap_or("")),
    );

    result
}

// ============================================================================
// Report Subcommand
// ============================================================================

fn run_report(args: ReportArgs) -> Result<(), String> {
    let path = Path::new(&args.sqlite_path);
    if !path.exists() {
        return Err(format!("SQLite file not found: {}", args.sqlite_path));
    }

    let mut conn = open_history(path)?;

    // Check schema
    let has_events = table_exists(&conn, "events")?;
    if !has_events {
        return Err(format!(
            "Database does not contain rano event data (missing events table). {}",
            schema_hint(&args.sqlite_path)
        ));
    }
    let has_sessions = table_exists(&conn, "sessions")?;
    check_report_schema(&conn, &args.sqlite_path, has_sessions)?;
    let has_ancestry = column_exists(&conn, "events", "ancestry_path")?;
    if !has_ancestry {
        eprintln!(
            "warning: ancestry_path column missing; ancestry report section will be unavailable. {}",
            schema_hint(&args.sqlite_path)
        );
    }

    let snapshot = conn
        .transaction()
        .map_err(|error| format!("Failed to start report snapshot: {error}"))?;
    let conn = &snapshot;
    let color_enabled = resolve_color_mode(args.color);

    // Determine run_id filter
    let run_id = if let Some(id) = args.run_id.clone() {
        Some(resolve_session_reference(&conn, &id)?)
    } else if args.latest {
        Some(
            find_latest_session(&conn)?
                .ok_or_else(|| "No monitoring sessions found for --latest".to_string())?,
        )
    } else {
        None
    };

    // Parse time filters
    let since = parse_time_filter(&args.since)?;
    let until = parse_time_filter(&args.until)?;
    validate_time_range(&since, &until)?;

    // Build filter context for queries
    let filter = ReportFilter {
        run_id: run_id.clone(),
        since,
        until,
    };

    if args.json {
        output_report_json(&conn, &filter, args.top, has_sessions, has_ancestry)?;
    } else {
        output_report_pretty(
            &conn,
            &filter,
            args.top,
            has_sessions,
            has_ancestry,
            color_enabled,
        )?;
    }

    Ok(())
}

struct ReportFilter {
    run_id: Option<String>,
    since: Option<String>,
    until: Option<String>,
}

fn table_exists(conn: &Connection, table_name: &str) -> Result<bool, String> {
    let sql = "SELECT name FROM sqlite_master WHERE type='table' AND name=?";
    conn.query_row(sql, [table_name], |row| row.get::<_, String>(0))
        .optional()
        .map(|result| result.is_some())
        .map_err(|error| format!("Failed to inspect tables: {}", error))
}

fn view_exists(conn: &Connection, view_name: &str) -> Result<bool, String> {
    let sql = "SELECT name FROM sqlite_master WHERE type='view' AND name=?";
    conn.query_row(sql, [view_name], |row| row.get::<_, String>(0))
        .optional()
        .map(|result| result.is_some())
        .map_err(|error| format!("Failed to inspect views: {}", error))
}

fn column_exists(conn: &Connection, table_name: &str, column: &str) -> Result<bool, String> {
    let pragma = format!("PRAGMA table_info({})", table_name);
    let mut stmt = conn
        .prepare(&pragma)
        .map_err(|e| format!("Failed to inspect schema: {}", e))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| format!("Failed to read schema: {}", e))?;
    while let Some(row) = rows
        .next()
        .map_err(|e| format!("Failed to read schema: {}", e))?
    {
        let name: String = row
            .get(1)
            .map_err(|e| format!("Failed to read schema: {}", e))?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn check_report_schema(
    conn: &Connection,
    sqlite_path: &str,
    has_sessions: bool,
) -> Result<(), String> {
    let required_columns = ["ts", "event", "provider", "remote_ip", "domain", "run_id"];
    let mut missing_cols = Vec::new();
    for col in required_columns.iter() {
        if !column_exists(conn, "events", col)? {
            missing_cols.push(*col);
        }
    }
    if !missing_cols.is_empty() {
        return Err(format!(
            "Database schema missing columns in events table: {}. {}",
            missing_cols.join(", "),
            schema_hint(sqlite_path)
        ));
    }

    if !has_sessions {
        eprintln!(
            "warning: sessions table missing; session metadata will be unavailable. {}",
            schema_hint(sqlite_path)
        );
    }

    let expected_views = [
        "provider_counts",
        "provider_domains",
        "provider_ips",
        "provider_ports",
        "provider_processes",
        "provider_last_hour",
        "provider_hourly",
        "session_summary",
    ];
    let mut missing_views = Vec::new();
    for view in expected_views.iter() {
        if !view_exists(conn, view)? {
            missing_views.push(*view);
        }
    }
    if !missing_views.is_empty() {
        eprintln!(
            "warning: missing sqlite views ({}). Report will use fallback queries where possible. {}",
            missing_views.join(", "),
            schema_hint(sqlite_path)
        );
    }

    Ok(())
}

fn schema_hint(sqlite_path: &str) -> String {
    format!(
        "To regenerate the schema, run: rano --once --sqlite {} (with the current binary).",
        sqlite_path
    )
}

fn find_latest_session(conn: &Connection) -> Result<Option<String>, String> {
    if table_exists(conn, "sessions")? {
        let latest = conn
            .query_row(
                "SELECT run_id FROM sessions ORDER BY rano_utc(start_ts) DESC, run_id DESC LIMIT 1",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|error| format!("Failed to query latest session metadata: {}", error))?;
        if latest.is_some() {
            return Ok(latest);
        }
    }
    if !table_exists(conn, "events")? {
        return Ok(None);
    }
    conn.query_row("SELECT run_id FROM events WHERE run_id IS NOT NULL GROUP BY run_id ORDER BY MAX(rano_utc(ts)) DESC, run_id DESC LIMIT 1", [], |row| row.get(0))
        .optional().map_err(|error| format!("Failed to query latest legacy session: {}", error))
}

fn parse_time_filter(input: &Option<String>) -> Result<Option<String>, String> {
    let Some(s) = input else {
        return Ok(None);
    };

    // Check for relative time formats: 1h, 24h, 7d, 30m
    if let Some(ts) = parse_relative_time(s) {
        return Ok(Some(ts));
    }

    normalize_utc_timestamp(s).map(Some)
}

// Proleptic Gregorian calendar arithmetic; Euclidean division also covers dates
// before the Unix epoch. All query timestamps use fixed nanosecond UTC precision.
fn calendar_days(year: i64, month: i64, day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let shifted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146097 + day_of_era - 719468
}

fn format_utc_seconds(seconds: i64, nanos: u32) -> Result<String, String> {
    let days = seconds.div_euclid(86400);
    let time = seconds.rem_euclid(86400);
    let shifted = days + 719468;
    let era = shifted.div_euclid(146097);
    let day_of_era = shifted - era * 146097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = shifted_month + if shifted_month < 10 { 3 } else { -9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    if !(0..=9999).contains(&year) || nanos >= 1_000_000_000 {
        return Err(
            "UTC timestamp is outside years 0000..9999 or nanosecond precision".to_string(),
        );
    }
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        year,
        month,
        day,
        time / 3600,
        time % 3600 / 60,
        time % 60,
        nanos
    ))
}

fn normalize_utc_timestamp(input: &str) -> Result<String, String> {
    let (seconds, nanos) = parse_utc_timestamp(input)?;
    format_utc_seconds(seconds, nanos)
}

fn parse_utc_timestamp(input: &str) -> Result<(i64, u32), String> {
    let text = input.trim();
    let invalid = || {
        format!(
            "Invalid UTC timestamp '{}': use a real YYYY-MM-DD or RFC3339 date/time with a known offset and at most 9 fractional digits",
            input
        )
    };
    if !text.is_ascii() || text.len() < 10 {
        return Err(invalid());
    }
    let bytes = text.as_bytes();
    let number = |start: usize, len: usize| -> Result<i64, String> {
        let digits = bytes.get(start..start + len).ok_or_else(&invalid)?;
        if !digits.iter().all(u8::is_ascii_digit) {
            return Err(invalid());
        }
        text[start..start + len].parse().map_err(|_| invalid())
    };
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(invalid());
    }
    let year = number(0, 4)?;
    let month = number(5, 2)?;
    let day = number(8, 2)?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(invalid()),
    };
    if !(1..=days_in_month).contains(&day) {
        return Err(invalid());
    }
    let date_seconds = calendar_days(year, month, day) * 86400;
    if text.len() == 10 {
        return Ok((date_seconds, 0));
    }
    if text.len() < 20
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(invalid());
    }
    let hour = number(11, 2)?;
    let minute = number(14, 2)?;
    let second = number(17, 2)?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err(format!("{}; leap-second inputs are unsupported", invalid()));
    }
    let mut cursor = 19;
    let mut nanos = 0;
    if bytes.get(cursor) == Some(&b'.') {
        cursor += 1;
        let start = cursor;
        while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
            cursor += 1;
        }
        let len = cursor - start;
        if !(1..=9).contains(&len) {
            return Err(invalid());
        }
        nanos = number(start, len)? as u32 * 10u32.pow(9 - len as u32);
    }
    let offset = match bytes.get(cursor) {
        Some(b'Z' | b'z') if cursor + 1 == bytes.len() => 0,
        Some(sign @ (b'+' | b'-')) if cursor + 6 == bytes.len() && bytes[cursor + 3] == b':' => {
            let hours = number(cursor + 1, 2)?;
            let minutes = number(cursor + 4, 2)?;
            if hours > 23 || minutes > 59 || (*sign == b'-' && hours == 0 && minutes == 0) {
                return Err(format!("{}; -00:00 denotes an unknown offset", invalid()));
            }
            (hours * 3600 + minutes * 60) * if *sign == b'-' { -1 } else { 1 }
        }
        _ => return Err(invalid()),
    };
    let seconds = date_seconds + hour * 3600 + minute * 60 + second - offset;
    if seconds < calendar_days(0, 1, 1) * 86400 || seconds >= calendar_days(10000, 1, 1) * 86400 {
        return Err("UTC offset moves timestamp outside years 0000..9999".to_string());
    }
    Ok((seconds, nanos))
}

fn validate_time_range(since: &Option<String>, until: &Option<String>) -> Result<(), String> {
    if let (Some(since), Some(until)) = (since, until) {
        if since >= until {
            return Err(
                "--since must precede --until (inclusive start, exclusive end)".to_string(),
            );
        }
    }
    Ok(())
}

fn parse_relative_time(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }

    let (num_str, unit) = if let Some(stripped) = s.strip_suffix('h') {
        (stripped, "h")
    } else if let Some(stripped) = s.strip_suffix('d') {
        (stripped, "d")
    } else if let Some(stripped) = s.strip_suffix('m') {
        (stripped, "m")
    } else {
        let stripped = s.strip_suffix('w')?;
        (stripped, "w")
    };

    if num_str.is_empty() || !num_str.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let num: u64 = num_str.parse().ok()?;
    let multiplier = match unit {
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        "w" => 604800,
        _ => return None,
    };
    let secs = num.checked_mul(multiplier)?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let target = now.as_secs().checked_sub(secs)?;
    format_utc_seconds(i64::try_from(target).ok()?, 0).ok()
}

fn output_report_json(
    conn: &Connection,
    filter: &ReportFilter,
    top: usize,
    has_sessions: bool,
    has_ancestry: bool,
) -> Result<(), String> {
    print!(
        "{}",
        format_report_json(conn, filter, top, has_sessions, has_ancestry)?
    );
    Ok(())
}

fn format_report_json(
    conn: &Connection,
    filter: &ReportFilter,
    top: usize,
    has_sessions: bool,
    has_ancestry: bool,
) -> Result<String, String> {
    let mut out = String::from("{\n");

    // Meta section
    out.push_str("  \"meta\": {\n");
    out.push_str(&format!(
        "    \"generated_at\": \"{}\",\n",
        system_time_to_rfc3339(SystemTime::now())
    ));
    if let Some(ref run_id) = filter.run_id {
        out.push_str(&format!("    \"run_id\": \"{}\",\n", escape_json(run_id)));
    }
    if let Some(ref since) = filter.since {
        out.push_str(&format!("    \"since\": \"{}\",\n", escape_json(since)));
    }
    if let Some(ref until) = filter.until {
        out.push_str(&format!("    \"until\": \"{}\",\n", escape_json(until)));
    }
    out.push_str(&format!(
        "    \"metric_scope\": \"{}\",\n",
        if filter.since.is_some() || filter.until.is_some() {
            "selected_window"
        } else {
            "selected_sessions"
        }
    ));
    out.push_str("    \"session_metadata_scope\": \"full_session\",\n");
    out.push_str("    \"version\": \"2.0\"\n");
    out.push_str("  },\n");

    // Session info (if available and filtering by run_id)
    if has_sessions
        && let Some(ref run_id) = filter.run_id
        && let Some(session) = query_session(conn, run_id)?
    {
        out.push_str("  \"session\": {\n");
        out.push_str(&format!(
            "    \"run_id\": \"{}\",\n",
            escape_json(&session.run_id)
        ));
        out.push_str(&format!(
            "    \"start_ts\": \"{}\",\n",
            escape_json(&session.start_ts)
        ));
        if let Some(end) = &session.end_ts {
            out.push_str(&format!("    \"end_ts\": \"{}\",\n", escape_json(end)));
        }
        if let Some(host) = &session.host {
            out.push_str(&format!("    \"host\": \"{}\",\n", escape_json(host)));
        }
        if let Some(user) = &session.user {
            out.push_str(&format!("    \"user\": \"{}\",\n", escape_json(user)));
        }
        if let Some(patterns) = &session.patterns {
            out.push_str(&format!(
                "    \"patterns\": \"{}\",\n",
                escape_json(patterns)
            ));
        }
        out.push_str(&format!(
            "    \"connects\": {},\n",
            session
                .connects
                .map_or_else(|| "null".to_string(), |value| value.to_string())
        ));
        let accounting = match session.sqlite {
            Some(s) => format!(
                "{{\"observed\":{},\"persisted\":{},\"queue_lost\":{},\"write_lost\":{},\"metadata_lost\":{},\"failed\":{}}}",
                s.observed, s.persisted, s.queue_lost, s.write_lost, s.metadata_lost, s.failed
            ),
            None => "null".to_string(),
        };
        out.push_str(&format!("    \"sqlite\": {accounting},\n"));
        out.push_str(&format!(
            "    \"closes\": {}\n",
            session
                .closes
                .map_or_else(|| "null".to_string(), |value| value.to_string())
        ));
        out.push_str("  },\n");
    }

    // Summary statistics
    let summary = query_summary(conn, filter)?;
    out.push_str("  \"summary\": {\n");
    out.push_str(&format!(
        "    \"total_events\": {},\n",
        summary.total_events
    ));
    out.push_str(&format!("    \"connects\": {},\n", summary.connects));
    out.push_str(&format!("    \"closes\": {},\n", summary.closes));
    out.push_str(&format!(
        "    \"active\": {},\n",
        summary.connects.saturating_sub(summary.closes)
    ));
    out.push_str(&format!(
        "    \"avg_duration_ms\": {},\n",
        summary
            .avg_duration_ms
            .map_or_else(|| "null".to_string(), |value| value.to_string())
    ));
    out.push_str(&format!(
        "    \"max_duration_ms\": {},\n",
        summary
            .max_duration_ms
            .map_or_else(|| "null".to_string(), |value| value.to_string())
    ));
    out.push_str(&format!(
        "    \"duration_samples\": {},\n",
        summary.duration_samples
    ));
    out.push_str(&format!(
        "    \"peak_active\": {},\n",
        summary
            .peak_active
            .map_or_else(|| "null".to_string(), |value| value.to_string())
    ));
    out.push_str("    \"peak_basis\": \"max_per_session_stored_episode_balance\",\n");
    out.push_str("    \"peak_order\": \"utc_then_event_id_or_rowid\",\n");
    out.push_str(&format!(
        "    \"peak_unavailable_reason\": {}\n",
        summary
            .peak_unavailable
            .map_or_else(|| "null".to_string(), |reason| format!("\"{reason}\""))
    ));
    out.push_str("  },\n");

    // Provider breakdown
    let providers = query_providers(conn, filter)?;
    out.push_str("  \"providers\": [\n");
    for (i, p) in providers.iter().enumerate() {
        out.push_str(&format!(
            "    {{\"provider\": \"{}\", \"events\": {}, \"connects\": {}, \"closes\": {}, \"domains\": {}, \"ips\": {}}}",
            escape_json(&p.provider),
            p.events,
            p.connects,
            p.closes,
            p.domains,
            p.ips
        ));
        if i < providers.len() - 1 {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ],\n");

    let (hours, unbucketed) = query_hourly_activity(conn, filter)?;
    out.push_str("  \"hourly_activity\": [\n");
    for (index, hour) in hours.iter().enumerate() {
        let providers: Vec<_> = hour
            .providers
            .iter()
            .map(|(provider, count)| format!("\"{}\":{count}", escape_json(provider)))
            .collect();
        out.push_str(&format!(
            "    {{\"hour\":\"{}\",\"providers\":{{{}}}}}{}\n",
            escape_json(&hour.hour),
            providers.join(","),
            if index + 1 < hours.len() { "," } else { "" }
        ));
    }
    out.push_str(&format!("  ],\n  \"unbucketed_events\": {unbucketed},\n"));

    // Top domains
    let domains = query_top_domains(conn, filter, top)?;
    out.push_str("  \"top_domains\": [\n");
    for (i, d) in domains.iter().enumerate() {
        out.push_str(&format!(
            "    {{\"domain\": \"{}\", \"events\": {}, \"provider\": \"{}\", \"source\": {}}}",
            escape_json(&d.domain),
            d.events,
            escape_json(&d.provider),
            match d.source.as_deref() {
                Some(s) => format!("\"{}\"", escape_json(s)),
                None => "null".to_string(),
            }
        ));
        if i < domains.len() - 1 {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ],\n");

    // Top IPs
    let ips = query_top_ips(conn, filter, top)?;
    out.push_str("  \"top_ips\": [\n");
    for (i, ip) in ips.iter().enumerate() {
        let domain_str = ip.domain.as_deref().unwrap_or("unknown");
        out.push_str(&format!(
            "    {{\"ip\": \"{}\", \"events\": {}, \"domain\": \"{}\"}}",
            escape_json(&ip.ip),
            ip.events,
            escape_json(domain_str)
        ));
        if i < ips.len() - 1 {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]");

    if has_ancestry {
        let roots = query_ancestry_roots(conn, filter, top, has_ancestry)?;
        out.push_str(",\n  \"ancestry_roots\": [\n");
        for (i, root) in roots.iter().enumerate() {
            out.push_str(&format!(
                "    {{\"root\": \"{}\", \"connects\": {}}}",
                escape_json(&root.root),
                root.connects
            ));
            if i < roots.len() - 1 {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]\n");
    } else {
        out.push('\n');
    }

    out.push_str("}\n");
    Ok(out)
}

fn output_report_pretty(
    conn: &Connection,
    filter: &ReportFilter,
    top: usize,
    has_sessions: bool,
    has_ancestry: bool,
    color: bool,
) -> Result<(), String> {
    // Title
    println!(
        "\n{}",
        if color {
            "\x1b[1mrano report\x1b[0m"
        } else {
            "rano report"
        }
    );
    println!("{}", "=".repeat(60));

    // Time range (if provided)
    if filter.since.is_some() || filter.until.is_some() {
        let now_display = now_rfc3339();
        let since = filter.since.as_deref().unwrap_or("beginning");
        let until = filter.until.as_deref().unwrap_or(&now_display);
        println!(
            "\n{}",
            if color {
                "\x1b[1;36mRange\x1b[0m"
            } else {
                "Range"
            }
        );
        println!("  {} .. {}", display_text(since), display_text(until));
    }

    // Session info
    if has_sessions
        && let Some(ref run_id) = filter.run_id
        && let Some(session) = query_session(conn, run_id)?
    {
        println!(
            "\n{}",
            if color {
                "\x1b[1;36mSession\x1b[0m"
            } else {
                "Session"
            }
        );
        println!("  Run ID:   {}", display_text(&session.run_id));
        println!("  Started:  {}", display_text(&session.start_ts));
        if let Some(end) = &session.end_ts {
            println!("  Ended:    {}", display_text(end));
            // Calculate and display duration
            if let Some(duration) = format_session_duration(&session.start_ts, end) {
                println!("  Duration: {}", duration);
            }
        }
        if let Some(host) = &session.host {
            println!("  Host:     {}", display_text(host));
        }
        if let Some(user) = &session.user {
            println!("  User:     {}", display_text(user));
        }
        if let Some(patterns) = &session.patterns {
            println!("  Patterns: {}", display_text(patterns));
        }
        match session.sqlite {
            Some(s) => println!(
                "  SQLite persistence: {} (observed={}, persisted={}, queue_lost={}, write_lost={}, metadata_lost={})",
                if s.failed { "degraded" } else { "complete" },
                s.observed,
                s.persisted,
                s.queue_lost,
                s.write_lost,
                s.metadata_lost
            ),
            None => println!("  SQLite persistence: final accounting unavailable"),
        }
    }

    // Summary
    let summary = query_summary(conn, filter)?;
    println!(
        "\n{}",
        if color {
            "\x1b[1;36mSummary\x1b[0m"
        } else {
            "Summary"
        }
    );
    println!(
        "  Events:  {} total ({} connects, {} closes)",
        summary.total_events, summary.connects, summary.closes
    );
    println!(
        "  Observed connect-close balance: {} (filtered history)",
        summary.connects.saturating_sub(summary.closes)
    );
    println!(
        "  Metrics: {} (session metadata covers the full session)",
        if filter.since.is_some() || filter.until.is_some() {
            "selected window"
        } else {
            "selected sessions"
        }
    );
    match summary.peak_active {
        Some(peak) => println!(
            "  Observed event peak: {peak} (maximum per-session stored balance; UTC/event ID order)"
        ),
        None => println!(
            "  Observed event peak: unavailable ({})",
            summary.peak_unavailable.unwrap_or("unknown")
        ),
    }
    match (summary.avg_duration_ms, summary.max_duration_ms) {
        (Some(average), Some(maximum)) => println!(
            "  Close durations: avg={average:.3}ms max={maximum}ms samples={}",
            summary.duration_samples
        ),
        _ => println!(
            "  Close durations: unavailable (no valid nonnegative integer close durations)"
        ),
    }

    // Providers
    let providers = query_providers(conn, filter)?;
    if !providers.is_empty() {
        println!(
            "\n{}",
            if color {
                "\x1b[1;36mProviders\x1b[0m"
            } else {
                "Providers"
            }
        );
        let provider_width = providers
            .iter()
            .map(|p| display_text(&p.provider).len())
            .max()
            .unwrap_or(8)
            .max("Provider".len());
        let events_width = providers
            .iter()
            .map(|p| p.events.to_string().len())
            .max()
            .unwrap_or(6)
            .max("Events".len());
        let connects_width = providers
            .iter()
            .map(|p| p.connects.to_string().len())
            .max()
            .unwrap_or(8)
            .max("Connects".len());
        let closes_width = providers
            .iter()
            .map(|p| p.closes.to_string().len())
            .max()
            .unwrap_or(6)
            .max("Closes".len());
        let domains_width = providers
            .iter()
            .map(|provider| provider.domains.to_string().len())
            .max()
            .unwrap_or(0)
            .max("Domains".len());
        let ips_width = providers
            .iter()
            .map(|provider| provider.ips.to_string().len())
            .max()
            .unwrap_or(0)
            .max("IPs".len());

        println!(
            "  {:<provider_width$}  {:>events_width$}  {:>connects_width$}  {:>closes_width$}  {:>domains_width$}  {:>ips_width$}",
            "Provider",
            "Events",
            "Connects",
            "Closes",
            "Domains",
            "IPs",
            provider_width = provider_width,
            events_width = events_width,
            connects_width = connects_width,
            closes_width = closes_width,
            domains_width = domains_width,
            ips_width = ips_width
        );
        println!(
            "  {}  {}  {}  {}  {}  {}",
            "-".repeat(provider_width),
            "-".repeat(events_width),
            "-".repeat(connects_width),
            "-".repeat(closes_width),
            "-".repeat(domains_width),
            "-".repeat(ips_width)
        );
        for p in &providers {
            let label = provider_label(&p.provider, color);
            let label = pad_right(&label, provider_width, display_text(&p.provider).len());
            println!(
                "  {}  {:>events_width$}  {:>connects_width$}  {:>closes_width$}  {:>domains_width$}  {:>ips_width$}",
                label,
                p.events,
                p.connects,
                p.closes,
                p.domains,
                p.ips,
                events_width = events_width,
                connects_width = connects_width,
                closes_width = closes_width,
                domains_width = domains_width,
                ips_width = ips_width
            );
        }
    }

    let (hours, unbucketed) = query_hourly_activity(conn, filter)?;
    if !hours.is_empty() {
        println!("\nHourly Activity (UTC, selected event counts)");
        for hour in hours {
            let counts: Vec<_> = hour
                .providers
                .iter()
                .map(|(provider, count)| format!("{}:{count}", display_text(provider)))
                .collect();
            println!("  {}  {}", hour.hour, counts.join(", "));
        }
    }
    if unbucketed > 0 {
        println!("  Unbucketed events (invalid timestamps): {unbucketed}");
    }

    // Spawned From (ancestry roots)
    if has_ancestry {
        let roots = query_ancestry_roots(conn, filter, top, has_ancestry)?;
        if !roots.is_empty() {
            println!(
                "\n{}",
                if color {
                    "\x1b[1;36mSpawned From\x1b[0m"
                } else {
                    "Spawned From"
                }
            );
            for root in roots {
                println!(
                    "  {}: {} connections",
                    display_text(&root.root),
                    root.connects
                );
            }
        }
    }

    // Top Domains
    let domains = query_top_domains(conn, filter, top)?;
    if !domains.is_empty() {
        println!(
            "\n{}",
            if color {
                "\x1b[1;36mTop Domains\x1b[0m"
            } else {
                "Top Domains"
            }
        );
        let provider_width = domains
            .iter()
            .map(|d| display_text(&d.provider).len())
            .max()
            .unwrap_or(8)
            .max("Provider".len());
        let events_width = domains
            .iter()
            .map(|d| d.events.to_string().len())
            .max()
            .unwrap_or(6)
            .max("Events".len());
        let domain_width = 48usize;
        println!(
            "  {:>2}  {:<domain_width$}  {:>events_width$}  {:<provider_width$}",
            "#",
            "Domain",
            "Events",
            "Provider",
            domain_width = domain_width,
            events_width = events_width,
            provider_width = provider_width
        );
        println!(
            "  {}  {}  {}  {}",
            "-".repeat(2),
            "-".repeat(domain_width),
            "-".repeat(events_width),
            "-".repeat(provider_width)
        );
        for (i, d) in domains.iter().enumerate() {
            let domain = match d.source.as_deref() {
                Some(source) => format!(
                    "{} [{}]",
                    truncate_ascii(&d.domain, domain_width),
                    display_text(source)
                ),
                None => truncate_ascii(&d.domain, domain_width),
            };
            let provider = provider_label(&d.provider, color);
            let provider = pad_right(&provider, provider_width, display_text(&d.provider).len());
            println!(
                "  {:>2}  {:<domain_width$}  {:>events_width$}  {}",
                i + 1,
                domain,
                d.events,
                provider,
                domain_width = domain_width,
                events_width = events_width
            );
        }
    }

    // Top IPs
    let ips = query_top_ips(conn, filter, top)?;
    if !ips.is_empty() {
        println!(
            "\n{}",
            if color {
                "\x1b[1;36mTop IPs\x1b[0m"
            } else {
                "Top IPs"
            }
        );
        let events_width = ips
            .iter()
            .map(|ip| ip.events.to_string().len())
            .max()
            .unwrap_or(6)
            .max("Events".len());
        let ip_width = 39usize;
        let domain_width = 32usize;
        println!(
            "  {:>2}  {:<ip_width$}  {:>events_width$}  {:<domain_width$}",
            "#",
            "IP",
            "Events",
            "Domain",
            ip_width = ip_width,
            events_width = events_width,
            domain_width = domain_width
        );
        println!(
            "  {}  {}  {}  {}",
            "-".repeat(2),
            "-".repeat(ip_width),
            "-".repeat(events_width),
            "-".repeat(domain_width)
        );
        for (i, ip) in ips.iter().enumerate() {
            let domain = ip.domain.as_deref().unwrap_or("unknown");
            let domain = truncate_ascii(domain, domain_width);
            let ip_value = truncate_ascii(&ip.ip, ip_width);
            println!(
                "  {:>2}  {:<ip_width$}  {:>events_width$}  {:<domain_width$}",
                i + 1,
                ip_value,
                ip.events,
                domain,
                ip_width = ip_width,
                events_width = events_width,
                domain_width = domain_width
            );
        }
    }

    println!();
    Ok(())
}

fn provider_label(provider: &str, color: bool) -> String {
    if !color {
        return display_text(provider).into_owned();
    }
    match provider {
        "anthropic" => format!("\x1b[35m{}\x1b[0m", provider),
        "openai" => format!("\x1b[92m{}\x1b[0m", provider),
        "google" => format!("\x1b[94m{}\x1b[0m", provider),
        _ => format!("\x1b[90m{}\x1b[0m", display_text(provider)),
    }
}

fn pad_right(value: &str, width: usize, visible_len: usize) -> String {
    if width <= visible_len {
        return value.to_string();
    }
    let mut out = String::with_capacity(value.len() + (width - visible_len));
    out.push_str(value);
    out.push_str(&" ".repeat(width - visible_len));
    out
}

fn truncate_ascii(value: &str, max: usize) -> String {
    // Escape first so truncation cannot leave active terminal controls in a label.
    let value = display_text(value);
    if value.len() <= max {
        return value.to_string();
    }
    let mut head = if max <= 3 { max } else { max - 3 };
    while !value.is_char_boundary(head) {
        head -= 1;
    }
    if max <= 3 {
        return value[..head].to_string();
    }
    let mut out = String::with_capacity(max);
    out.push_str(&value[..head]);
    out.push_str("...");
    out
}

/// Calculate duration between two RFC3339 timestamps and format as human-readable
fn format_session_duration(start: &str, end: &str) -> Option<String> {
    let (start_secs, start_nanos) = parse_utc_timestamp(start).ok()?;
    let (end_secs, end_nanos) = parse_utc_timestamp(end).ok()?;
    let start = i128::from(start_secs) * 1_000_000_000 + i128::from(start_nanos);
    let end = i128::from(end_secs) * 1_000_000_000 + i128::from(end_nanos);
    if end < start {
        return None;
    }
    Some(format_duration_human(
        u64::try_from((end - start) / 1_000_000_000).ok()?,
    ))
}

/// Format seconds into human-readable duration (e.g., "1h 25m 4s")
fn format_duration_human(secs: u64) -> String {
    if secs < 60 {
        return format!("{}s", secs);
    }
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    let s = secs % 60;
    if hours > 0 {
        if s > 0 {
            format!("{}h {}m {}s", hours, mins, s)
        } else if mins > 0 {
            format!("{}h {}m", hours, mins)
        } else {
            format!("{}h", hours)
        }
    } else if s > 0 {
        format!("{}m {}s", mins, s)
    } else {
        format!("{}m", mins)
    }
}

// Report query helper structs
struct SessionInfo {
    run_id: String,
    start_ts: String,
    end_ts: Option<String>,
    host: Option<String>,
    user: Option<String>,
    patterns: Option<String>,
    connects: Option<u64>,
    closes: Option<u64>,
    sqlite: Option<SqliteOutcome>,
}

struct SummaryStats {
    total_events: i64,
    connects: i64,
    closes: i64,
    avg_duration_ms: Option<f64>,
    max_duration_ms: Option<i64>,
    duration_samples: i64,
    peak_active: Option<i64>,
    peak_unavailable: Option<&'static str>,
}

struct ProviderStats {
    provider: String,
    events: i64,
    connects: i64,
    closes: i64,
    domains: i64,
    ips: i64,
}

struct HourlyActivity {
    hour: String,
    providers: BTreeMap<String, i64>,
}

fn append_report_filter(sql: &mut String, params: &mut Vec<String>, filter: &ReportFilter) {
    if let Some(run_id) = &filter.run_id {
        sql.push_str(" AND run_id=?");
        params.push(run_id.clone());
    }
    if let Some(since) = &filter.since {
        sql.push_str(" AND rano_utc(ts)>=rano_utc(?)");
        params.push(since.clone());
    }
    if let Some(until) = &filter.until {
        sql.push_str(" AND rano_utc(ts)<rano_utc(?)");
        params.push(until.clone());
    }
}

/// Identify observed peer-endpoint episodes, rather than every socket close.
/// Listener and unconnected UDP lifetimes also end with `event='close'`, but
/// never contributed a connection opening. Prefer explicit socket evidence and
/// reject a known absent peer. Older schemas can lack that evidence: their
/// connect/close event names remain usable when no contrary fact is stored.
fn report_endpoint_predicate(conn: &Connection) -> Result<String, String> {
    Ok(endpoint_event_predicate(
        column_exists(conn, "events", "remote_ip")?,
        column_exists(conn, "events", "remote_port")?,
        column_exists(conn, "events", "ownership_json")?,
    ))
}

fn endpoint_event_predicate(
    has_remote_ip: bool,
    has_remote_port: bool,
    has_ownership: bool,
) -> String {
    let legacy_peer = if has_remote_ip {
        "(remote_ip IS NULL OR remote_ip NOT IN ('0.0.0.0','::'))"
    } else {
        "1"
    };
    let peer = if has_remote_port {
        format!(
            "CASE WHEN remote_port IS NULL THEN {legacy_peer} ELSE typeof(remote_port)='integer' AND remote_port BETWEEN 1 AND 65535 END"
        )
    } else {
        legacy_peer.to_string()
    };
    let mut predicate = format!("event IN ('connect','close') AND ({peer})");
    if has_ownership {
        // CASE guards json_extract against malformed imported metadata. Such
        // rows still use the independently stored endpoint evidence above.
        predicate.push_str(
            " AND (CASE WHEN json_valid(ownership_json) THEN \
             COALESCE(json_extract(ownership_json,'$.socket_kind'),'endpoint')='endpoint' \
             AND COALESCE(json_extract(ownership_json,'$.remote_present'),1)=1 \
             ELSE 1 END)",
        );
    }
    predicate
}

fn query_hourly_activity(
    conn: &Connection,
    filter: &ReportFilter,
) -> Result<(Vec<HourlyActivity>, i64), String> {
    let mut sql = String::from(
        "SELECT substr(rano_report_utc(ts),1,13)||':00:00Z',provider,COUNT(*) FROM events WHERE rano_report_utc(ts) IS NOT NULL",
    );
    let mut params = Vec::new();
    append_report_filter(&mut sql, &mut params, filter);
    sql.push_str(" GROUP BY 1,provider ORDER BY 1 ASC,provider ASC");
    let refs: Vec<&dyn rusqlite::ToSql> = params
        .iter()
        .map(|value| value as &dyn rusqlite::ToSql)
        .collect();
    let mut statement = conn
        .prepare(&sql)
        .map_err(|error| format!("Failed to prepare hourly activity: {error}"))?;
    let rows = statement
        .query_map(refs.as_slice(), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .map_err(|error| format!("Failed to query hourly activity: {error}"))?;
    let mut hours: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    for row in rows {
        let (hour, provider, count) =
            row.map_err(|error| format!("Failed to read hourly activity: {error}"))?;
        hours.entry(hour).or_default().insert(provider, count);
    }
    let mut invalid_sql =
        String::from("SELECT COUNT(*) FROM events WHERE rano_report_utc(ts) IS NULL");
    let mut invalid_params = Vec::new();
    append_report_filter(&mut invalid_sql, &mut invalid_params, filter);
    let refs: Vec<&dyn rusqlite::ToSql> = invalid_params
        .iter()
        .map(|value| value as &dyn rusqlite::ToSql)
        .collect();
    let unbucketed = conn
        .query_row(&invalid_sql, refs.as_slice(), |row| row.get(0))
        .map_err(|error| format!("Failed to count unbucketed events: {error}"))?;
    Ok((
        hours
            .into_iter()
            .map(|(hour, providers)| HourlyActivity { hour, providers })
            .collect(),
        unbucketed,
    ))
}

/// Reconstruct a stored episode ledger, separately for every monitoring run.
/// Earlier rows carry the opening window balance; independent runs are never
/// added together. This does not reconstruct packet activity missed by polling.
fn query_observed_peak(
    conn: &Connection,
    filter: &ReportFilter,
) -> Result<(Option<i64>, Option<&'static str>), String> {
    let since = parse_time_filter(&filter.since)?;
    let until = parse_time_filter(&filter.until)?;
    let endpoint = report_endpoint_predicate(conn)?;
    let mut sql = format!("SELECT rano_report_utc(ts),run_id,event FROM events WHERE {endpoint}");
    let mut params = Vec::new();
    if let Some(run_id) = &filter.run_id {
        sql.push_str(" AND run_id=?");
        params.push(run_id.clone());
    }
    // Include earlier observations to establish the window's opening ledger.
    let sequence = if column_exists(conn, "events", "id")? {
        "id"
    } else {
        "rowid"
    };
    sql.push_str(&format!(" ORDER BY rano_report_utc(ts) ASC,{sequence} ASC"));
    let refs: Vec<&dyn rusqlite::ToSql> = params
        .iter()
        .map(|value| value as &dyn rusqlite::ToSql)
        .collect();
    let mut statement = match conn.prepare(&sql) {
        Ok(statement) => statement,
        Err(error) => {
            let message = error.to_string();
            if message.contains("no such column") && message.contains("rowid") {
                return Ok((None, Some("stable_event_order_unavailable")));
            }
            return Err(format!("Failed to prepare observed peak: {error}"));
        }
    };
    let mut rows = statement
        .query(refs.as_slice())
        .map_err(|error| format!("Failed to query observed peak: {error}"))?;
    let mut balances: HashMap<String, i64> = HashMap::new();
    let mut peak: Option<i64> = None;
    while let Some(row) = rows
        .next()
        .map_err(|error| format!("Failed to read observed peak: {error}"))?
    {
        let Some(ts) = row
            .get::<_, Option<String>>(0)
            .map_err(|error| format!("Failed to read peak timestamp: {error}"))?
        else {
            return Ok((None, Some("invalid_event_timestamps")));
        };
        if until.as_ref().is_some_and(|until| ts >= *until) {
            break;
        }
        let Some(run) = row
            .get::<_, Option<String>>(1)
            .map_err(|error| format!("Failed to read peak run: {error}"))?
        else {
            return Ok((None, Some("run_identity_unavailable")));
        };
        if run.is_empty() {
            return Ok((None, Some("run_identity_unavailable")));
        }
        let event: String = row
            .get(2)
            .map_err(|error| format!("Failed to read peak event: {error}"))?;
        let balance = balances.entry(run).or_default();
        let before = *balance;
        *balance = balance
            .checked_add(if event == "connect" { 1 } else { -1 })
            .ok_or_else(|| "Observed episode balance overflow".to_string())?;
        if *balance < 0 {
            return Ok((None, Some("unmatched_close_in_history")));
        }
        if since.as_ref().is_none_or(|since| ts >= *since) {
            let value = before.max(*balance);
            peak = Some(peak.unwrap_or(0).max(value));
        }
    }
    Ok((
        peak,
        peak.is_none().then_some("no_selected_endpoint_events"),
    ))
}

struct AncestryRootStats {
    root: String,
    connects: i64,
}

struct DomainStats {
    domain: String,
    events: i64,
    provider: String,
    source: Option<String>,
}

struct IpStats {
    ip: String,
    events: i64,
    domain: Option<String>,
}

fn decode_sqlite_count(column: usize, stored: i64) -> rusqlite::Result<u64> {
    u64::try_from(stored).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, stored))
}

fn query_session(conn: &Connection, run_id: &str) -> Result<Option<SessionInfo>, String> {
    let sql = "SELECT run_id, start_ts, end_ts, host, user, patterns, connects, closes
               FROM sessions WHERE run_id = ?";
    match conn.query_row(sql, [run_id], |row| {
        let optional_count = |column| {
            row.get::<_, Option<i64>>(column)?
                .map(|value| decode_sqlite_count(column, value))
                .transpose()
        };
        Ok(SessionInfo {
            run_id: row.get(0)?,
            start_ts: row.get(1)?,
            end_ts: row.get(2).ok(),
            host: row.get(3).ok(),
            user: row.get(4).ok(),
            patterns: row.get(5).ok(),
            connects: optional_count(6)?,
            closes: optional_count(7)?,
            sqlite: None,
        })
    }) {
        Ok(mut session) => {
            if table_exists(conn, "session_sqlite_outcomes")? {
                session.sqlite = conn
                    .query_row(
                        "SELECT observed,persisted,queue_lost,write_lost,metadata_lost,failed
                         FROM session_sqlite_outcomes WHERE run_id=?",
                        [run_id],
                        |row| {
                            let count = |column| decode_sqlite_count(column, row.get(column)?);
                            Ok(SqliteOutcome {
                                observed: count(0)?,
                                persisted: count(1)?,
                                queue_lost: count(2)?,
                                write_lost: count(3)?,
                                metadata_lost: count(4)?,
                                failed: row.get(5)?,
                                error: None,
                            })
                        },
                    )
                    .optional()
                    .map_err(|error| {
                        format!("Failed to read SQLite persistence accounting: {error}")
                    })?;
            }
            Ok(Some(session))
        }
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(format!("Failed to query session: {}", e)),
    }
}

fn query_summary(conn: &Connection, filter: &ReportFilter) -> Result<SummaryStats, String> {
    let has_duration = column_exists(conn, "events", "duration_ms")?;
    let endpoint = report_endpoint_predicate(conn)?;
    let (sql, params) = build_summary_query(filter, has_duration, &endpoint);
    let params_refs: Vec<&dyn rusqlite::ToSql> =
        params.iter().map(|s| s as &dyn rusqlite::ToSql).collect();

    let mut summary = conn
        .query_row(&sql, params_refs.as_slice(), |row| {
            Ok(SummaryStats {
                total_events: row.get(0)?,
                connects: row.get(1)?,
                closes: row.get(2)?,
                avg_duration_ms: row.get(3)?,
                max_duration_ms: row.get(4)?,
                duration_samples: row.get(5)?,
                peak_active: None,
                peak_unavailable: None,
            })
        })
        .map_err(|e| format!("Failed to query summary: {}", e))?;
    let (peak, reason) = query_observed_peak(conn, filter)?;
    summary.peak_active = peak;
    summary.peak_unavailable = reason;
    Ok(summary)
}

fn build_summary_query(
    filter: &ReportFilter,
    has_duration: bool,
    endpoint: &str,
) -> (String, Vec<String>) {
    let duration = if has_duration { "duration_ms" } else { "NULL" };
    let eligible = format!(
        "({endpoint}) AND event='close' AND typeof({duration})='integer' AND {duration}>=0"
    );
    let mut sql = format!(
        "SELECT COUNT(*) as total,
                COALESCE(SUM(CASE WHEN ({endpoint}) AND event='connect' THEN 1 ELSE 0 END), 0) as connects,
                COALESCE(SUM(CASE WHEN ({endpoint}) AND event='close' THEN 1 ELSE 0 END), 0) as closes,
                AVG(CASE WHEN {eligible} THEN {duration} END),
                MAX(CASE WHEN {eligible} THEN {duration} END),
                COUNT(CASE WHEN {eligible} THEN 1 END)
         FROM events WHERE 1=1",
    );
    let mut params: Vec<String> = Vec::new();

    if let Some(ref run_id) = filter.run_id {
        sql.push_str(" AND run_id = ?");
        params.push(run_id.clone());
    }
    if let Some(ref since) = filter.since {
        sql.push_str(" AND rano_utc(ts) >= rano_utc(?)");
        params.push(since.clone());
    }
    if let Some(ref until) = filter.until {
        sql.push_str(" AND rano_utc(ts) < rano_utc(?)");
        params.push(until.clone());
    }

    (sql, params)
}

fn query_providers(conn: &Connection, filter: &ReportFilter) -> Result<Vec<ProviderStats>, String> {
    let endpoint = report_endpoint_predicate(conn)?;
    let (sql, params) = build_providers_query(filter, &endpoint);
    let params_refs: Vec<&dyn rusqlite::ToSql> =
        params.iter().map(|s| s as &dyn rusqlite::ToSql).collect();

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("Failed to prepare query: {}", e))?;

    let rows = stmt
        .query_map(params_refs.as_slice(), |row| {
            Ok(ProviderStats {
                provider: row.get(0)?,
                events: row.get(1)?,
                connects: row.get(2)?,
                closes: row.get(3)?,
                domains: row.get(4)?,
                ips: row.get(5)?,
            })
        })
        .map_err(|e| format!("Failed to query providers: {}", e))?;

    let mut results = Vec::new();
    for row in rows {
        results.push(row.map_err(|e| format!("Failed to read row: {}", e))?);
    }
    Ok(results)
}

fn build_providers_query(filter: &ReportFilter, endpoint: &str) -> (String, Vec<String>) {
    let mut sql = format!(
        "SELECT provider,
                COUNT(*) as events,
                SUM(CASE WHEN ({endpoint}) AND event='connect' THEN 1 ELSE 0 END) as connects,
                SUM(CASE WHEN ({endpoint}) AND event='close' THEN 1 ELSE 0 END) as closes,
                COUNT(DISTINCT CASE WHEN ({endpoint}) AND domain IS NOT NULL AND domain NOT IN ('','unknown') THEN domain END),
                COUNT(DISTINCT CASE WHEN ({endpoint}) AND remote_ip IS NOT NULL AND remote_ip NOT IN ('','0.0.0.0','::') THEN remote_ip END)
         FROM events WHERE 1=1",
    );
    let mut params: Vec<String> = Vec::new();

    if let Some(ref run_id) = filter.run_id {
        sql.push_str(" AND run_id = ?");
        params.push(run_id.clone());
    }
    if let Some(ref since) = filter.since {
        sql.push_str(" AND rano_utc(ts) >= rano_utc(?)");
        params.push(since.clone());
    }
    if let Some(ref until) = filter.until {
        sql.push_str(" AND rano_utc(ts) < rano_utc(?)");
        params.push(until.clone());
    }

    sql.push_str(" GROUP BY provider ORDER BY events DESC, provider ASC");
    (sql, params)
}

fn query_ancestry_roots(
    conn: &Connection,
    filter: &ReportFilter,
    top: usize,
    has_ancestry: bool,
) -> Result<Vec<AncestryRootStats>, String> {
    if !has_ancestry {
        return Ok(Vec::new());
    }
    let endpoint = report_endpoint_predicate(conn)?;
    let (sql, params) = build_ancestry_roots_query(filter, top, &endpoint);
    let params_refs: Vec<&dyn rusqlite::ToSql> =
        params.iter().map(|s| s as &dyn rusqlite::ToSql).collect();

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("Failed to prepare query: {}", e))?;

    let rows = stmt
        .query_map(params_refs.as_slice(), |row| {
            let root_seg: String = row.get(0)?;
            let connects: i64 = row.get(1)?;
            let root = root_seg
                .split_once(':')
                .map(|(comm, _)| comm.to_string())
                .unwrap_or(root_seg);
            let root = root
                .replace("%2c", ",")
                .replace("%3a", ":")
                .replace("%0a", "\n")
                .replace("%0d", "\r")
                .replace("%25", "%");
            Ok(AncestryRootStats { root, connects })
        })
        .map_err(|e| format!("Failed to query ancestry roots: {}", e))?;

    let mut results = Vec::new();
    for row in rows {
        results.push(row.map_err(|e| format!("Failed to read row: {}", e))?);
    }
    Ok(results)
}

fn build_ancestry_roots_query(
    filter: &ReportFilter,
    top: usize,
    endpoint: &str,
) -> (String, Vec<String>) {
    let root_seg = "CASE \
        WHEN instr(ancestry_path, ',') > 0 THEN substr(ancestry_path, 1, instr(ancestry_path, ',') - 1) \
        ELSE ancestry_path END";
    let mut sql = format!(
        "SELECT {root_seg} as root_seg,
                COUNT(*) as connects
         FROM events WHERE NULLIF(ancestry_path, '') IS NOT NULL AND ({endpoint}) AND event='connect'",
        root_seg = root_seg
    );
    let mut params: Vec<String> = Vec::new();

    if let Some(ref run_id) = filter.run_id {
        sql.push_str(" AND run_id = ?");
        params.push(run_id.clone());
    }
    if let Some(ref since) = filter.since {
        sql.push_str(" AND rano_utc(ts) >= rano_utc(?)");
        params.push(since.clone());
    }
    if let Some(ref until) = filter.until {
        sql.push_str(" AND rano_utc(ts) < rano_utc(?)");
        params.push(until.clone());
    }

    sql.push_str(&format!(
        " GROUP BY root_seg ORDER BY connects DESC, root_seg ASC LIMIT {}",
        top
    ));
    (sql, params)
}

fn query_top_domains(
    conn: &Connection,
    filter: &ReportFilter,
    top: usize,
) -> Result<Vec<DomainStats>, String> {
    let endpoint = report_endpoint_predicate(conn)?;
    let has_source = column_exists(conn, "events", "domain_source")?;
    let (sql, params) = build_domains_query(filter, top, &endpoint, has_source);
    let params_refs: Vec<&dyn rusqlite::ToSql> =
        params.iter().map(|s| s as &dyn rusqlite::ToSql).collect();

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("Failed to prepare query: {}", e))?;

    let rows = stmt
        .query_map(params_refs.as_slice(), |row| {
            Ok(DomainStats {
                domain: row.get(0)?,
                events: row.get(1)?,
                provider: row.get(2)?,
                source: row.get(3)?,
            })
        })
        .map_err(|e| format!("Failed to query domains: {}", e))?;

    let mut results = Vec::new();
    for row in rows {
        results.push(row.map_err(|e| format!("Failed to read row: {}", e))?);
    }
    Ok(results)
}

fn build_domains_query(
    filter: &ReportFilter,
    top: usize,
    endpoint: &str,
    has_source: bool,
) -> (String, Vec<String>) {
    // A mixed group must not promote every event to its strongest source.
    let source = if has_source {
        "CASE WHEN COUNT(DISTINCT CASE WHEN domain_source IN ('sni','dns','ptr') THEN domain_source ELSE 'none' END)>1 THEN 'mixed'
              ELSE MAX(CASE WHEN domain_source IN ('sni','dns','ptr') THEN domain_source END) END"
    } else {
        "NULL"
    };
    let mut sql = format!(
        "SELECT COALESCE(domain, 'unknown') as domain,
                COUNT(*) as events,
                provider,
                {source} as source
         FROM events WHERE domain IS NOT NULL AND domain != '' AND ({endpoint})",
    );
    let mut params: Vec<String> = Vec::new();

    if let Some(ref run_id) = filter.run_id {
        sql.push_str(" AND run_id = ?");
        params.push(run_id.clone());
    }
    if let Some(ref since) = filter.since {
        sql.push_str(" AND rano_utc(ts) >= rano_utc(?)");
        params.push(since.clone());
    }
    if let Some(ref until) = filter.until {
        sql.push_str(" AND rano_utc(ts) < rano_utc(?)");
        params.push(until.clone());
    }

    sql.push_str(&format!(
        " GROUP BY domain, provider ORDER BY events DESC, domain ASC, provider ASC LIMIT {}",
        top
    ));
    (sql, params)
}

fn query_top_ips(
    conn: &Connection,
    filter: &ReportFilter,
    top: usize,
) -> Result<Vec<IpStats>, String> {
    let endpoint = report_endpoint_predicate(conn)?;
    let (sql, params) = build_ips_query(filter, top, &endpoint);
    let params_refs: Vec<&dyn rusqlite::ToSql> =
        params.iter().map(|s| s as &dyn rusqlite::ToSql).collect();

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("Failed to prepare query: {}", e))?;

    let rows = stmt
        .query_map(params_refs.as_slice(), |row| {
            Ok(IpStats {
                ip: row.get(0)?,
                events: row.get(1)?,
                domain: row.get(2).ok(),
            })
        })
        .map_err(|e| format!("Failed to query IPs: {}", e))?;

    let mut results = Vec::new();
    for row in rows {
        results.push(row.map_err(|e| format!("Failed to read row: {}", e))?);
    }
    Ok(results)
}

fn build_ips_query(filter: &ReportFilter, top: usize, endpoint: &str) -> (String, Vec<String>) {
    let mut sql = format!(
        "SELECT remote_ip,
                COUNT(*) as events,
                MIN(CASE WHEN domain IS NOT NULL AND domain!='' AND domain!='unknown' THEN domain END)
         FROM events WHERE remote_ip IS NOT NULL AND remote_ip NOT IN ('','0.0.0.0','::') AND ({endpoint})",
    );
    let mut params: Vec<String> = Vec::new();

    if let Some(ref run_id) = filter.run_id {
        sql.push_str(" AND run_id = ?");
        params.push(run_id.clone());
    }
    if let Some(ref since) = filter.since {
        sql.push_str(" AND rano_utc(ts) >= rano_utc(?)");
        params.push(since.clone());
    }
    if let Some(ref until) = filter.until {
        sql.push_str(" AND rano_utc(ts) < rano_utc(?)");
        params.push(until.clone());
    }

    sql.push_str(&format!(
        " GROUP BY remote_ip ORDER BY events DESC, remote_ip ASC LIMIT {}",
        top
    ));
    (sql, params)
}

fn init_sqlite(conn: &mut Connection) -> rusqlite::Result<()> {
    configure_query_connection(conn)?;
    // Phase 1: pragmas + base tables only. Must not reference columns that older
    // databases may lack, or CREATE INDEX/VIEW would fail before migration runs.
    conn.execute_batch(
        "
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        PRAGMA busy_timeout=5000;
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            run_id TEXT,
            event TEXT NOT NULL,
            provider TEXT NOT NULL,
            pid INTEGER,
            comm TEXT,
            cmdline TEXT,
            proto TEXT,
            local_ip TEXT,
            local_port INTEGER,
            remote_ip TEXT,
            remote_port INTEGER,
            domain TEXT,
            ancestry_path TEXT,
            remote_is_private INTEGER,
            ip_version INTEGER,
            duration_ms INTEGER,
            alert INTEGER,
            alert_json TEXT,
            retry_count INTEGER
        );
        CREATE TABLE IF NOT EXISTS sessions (
            run_id TEXT PRIMARY KEY,
            start_ts TEXT NOT NULL,
            end_ts TEXT,
            host TEXT,
            user TEXT,
            patterns TEXT,
            domain_mode TEXT,
            args TEXT,
            interval_ms INTEGER,
            stats_interval_ms INTEGER,
            connects INTEGER,
            closes INTEGER,
            session_name TEXT
        );
        CREATE TABLE IF NOT EXISTS session_sqlite_outcomes (
            run_id TEXT PRIMARY KEY REFERENCES sessions(run_id),
            observed INTEGER NOT NULL,
            persisted INTEGER NOT NULL,
            queue_lost INTEGER NOT NULL,
            write_lost INTEGER NOT NULL,
            metadata_lost INTEGER NOT NULL,
            failed INTEGER NOT NULL
        );
        ",
    )?;

    // Phase 2: migrate columns added after the original schema so any historical DB
    // opens cleanly (missing columns previously caused insert failures that disabled
    ensure_column(conn, "events", "domain_source", "TEXT")?;
    ensure_column(conn, "events", "run_id", "TEXT")?;
    ensure_column(conn, "events", "duration_ms", "INTEGER")?;
    ensure_column(conn, "events", "ancestry_path", "TEXT")?;
    ensure_column(conn, "events", "alert", "INTEGER")?;
    ensure_column(conn, "events", "alert_json", "TEXT")?;
    ensure_column(conn, "events", "remote_is_private", "INTEGER")?;
    ensure_column(conn, "events", "ip_version", "INTEGER")?;
    ensure_column(conn, "events", "retry_count", "INTEGER")?;
    ensure_column(conn, "events", "ownership_json", "TEXT")?;
    ensure_column(conn, "events", "observation_id", "TEXT")?;
    ensure_column(conn, "sessions", "session_name", "TEXT")?;

    // Phase 3: indexes and views (safe now that all columns exist).
    ensure_column(conn, "sessions", "observer_pid", "INTEGER")?;
    ensure_column(conn, "sessions", "observer_start_time", "TEXT")?;
    ensure_column(conn, "sessions", "last_poll_ts", "TEXT")?;
    ensure_column(conn, "sessions", "active_at_poll", "INTEGER")?;
    ensure_column(conn, "sessions", "poll_valid", "INTEGER")?;
    let endpoint = endpoint_event_predicate(true, true, true);
    conn.execute_batch(&format!(
        "
        CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
        CREATE INDEX IF NOT EXISTS idx_events_run_id ON events(run_id);
        CREATE INDEX IF NOT EXISTS idx_events_status_connects ON events(run_id, provider) WHERE event='connect';
        CREATE INDEX IF NOT EXISTS idx_events_observation_id ON events(run_id, observation_id, event);
        CREATE INDEX IF NOT EXISTS idx_events_provider ON events(provider);
        CREATE INDEX IF NOT EXISTS idx_events_remote_ip ON events(remote_ip);
        CREATE INDEX IF NOT EXISTS idx_events_domain ON events(domain);
        CREATE INDEX IF NOT EXISTS idx_events_ancestry_path ON events(ancestry_path);
        SAVEPOINT migrate_connection_views;
        DROP VIEW IF EXISTS provider_counts;
        CREATE VIEW provider_counts AS
            SELECT provider,
                   COUNT(*) AS events,
                   SUM(CASE WHEN ({endpoint}) AND event='connect' THEN 1 ELSE 0 END) AS connects,
                   SUM(CASE WHEN ({endpoint}) AND event='close' THEN 1 ELSE 0 END) AS closes
            FROM events GROUP BY provider;
        CREATE VIEW IF NOT EXISTS provider_domains AS
            SELECT provider, domain, COUNT(*) AS events
            FROM events WHERE domain IS NOT NULL AND domain != 'unknown'
            GROUP BY provider, domain;
        CREATE VIEW IF NOT EXISTS provider_ips AS
            SELECT provider, remote_ip, COUNT(*) AS events
            FROM events GROUP BY provider, remote_ip;
        CREATE VIEW IF NOT EXISTS provider_ports AS
            SELECT provider, remote_port, COUNT(*) AS events
            FROM events GROUP BY provider, remote_port;
        CREATE VIEW IF NOT EXISTS provider_processes AS
            SELECT provider, comm, COUNT(*) AS events
            FROM events GROUP BY provider, comm;
        CREATE VIEW IF NOT EXISTS provider_domain_sources AS
            SELECT provider, domain, domain_source, COUNT(*) AS events
            FROM events WHERE domain IS NOT NULL AND domain != 'unknown'
            GROUP BY provider, domain, domain_source;
        SAVEPOINT migrate_provider_last_hour;
        DROP VIEW IF EXISTS provider_last_hour;
        CREATE VIEW provider_last_hour AS
            SELECT provider, COUNT(*) AS events
            FROM events
            WHERE julianday(ts) >= julianday('now','-1 hour')
              AND julianday(ts) <= julianday('now')
            GROUP BY provider;
        RELEASE SAVEPOINT migrate_provider_last_hour;
        CREATE VIEW IF NOT EXISTS provider_hourly AS
            SELECT provider,
                   strftime('%Y-%m-%dT%H:00:00Z', ts) AS hour,
                   COUNT(*) AS events
            FROM events
            GROUP BY provider, hour;
        DROP VIEW IF EXISTS session_summary;
        CREATE VIEW session_summary AS
            SELECT s.run_id,
                   s.start_ts,
                   s.end_ts,
                   s.patterns,
                   s.domain_mode,
                   COUNT(e.id) AS events,
                   SUM(CASE WHEN ({endpoint}) AND e.event='connect' THEN 1 ELSE 0 END) AS connects,
                   SUM(CASE WHEN ({endpoint}) AND e.event='close' THEN 1 ELSE 0 END) AS closes
            FROM sessions s LEFT JOIN events e ON e.run_id = s.run_id
            GROUP BY s.run_id;
        RELEASE SAVEPOINT migrate_connection_views;
        ",
    ))?;
    Ok(())
}

fn open_history(path: &Path) -> Result<Connection, String> {
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|error| format!("Failed to open database: {error}"))?;
    configure_query_connection(&conn)
        .map_err(|error| format!("Failed to configure SQLite queries: {error}"))?;
    Ok(conn)
}

/// Allow concurrent readers (report/export/diff/status) to wait briefly instead of
/// failing with SQLITE_BUSY while the monitor's writer thread holds the database.
fn configure_query_connection(conn: &Connection) -> rusqlite::Result<()> {
    conn.busy_timeout(Duration::from_millis(5000))?;
    conn.create_scalar_function(
        "rano_utc",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        |context| {
            let value: Option<String> = context.get(0)?;
            value
                .map(|value| {
                    normalize_utc_timestamp(&value).map_err(|message| {
                        rusqlite::Error::UserFunctionError(Box::new(io::Error::new(
                            io::ErrorKind::InvalidData,
                            message,
                        )))
                    })
                })
                .transpose()
        },
    )?;
    // Unfiltered reports retain malformed legacy rows in their totals, while
    // explicitly marking chronology-based metrics unavailable. Time filters
    // still use the strict function above and refuse unorderable timestamps.
    conn.create_scalar_function(
        "rano_report_utc",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        |context| {
            let value: Option<String> = context.get(0)?;
            Ok(value.and_then(|value| normalize_utc_timestamp(&value).ok()))
        },
    )
}
fn insert_session(conn: &mut Connection, ctx: &RunContext) -> rusqlite::Result<()> {
    let changed = conn.execute(
        "INSERT INTO sessions (run_id, start_ts, host, user, patterns, domain_mode, args, interval_ms, stats_interval_ms, session_name, observer_pid, observer_start_time)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            &ctx.run_id,
            &ctx.start_ts,
            &ctx.host,
            &ctx.user,
            &ctx.patterns,
            &ctx.domain_label,
            &ctx.args_snapshot,
            ctx.interval_ms as i64,
            ctx.stats_interval_ms as i64,
            &ctx.session_name,
            ctx.observer.map(|identity| identity.pid),
            ctx.observer.map(|identity| identity.start_time.to_string()),
        ],
    )?;
    expect_single_row(changed)
}

fn finalize_session(
    conn: &mut Connection,
    run_id: &str,
    connects: u64,
    closes: u64,
    outcome: &SqliteOutcome,
) -> rusqlite::Result<()> {
    let count = |value: u64| {
        i64::try_from(value)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
    };
    let end_ts = now_rfc3339();
    let tx = conn.transaction()?;
    let changed = tx.execute(
        "UPDATE sessions SET end_ts = ?1, connects = ?2, closes = ?3 WHERE run_id = ?4",
        params![end_ts, count(connects)?, count(closes)?, run_id],
    )?;
    expect_single_row(changed)?;
    let changed = tx.execute(
        "INSERT INTO session_sqlite_outcomes (run_id,observed,persisted,queue_lost,write_lost,metadata_lost,failed)
         VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![
            run_id,
            count(outcome.observed)?,
            count(outcome.persisted)?,
            count(outcome.queue_lost)?,
            count(outcome.write_lost)?,
            count(outcome.metadata_lost)?,
            outcome.failed
        ],
    )?;
    expect_single_row(changed)?;
    tx.commit()
}

// SQLite can return success with zero affected rows, including when a BEFORE
// trigger uses RAISE(IGNORE). Only acknowledge an observation or its session
// metadata after the expected row was actually inserted or updated.
fn expect_single_row(changed: usize) -> rusqlite::Result<()> {
    if changed == 1 {
        Ok(())
    } else {
        Err(rusqlite::Error::StatementChangedRows(changed))
    }
}

fn ensure_column(
    conn: &mut Connection,
    table: &str,
    column: &str,
    col_type: &str,
) -> rusqlite::Result<()> {
    let pragma = format!("PRAGMA table_info({})", table);
    let mut stmt = conn.prepare(&pragma)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(());
        }
    }
    let sql = format!("ALTER TABLE {} ADD COLUMN {} {}", table, column, col_type);
    conn.execute(&sql, [])?;
    Ok(())
}

fn log_sqlite_event(conn: &mut Connection, event: &SqliteEvent) -> rusqlite::Result<()> {
    let proto = match event.key.proto {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    };
    let (is_private, ip_version) = ip_flags(event.key.remote_ip);
    let domain = (event.key.socket_kind == SocketKind::Connection)
        .then(|| event.domain.as_deref().unwrap_or("unknown"));
    let changed = conn.execute(
        "INSERT INTO events (ts, run_id, event, provider, pid, comm, cmdline, proto, local_ip, local_port, remote_ip, remote_port, domain, domain_source, ancestry_path, remote_is_private, ip_version, duration_ms, alert, retry_count, ownership_json, observation_id, alert_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)",
        params![
            &event.ts,
            &event.run_id,
            &event.event,
            event.provider.label(),
            event.pid,
            &event.comm,
            event.cmdline.as_ref(),
            proto,
            event.key.local_ip.to_string(),
            event.key.local_port as i64,
            event.key.remote_ip.to_string(),
            event.key.remote_port as i64,
            domain,
            event.domain_source.as_deref(),
            event.ancestry_path.as_deref(),
            if is_private { 1 } else { 0 },
            ip_version,
            event.duration_ms.map(|v| v as i64),
            if event.alert { 1 } else { 0 },
            event.retry_count.map(|v| v as i64),
            event.ownership_json.as_deref(),
            event.observation_id.as_deref(),
            event.alert_json.as_deref(),
        ],
    )?;
    expect_single_row(changed)
}

fn ip_flags(ip: IpAddr) -> (bool, i64) {
    match ip {
        IpAddr::V4(v4) => (v4.is_private(), 4),
        IpAddr::V6(v6) => (v6.is_unique_local(), 6),
    }
}

fn push_json_str(out: &mut String, key: &str, value: &str, first: bool) {
    if !first {
        out.push(',');
    }
    out.push('"');
    out.push_str(key);
    out.push_str("\":\"");
    out.push_str(&escape_json(value));
    out.push('"');
}

fn push_json_num(out: &mut String, key: &str, value: i64, first: bool) {
    if !first {
        out.push(',');
    }
    out.push('"');
    out.push_str(key);
    out.push_str("\":");
    out.push_str(&value.to_string());
}

fn push_json_array(out: &mut String, key: &str, values: &[String], first: bool) {
    if !first {
        out.push(',');
    }
    out.push('"');
    out.push_str(key);
    out.push_str("\":[");
    for (idx, value) in values.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&escape_json(value));
        out.push('"');
    }
    out.push(']');
}

fn push_json_map_str(out: &mut String, key: &str, map: &BTreeMap<String, u64>, first: bool) {
    if !first {
        out.push(',');
    }
    out.push('"');
    out.push_str(key);
    out.push_str("\":{");
    let mut first_entry = true;
    for (k, v) in map.iter() {
        if !first_entry {
            out.push(',');
        }
        first_entry = false;
        out.push('"');
        out.push_str(&escape_json(k));
        out.push_str("\":");
        out.push_str(&v.to_string());
    }
    out.push('}');
}

fn push_json_map_ip(out: &mut String, key: &str, map: &BTreeMap<IpAddr, u64>, first: bool) {
    if !first {
        out.push(',');
    }
    out.push('"');
    out.push_str(key);
    out.push_str("\":{");
    let mut first_entry = true;
    for (k, v) in map.iter() {
        if !first_entry {
            out.push(',');
        }
        first_entry = false;
        out.push('"');
        out.push_str(&escape_json(&k.to_string()));
        out.push_str("\":");
        out.push_str(&v.to_string());
    }
    out.push('}');
}

fn push_json_map_u32(out: &mut String, key: &str, map: &BTreeMap<u32, u64>, first: bool) {
    if !first {
        out.push(',');
    }
    out.push('"');
    out.push_str(key);
    out.push_str("\":{");
    let mut first_entry = true;
    for (k, v) in map.iter() {
        if !first_entry {
            out.push(',');
        }
        first_entry = false;
        out.push('"');
        out.push_str(&k.to_string());
        out.push_str("\":");
        out.push_str(&v.to_string());
    }
    out.push('}');
}

fn push_json_map_provider(out: &mut String, key: &str, map: &BTreeMap<Provider, u64>, first: bool) {
    if !first {
        out.push(',');
    }
    out.push('"');
    out.push_str(key);
    out.push_str("\":{");
    let mut first_entry = true;
    for (k, v) in map.iter() {
        if !first_entry {
            out.push(',');
        }
        first_entry = false;
        out.push('"');
        out.push_str(k.label());
        out.push_str("\":");
        out.push_str(&v.to_string());
    }
    out.push('}');
}

#[cfg(test)]
mod tests {
    fn finish_ptr_requests(resolver: &mut PtrResolver) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !resolver.pending.is_empty() && Instant::now() < deadline {
            resolver.maintain();
            std::thread::yield_now();
        }
        assert!(resolver.pending.is_empty(), "PTR jobs did not retire");
        assert!(!resolver.health.failed, "PTR worker failed");
    }

    struct ReleasePtrWorkers(Arc<(Mutex<bool>, std::sync::Condvar)>);

    impl Drop for ReleasePtrWorkers {
        fn drop(&mut self) {
            *self.0.0.lock().unwrap() = true;
            self.0.1.notify_all();
        }
    }

    #[test]
    fn ptr_cache_expires_positive_and_negative_results_and_evicts_oldest() {
        let mut resolver = PtrResolver::with_lookup(|_| None);
        let now = Instant::now();
        for index in 0..PTR_CACHE_MAX {
            let ip = IpAddr::V4(Ipv4Addr::from(index as u32));
            resolver.cache.insert(
                ip,
                DnsCacheEntry {
                    value: Some(format!("host-{index}")),
                    stored_at: now - Duration::from_secs((PTR_CACHE_MAX - index) as u64 / 4),
                },
            );
        }
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        resolver.resolve(ip);
        finish_ptr_requests(&mut resolver);
        assert_eq!(resolver.cache.len(), PTR_CACHE_MAX);
        assert!(
            !resolver
                .cache
                .contains_key(&IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );
        assert_eq!(resolver.health.evicted, 1);
        assert!(resolver.resolve(ip).is_none());
        assert_eq!(
            resolver.health.requested, 1,
            "negative results must be cached"
        );
        for entry in resolver.cache.values_mut() {
            entry.stored_at = Instant::now() - PTR_TTL;
        }
        resolver.maintain();
        assert!(resolver.cache.is_empty());
        assert_eq!(resolver.health.expired, PTR_CACHE_MAX as u64);
        let expired = Instant::now() - PTR_TTL;
        resolver.resolve(ip);
        resolver.pending.get_mut(&ip).unwrap().requested_at = expired;
        finish_ptr_requests(&mut resolver);
        assert!(resolver.cache.is_empty());
        assert!(resolver.pending.is_empty());
        assert_eq!(resolver.health.expired, PTR_CACHE_MAX as u64 + 1);
    }

    #[test]
    fn stalled_ptr_workers_leave_poll_requests_nonblocking_bounded_and_deduplicated() {
        let (started, receive_started) = mpsc::channel();
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let _release_on_drop = ReleasePtrWorkers(Arc::clone(&release));
        let worker_release = Arc::clone(&release);
        let mut resolver = PtrResolver::with_lookup(move |ip| {
            started.send(ip).unwrap();
            let (lock, condition) = &*worker_release;
            let _guard = condition
                .wait_while(lock.lock().unwrap(), |released| !*released)
                .unwrap();
            Some(format!("resolved-{ip}"))
        });
        let first = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(resolver.resolve(first).is_none());
        receive_started
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        let second = IpAddr::V4(Ipv4Addr::from(2));
        resolver.resolve(second);
        receive_started
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        let timer = Instant::now();
        for index in 3..10_000 {
            resolver.resolve(IpAddr::V4(Ipv4Addr::from(index)));
        }
        // Release even before assertions so failed checks cannot leave a test worker blocked.
        let elapsed = timer.elapsed();
        *release.0.lock().unwrap() = true;
        release.1.notify_all();
        assert!(
            elapsed < Duration::from_secs(1),
            "requests waited on stalled workers: {elapsed:?}"
        );
        assert!(resolver.pending.len() <= PTR_QUEUE_CAPACITY + PTR_WORKERS);
        assert!(resolver.health.deferred > 0);
        let requested = resolver.health.requested;
        resolver.resolve(first);
        assert_eq!(resolver.health.requested, requested);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !resolver.pending.is_empty() && Instant::now() < deadline {
            resolver.maintain();
            std::thread::yield_now();
        }
        assert!(resolver.pending.is_empty());
        assert_eq!(
            resolver.resolve(first),
            Some("resolved-127.0.0.1".to_string())
        );
        assert_eq!(resolver.health.requested, resolver.health.completed);
    }

    #[test]
    fn ptr_shutdown_cancels_queued_work_and_bounds_wait_for_running_lookups() {
        let (started, receive_started) = mpsc::channel();
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let release_on_drop = ReleasePtrWorkers(Arc::clone(&release));
        let worker_release = Arc::clone(&release);
        let mut resolver = PtrResolver::with_lookup(move |ip| {
            started.send(ip).unwrap();
            let (lock, condition) = &*worker_release;
            let _guard = condition
                .wait_while(lock.lock().unwrap(), |released| !*released)
                .unwrap();
            Some(format!("retired-{ip}"))
        });
        for index in 1..=PTR_WORKERS {
            resolver.resolve(IpAddr::V4(Ipv4Addr::from(index as u32)));
            receive_started
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
        }
        for index in PTR_WORKERS + 1..=PTR_WORKERS + PTR_QUEUE_CAPACITY {
            resolver.resolve(IpAddr::V4(Ipv4Addr::from(index as u32)));
        }
        assert_eq!(resolver.pending.len(), PTR_WORKERS + PTR_QUEUE_CAPACITY);
        let started_shutdown = Instant::now();
        resolver.shutdown();
        let elapsed = started_shutdown.elapsed();
        let shutdown_health = resolver.health();
        // Release the real blocking closures before checking timing, including
        // on assertion failure, so a failed regression cannot leak test work.
        drop(release_on_drop);
        finish_ptr_requests(&mut resolver);
        assert!(
            elapsed < Duration::from_secs(1),
            "shutdown took {elapsed:?}"
        );
        assert_eq!(shutdown_health.shutdown_complete, Some(false));
        assert_eq!(
            resolver.health.cancelled as usize,
            PTR_WORKERS + PTR_QUEUE_CAPACITY
        );
        assert_eq!(resolver.health.completed, 0);
        assert!(
            resolver.cache.is_empty(),
            "cancelled results entered the cache"
        );
        assert!(
            receive_started.try_recv().is_err(),
            "queued lookup ran after shutdown"
        );
        let requested = resolver.health.requested;
        resolver.resolve(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(resolver.health.requested, requested);
        resolver.shutdown();
        assert_eq!(resolver.health.shutdown_complete, Some(false));
    }

    #[test]
    fn dropping_ptr_resolver_bounds_shutdown_with_a_running_lookup() {
        let (started, receive_started) = mpsc::channel();
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let release_on_drop = ReleasePtrWorkers(Arc::clone(&release));
        let worker_release = Arc::clone(&release);
        let (begin_drop, receive_begin_drop) = mpsc::channel();
        let (dropped, receive_dropped) = mpsc::channel();
        let owner = std::thread::spawn(move || {
            // Construct and destroy on the same owner thread, as the monitor
            // does; the external thread supplies only a watchdog and release.
            let mut resolver = PtrResolver::with_lookup(move |_| {
                started.send(()).unwrap();
                let (lock, condition) = &*worker_release;
                let _guard = condition
                    .wait_while(lock.lock().unwrap(), |released| !*released)
                    .unwrap();
                None
            });
            resolver.resolve(IpAddr::V4(Ipv4Addr::LOCALHOST));
            let _ = receive_begin_drop.recv();
            drop(resolver);
            let _ = dropped.send(());
        });
        let started = receive_started.recv_timeout(Duration::from_secs(5));
        let _ = begin_drop.send(());
        let completed = receive_dropped.recv_timeout(Duration::from_secs(1));
        // Always release before joining or asserting, so even a regression to
        // a blocking destructor cannot strand a lookup worker in this test.
        drop(release_on_drop);
        owner.join().unwrap();
        assert!(
            started.is_ok(),
            "lookup did not start before destructor check"
        );
        assert!(
            completed.is_ok(),
            "resolver drop waited on the system lookup"
        );
    }

    #[test]
    fn panicked_ptr_lookup_retires_its_slot_and_reports_failure() {
        let mut resolver = PtrResolver::with_lookup(|_| panic!("injected PTR lookup panic"));
        resolver.resolve(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !resolver.pending.is_empty() && Instant::now() < deadline {
            resolver.maintain();
            std::thread::yield_now();
        }
        assert!(
            resolver.pending.is_empty(),
            "panicked job retained a pending slot"
        );
        assert!(resolver.health.failed);
        assert_eq!(resolver.health.completed, 0);
        assert_eq!(
            resolver.health.unresolved, 0,
            "panic was counted as NXDOMAIN"
        );
        assert!(resolver.cache.is_empty());
        resolver.shutdown();
        assert!(resolver.health.shutdown_complete.is_some());
    }

    #[test]
    fn held_dns_survives_expiry_and_eviction_without_attributing_new_episodes() {
        let (opening, _) = alert_test_connection();
        let captured_at = SystemTime::now() - Duration::from_secs(10);
        let previous = pcap_capture::DomainEvidence {
            hostname: Some("observed.test".to_string()),
            source: Some(pcap_capture::DomainSource::Dns),
            scope: "host-ip",
            captured_at: Some(captured_at),
            offline: true,
            dns_candidates: vec!["observed.test".to_string()],
            dns_candidate_count: 1,
            ..pcap_capture::DomainEvidence::default()
        };
        let mut resolver = Some(PtrResolver::with_lookup(|_| {
            panic!("retained DNS must not request a weaker PTR lookup")
        }));
        for proto in [Proto::Tcp, Proto::Udp] {
            for missing in ["expired", "evicted", "same-name-incomplete"] {
                let mut key = opening.key.clone();
                key.proto = proto;
                key.remote_ip = "203.0.113.42".parse().unwrap();
                resolver.as_mut().unwrap().cache.insert(
                    key.remote_ip,
                    DnsCacheEntry {
                        value: Some("weaker.reverse.test".to_string()),
                        stored_at: Instant::now(),
                    },
                );
                let mut cache = pcap_capture::DomainCache::with_max_entries(1);
                cache.apply_msg(pcap_capture::PcapMsg::DnsMapping {
                    ip: key.remote_ip,
                    hostname: "observed.test".to_string(),
                    captured_at,
                    ttl_seconds: if missing == "expired" { 1 } else { 300 },
                    offline: true,
                });
                if missing != "expired" {
                    cache.apply_msg(pcap_capture::PcapMsg::DnsMapping {
                        ip: "203.0.113.43".parse().unwrap(),
                        hostname: "unrelated.test".to_string(),
                        captured_at: SystemTime::now(),
                        ttl_seconds: 300,
                        offline: false,
                    });
                }
                if missing == "same-name-incomplete" {
                    cache.apply_msg(pcap_capture::PcapMsg::DnsMapping {
                        ip: key.remote_ip,
                        hostname: "observed.test".to_string(),
                        captured_at: SystemTime::now(),
                        ttl_seconds: 300,
                        offline: false,
                    });
                }
                let evidence = resolve_observed_domain(
                    &key,
                    Some(&previous),
                    Some(&mut cache),
                    &mut resolver,
                    true,
                    UNIX_EPOCH,
                );
                assert_eq!(evidence.hostname.as_deref(), Some("observed.test"));
                assert_eq!(evidence.source, Some(pcap_capture::DomainSource::Dns));
                assert_eq!(evidence.scope, "host-ip");
                assert_eq!(evidence.captured_at, Some(captured_at));
                assert!(
                    evidence.offline,
                    "new scratch evidence changed capture origin"
                );
                assert_eq!(evidence.dns_incomplete, missing != "expired");
                assert_eq!(
                    evidence.dns_candidate_count,
                    usize::from(missing == "same-name-incomplete")
                );
                let new_episode = resolve_observed_domain(
                    &key,
                    None,
                    Some(&mut cache),
                    &mut None,
                    false,
                    SystemTime::now(),
                );
                assert!(
                    new_episode.hostname.is_none(),
                    "{missing} evidence was reused"
                );
                assert!(new_episode.source.is_none());
            }
        }
        assert_eq!(resolver.as_ref().unwrap().health.requested, 0);
    }

    #[test]
    fn held_dns_does_not_hide_conflicts_or_replace_fresh_evidence() {
        let (opening, _) = alert_test_connection();
        let captured_at = SystemTime::now() - Duration::from_secs(10);
        let previous = pcap_capture::DomainEvidence {
            hostname: Some("observed.test".to_string()),
            source: Some(pcap_capture::DomainSource::Dns),
            scope: "host-ip",
            captured_at: Some(captured_at),
            offline: true,
            ..pcap_capture::DomainEvidence::default()
        };
        for conflict in ["dns", "incomplete-alternative", "sni"] {
            let mut cache = pcap_capture::DomainCache::with_max_entries(
                if conflict == "incomplete-alternative" {
                    1
                } else {
                    10
                },
            );
            for hostname in ["observed.test", "conflicting.test"] {
                cache.apply_msg(pcap_capture::PcapMsg::DnsMapping {
                    ip: opening.key.remote_ip,
                    hostname: hostname.to_string(),
                    captured_at,
                    ttl_seconds: 300,
                    offline: true,
                });
            }
            if conflict == "incomplete-alternative" {
                // Evict the whole ambiguous group, then retain only a known
                // alternative. Incompleteness must not revive the old name.
                cache.apply_msg(pcap_capture::PcapMsg::DnsMapping {
                    ip: opening.key.remote_ip,
                    hostname: "conflicting.test".to_string(),
                    captured_at: SystemTime::now(),
                    ttl_seconds: 300,
                    offline: true,
                });
            } else if conflict == "sni" {
                cache = pcap_capture::DomainCache::with_max_entries(10);
                for hostname in ["first-tls.test", "second-tls.test"] {
                    cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                        flow: socket_flow(&opening.key),
                        hostname: hostname.to_string(),
                        captured_at,
                        offline: true,
                    });
                }
            }
            let evidence = resolve_observed_domain(
                &opening.key,
                Some(&previous),
                Some(&mut cache),
                &mut None,
                false,
                UNIX_EPOCH,
            );
            assert!(
                evidence.hostname.is_none(),
                "retained a name after {conflict}"
            );
            assert!(evidence.source.is_none());
            assert_eq!(evidence.sni_ambiguous, conflict == "sni");
            assert_eq!(
                evidence.dns_incomplete,
                conflict == "incomplete-alternative"
            );
        }
        for source in [
            pcap_capture::DomainSource::Dns,
            pcap_capture::DomainSource::Sni,
        ] {
            let mut cache = pcap_capture::DomainCache::with_max_entries(10);
            let fresh_at = SystemTime::now();
            cache.apply_msg(if source == pcap_capture::DomainSource::Dns {
                pcap_capture::PcapMsg::DnsMapping {
                    ip: opening.key.remote_ip,
                    hostname: "fresh.test".to_string(),
                    captured_at: fresh_at,
                    ttl_seconds: 300,
                    offline: false,
                }
            } else {
                pcap_capture::PcapMsg::SniMapping {
                    flow: socket_flow(&opening.key),
                    hostname: "fresh.test".to_string(),
                    captured_at: fresh_at,
                    offline: false,
                }
            });
            let evidence = resolve_observed_domain(
                &opening.key,
                Some(&previous),
                Some(&mut cache),
                &mut None,
                false,
                UNIX_EPOCH,
            );
            assert_eq!(evidence.hostname.as_deref(), Some("fresh.test"));
            assert_eq!(evidence.source, Some(source));
            assert_eq!(evidence.captured_at, Some(fresh_at));
            assert!(!evidence.offline);
        }
    }

    #[test]
    fn captured_reconciliation_retains_historical_dns_after_expiry() {
        let (opening, mut info) = alert_test_connection();
        let now = SystemTime::now();
        info.opened_at = now - Duration::from_secs(20);
        info.last_seen = now - Duration::from_secs(5);
        let captured_at = now - Duration::from_secs(10);
        let mut stats = Stats::default();
        stats.observed_open(info.provider, opening.key.socket_kind);
        apply_domain_evidence(
            &opening.key,
            &mut info,
            pcap_capture::DomainEvidence {
                hostname: Some("historical.test".to_string()),
                source: Some(pcap_capture::DomainSource::Dns),
                scope: "host-ip",
                captured_at: Some(captured_at),
                offline: true,
                dns_candidates: vec!["historical.test".to_string()],
                dns_candidate_count: 1,
                ..pcap_capture::DomainEvidence::default()
            },
            &mut stats,
        );
        let mut cache = pcap_capture::DomainCache::with_max_entries(10);
        cache.apply_msg(pcap_capture::PcapMsg::DnsMapping {
            ip: opening.key.remote_ip,
            hostname: "historical.test".to_string(),
            captured_at,
            ttl_seconds: 1,
            offline: true,
        });
        assert!(reconcile_captured_observation(
            &opening.key,
            &mut info,
            Some(&cache),
            &mut stats
        ));
        assert_eq!(info.domain.as_deref(), Some("historical.test"));
        assert_eq!(info.domain_source.as_deref(), Some("dns"));
        assert_eq!(info.domain_evidence.scope, "host-ip");
        assert_eq!(info.domain_evidence.captured_at, Some(captured_at));
        assert!(info.domain_evidence.offline);
        assert_eq!(info.domain_evidence.dns_candidate_count, 0);
        assert_eq!(info.last_seen, now - Duration::from_secs(5));
        assert_eq!(stats.per_domain.get("historical.test"), Some(&1));
        assert_eq!((stats.connects, stats.closes, stats.active), (1, 0, 1));
        assert!(!reconcile_captured_observation(
            &opening.key,
            &mut info,
            Some(&cache),
            &mut stats
        ));
    }

    #[test]
    fn udp_domain_lookup_does_not_claim_or_invalidate_tcp_sni() {
        for (local_ip, remote_ip) in [("127.0.0.1", "127.0.0.2"), ("2001:db8::1", "2001:db8::2")] {
            let mut tcp =
                create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Unknown).key;
            tcp.local_ip = local_ip.parse().unwrap();
            tcp.remote_ip = remote_ip.parse().unwrap();
            tcp.local_port = 12345;
            tcp.remote_port = 443;
            tcp.inode = 101;
            let mut udp = tcp.clone();
            udp.proto = Proto::Udp;
            udp.inode = 202;
            let mut cache = pcap_capture::DomainCache::with_max_entries(100);
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&tcp),
                hostname: "tcp.example.test".to_string(),
                captured_at: SystemTime::now(),
                offline: false,
            });
            let mut resolver = None;
            let unresolved = resolve_observed_domain(
                &udp,
                None,
                Some(&mut cache),
                &mut resolver,
                false,
                UNIX_EPOCH,
            );
            assert!(unresolved.hostname.is_none(), "UDP inherited TCP SNI");
            assert_eq!(unresolved.scope, "unresolved");
            cache.apply_msg(pcap_capture::PcapMsg::DnsMapping {
                ip: tcp.remote_ip,
                hostname: "dns.example.test".to_string(),
                captured_at: SystemTime::now(),
                ttl_seconds: 300,
                offline: false,
            });
            for key in [&tcp, &udp, &tcp] {
                let evidence = resolve_observed_domain(
                    key,
                    None,
                    Some(&mut cache),
                    &mut resolver,
                    false,
                    UNIX_EPOCH,
                );
                if key.proto == Proto::Tcp {
                    assert_eq!(evidence.hostname.as_deref(), Some("tcp.example.test"));
                    assert_eq!(evidence.source, Some(pcap_capture::DomainSource::Sni));
                    assert_eq!(evidence.scope, "socket-tuple");
                } else {
                    assert_eq!(evidence.hostname.as_deref(), Some("dns.example.test"));
                    assert_eq!(evidence.source, Some(pcap_capture::DomainSource::Dns));
                    assert_eq!(evidence.scope, "host-ip");
                }
            }
        }
    }

    #[test]
    fn reused_tcp_tuple_rejects_delayed_old_sni_without_a_surviving_cache_binding() {
        let now = SystemTime::now();
        let previous_poll = now - Duration::from_secs(10);
        let old_last_seen = now - Duration::from_secs(8);
        let observed_at = now - Duration::from_secs(1);
        let old_capture = now - Duration::from_secs(9);
        for binding in ["absent", "old-evicted", "replacement-evicted"] {
            for mapped in [false, true] {
                let (opening, mut old_info) = alert_test_connection();
                let mut old = opening.key;
                old.inode = 101;
                old_info.opened_at = now - Duration::from_secs(20);
                old_info.last_seen = old_last_seen;
                let active = HashMap::from([(old.clone(), old_info.clone())]);
                let prior =
                    observed_tcp_inodes(active.iter().map(|(key, info)| (key, info.capture_floor)));
                let mut replacement = old.clone();
                replacement.inode = 202;
                if mapped {
                    replacement.local_ip = "::ffff:127.0.0.1".parse().unwrap();
                    replacement.remote_ip = "::ffff:8.8.8.8".parse().unwrap();
                }
                let mut replacement_info = old_info;
                replacement_info.opened_at = observed_at;
                replacement_info.last_seen = observed_at;
                replacement_info.capture_floor =
                    new_socket_capture_floor(&replacement, &prior, previous_poll, observed_at);
                assert_eq!(replacement_info.capture_floor, observed_at);
                assert!(old_capture >= previous_poll && old_capture <= old_last_seen);

                let mut cache = pcap_capture::DomainCache::with_max_entries(2);
                let mut resolver = None;
                if binding != "absent" {
                    cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                        flow: socket_flow(&old),
                        hostname: "original.test".to_string(),
                        captured_at: now - Duration::from_secs(15),
                        offline: false,
                    });
                    assert_eq!(
                        resolve_observed_domain(
                            &old,
                            None,
                            Some(&mut cache),
                            &mut resolver,
                            false,
                            UNIX_EPOCH,
                        )
                        .source,
                        Some(pcap_capture::DomainSource::Sni)
                    );
                }
                let evict_binding = |cache: &mut pcap_capture::DomainCache| {
                    for local_port in 45001..=45003 {
                        cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                            flow: pcap_capture::FlowKey {
                                local_port,
                                ..socket_flow(&old)
                            },
                            hostname: "unrelated.test".to_string(),
                            captured_at: SystemTime::now(),
                            offline: false,
                        });
                    }
                };
                if binding == "old-evicted" {
                    evict_binding(&mut cache);
                    assert!(
                        cache
                            .lookup_observed(socket_flow(&old), old.inode, UNIX_EPOCH, now)
                            .hostname
                            .is_none()
                    );
                }
                let initial = resolve_observed_domain(
                    &replacement,
                    None,
                    Some(&mut cache),
                    &mut resolver,
                    false,
                    replacement_info.capture_floor,
                );
                assert!(initial.hostname.is_none());
                if binding == "replacement-evicted" {
                    evict_binding(&mut cache);
                }

                // Delivery happens after the replacement's first observation.
                // Its first packet belongs to the preceding scan's old socket,
                // and would satisfy the ordinary previous_poll capture floor.
                cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                    flow: socket_flow(&old),
                    hostname: "late-old.test".to_string(),
                    captured_at: old_capture,
                    offline: false,
                });
                let delayed = resolve_observed_domain(
                    &replacement,
                    Some(&initial),
                    Some(&mut cache),
                    &mut resolver,
                    false,
                    replacement_info.capture_floor,
                );
                assert!(
                    delayed.hostname.is_none(),
                    "binding={binding}, mapped={mapped}"
                );
                assert!(delayed.source.is_none());

                let fresh_at = SystemTime::now();
                cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                    flow: socket_flow(&replacement),
                    hostname: "replacement.test".to_string(),
                    captured_at: fresh_at,
                    offline: false,
                });
                let fresh = resolve_observed_domain(
                    &replacement,
                    Some(&delayed),
                    Some(&mut cache),
                    &mut resolver,
                    false,
                    replacement_info.capture_floor,
                );
                assert_eq!(fresh.hostname.as_deref(), Some("replacement.test"));
                assert_eq!(fresh.source, Some(pcap_capture::DomainSource::Sni));
                assert_eq!(fresh.captured_at, Some(fresh_at));
                assert_eq!(replacement_info.capture_floor, observed_at);
            }
        }
    }

    #[test]
    fn reused_tcp_guard_preserves_same_inode_attribution_and_independent_tuples() {
        let now = SystemTime::now();
        let previous_poll = now - Duration::from_secs(10);
        let observed_at = now - Duration::from_secs(1);
        let captured_at = now - Duration::from_secs(5);
        let mut original =
            create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Anthropic).key;
        original.inode = 101;
        let mut previous_episode = original.clone();
        previous_episode.provider = Provider::OpenAI;
        let mut stale_generation = original.clone();
        stale_generation.inode = 99;
        let prior = observed_tcp_inodes([
            (&original, UNIX_EPOCH),
            (&previous_episode, UNIX_EPOCH),
            (&stale_generation, UNIX_EPOCH),
        ]);
        assert_eq!(prior.len(), 1);
        assert_eq!(prior[&canonical_socket_flow(&original)].len(), 2);
        let mut next_episode = original.clone();
        next_episode.process = ProcessIdentity {
            pid: 2345,
            start_time: 2,
        };
        next_episode.root = next_episode.process;
        next_episode.provider = Provider::Google;
        next_episode.provider_origin = Some(next_episode.process);
        next_episode.local_ip = "::ffff:127.0.0.1".parse().unwrap();
        next_episode.remote_ip = "::ffff:8.8.8.8".parse().unwrap();
        assert_eq!(
            new_socket_capture_floor(&next_episode, &prior, previous_poll, observed_at),
            previous_poll
        );
        let mut cache = pcap_capture::DomainCache::with_max_entries(100);
        cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
            flow: socket_flow(&original),
            hostname: "same-socket.test".to_string(),
            captured_at,
            offline: false,
        });
        let mut resolver = None;
        for key in [&original, &next_episode] {
            let evidence = resolve_observed_domain(
                key,
                None,
                Some(&mut cache),
                &mut resolver,
                false,
                new_socket_capture_floor(key, &prior, previous_poll, observed_at),
            );
            assert_eq!(evidence.hostname.as_deref(), Some("same-socket.test"));
            assert_eq!(evidence.source, Some(pcap_capture::DomainSource::Sni));
        }
        let mut independent = Vec::new();
        let mut local_port = original.clone();
        local_port.local_port += 1;
        independent.push(local_port);
        let mut remote_port = original.clone();
        remote_port.remote_port += 1;
        independent.push(remote_port);
        let mut local_ip = original.clone();
        local_ip.local_ip = "127.0.0.2".parse().unwrap();
        independent.push(local_ip);
        let mut remote_ip = original;
        remote_ip.remote_ip = "8.8.4.4".parse().unwrap();
        independent.push(remote_ip);
        for mut key in independent {
            key.inode = 202;
            let floor = new_socket_capture_floor(&key, &prior, previous_poll, observed_at);
            assert_eq!(floor, previous_poll);
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&key),
                hostname: "independent.test".to_string(),
                captured_at,
                offline: false,
            });
            let evidence =
                resolve_observed_domain(&key, None, Some(&mut cache), &mut resolver, false, floor);
            assert_eq!(evidence.hostname.as_deref(), Some("independent.test"));
            assert_eq!(evidence.source, Some(pcap_capture::DomainSource::Sni));
        }
    }

    #[test]
    fn reused_tcp_guard_keeps_udp_and_nonconnection_observations_independent() {
        let now = SystemTime::now();
        let previous_poll = now - Duration::from_secs(10);
        let observed_at = now - Duration::from_secs(1);
        let captured_at = now - Duration::from_secs(5);
        let mut tcp = create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Unknown).key;
        tcp.inode = 101;
        let mut udp = tcp.clone();
        udp.inode = 202;
        udp.proto = Proto::Udp;
        let mut listener = tcp.clone();
        listener.socket_kind = SocketKind::Listener;
        let mut bound = udp.clone();
        bound.socket_kind = SocketKind::BoundUdp;
        let non_tcp = observed_tcp_inodes([
            (&udp, UNIX_EPOCH),
            (&listener, UNIX_EPOCH),
            (&bound, UNIX_EPOCH),
        ]);
        assert!(non_tcp.is_empty());
        assert_eq!(
            new_socket_capture_floor(&tcp, &non_tcp, previous_poll, observed_at),
            previous_poll
        );
        let prior = observed_tcp_inodes([(&tcp, UNIX_EPOCH)]);
        for key in [&udp, &listener, &bound] {
            assert_eq!(
                new_socket_capture_floor(key, &prior, previous_poll, observed_at),
                previous_poll
            );
        }
        let mut cache = pcap_capture::DomainCache::with_max_entries(100);
        cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
            flow: socket_flow(&tcp),
            hostname: "tcp.test".to_string(),
            captured_at,
            offline: false,
        });
        cache.apply_msg(pcap_capture::PcapMsg::DnsMapping {
            ip: tcp.remote_ip,
            hostname: "dns.test".to_string(),
            captured_at,
            ttl_seconds: 300,
            offline: false,
        });
        let mut resolver = None;
        let evidence = resolve_observed_domain(
            &udp,
            None,
            Some(&mut cache),
            &mut resolver,
            false,
            new_socket_capture_floor(&udp, &prior, previous_poll, observed_at),
        );
        assert_eq!(evidence.hostname.as_deref(), Some("dns.test"));
        assert_eq!(evidence.source, Some(pcap_capture::DomainSource::Dns));
        assert_eq!(evidence.scope, "host-ip");
        let tcp_evidence = resolve_observed_domain(
            &tcp,
            None,
            Some(&mut cache),
            &mut resolver,
            false,
            previous_poll,
        );
        assert_eq!(tcp_evidence.hostname.as_deref(), Some("tcp.test"));
        assert_eq!(tcp_evidence.source, Some(pcap_capture::DomainSource::Sni));
    }

    #[test]
    fn retired_tcp_tuple_rejects_capture_queued_after_the_closing_poll_drain() {
        let now = SystemTime::now();
        let closing_poll_started = now - Duration::from_secs(10);
        let queued_capture = now - Duration::from_secs(9);
        let closed_at = now - Duration::from_secs(8);
        for cache_state in ["absent", "unbound", "evicted-retirement"] {
            let (opening, mut old_info) = alert_test_connection();
            let mut old = opening.key;
            old.inode = 101;
            old_info.opened_at = now - Duration::from_secs(30);
            old_info.last_seen = now - Duration::from_secs(20);
            let mut active = HashMap::from([(old.clone(), old_info)]);
            let mut cache = pcap_capture::DomainCache::with_max_entries(3);
            if cache_state == "unbound" {
                cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                    flow: socket_flow(&old),
                    hostname: "queued-old.test".to_string(),
                    captured_at: queued_capture,
                    offline: false,
                });
            }
            let mut closed = active.remove(&old).unwrap();
            let mut stats = Stats::default();
            stats.observed_open(closed.provider, old.socket_kind);
            assert!(!reconcile_captured_observation(
                &old,
                &mut closed,
                Some(&cache),
                &mut stats
            ));
            retire_socket_capture(&old, false, Some(&mut cache), closed_at);
            stats.observed_close(closed.provider, old.socket_kind);
            if cache_state == "evicted-retirement" {
                for local_port in 46001..=46004 {
                    cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                        flow: pcap_capture::FlowKey {
                            local_port,
                            ..socket_flow(&old)
                        },
                        hostname: "unrelated.test".to_string(),
                        captured_at: SystemTime::now(),
                        offline: false,
                    });
                }
            }
            // The previous socket has already left active before this poll.
            // Its packet was captured after the prior drain/poll start, but
            // before absence was observed, and is only delivered now.
            let mut replacement = old.clone();
            replacement.inode = 202;
            let prior =
                observed_tcp_inodes(active.iter().map(|(key, info)| (key, info.capture_floor)));
            assert!(prior.is_empty());
            let floor = new_socket_capture_floor(
                &replacement,
                &prior,
                closing_poll_started,
                SystemTime::now(),
            );
            assert_eq!(floor, closing_poll_started);
            assert!(queued_capture >= floor && queued_capture < closed_at);
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&old),
                hostname: "queued-old.test".to_string(),
                captured_at: queued_capture,
                offline: false,
            });
            let mut resolver = None;
            let rejected = resolve_observed_domain(
                &replacement,
                None,
                Some(&mut cache),
                &mut resolver,
                false,
                floor,
            );
            assert!(rejected.hostname.is_none(), "cache_state={cache_state}");
            assert!(rejected.source.is_none() && rejected.sni_captured_at.is_none());
            let fresh_at = SystemTime::now();
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&replacement),
                hostname: "replacement.test".to_string(),
                captured_at: fresh_at,
                offline: false,
            });
            let fresh = resolve_observed_domain(
                &replacement,
                Some(&rejected),
                Some(&mut cache),
                &mut resolver,
                false,
                floor,
            );
            assert_eq!(fresh.hostname.as_deref(), Some("replacement.test"));
            assert_eq!(fresh.source, Some(pcap_capture::DomainSource::Sni));
            assert_eq!(fresh.captured_at, Some(fresh_at));
            assert_eq!((stats.connects, stats.closes, stats.active), (1, 1, 0));
        }
    }

    #[test]
    fn capture_retirement_preserves_continuing_tcp_and_other_socket_kinds() {
        let now = SystemTime::now();
        let captured_at = now - Duration::from_secs(5);
        let retired_at = now - Duration::from_secs(1);
        let mut tcp = create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Unknown).key;
        tcp.inode = 101;
        for (proto, kind, continues) in [
            (Proto::Tcp, SocketKind::Connection, true),
            (Proto::Udp, SocketKind::Connection, false),
            (Proto::Tcp, SocketKind::Listener, false),
            (Proto::Udp, SocketKind::BoundUdp, false),
        ] {
            let mut cache = pcap_capture::DomainCache::with_max_entries(100);
            let mut closing = tcp.clone();
            closing.proto = proto;
            closing.socket_kind = kind;
            retire_socket_capture(&closing, continues, Some(&mut cache), retired_at);
            // A continuing socket or another transport/kind must not create a
            // TCP retirement guard that rejects unrelated queued TLS evidence.
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&tcp),
                hostname: "continuing.test".to_string(),
                captured_at,
                offline: false,
            });
            let mut resolver = None;
            let evidence = resolve_observed_domain(
                &tcp,
                None,
                Some(&mut cache),
                &mut resolver,
                false,
                UNIX_EPOCH,
            );
            assert_eq!(evidence.hostname.as_deref(), Some("continuing.test"));
            assert_eq!(evidence.source, Some(pcap_capture::DomainSource::Sni));
            retire_socket_capture(&closing, continues, Some(&mut cache), SystemTime::now());
            let retained = resolve_observed_domain(
                &tcp,
                None,
                Some(&mut cache),
                &mut resolver,
                false,
                UNIX_EPOCH,
            );
            assert_eq!(retained.hostname, evidence.hostname);
            assert_eq!(retained.captured_at, Some(captured_at));
        }
    }

    #[test]
    fn same_inode_episode_keeps_reuse_floor_without_a_cache_binding() {
        let (opening, _) = alert_test_connection();
        let now = SystemTime::now();
        let prior_poll = now - Duration::from_secs(10);
        let delayed_old_capture = now - Duration::from_secs(7);
        let replacement_observed = now - Duration::from_secs(5);
        let mut old = opening.key;
        old.inode = 101;
        let mut replacement = old.clone();
        replacement.inode = 202;
        let initial_floor = new_socket_capture_floor(
            &replacement,
            &observed_tcp_inodes([(&old, UNIX_EPOCH)]),
            prior_poll,
            replacement_observed,
        );
        assert_eq!(initial_floor, replacement_observed);
        let mut weaker_episode = replacement.clone();
        weaker_episode.provider = Provider::OpenAI;
        let mut next_episode = replacement.clone();
        next_episode.process.pid += 1;
        next_episode.provider = Provider::Google;
        next_episode.local_ip = "::ffff:127.0.0.1".parse().unwrap();
        next_episode.remote_ip = "::ffff:8.8.8.8".parse().unwrap();
        // The cache has never contained a binding for this inode. The active
        // observation must carry its stronger reuse floor across owner/provider
        // turnover, irrespective of which retained episode is visited first.
        for observations in [
            [(&replacement, initial_floor), (&weaker_episode, prior_poll)],
            [(&weaker_episode, prior_poll), (&replacement, initial_floor)],
        ] {
            let prior = observed_tcp_inodes(observations);
            let floor = new_socket_capture_floor(&next_episode, &prior, prior_poll, now);
            assert_eq!(floor, initial_floor);
            assert!(delayed_old_capture >= prior_poll && delayed_old_capture < floor);
            let mut cache = pcap_capture::DomainCache::with_max_entries(100);
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&old),
                hostname: "old-generation.test".to_string(),
                captured_at: delayed_old_capture,
                offline: false,
            });
            let rejected = resolve_observed_domain(
                &next_episode,
                None,
                Some(&mut cache),
                &mut None,
                false,
                floor,
            );
            assert!(rejected.hostname.is_none());
            let weaker_lookup = resolve_observed_domain(
                &replacement,
                None,
                Some(&mut cache),
                &mut None,
                false,
                prior_poll,
            );
            assert!(
                weaker_lookup.hostname.is_none(),
                "cache binding weakened its observed floor"
            );
            let fresh_at = SystemTime::now();
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&replacement),
                hostname: "fresh-generation.test".to_string(),
                captured_at: fresh_at,
                offline: false,
            });
            let fresh = resolve_observed_domain(
                &next_episode,
                None,
                Some(&mut cache),
                &mut None,
                false,
                floor,
            );
            assert_eq!(fresh.hostname.as_deref(), Some("fresh-generation.test"));
            assert_eq!(fresh.source, Some(pcap_capture::DomainSource::Sni));
        }
    }

    #[test]
    fn held_sni_preserves_current_dns_uncertainty_after_cache_eviction() {
        let key = create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Unknown).key;
        let captured_at = SystemTime::now();
        let previous = pcap_capture::DomainEvidence {
            hostname: Some("held.example.test".to_string()),
            source: Some(pcap_capture::DomainSource::Sni),
            scope: "socket-tuple",
            captured_at: Some(captured_at),
            offline: true,
            ..pcap_capture::DomainEvidence::default()
        };
        let mut cache = pcap_capture::DomainCache::with_max_entries(100);
        for index in 0..102 {
            cache.apply_msg(pcap_capture::PcapMsg::DnsMapping {
                ip: key.remote_ip,
                hostname: format!("alias-{index}.example.test"),
                captured_at,
                ttl_seconds: 300,
                offline: true,
            });
        }
        let mut resolver = None;
        let retained = resolve_observed_domain(
            &key,
            Some(&previous),
            Some(&mut cache),
            &mut resolver,
            false,
            UNIX_EPOCH,
        );
        assert_eq!(retained.hostname, previous.hostname);
        assert_eq!(retained.source, Some(pcap_capture::DomainSource::Sni));
        assert_eq!(retained.scope, "socket-tuple");
        assert_eq!(retained.captured_at, Some(captured_at));
        assert!(retained.offline);
        assert!(retained.dns_incomplete);
        assert_eq!(retained.dns_candidate_count, 1);
        assert_eq!(retained.dns_candidates, ["alias-101.example.test"]);
        let json = format_domain_evidence_json(&retained);
        assert!(json.contains("\"dns_incomplete\":true"));
        assert!(json.contains("\"dns_ambiguous\":false"));

        // Explicit conflicting captures still withdraw the earlier SNI proof.
        for hostname in ["first.example.test", "second.example.test"] {
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&key),
                hostname: hostname.to_string(),
                captured_at,
                offline: true,
            });
        }
        let conflicted = resolve_observed_domain(
            &key,
            Some(&previous),
            Some(&mut cache),
            &mut resolver,
            false,
            UNIX_EPOCH,
        );
        assert!(conflicted.sni_ambiguous);
        assert!(conflicted.dns_incomplete);
        assert!(conflicted.hostname.is_none());
        assert!(conflicted.source.is_none());
    }

    #[test]
    fn held_sni_history_survives_eviction_and_requires_newer_evidence_to_clear_conflict() {
        let key = create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Unknown).key;
        let now = SystemTime::now();
        let observed_at = now - Duration::from_secs(30);
        let older_at = now - Duration::from_secs(35);
        let fresh_at = now - Duration::from_secs(20);
        for fallback in ["dns", "ptr", "unknown"] {
            let mut cache = pcap_capture::DomainCache::with_max_entries(3);
            let mut resolver = (fallback == "ptr").then(|| {
                let mut resolver = PtrResolver::with_lookup(|_| panic!("cached PTR must suffice"));
                resolver.cache.insert(
                    key.remote_ip,
                    DnsCacheEntry {
                        value: Some("reverse.test".to_string()),
                        stored_at: Instant::now(),
                    },
                );
                resolver
            });
            let ptr_enabled = fallback == "ptr";
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&key),
                hostname: "observed.test".to_string(),
                captured_at: observed_at,
                offline: true,
            });
            let observed = resolve_observed_domain(
                &key,
                None,
                Some(&mut cache),
                &mut resolver,
                ptr_enabled,
                UNIX_EPOCH,
            );
            assert_eq!(observed.source, Some(pcap_capture::DomainSource::Sni));
            assert_eq!(observed.sni_captured_at, Some(observed_at));
            // Evict the actual bound record rather than merely manufacturing a
            // new previous snapshot. The observation retains its provenance.
            for local_port in 45001..=45004 {
                cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                    flow: pcap_capture::FlowKey {
                        local_port,
                        ..socket_flow(&key)
                    },
                    hostname: "unrelated.test".to_string(),
                    captured_at: SystemTime::now(),
                    offline: false,
                });
            }
            assert!(
                cache
                    .lookup_observed(socket_flow(&key), key.inode, UNIX_EPOCH, SystemTime::now())
                    .sni_captured_at
                    .is_none()
            );
            for captured_at in [older_at, observed_at] {
                cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                    flow: socket_flow(&key),
                    hostname: "rejected-after-eviction.test".to_string(),
                    captured_at,
                    offline: false,
                });
                assert!(
                    cache
                        .lookup_observed(
                            socket_flow(&key),
                            key.inode,
                            UNIX_EPOCH,
                            SystemTime::now()
                        )
                        .sni_captured_at
                        .is_none()
                );
                let protected = resolve_observed_domain(
                    &key,
                    Some(&observed),
                    Some(&mut cache),
                    &mut resolver,
                    ptr_enabled,
                    UNIX_EPOCH,
                );
                assert_eq!(protected.hostname, observed.hostname);
                assert_eq!(protected.sni_captured_at, Some(observed_at));
            }
            // The real eviction guard above rejects stale mappings at admission.
            // An independent cache view without that generation history lets us
            // exercise the observation's separate merge defense and fallbacks.
            let mut cache = pcap_capture::DomainCache::with_max_entries(3);
            if fallback == "dns" {
                cache.apply_msg(pcap_capture::PcapMsg::DnsMapping {
                    ip: key.remote_ip,
                    hostname: "dns.test".to_string(),
                    // This primary fallback timestamp is newer than fresh_at;
                    // it must never be mistaken for the SNI conflict time.
                    captured_at: SystemTime::now(),
                    ttl_seconds: 300,
                    offline: false,
                });
            }
            let mut retained = observed;
            for hostname in ["older-one.test", "older-two.test"] {
                cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                    flow: socket_flow(&key),
                    hostname: hostname.to_string(),
                    captured_at: older_at,
                    offline: false,
                });
                retained = resolve_observed_domain(
                    &key,
                    Some(&retained),
                    Some(&mut cache),
                    &mut resolver,
                    ptr_enabled,
                    UNIX_EPOCH,
                );
                assert_eq!(retained.hostname.as_deref(), Some("observed.test"));
                assert_eq!(retained.source, Some(pcap_capture::DomainSource::Sni));
                assert_eq!(retained.captured_at, Some(observed_at));
                assert_eq!(retained.sni_captured_at, Some(observed_at));
                assert!(retained.offline);
                assert!(
                    !retained.sni_ambiguous,
                    "older conflict revoked newer observed SNI"
                );
            }
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&key),
                hostname: "conflicting.test".to_string(),
                captured_at: observed_at,
                offline: false,
            });
            for _ in 0..2 {
                retained = resolve_observed_domain(
                    &key,
                    Some(&retained),
                    Some(&mut cache),
                    &mut resolver,
                    ptr_enabled,
                    UNIX_EPOCH,
                );
                assert!(retained.sni_ambiguous);
                assert_eq!(retained.sni_captured_at, Some(observed_at));
                let (hostname, source, scope) = match fallback {
                    "dns" => (
                        Some("dns.test"),
                        Some(pcap_capture::DomainSource::Dns),
                        "host-ip",
                    ),
                    "ptr" => (
                        Some("reverse.test"),
                        Some(pcap_capture::DomainSource::Ptr),
                        "reverse-ip",
                    ),
                    _ => (None, None, "unresolved"),
                };
                assert_eq!(retained.hostname.as_deref(), hostname);
                assert_eq!(retained.source, source);
                assert_eq!(retained.scope, scope);
                if fallback == "dns" {
                    assert!(retained.captured_at.unwrap() > fresh_at);
                    assert_eq!(retained.dns_candidates, ["dns.test"]);
                } else {
                    assert!(retained.captured_at.is_none());
                }
            }
            retained = resolve_observed_domain(
                &key,
                Some(&retained),
                None,
                &mut resolver,
                ptr_enabled,
                UNIX_EPOCH,
            );
            assert!(retained.sni_ambiguous);
            assert_eq!(retained.sni_captured_at, Some(observed_at));
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&key),
                hostname: "fresh.test".to_string(),
                captured_at: fresh_at,
                offline: false,
            });
            let recovered = resolve_observed_domain(
                &key,
                Some(&retained),
                Some(&mut cache),
                &mut resolver,
                ptr_enabled,
                UNIX_EPOCH,
            );
            assert_eq!(recovered.hostname.as_deref(), Some("fresh.test"));
            assert_eq!(recovered.source, Some(pcap_capture::DomainSource::Sni));
            assert_eq!(recovered.captured_at, Some(fresh_at));
            assert_eq!(recovered.sni_captured_at, Some(fresh_at));
            assert_eq!(recovered.scope, "socket-tuple");
            assert!(!recovered.sni_ambiguous && !recovered.offline);
            if let Some(resolver) = resolver {
                assert_eq!(resolver.health.requested, 0);
            }
        }
    }

    #[test]
    fn held_sni_conflict_without_timestamp_stays_unknown_across_repeated_captures() {
        let key = create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Unknown).key;
        let mut previous = pcap_capture::DomainEvidence {
            hostname: Some("reverse.test".to_string()),
            source: Some(pcap_capture::DomainSource::Ptr),
            scope: "reverse-ip",
            sni_ambiguous: true,
            ..pcap_capture::DomainEvidence::default()
        };
        let now = SystemTime::now();
        let mut cache = pcap_capture::DomainCache::with_max_entries(100);
        for age in [3, 2, 1] {
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&key),
                hostname: "unproven.test".to_string(),
                captured_at: now - Duration::from_secs(age),
                offline: false,
            });
            previous = resolve_observed_domain(
                &key,
                Some(&previous),
                Some(&mut cache),
                &mut None,
                true,
                UNIX_EPOCH,
            );
            assert_eq!(previous.hostname.as_deref(), Some("reverse.test"));
            assert_eq!(previous.source, Some(pcap_capture::DomainSource::Ptr));
            assert!(previous.sni_ambiguous);
            assert!(
                previous.sni_captured_at.is_none(),
                "unknown conflict acquired an invented timestamp"
            );
            assert!(previous.captured_at.is_none());
        }
    }

    #[test]
    fn captured_reconciliation_accepts_proven_newer_sni_within_the_observed_interval() {
        let (opening, mut info) = alert_test_connection();
        let now = SystemTime::now();
        let conflict_at = now - Duration::from_secs(15);
        let fresh_at = now - Duration::from_secs(10);
        info.opened_at = now - Duration::from_secs(20);
        info.last_seen = now - Duration::from_secs(5);
        let mut cache = pcap_capture::DomainCache::with_max_entries(100);
        for hostname in ["one.test", "two.test"] {
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&opening.key),
                hostname: hostname.to_string(),
                captured_at: conflict_at,
                offline: false,
            });
        }
        let mut stats = Stats::default();
        stats.observed_open(info.provider, opening.key.socket_kind);
        let conflicted = resolve_observed_domain(
            &opening.key,
            None,
            Some(&mut cache),
            &mut None,
            false,
            info.capture_floor,
        );
        assert!(conflicted.sni_ambiguous && conflicted.hostname.is_none());
        assert_eq!(conflicted.sni_captured_at, Some(conflict_at));
        apply_domain_evidence(&opening.key, &mut info, conflicted, &mut stats);
        cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
            flow: socket_flow(&opening.key),
            hostname: "fresh.test".to_string(),
            captured_at: fresh_at,
            offline: false,
        });
        assert!(reconcile_captured_observation(
            &opening.key,
            &mut info,
            Some(&cache),
            &mut stats
        ));
        assert_eq!(info.domain.as_deref(), Some("fresh.test"));
        assert_eq!(info.domain_source.as_deref(), Some("sni"));
        assert!(!info.domain_evidence.sni_ambiguous);
        assert_eq!(info.domain_evidence.captured_at, Some(fresh_at));
        assert_eq!(info.domain_evidence.sni_captured_at, Some(fresh_at));
        assert_eq!(info.last_seen, now - Duration::from_secs(5));
        assert_eq!(stats.per_domain.get("fresh.test"), Some(&1));
        assert_eq!((stats.connects, stats.closes, stats.active), (1, 0, 1));
        assert!(!reconcile_captured_observation(
            &opening.key,
            &mut info,
            Some(&cache),
            &mut stats
        ));
    }

    #[test]
    fn ptr_results_correct_unknown_held_flows_without_claiming_capture_provenance() {
        let mut resolver = Some(PtrResolver::with_lookup(|_| Some("localhost".to_string())));
        let mut key = create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Unknown).key;
        key.remote_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let initial = resolve_observed_domain(&key, None, None, &mut resolver, true, UNIX_EPOCH);
        assert!(initial.hostname.is_none());
        finish_ptr_requests(resolver.as_mut().unwrap());
        let later = resolve_observed_domain(&key, None, None, &mut resolver, true, UNIX_EPOCH);
        assert_eq!(later.hostname.as_deref(), Some("localhost"));
        assert_eq!(later.source, Some(pcap_capture::DomainSource::Ptr));
        assert_eq!(later.scope, "reverse-ip");
        assert!(later.captured_at.is_none());
        assert_eq!(resolver.as_ref().unwrap().health.requested, 1);
        let json = format_ptr_health_json(&resolver.as_ref().unwrap().health());
        assert!(json.contains("\"pending\":0"));
        assert!(json.contains("\"completed\":1"));
        resolver.as_mut().unwrap().cache.clear();
        let retained =
            resolve_observed_domain(&key, Some(&later), None, &mut resolver, true, UNIX_EPOCH);
        assert_eq!(
            retained.hostname, later.hostname,
            "scratch eviction erased observed held PTR"
        );
        assert_eq!(retained.source, Some(pcap_capture::DomainSource::Ptr));
        assert_eq!(retained.scope, "reverse-ip");
        assert!(retained.captured_at.is_none());
        let fresh_unknown =
            resolve_observed_domain(&key, None, None, &mut resolver, true, UNIX_EPOCH);
        assert!(
            fresh_unknown.hostname.is_none(),
            "new observations must not invent a prior hostname"
        );
    }

    #[test]
    fn closed_ptr_reconciliation_preserves_counts_metadata_and_alert_receipts() {
        let (_file, path) = NamedTempFile::new().unwrap().keep().unwrap();
        let args = MonitorArgs {
            sqlite_path: path.to_string_lossy().into_owned(),
            summary_only: true,
            json: true,
            alert: AlertConfig {
                domain_patterns: vec!["*.watched.test".to_string()],
                alert_unknown_domain: true,
                cooldown_ms: 60_000,
                ..AlertConfig::default()
            },
            ..MonitorArgs::default()
        };
        let style = OutputStyle {
            color: false,
            theme: Theme::Mono,
        };
        let mut ctx = RunContext::new(&args, "ptr", None);
        ctx.run_id = "test-run".to_string();
        let writer = start_sqlite_writer(&args, ctx.clone(), None).unwrap();
        let (mut opening, mut info) = alert_test_connection();
        info.socket_owners.push(ProcessIdentity {
            pid: 4321,
            start_time: 42,
        });
        info.domain_evidence.dns_candidates = vec!["a.test".to_string(), "b.test".to_string()];
        info.domain_evidence.dns_candidate_count = 2;
        info.domain_evidence.dns_incomplete = true;
        info.domain_evidence.sni_ambiguous = true;
        let last_seen = info.last_seen;
        let mut stats = Stats {
            sqlite_enabled: true,
            ..Stats::default()
        };
        stats.observed_open(info.provider, opening.key.socket_kind);
        let evidence = info.domain_evidence.clone();
        assert!(!apply_domain_evidence(
            &opening.key,
            &mut info,
            evidence,
            &mut stats
        ));
        opening.ownership_json = Some(info.ownership_json.clone());
        let mut alert_state = AlertState::default();
        let first = check_connection_alerts(
            &args.alert,
            &mut alert_state,
            &opening.key,
            &info,
            true,
            style,
            None,
        )
        .unwrap();
        let original_receipt = first.json.clone();
        opening.alert = true;
        opening.alert_json = Some(first.json);
        info.alert_recorded = true;
        writer.enqueue(opening.clone());
        stats.sqlite_outcome.observed += 1;

        let mut resolver = PtrResolver::with_lookup(|_| Some("late.watched.test".to_string()));
        assert!(resolver.resolve(opening.key.remote_ip).is_none());
        assert!(!reconcile_closed_ptr(
            &opening.key,
            &mut info,
            Some(&resolver),
            true,
            &mut stats,
        ));
        finish_ptr_requests(&mut resolver);
        assert!(reconcile_closed_ptr(
            &opening.key,
            &mut info,
            Some(&resolver),
            true,
            &mut stats,
        ));
        assert_eq!(
            resolver.health.requested, 1,
            "closing must not schedule another lookup"
        );
        assert_eq!(
            info.last_seen, last_seen,
            "correction must not invent another observation"
        );
        assert_eq!(info.domain.as_deref(), Some("late.watched.test"));
        assert_eq!(info.domain_source.as_deref(), Some("ptr"));
        assert_eq!(info.domain_evidence.scope, "reverse-ip");
        assert!(info.domain_evidence.captured_at.is_none());
        assert!(!info.domain_evidence.offline);
        assert!(info.domain_evidence.dns_incomplete);
        assert!(info.domain_evidence.sni_ambiguous);
        assert_eq!(info.domain_evidence.dns_candidate_count, 2);
        publish_domain_correction(
            &args,
            &ctx.run_id,
            &opening.key,
            &mut info,
            &mut stats,
            &mut alert_state,
            "ptr",
            style,
            LogFormat::Json,
            None,
            Some(&writer),
        );
        assert!(
            !reconcile_closed_ptr(&opening.key, &mut info, Some(&resolver), true, &mut stats,),
            "a completed correction must not repeat"
        );
        assert_eq!(stats.per_domain.get("late.watched.test"), Some(&1));
        assert_eq!(
            stats.per_provider_domains[&info.provider].get("late.watched.test"),
            Some(&1)
        );
        assert_eq!((stats.connects, stats.closes, stats.active), (1, 0, 1));
        assert_eq!(stats.per_provider[&info.provider], 1);

        let mut close = opening.clone();
        close.event = "close".to_string();
        close.domain = info.domain.clone();
        close.domain_source = info.domain_source.clone();
        close.ownership_json = Some(info.ownership_json.clone());
        close.duration_ms = Some(1000);
        close.alert = false;
        close.alert_json = None;
        writer.enqueue(close);
        stats.sqlite_outcome.observed += 1;
        stats.observed_close(info.provider, opening.key.socket_kind);
        let outcome = writer.shutdown(ctx.run_id, stats.connects, stats.closes);
        assert!(!outcome.failed, "{:?}", outcome.error);
        assert_eq!(
            (outcome.observed, outcome.persisted, outcome.metadata_lost),
            (3, 3, 0)
        );
        assert_eq!((stats.connects, stats.closes, stats.active), (1, 1, 0));
        assert_eq!(stats.sqlite_outcome.observed, 3);
        assert_eq!(alert_state.alert_count, 2);

        let conn = Connection::open(&path).unwrap();
        let counts: (i64, i64, i64, i64, i64) = conn.query_row(
            "SELECT COUNT(*),SUM(event='connect'),SUM(event='close'),SUM(event='alert'),COUNT(DISTINCT observation_id) FROM events",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        ).unwrap();
        assert_eq!(counts, (3, 1, 1, 1, 1));
        let retained: String = conn
            .query_row(
                "SELECT alert_json FROM events WHERE event='connect'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            retained, original_receipt,
            "the unknown-domain receipt is immutable"
        );
        let corrected: i64 = conn.query_row(
            "SELECT COUNT(*) FROM events WHERE domain='late.watched.test' AND domain_source='ptr' AND json_extract(ownership_json,'$.domain_evidence.scope')='reverse-ip' AND json_extract(ownership_json,'$.domain_evidence.capture_kind')='none' AND json_extract(ownership_json,'$.domain_evidence.dns_incomplete')=1 AND json_extract(ownership_json,'$.domain_evidence.sni_ambiguous')=1 AND json_extract(ownership_json,'$.domain_evidence.dns_candidate_count')=2 AND json_extract(ownership_json,'$.owners[1].pid')=4321 AND json_extract(ownership_json,'$.kernel_state')='01'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(
            corrected, 3,
            "opening, alert and close must share the completed evidence"
        );
        let late_kind: String = conn
            .query_row(
                "SELECT json_extract(alert_json,'$.kind') FROM events WHERE event='alert'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(late_kind, "domain_match");
    }

    #[test]
    fn closed_ptr_reconciliation_requires_a_fresh_result_and_preserves_captured_names() {
        let (opening, initial) = alert_test_connection();
        let key = &opening.key;
        let mut resolver =
            PtrResolver::with_lookup(|_| panic!("closed sockets must not start PTR work"));
        let mut stats = Stats::default();
        let mut info = initial.clone();
        assert!(!reconcile_closed_ptr(
            key, &mut info, None, true, &mut stats
        ));
        assert!(!reconcile_closed_ptr(
            key,
            &mut info,
            Some(&resolver),
            true,
            &mut stats
        ));
        resolver.cache.insert(
            key.remote_ip,
            DnsCacheEntry {
                value: Some("reverse.test".to_string()),
                stored_at: Instant::now(),
            },
        );
        assert!(!reconcile_closed_ptr(
            key,
            &mut info,
            Some(&resolver),
            false,
            &mut stats
        ));
        for kind in [SocketKind::Listener, SocketKind::BoundUdp] {
            let mut non_connection = key.clone();
            non_connection.socket_kind = kind;
            assert!(!reconcile_closed_ptr(
                &non_connection,
                &mut info,
                Some(&resolver),
                true,
                &mut stats
            ));
        }
        for source in [
            pcap_capture::DomainSource::Dns,
            pcap_capture::DomainSource::Sni,
            pcap_capture::DomainSource::Ptr,
        ] {
            let mut retained = initial.clone();
            retained.domain = Some("observed.test".to_string());
            retained.domain_source = Some(source.label().to_string());
            retained.domain_evidence.hostname = retained.domain.clone();
            retained.domain_evidence.source = Some(source);
            let evidence = format_domain_evidence_json(&retained.domain_evidence);
            assert!(!reconcile_closed_ptr(
                key,
                &mut retained,
                Some(&resolver),
                true,
                &mut stats
            ));
            assert_eq!(retained.domain.as_deref(), Some("observed.test"));
            assert_eq!(
                format_domain_evidence_json(&retained.domain_evidence),
                evidence
            );
        }
        resolver.cache.get_mut(&key.remote_ip).unwrap().stored_at = Instant::now() - PTR_TTL;
        assert!(!reconcile_closed_ptr(
            key,
            &mut info,
            Some(&resolver),
            true,
            &mut stats
        ));
        resolver.cache.insert(
            key.remote_ip,
            DnsCacheEntry {
                value: None,
                stored_at: Instant::now(),
            },
        );
        assert!(!reconcile_closed_ptr(
            key,
            &mut info,
            Some(&resolver),
            true,
            &mut stats
        ));
        assert!(info.domain.is_none());
        assert!(info.domain_source.is_none());
        assert_eq!(info.ownership_json, initial.ownership_json);
        assert!(stats.per_domain.is_empty());
        assert!(stats.per_provider_domains.is_empty());
        assert_eq!(resolver.health.requested, 0);
        assert!(resolver.pending.is_empty());
    }

    #[test]
    fn closed_ptr_reconciliation_cannot_claim_or_invalidate_reused_tuple_sni() {
        let (mut opening, mut info) = alert_test_connection();
        opening.key.inode = 101;
        let mut replacement = opening.key.clone();
        replacement.inode = 202;
        let mut cache = pcap_capture::DomainCache::with_max_entries(100);
        cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
            flow: socket_flow(&replacement),
            hostname: "replacement.test".to_string(),
            captured_at: SystemTime::now(),
            offline: false,
        });
        let bound = cache.lookup(socket_flow(&replacement), replacement.inode, UNIX_EPOCH);
        assert_eq!(bound.hostname.as_deref(), Some("replacement.test"));
        assert_eq!(bound.source, Some(pcap_capture::DomainSource::Sni));
        let mut resolver = PtrResolver::with_lookup(|_| panic!("no new request expected"));
        resolver.cache.insert(
            opening.key.remote_ip,
            DnsCacheEntry {
                value: Some("reverse.test".to_string()),
                stored_at: Instant::now(),
            },
        );
        let mut stats = Stats::default();
        stats.observed_open(info.provider, opening.key.socket_kind);
        assert!(reconcile_closed_ptr(
            &opening.key,
            &mut info,
            Some(&resolver),
            true,
            &mut stats
        ));
        assert_eq!(info.domain.as_deref(), Some("reverse.test"));
        assert_eq!(info.domain_source.as_deref(), Some("ptr"));
        assert_eq!(info.domain_evidence.scope, "reverse-ip");
        assert!(info.domain_evidence.captured_at.is_none());
        // This is the production close order. The old inode must not retire the
        // replacement's binding after its own IP-scoped correction.
        cache.retire_flow(
            socket_flow(&opening.key),
            opening.key.inode,
            SystemTime::now(),
        );
        let retained = cache.lookup(socket_flow(&replacement), replacement.inode, UNIX_EPOCH);
        assert_eq!(retained.hostname, bound.hostname);
        assert_eq!(retained.source, bound.source);
        assert_eq!(retained.captured_at, bound.captured_at);
        assert_eq!(resolver.health.requested, 0);
        assert_eq!((stats.connects, stats.closes, stats.active), (1, 0, 1));
    }

    #[test]
    fn captured_reconciliation_respects_observation_bounds_and_retains_counts() {
        let (opening, initial) = alert_test_connection();
        let now = SystemTime::now();
        for (captured_at, accepted) in [
            (now - Duration::from_secs(25), false),
            (now - Duration::from_secs(15), true),
            (now - Duration::from_secs(5), false),
        ] {
            let mut info = initial.clone();
            info.opened_at = now - Duration::from_secs(20);
            info.last_seen = now - Duration::from_secs(10);
            let mut cache = pcap_capture::DomainCache::with_max_entries(100);
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&opening.key),
                hostname: "delayed.test".to_string(),
                captured_at,
                offline: false,
            });
            let mut stats = Stats::default();
            stats.observed_open(info.provider, opening.key.socket_kind);
            assert_eq!(
                reconcile_captured_observation(&opening.key, &mut info, Some(&cache), &mut stats),
                accepted
            );
            assert_eq!(info.domain.as_deref(), accepted.then_some("delayed.test"));
            assert_eq!(info.domain_source.as_deref(), accepted.then_some("sni"));
            assert_eq!(info.last_seen, now - Duration::from_secs(10));
            assert_eq!((stats.connects, stats.closes, stats.active), (1, 0, 1));
            assert_eq!(stats.per_domain.get("delayed.test"), accepted.then_some(&1));
            assert!(!reconcile_captured_observation(
                &opening.key,
                &mut info,
                Some(&cache),
                &mut stats
            ));
        }
    }

    #[test]
    fn captured_reconciliation_preserves_observed_names_and_clock_rollback() {
        let (opening, initial) = alert_test_connection();
        let now = SystemTime::now();
        let cache = pcap_capture::DomainCache::with_max_entries(100);
        for source in [
            pcap_capture::DomainSource::Sni,
            pcap_capture::DomainSource::Ptr,
        ] {
            let mut info = initial.clone();
            info.opened_at = now - Duration::from_secs(20);
            info.last_seen = now - Duration::from_secs(10);
            let mut stats = Stats::default();
            stats.observed_open(info.provider, opening.key.socket_kind);
            apply_domain_evidence(
                &opening.key,
                &mut info,
                pcap_capture::DomainEvidence {
                    hostname: Some("observed.test".to_string()),
                    source: Some(source),
                    scope: if source == pcap_capture::DomainSource::Sni {
                        "socket-tuple"
                    } else {
                        "reverse-ip"
                    },
                    ..pcap_capture::DomainEvidence::default()
                },
                &mut stats,
            );
            assert!(!reconcile_captured_observation(
                &opening.key,
                &mut info,
                Some(&cache),
                &mut stats
            ));
            assert_eq!(info.domain.as_deref(), Some("observed.test"));
            assert_eq!(info.domain_evidence.source, Some(source));
            assert_eq!(stats.per_domain.get("observed.test"), Some(&1));
        }
        let mut info = initial;
        info.last_seen = now + Duration::from_secs(60);
        let mut stats = Stats::default();
        let evidence = pcap_capture::DomainEvidence {
            hostname: Some("observed.test".to_string()),
            source: Some(pcap_capture::DomainSource::Dns),
            dns_incomplete: true,
            sni_ambiguous: true,
            ..pcap_capture::DomainEvidence::default()
        };
        apply_domain_evidence(&opening.key, &mut info, evidence, &mut stats);
        assert!(!reconcile_captured_observation(
            &opening.key,
            &mut info,
            Some(&cache),
            &mut stats
        ));
        assert_eq!(info.domain.as_deref(), Some("observed.test"));
        assert!(info.domain_evidence.dns_incomplete);
        assert!(info.domain_evidence.sni_ambiguous);
    }

    #[test]
    fn captured_reconciliation_cannot_regress_sni_after_cache_eviction() {
        let (opening, initial) = alert_test_connection();
        let now = SystemTime::now();
        let previous_at = now - Duration::from_secs(15);
        for (captured_at, expected, ambiguous) in [
            (now - Duration::from_secs(17), Some("observed.test"), false),
            (previous_at, None, true),
            (now - Duration::from_secs(12), Some("delayed.test"), false),
        ] {
            let mut info = initial.clone();
            info.opened_at = now - Duration::from_secs(20);
            info.last_seen = now - Duration::from_secs(10);
            let mut stats = Stats::default();
            stats.observed_open(info.provider, opening.key.socket_kind);
            apply_domain_evidence(
                &opening.key,
                &mut info,
                pcap_capture::DomainEvidence {
                    hostname: Some("observed.test".to_string()),
                    source: Some(pcap_capture::DomainSource::Sni),
                    scope: "socket-tuple",
                    captured_at: Some(previous_at),
                    ..pcap_capture::DomainEvidence::default()
                },
                &mut stats,
            );
            // A fresh cache models loss of the earlier mapping under pressure.
            let mut cache = pcap_capture::DomainCache::with_max_entries(100);
            cache.apply_msg(pcap_capture::PcapMsg::SniMapping {
                flow: socket_flow(&opening.key),
                hostname: "delayed.test".to_string(),
                captured_at,
                offline: false,
            });
            reconcile_captured_observation(&opening.key, &mut info, Some(&cache), &mut stats);
            assert_eq!(info.domain.as_deref(), expected);
            assert_eq!(info.domain_evidence.sni_ambiguous, ambiguous);
            assert_eq!(stats.per_domain.len(), usize::from(expected.is_some()));
            assert_eq!((stats.connects, stats.closes, stats.active), (1, 0, 1));
            assert!(!reconcile_captured_observation(
                &opening.key,
                &mut info,
                Some(&cache),
                &mut stats
            ));
            assert_eq!(info.domain.as_deref(), expected);
            assert_eq!(info.domain_evidence.sni_ambiguous, ambiguous);
        }
    }

    #[test]
    fn final_domain_reconciliation_persists_completed_evidence_before_writer_shutdown() {
        for source in [
            pcap_capture::DomainSource::Ptr,
            pcap_capture::DomainSource::Sni,
            pcap_capture::DomainSource::Dns,
        ] {
            let database = NamedTempFile::new().unwrap();
            let log = NamedTempFile::new().unwrap();
            let args = MonitorArgs {
                sqlite_path: database.path().to_string_lossy().into_owned(),
                json: true,
                alert: AlertConfig {
                    domain_patterns: vec!["*.watched.test".to_string()],
                    ..AlertConfig::default()
                },
                ..MonitorArgs::default()
            };
            let mut ctx = RunContext::new(&args, "pcap+ptr", None);
            ctx.run_id = "test-run".to_string();
            let writer = start_sqlite_writer(&args, ctx.clone(), None).unwrap();
            let log_writer = Arc::new(LogWriter {
                file: Mutex::new(log.reopen().unwrap()),
                format: LogFormat::Json,
                failed: AtomicBool::new(false),
            });
            let (opening, mut info) = alert_test_connection();
            let now = SystemTime::now();
            info.opened_at = now - Duration::from_secs(20);
            info.last_seen = now - Duration::from_secs(10);
            let last_seen = info.last_seen;
            let mut stats = Stats {
                sqlite_enabled: true,
                ..Stats::default()
            };
            stats.observed_open(info.provider, opening.key.socket_kind);
            writer.enqueue(opening.clone());
            stats.sqlite_outcome.observed += 1;
            let mut resolver = None;
            let mut cache = None;
            match source {
                pcap_capture::DomainSource::Ptr => {
                    let mut pending =
                        PtrResolver::with_lookup(|_| Some("late.watched.test".to_string()));
                    assert!(pending.resolve(opening.key.remote_ip).is_none());
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while !pending.pending[&opening.key.remote_ip].task.is_done()
                        && Instant::now() < deadline
                    {
                        std::thread::yield_now();
                    }
                    assert!(pending.pending[&opening.key.remote_ip].task.is_done());
                    assert!(
                        pending.cache.is_empty(),
                        "shutdown must collect the ready result"
                    );
                    resolver = Some(pending);
                }
                pcap_capture::DomainSource::Sni | pcap_capture::DomainSource::Dns => {
                    let mut captured = pcap_capture::DomainCache::with_max_entries(100);
                    let captured_at = now - Duration::from_secs(15);
                    captured.apply_msg(if source == pcap_capture::DomainSource::Sni {
                        pcap_capture::PcapMsg::SniMapping {
                            flow: socket_flow(&opening.key),
                            hostname: "late.watched.test".to_string(),
                            captured_at,
                            offline: false,
                        }
                    } else {
                        pcap_capture::PcapMsg::DnsMapping {
                            ip: opening.key.remote_ip,
                            hostname: "late.watched.test".to_string(),
                            captured_at,
                            ttl_seconds: 300,
                            offline: false,
                        }
                    });
                    cache = Some(captured);
                }
            }
            let mut active = HashMap::from([(opening.key.clone(), info)]);
            let mut alerts = AlertState::default();
            finish_domain_observations(
                &args,
                &ctx.run_id,
                &mut active,
                &mut None,
                &mut cache,
                &mut resolver,
                &mut stats,
                &mut alerts,
                "pcap+ptr",
                OutputStyle {
                    color: false,
                    theme: Theme::Mono,
                },
                LogFormat::Json,
                Some(&log_writer),
                Some(&writer),
            );
            let info = &active[&opening.key];
            assert_eq!(info.domain.as_deref(), Some("late.watched.test"));
            assert_eq!(info.domain_evidence.source, Some(source));
            assert_eq!(info.last_seen, last_seen);
            assert_eq!((stats.connects, stats.closes, stats.active), (1, 0, 1));
            assert_eq!(stats.per_domain.get("late.watched.test"), Some(&1));
            assert_eq!(alerts.alert_count, 1);
            if let Some(resolver) = resolver.as_ref() {
                assert!(resolver.runtime.is_none());
                assert_eq!(
                    (resolver.health.requested, resolver.health.completed),
                    (1, 1)
                );
                assert_eq!(stats.ptr_health.as_ref().unwrap().completed, 1);
            }
            let outcome = writer.shutdown(ctx.run_id, stats.connects, stats.closes);
            assert!(!outcome.failed, "{:?}", outcome.error);
            assert_eq!(
                (outcome.observed, outcome.persisted, outcome.metadata_lost),
                (1, 1, 0)
            );
            let conn = Connection::open(database.path()).unwrap();
            let retained: (i64, String, String, String, String, String) = conn.query_row(
                "SELECT COUNT(*),event,domain,domain_source,observation_id,json_extract(alert_json,'$.kind') FROM events",
                [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
            ).unwrap();
            assert_eq!(
                retained,
                (
                    1,
                    "connect".to_string(),
                    "late.watched.test".to_string(),
                    source.label().to_string(),
                    info.observation_id.clone(),
                    "domain_match".to_string()
                )
            );
            log_writer.flush();
            let records = std::fs::read_to_string(log.path()).unwrap();
            let mut corrections = Vec::new();
            for record in records.lines() {
                let event: Option<String> = conn
                    .query_row("SELECT json_extract(?1,'$.event')", [record], |row| {
                        row.get(0)
                    })
                    .unwrap();
                assert_ne!(event.as_deref(), Some("close"));
                if event.as_deref() == Some("domain_update") {
                    let correction: (String, String, String) = conn.query_row(
                        "SELECT json_extract(?1,'$.domain'),json_extract(?1,'$.domain_source'),json_extract(json_extract(?1,'$.ownership_json'),'$.observation_id')",
                        [record], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    ).unwrap();
                    corrections.push(correction);
                }
            }
            assert_eq!(
                corrections,
                [(
                    "late.watched.test".to_string(),
                    source.label().to_string(),
                    info.observation_id.clone()
                )]
            );
        }
    }

    #[test]
    fn updater_passes_literal_arguments_and_repo_environment_to_installer() {
        let destination = "/tmp/quoted '$PATH;\ninstaller";
        let update = UpdateCommand {
            version: Some("v0.2.1".to_string()),
            system: true,
            easy_mode: true,
            dest: Some(PathBuf::from(destination)),
            from_source: true,
            verify: true,
            quiet: true,
            no_gum: true,
            owner: None,
            repo: None,
            branch: None,
        };
        let command = update_installer_command(&update, "custom-owner", "custom-repo");
        assert_eq!(command.get_program(), "bash");
        let args: Vec<_> = command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            [
                "-s",
                "--",
                "--version",
                "v0.2.1",
                "--system",
                "--easy-mode",
                "--dest",
                destination,
                "--from-source",
                "--verify",
                "--quiet",
                "--no-gum"
            ]
        );
        let environment: BTreeMap<_, _> = command
            .get_envs()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.unwrap().to_string_lossy().into_owned(),
                )
            })
            .collect();
        assert_eq!(
            environment,
            BTreeMap::from([
                ("OWNER".to_string(), "custom-owner".to_string()),
                ("REPO".to_string(), "custom-repo".to_string())
            ])
        );
    }

    #[test]
    fn monitor_backend_rejects_unsupported_platforms_before_reading_proc() {
        // A macOS build has the libproc backend; every other build rejects "macos".
        let platforms: &[&str] = if cfg!(target_os = "macos") {
            &["freebsd", "windows", "unknown"]
        } else {
            &["macos", "freebsd", "windows", "unknown"]
        };
        for platform in platforms {
            let error =
                check_monitor_backend(platform, Path::new("/nonexistent-proc"), true).unwrap_err();
            assert!(error.contains(platform));
            assert!(error.contains("requires Linux /proc or macOS libproc"));
            assert!(error.contains("History and configuration commands"));
            assert!(!error.contains("NotFound"));
        }
    }

    #[test]
    fn monitor_backend_classifies_missing_and_invalid_proc_identity() {
        let root = tempfile::tempdir().unwrap().keep();
        let error = check_monitor_backend("linux", &root, true).unwrap_err();
        assert!(error.contains("self/stat"));
        assert!(error.contains("NotFound"));
        assert!(error.contains("Mount a readable procfs"));
        fs::create_dir(root.join("self")).unwrap();
        fs::write(root.join("self/stat"), "not a Linux stat record").unwrap();
        let error = check_monitor_backend("linux", &root, false).unwrap_err();
        assert!(error.contains("invalid Linux process identity"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn monitor_backend_checks_real_proc_and_refuses_missing_socket_tables() {
        check_monitor_backend("linux", Path::new("/proc"), true).unwrap();
        let root = tempfile::tempdir().unwrap().keep();
        fs::create_dir(root.join("self")).unwrap();
        fs::create_dir(root.join("self/ns")).unwrap();
        fs::create_dir(root.join("self/fd")).unwrap();
        fs::write(root.join("self/stat"), fs::read("/proc/self/stat").unwrap()).unwrap();
        std::os::unix::fs::symlink("net:[fixture]", root.join("self/ns/net")).unwrap();
        let error = check_monitor_backend("linux", &root, false).unwrap_err();
        assert!(error.contains("net/tcp") && error.contains("NotFound"));
        fs::create_dir(root.join("net")).unwrap();
        fs::write(root.join("net/tcp"), "not a socket table\n").unwrap();
        let error = check_monitor_backend("linux", &root, false).unwrap_err();
        assert!(error.contains("invalid Linux socket-table header"));
        fs::write(root.join("net/tcp"), "sl local_address inode\n").unwrap();
        // IPv4-only kernels have no tcp6/udp6 tables. Their absence must not
        // prevent observing the supported IPv4 protocols.
        check_monitor_backend("linux", &root, false).unwrap();
        fs::write(root.join("net/tcp6"), "invalid IPv6 header\n").unwrap();
        let error = check_monitor_backend("linux", &root, false).unwrap_err();
        assert!(error.contains("net/tcp6") && error.contains("invalid Linux socket-table header"));
        fs::write(root.join("net/tcp6"), "sl local_address inode\n").unwrap();
        check_monitor_backend("linux", &root, false).unwrap();
        let error = check_monitor_backend("linux", &root, true).unwrap_err();
        assert!(error.contains("net/udp") && error.contains("NotFound"));
        fs::write(root.join("net/udp"), "sl local_address inode\n").unwrap();
        check_monitor_backend("linux", &root, true).unwrap();
        fs::write(root.join("net/udp6"), "sl local_address inode\n").unwrap();
        check_monitor_backend("linux", &root, true).unwrap();
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn socket_table_reads_tolerate_only_absent_ipv6_tables() {
        let root = tempfile::tempdir().unwrap().keep();
        let path = root.join("socket-table");
        let path_str = path.to_str().unwrap();
        scan_net_file(path_str, true, |_| {
            panic!("absent IPv6 table produced a row")
        })
        .unwrap();
        let error = scan_net_file(path_str, false, |_| {}).unwrap_err();
        assert!(error.contains("NotFound"));
        // An existing but unreadable/malformed optional table is not evidence
        // that all earlier IPv6 sockets have closed.
        let directory = root.join("directory");
        fs::create_dir(&directory).unwrap();
        assert!(scan_net_file(directory.to_str().unwrap(), true, |_| {}).is_err());
        for content in [
            "",
            "not a socket table\n",
            "sl local_address\n",
            "sl local_address inode",
        ] {
            fs::write(&path, content).unwrap();
            for ipv6 in [false, true] {
                let error = scan_net_file(path_str, ipv6, |_| {}).unwrap_err();
                assert!(error.contains("invalid Linux socket-table header"));
            }
        }
        fs::write(&path, [0xff, b'\n']).unwrap();
        assert!(
            scan_net_file(path_str, true, |_| {})
                .unwrap_err()
                .contains("cannot read")
        );
        fs::write(&path, "sl local_address inode\n").unwrap();
        scan_net_file(path_str, true, |_| panic!("empty table produced a row")).unwrap();
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn socket_table_reads_validate_every_poll_and_preserve_first_socket() {
        let root = tempfile::tempdir().unwrap().keep();
        let path = root.join("tcp");
        let path_str = path.to_str().unwrap();
        fs::write(
            &path,
            "sl local_address inode\n0: 0100007F:3039 0200007F:01BB 01 0:0 0:0 0 1000 0 42\n",
        )
        .unwrap();
        let mut entries = Vec::new();
        scan_net_file(path_str, false, |entry| entries.push(entry)).unwrap();
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry.local_ip, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(entry.local_port, 12345);
        assert_eq!(entry.remote_ip, "127.0.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(entry.remote_port, 443);
        assert_eq!(entry.inode, 42);
        // Startup validation is insufficient: a later empty/truncated read
        // must remain an observation failure instead of a successful empty poll.
        fs::write(&path, "").unwrap();
        assert!(scan_net_file(path_str, false, |_| {}).is_err());
        fs::write(&path, "sl local_address inode\nbroken socket row\n").unwrap();
        assert!(
            scan_net_file(path_str, false, |_| {})
                .unwrap_err()
                .contains("line 2")
        );
        fs::write(
            &path,
            "sl local_address inode\n0: 0100007F:3039 0200007F:01BB 01 0:0 0:0 0 1000 0 42",
        )
        .unwrap();
        assert!(
            scan_net_file(path_str, false, |_| {})
                .unwrap_err()
                .contains("unterminated socket row")
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn socket_scan_retains_only_selected_inodes_and_protocols() {
        use std::os::fd::AsRawFd;
        let tcp = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let udp = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let other = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let inode = |fd| {
            let link = fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
            parse_socket_inode(&link.to_string_lossy()).unwrap()
        };
        let selected = HashSet::from([inode(tcp.as_raw_fd()), inode(udp.as_raw_fd())]);
        assert!(!selected.contains(&inode(other.as_raw_fd())));
        for include_udp in [true, false] {
            let entries =
                gather_net_entries(include_udp, |inode| selected.contains(&inode)).unwrap();
            let mut expected = vec![(Proto::Tcp, tcp.local_addr().unwrap().port())];
            if include_udp {
                expected.push((Proto::Udp, udp.local_addr().unwrap().port()));
            }
            assert_eq!(
                entries
                    .into_iter()
                    .map(|(proto, entry)| (proto, entry.local_port))
                    .collect::<Vec<_>>(),
                expected
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn real_socket_owner_scan_rejects_stale_process_generation_and_topology() {
        use std::os::fd::AsRawFd;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let inode = parse_socket_inode(
            &fs::read_link(format!("/proc/self/fd/{}", listener.as_raw_fd()))
                .unwrap()
                .to_string_lossy(),
        )
        .unwrap();
        // Other Rust tests create and retire threads concurrently. Select this
        // stable task so this process-identity test does not depend on their
        // churn; the separate CLI fixture verifies full thread-group coverage.
        // SAFETY: gettid has no arguments and returns the calling Linux task.
        let pid = unsafe { libc::gettid() as u32 };
        let actual = read_proc_stat(pid).unwrap();
        let mut snapshot = ProcessSnapshot::default();
        snapshot.stat.insert(pid, actual.clone());
        let targets = HashSet::from([pid]);
        let scan = map_inodes(&targets, &snapshot);
        assert_eq!(scan.owners[&inode], vec![actual.identity]);
        assert!(scan.errors.is_empty());
        let mut stale_generation = actual.clone();
        stale_generation.identity.start_time += 1;
        let mut stale_parent = actual.clone();
        stale_parent.ppid = stale_parent.ppid.saturating_add(1);
        let mut stale_comm = actual;
        stale_comm.comm.push_str("-changed");
        for stale in [stale_generation, stale_parent, stale_comm] {
            snapshot.stat.insert(pid, stale);
            let rejected = map_inodes(&targets, &snapshot);
            assert!(!rejected.owners.contains_key(&inode));
            assert!(!rejected.errors.is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    fn task_socket_fixture(process_dir: &Path, tid: u32, namespace: &str, inodes: Option<&[u64]>) {
        use std::os::unix::fs::symlink;

        let task = process_dir.join("task").join(tid.to_string());
        fs::create_dir_all(task.join("ns")).unwrap();
        let mut fields = vec!["0"; 20];
        fields[0] = "S";
        fields[1] = "1";
        fields[19] = "100";
        fs::write(
            task.join("stat"),
            format!("{tid} (worker name) {}\n", fields.join(" ")),
        )
        .unwrap();
        symlink(namespace, task.join("ns/net")).unwrap();
        if let Some(inodes) = inodes {
            fs::create_dir(task.join("fd")).unwrap();
            for (fd, inode) in inodes.iter().enumerate() {
                symlink(
                    format!("socket:[{inode}]"),
                    task.join("fd").join(fd.to_string()),
                )
                .unwrap();
            }
        } else {
            fs::write(task.join("fd"), "not a descriptor directory").unwrap();
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn task_socket_scan_unions_private_tables_without_duplicate_owners() {
        let process = tempfile::tempdir().unwrap().keep();
        fs::write(process.join("status"), "Name:\tworker\nTgid:\t42\n").unwrap();
        task_socket_fixture(&process, 42, "net:[same]", Some(&[100, 101]));
        task_socket_fixture(&process, 43, "net:[same]", Some(&[100, 101, 102]));
        task_socket_fixture(&process, 44, "net:[same]", Some(&[101, 103]));
        let namespace = Ok(PathBuf::from("net:[same]"));
        assert_eq!(process_task_ids(&process, 42).unwrap(), [42, 43, 44]);
        let (inodes, errors) = scan_process_task_inodes(&process, 42, &namespace);
        assert_eq!(inodes, HashSet::from([100, 101, 102, 103]));
        assert!(errors.is_empty(), "{errors:?}");

        // An explicitly selected TID must not acquire sockets belonging only
        // to its leader or siblings merely because /proc/TID/task lists them.
        assert_eq!(process_task_ids(&process, 43).unwrap(), [43]);
        let (inodes, errors) = scan_process_task_inodes(&process, 43, &namespace);
        assert_eq!(inodes, HashSet::from([100, 101, 102]));
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn task_socket_scan_reports_incomplete_task_evidence() {
        let process = tempfile::tempdir().unwrap().keep();
        fs::write(process.join("status"), "Tgid:\t42\n").unwrap();
        task_socket_fixture(&process, 42, "net:[same]", Some(&[100]));
        task_socket_fixture(&process, 43, "net:[other]", Some(&[101]));
        task_socket_fixture(&process, 44, "net:[same]", Some(&[102]));
        task_socket_fixture(&process, 45, "net:[same]", None);
        fs::write(process.join("task/44/stat"), "unreadable task identity").unwrap();
        let namespace = Ok(PathBuf::from("net:[same]"));
        let (inodes, errors) = scan_process_task_inodes(&process, 42, &namespace);
        assert_eq!(inodes, HashSet::from([100]));
        assert!(
            errors
                .iter()
                .any(|error| error.contains("task 43")
                    && error.contains("another network namespace"))
        );
        assert!(
            errors
                .iter()
                .any(|error| error.contains("task 44") && error.contains("before fd scan"))
        );
        assert!(
            errors
                .iter()
                .any(|error| error.contains("task/45/fd") && error.contains("cannot inspect"))
        );
        fs::write(process.join("status"), "Tgid:\t0\n").unwrap();
        let (inodes, errors) = scan_process_task_inodes(&process, 42, &namespace);
        assert!(inodes.is_empty());
        assert!(errors[0].contains("invalid thread group identity"));
        fs::write(process.join("status"), "Tgid:\t99\n").unwrap();
        assert!(
            process_task_ids(&process, 99)
                .unwrap_err()
                .contains("omitted its selected identity")
        );
    }

    #[test]
    fn socket_admission_preserves_endpoints_and_requested_local_sockets() {
        let mut args = MonitorArgs::default();
        for ip in ["0.0.0.0", "::"] {
            let mut entry = NetEntry {
                local_ip: ip.parse().unwrap(),
                local_port: 1234,
                remote_ip: ip.parse().unwrap(),
                remote_port: 0,
                inode: 42,
                state: "0A".to_string(),
            };
            assert_eq!(socket_kind(Proto::Tcp, &entry, &args), None);
            args.include_listening = true;
            assert_eq!(
                socket_kind(Proto::Tcp, &entry, &args),
                Some(SocketKind::Listener)
            );
            entry.state = "01".to_string();
            assert_eq!(socket_kind(Proto::Tcp, &entry, &args), None);
            assert_eq!(
                socket_kind(Proto::Udp, &entry, &args),
                Some(SocketKind::BoundUdp)
            );
            entry.remote_port = 443;
            assert_eq!(
                socket_kind(Proto::Tcp, &entry, &args),
                Some(SocketKind::Connection)
            );
            assert_eq!(
                socket_kind(Proto::Udp, &entry, &args),
                Some(SocketKind::Connection)
            );
            args.include_udp = false;
            assert_eq!(socket_kind(Proto::Udp, &entry, &args), None);
            args.include_udp = true;
            args.include_listening = false;
        }
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn socket_row_parser_checks_addresses_states_and_inode_without_panicking() {
        let row = "0: 0100007F:3039 0200007F:01BB 01 0:0 0:0 0 1000 0 42";
        let entry = parse_net_entry(row, false).unwrap();
        assert_eq!(entry.local_ip, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(entry.remote_port, 443);
        assert_eq!(entry.inode, 42);
        let row6 = "0: 00000000000000000000000001000000:3039 00000000000000000000000001000000:0000 0a 0:0 0:0 0 1000 0 43";
        assert_eq!(parse_net_entry(row6, true).unwrap().state, "0A");
        for row in [
            "",
            "bad row",
            "0: BAD:1 0100007F:0000 0A 0:0 0:0 0 1000 0 42",
            "0: 0100007F:3039 0200007F:01BB XX 0:0 0:0 0 1000 0 42",
            "0: 0100007F:3039 0200007F:01BB 01 0:0 0:0 0 1000 0 bad",
        ] {
            assert!(parse_net_entry(row, false).is_none());
        }
        assert!(parse_addr_port("0100007F:01BB:extra", false).is_none());
        assert!(parse_ipv6("éééééééééééééééé").is_none());
        assert!(scan_net_file("/proc/net/rano-nonexistent-table", false, |_| {}).is_err());
    }

    #[test]
    fn local_socket_observations_do_not_invent_connections_or_provider_breaches() {
        let mut stats = Stats::default();
        stats.observed_open(Provider::Anthropic, SocketKind::Listener);
        stats.observed_open(Provider::Anthropic, SocketKind::BoundUdp);
        assert_eq!(
            (
                stats.connects,
                stats.active,
                stats.listens,
                stats.binds,
                stats.socket_active
            ),
            (0, 0, 1, 1, 2)
        );
        assert!(stats.active_per_provider.is_empty());
        stats.observed_close(Provider::Anthropic, SocketKind::Listener);
        assert_eq!(
            (stats.closes, stats.socket_closes, stats.socket_active),
            (0, 1, 1)
        );
        let json = format_socket_ownership_json(
            42,
            ProcessIdentity::default(),
            ProcessIdentity::default(),
            &[],
            None,
            SocketKind::BoundUdp,
            "07",
            None,
            None,
        );
        assert!(json.contains("\"socket_kind\":\"bound_udp\""));
        assert!(json.contains("\"remote_present\":false"));
        assert!(json.contains("\"direction\":\"unknown\""));
    }

    #[test]
    fn durable_local_socket_has_no_hostname_and_endpoint_unknown_is_preserved() {
        let mut conn = setup_test_db();
        let mut bound = create_test_event("2026-10-13T20:00:00Z", "bind", Provider::Anthropic);
        bound.key.socket_kind = SocketKind::BoundUdp;
        bound.key.remote_port = 0;
        bound.domain = Some("must-not-be-attributed.test".to_string());
        log_sqlite_event(&mut conn, &bound).unwrap();
        let domain: Option<String> = conn
            .query_row("SELECT domain FROM events WHERE event='bind'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(domain, None);
        let mut endpoint =
            create_test_event("2026-10-13T20:00:01Z", "connect", Provider::Anthropic);
        endpoint.domain = None;
        log_sqlite_event(&mut conn, &endpoint).unwrap();
        let domain: String = conn
            .query_row(
                "SELECT domain FROM events WHERE event='connect'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(domain, "unknown");
    }

    #[test]
    fn observation_diagnostics_report_recurrence_after_partial_and_complete_recovery() {
        let mut previous = HashSet::new();
        let process = "cannot inspect /proc/42/fd".to_string();
        let table = "cannot read TCP socket table".to_string();
        assert_eq!(
            new_observation_errors(
                &mut previous,
                vec![process.clone(), process.clone(), table.clone()]
            ),
            vec![process.clone(), table.clone()]
        );
        assert!(
            new_observation_errors(&mut previous, vec![process.clone(), table.clone()]).is_empty()
        );
        assert!(new_observation_errors(&mut previous, vec![process.clone()]).is_empty());
        assert_eq!(
            new_observation_errors(&mut previous, vec![process.clone(), table.clone()]),
            vec![table]
        );
        assert!(new_observation_errors(&mut previous, Vec::new()).is_empty());
        assert!(previous.is_empty());
        assert_eq!(
            new_observation_errors(&mut previous, vec![process.clone()]),
            vec![process]
        );
    }

    #[test]
    fn observation_diagnostics_do_not_retain_lifetime_process_churn() {
        let mut previous = HashSet::new();
        for pid in 1..=10_000 {
            let error = format!("cannot inspect /proc/{pid}/fd");
            assert_eq!(
                new_observation_errors(&mut previous, vec![error.clone()]),
                vec![error.clone()]
            );
            assert_eq!(previous, HashSet::from([error]));
        }
        assert!(new_observation_errors(&mut previous, Vec::new()).is_empty());
        assert!(previous.is_empty());
    }

    #[test]
    fn incomplete_owner_scan_preserves_existing_episode_but_pid_reuse_does_not() {
        let event = create_test_event("2026-10-13T20:00:00Z", "connect", Provider::Anthropic);
        let key = event.key;
        let keys = [key.clone()];
        let mut snapshot =
            topology_fixture(&[(key.process.pid, 0, key.process.start_time, "helper")]);
        let inaccessible = HashSet::from([key.process.pid]);
        assert!(preserve_unobservable_keys(keys.iter(), &inaccessible, &snapshot).contains(&key));
        assert!(preserve_unobservable_keys(keys.iter(), &HashSet::new(), &snapshot).is_empty());
        snapshot
            .stat
            .get_mut(&key.process.pid)
            .unwrap()
            .identity
            .start_time += 1;
        assert!(preserve_unobservable_keys(keys.iter(), &inaccessible, &snapshot).is_empty());
        assert!(
            preserve_unobservable_keys(keys.iter(), &inaccessible, &ProcessSnapshot::default())
                .contains(&key)
        );
    }

    #[test]
    fn missing_live_pattern_target_preserves_sockets_but_exit_and_pid_reuse_do_not() {
        let mut key = create_test_event("2026-10-13T20:00:00Z", "connect", Provider::Anthropic).key;
        key.process = ProcessIdentity {
            pid: 30,
            start_time: 300,
        };
        key.root = ProcessIdentity {
            pid: 10,
            start_time: 100,
        };
        key.provider_origin = Some(key.root);
        let keys = [key.clone()];
        let identities = [(key.process, key.root, key.provider_origin); 2];
        let targets = HashSet::new();
        let missing_leaf = topology_fixture(&[(10, 0, 100, "claude"), (20, 10, 200, "helper")]);
        let mut probes = 0;
        let errors = unobservable_processes(
            identities.into_iter(),
            &missing_leaf,
            &targets,
            None,
            |_| {
                probes += 1;
                true
            },
        );
        assert_eq!(probes, 1, "shared attribution is checked once per poll");
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].0, 30);
        assert!(errors[0].1.contains("live PID 30"));
        let unobservable = errors.iter().map(|(pid, _)| *pid).collect();
        assert!(
            preserve_unobservable_keys(keys.iter(), &unobservable, &missing_leaf).contains(&key)
        );
        assert!(
            unobservable_processes(
                identities.into_iter(),
                &missing_leaf,
                &targets,
                None,
                |_| false
            )
            .is_empty()
        );

        let missing_parent =
            topology_fixture(&[(10, 0, 100, "claude"), (30, 20, 300, "socket-owner")]);
        let errors = unobservable_processes(
            identities.into_iter(),
            &missing_parent,
            &targets,
            None,
            |_| true,
        );
        assert_eq!(errors.len(), 1);
        assert!(errors[0].1.contains("live PID 20"));
        let unobservable = errors.iter().map(|(pid, _)| *pid).collect();
        assert!(
            preserve_unobservable_keys(keys.iter(), &unobservable, &missing_parent).contains(&key)
        );

        for reused in [
            topology_fixture(&[(30, 20, 301, "new-process")]),
            topology_fixture(&[(10, 0, 101, "new-root"), (30, 20, 300, "owner")]),
        ] {
            assert!(
                unobservable_processes(identities.into_iter(), &reused, &targets, None, |_| true)
                    .is_empty()
            );
            assert!(
                preserve_unobservable_keys(keys.iter(), &HashSet::from([30]), &reused).is_empty()
            );
        }

        let mut healthy = topology_fixture(&[
            (10, 0, 100, "claude"),
            (20, 10, 200, "helper"),
            (30, 20, 300, "socket-owner"),
        ]);
        assert!(
            unobservable_processes(identities.into_iter(), &healthy, &targets, None, |_| true)
                .is_empty()
        );
        healthy.unreadable_arguments.insert(10);
        let errors =
            unobservable_processes(identities.into_iter(), &healthy, &targets, None, |_| true);
        assert_eq!(errors.len(), 1);
        assert!(
            errors[0]
                .1
                .contains("arguments of live PID 10 are unreadable")
        );
    }

    #[test]
    fn visibility_checks_include_monitored_provider_path_above_nearest_root() {
        let mut snapshot = topology_fixture(&[
            (10, 0, 100, "claude"),
            (20, 10, 200, "bridge"),
            (30, 20, 300, "nested-root"),
            (40, 30, 400, "socket-owner"),
            (99, 0, 990, "unrelated"),
        ]);
        let process = snapshot.stat[&40].identity;
        let root = snapshot.stat[&30].identity;
        let origin = snapshot.stat[&10].identity;
        let targets = HashSet::from([10, 20, 30, 40]);
        snapshot.unreadable_arguments.insert(20);
        for provider_origin in [Some(origin), None] {
            let errors = unobservable_processes(
                [(process, root, provider_origin)].into_iter(),
                &snapshot,
                &targets,
                None,
                |_| true,
            );
            assert_eq!(errors.len(), 1);
            assert!(
                errors[0]
                    .1
                    .contains("arguments of live PID 20 are unreadable")
            );
        }
        snapshot.unreadable_arguments.clear();
        snapshot.unreadable_arguments.insert(99);
        assert!(
            unobservable_processes(
                [(process, root, Some(origin))].into_iter(),
                &snapshot,
                &targets,
                None,
                |_| true,
            )
            .is_empty(),
            "unrelated system processes cannot invalidate tracked attribution"
        );

        let mut key = create_test_event("2026-10-13T20:00:00Z", "connect", Provider::Anthropic).key;
        key.process = process;
        key.root = root;
        key.provider_origin = Some(origin);
        snapshot.stat.get_mut(&10).unwrap().identity.start_time += 1;
        assert!(
            preserve_unobservable_keys([key].iter(), &HashSet::from([40]), &snapshot).is_empty(),
            "inaccessible descriptors cannot retain a reused provider identity"
        );
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn process_enumeration_errors_are_not_empty_successful_snapshots() {
        let root = tempfile::tempdir().unwrap().keep();
        let error = list_pids(&root.join("absent-proc")).unwrap_err();
        assert!(error.contains("cannot enumerate process table"));
        fs::write(root.join("not-a-directory"), "fixture").unwrap();
        assert!(list_pids(&root.join("not-a-directory")).is_err());
        fs::create_dir(root.join("123")).unwrap();
        fs::create_dir(root.join("456")).unwrap();
        fs::create_dir(root.join("self")).unwrap();
        let mut pids = list_pids(&root).unwrap();
        pids.sort_unstable();
        assert_eq!(pids, [123, 456]);
    }

    #[test]
    fn exclusions_require_readable_unmonitored_ancestors_without_affecting_unrelated_processes() {
        let mut snapshot = topology_fixture(&[
            (1, 0, 1, "init"),
            (10, 1, 100, "wrapper"),
            (20, 10, 200, "codex"),
            (99, 0, 990, "unrelated"),
        ]);
        let patterns = ["skip-this-tree".to_string()];
        let parent = snapshot.meta.get_mut(&10).unwrap();
        parent.argv = vec!["wrapper".to_string(), patterns[0].clone()];
        parent.cmdline = parent.argv.join(" ");
        let excluded = excluded_processes(&patterns, &snapshot);
        assert!(excluded.contains(&20));
        assert!(find_root_pids(&[], &excluded, &[20], &snapshot).is_empty());

        // The parent remains alive, but its argv cannot prove the exclusion.
        let parent = snapshot.meta.get_mut(&10).unwrap();
        parent.argv.clear();
        parent.cmdline.clear();
        snapshot.unreadable_arguments.insert(10);
        let excluded = excluded_processes(&patterns, &snapshot);
        assert!(!excluded.contains(&20));
        assert_eq!(find_root_pids(&[], &excluded, &[20], &snapshot), [20]);
        let process = snapshot.stat[&20].identity;
        let identities = [(process, process, Some(process))];
        let targets = HashSet::from([20]);
        assert!(
            unobservable_processes(identities.into_iter(), &snapshot, &targets, None, |_| true)
                .is_empty(),
            "without exclusions the unmonitored parent is irrelevant"
        );
        let errors = unobservable_processes(
            identities.into_iter(),
            &snapshot,
            &targets,
            Some(&excluded),
            |_| true,
        );
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].0, 20);
        assert!(
            errors[0]
                .1
                .contains("arguments of live PID 10 are unreadable")
        );

        // Readable nonmatching ancestry is sufficient. An unrelated unreadable
        // system process must not invalidate this selected process.
        snapshot.unreadable_arguments.clear();
        snapshot.unreadable_arguments.insert(99);
        assert!(
            unobservable_processes(
                identities.into_iter(),
                &snapshot,
                &targets,
                Some(&excluded),
                |_| true,
            )
            .is_empty()
        );

        // A missing stat record also breaks the exclusion path even when the
        // selected leaf is its own monitored root and provider origin.
        snapshot.stat.remove(&10);
        let errors = unobservable_processes(
            identities.into_iter(),
            &snapshot,
            &targets,
            Some(&excluded),
            |_| true,
        );
        assert_eq!(errors.len(), 1);
        assert!(errors[0].1.contains("live PID 10 is missing"));
    }

    #[test]
    fn definite_exclusion_closes_prior_episode_despite_unreadable_higher_ancestor() {
        let mut snapshot = topology_fixture(&[
            (1, 0, 1, "init"),
            (10, 1, 100, "skip-this-tree"),
            (20, 10, 200, "codex"),
        ]);
        snapshot.unreadable_arguments.insert(1);
        let excluded = excluded_processes(&["skip-this-tree".to_string()], &snapshot);
        assert!(excluded.contains(&20));
        let mut key = create_test_event("2026-10-13T20:00:00Z", "connect", Provider::OpenAI).key;
        key.process = snapshot.stat[&20].identity;
        key.root = key.process;
        key.provider_origin = Some(key.process);
        let errors = unobservable_processes(
            [(key.process, key.root, key.provider_origin)].into_iter(),
            &snapshot,
            &HashSet::new(),
            Some(&excluded),
            |_| true,
        );
        assert!(
            errors.is_empty(),
            "known exclusion must not become uncertain"
        );
        let unobservable = errors.into_iter().map(|(pid, _)| pid).collect();
        assert!(
            preserve_unobservable_keys([key].iter(), &unobservable, &snapshot).is_empty(),
            "a definite exclusion must not preserve the old included episode"
        );
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn existence_probe_accepts_only_individual_positive_process_ids() {
        assert!(process_exists(std::process::id()));
        assert!(!process_exists(0));
        assert!(!process_exists(u32::MAX));
    }

    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn monitor_stdout_keeps_final_output_after_normal_shutdown() {
        let stdout = MonitorStdout::new();
        let running = AtomicBool::new(true);
        let mut bytes = Vec::new();
        stdout
            .write_line(&mut bytes, &running, format_args!("event {}", 7))
            .unwrap();
        assert!(running.load(Ordering::SeqCst));
        running.store(false, Ordering::SeqCst);
        stdout
            .write_line(&mut bytes, &running, format_args!("summary"))
            .unwrap();
        assert_eq!(bytes, b"event 7\nsummary\n");
        assert!(!stdout.failed.load(Ordering::Relaxed));
        assert!(stdout.error.get().is_none());
    }

    #[test]
    #[cfg(unix)]
    fn monitor_stdout_broken_pipe_stops_polling_and_suppresses_further_writes() {
        let (mut writer, reader) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(reader);
        let stdout = MonitorStdout::new();
        let running = AtomicBool::new(true);
        let error = stdout
            .write_line(&mut writer, &running, format_args!("observed event"))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(!running.load(Ordering::SeqCst));
        assert!(stdout.failed.load(Ordering::Relaxed));
        assert_eq!(stdout.error.get(), Some(&error.to_string()));

        let mut remaining_output = Vec::new();
        stdout
            .write_line(&mut remaining_output, &running, format_args!("summary"))
            .unwrap();
        assert!(remaining_output.is_empty());
        let healthy_stdout = MonitorStdout::new();
        healthy_stdout
            .write_line(
                &mut remaining_output,
                &running,
                format_args!("durable summary"),
            )
            .unwrap();
        assert_eq!(remaining_output, b"durable summary\n");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn monitor_stdout_full_device_stops_polling_without_panicking() {
        let mut full = OpenOptions::new().write(true).open("/dev/full").unwrap();
        let stdout = MonitorStdout::new();
        let running = AtomicBool::new(true);
        let error = stdout
            .write_line(&mut full, &running, format_args!("observed event"))
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
        assert!(!running.load(Ordering::SeqCst));
        assert!(stdout.failed.load(Ordering::Relaxed));
    }

    #[cfg(unix)]
    fn monitor_test_pipe() -> (fs::File, fs::File) {
        use std::os::fd::FromRawFd;

        let mut descriptors = [-1; 2];
        // SAFETY: pipe initializes both descriptors on success.
        assert_eq!(unsafe { libc::pipe(descriptors.as_mut_ptr()) }, 0);
        // SAFETY: these files take ownership of the two newly created descriptors.
        unsafe {
            (
                fs::File::from_raw_fd(descriptors[0]),
                fs::File::from_raw_fd(descriptors[1]),
            )
        }
    }

    #[cfg(unix)]
    fn monitor_test_fd_flags(output: &impl AsRawFd) -> libc::c_int {
        // SAFETY: output borrows a live descriptor.
        let flags = unsafe { libc::fcntl(output.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        flags
    }

    #[cfg(unix)]
    fn fill_monitor_test_pipe(output: &fs::File) {
        let flags = monitor_test_fd_flags(output);
        // SAFETY: the private test pipe is live and has no concurrent writer.
        assert_eq!(
            unsafe { libc::fcntl(output.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        let bytes = [b'x'; 4096];
        let mut total = 0;
        loop {
            // SAFETY: bytes is readable and output is the live pipe writer.
            let written =
                unsafe { libc::write(output.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
            if written < 0 {
                assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
                break;
            }
            assert!(written > 0);
            total += written;
        }
        assert!(total > 0);
        // SAFETY: restore the private fixture's original flags after filling it.
        assert_eq!(
            unsafe { libc::fcntl(output.as_raw_fd(), libc::F_SETFL, flags) },
            0
        );
    }

    #[test]
    #[cfg(unix)]
    fn stalled_monitor_outputs_wait_normally_and_cancel_on_shutdown() {
        for diagnostic in [false, true] {
            let (reader, output) = monitor_test_pipe();
            fill_monitor_test_pipe(&output);
            let original_flags = monitor_test_fd_flags(&output);
            let running = Arc::new(AtomicBool::new(true));
            let shutdown = Arc::clone(&running);
            let (ready_tx, ready_rx) = mpsc::channel();
            let (finished_tx, finished_rx) = mpsc::channel();
            let release_reader = std::thread::spawn(move || {
                if ready_rx.recv_timeout(Duration::from_secs(2)).is_err() {
                    return (true, true);
                }
                let returned_before_shutdown =
                    finished_rx.recv_timeout(Duration::from_millis(75)).is_ok();
                shutdown.store(false, Ordering::SeqCst);
                // Close the reader if cancellation regresses, so the test fails
                // instead of hanging forever on its intentionally full pipe.
                let forced_close = !returned_before_shutdown
                    && finished_rx.recv_timeout(Duration::from_secs(2)).is_err();
                drop(reader);
                (returned_before_shutdown, forced_close)
            });
            let stdout = MonitorStdout::new();
            let result = with_cancellable_fd_writer(&output, &running, |writer| {
                ready_tx.send(()).unwrap();
                if diagnostic {
                    writer.write_fmt(format_args!("diagnostic\n"))
                } else {
                    stdout.write_line(writer, &running, format_args!("observed event"))
                }
            });
            let _ = finished_tx.send(());
            let (returned_before_shutdown, forced_close) = release_reader.join().unwrap();
            assert!(
                !returned_before_shutdown,
                "ordinary backpressure was discarded"
            );
            assert!(
                !forced_close,
                "shutdown required the consumer to close its pipe"
            );
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Other);
            assert!(error.to_string().contains("output blocked during shutdown"));
            assert!(!running.load(Ordering::SeqCst));
            assert_eq!(stdout.failed.load(Ordering::Relaxed), !diagnostic);
            assert_eq!(monitor_test_fd_flags(&output), original_flags);
        }
    }

    #[test]
    #[cfg(unix)]
    fn writable_monitor_output_finishes_after_shutdown_and_preserves_inherited_flags() {
        use std::io::Read;

        for already_nonblocking in [false, true] {
            let (mut reader, output) = monitor_test_pipe();
            if already_nonblocking {
                let flags = monitor_test_fd_flags(&output);
                // SAFETY: change only the private test pipe's status flags.
                assert_eq!(
                    unsafe {
                        libc::fcntl(output.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK)
                    },
                    0
                );
            }
            let original_flags = monitor_test_fd_flags(&output);
            let running = AtomicBool::new(false);
            let stdout = MonitorStdout::new();
            with_cancellable_fd_writer(&output, &running, |writer| {
                stdout.write_line(writer, &running, format_args!("final summary"))
            })
            .unwrap();
            assert_eq!(monitor_test_fd_flags(&output), original_flags);
            assert!(!stdout.failed.load(Ordering::Relaxed));
            drop(output);
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, b"final summary\n");
        }
    }

    #[test]
    #[cfg(unix)]
    fn failed_monitor_output_restores_flags_and_preserves_first_error() {
        for already_nonblocking in [false, true] {
            let (reader, output) = monitor_test_pipe();
            drop(reader);
            if already_nonblocking {
                let flags = monitor_test_fd_flags(&output);
                // SAFETY: change only the private test pipe's status flags.
                assert_eq!(
                    unsafe {
                        libc::fcntl(output.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK)
                    },
                    0
                );
            }
            let original_flags = monitor_test_fd_flags(&output);
            let running = AtomicBool::new(true);
            let stdout = MonitorStdout::new();
            let error = with_cancellable_fd_writer(&output, &running, |writer| {
                stdout.write_line(writer, &running, format_args!("observed event"))
            })
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(monitor_test_fd_flags(&output), original_flags);
            assert!(!running.load(Ordering::SeqCst));
            assert!(stdout.failed.load(Ordering::Relaxed));
            assert_eq!(stdout.error.get(), Some(&error.to_string()));
            stdout.record_failure(&running, &io::Error::other("later output error"));
            assert_eq!(stdout.error.get(), Some(&error.to_string()));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn monitor_output_restore_preserves_unrelated_flag_changes_and_drop_restores() {
        let (_reader, output) = monitor_test_pipe();
        let original_flags = monitor_test_fd_flags(&output);
        let running = AtomicBool::new(true);
        with_cancellable_fd_writer(&output, &running, |writer| {
            let flags = monitor_test_fd_flags(&output);
            assert_ne!(flags & libc::O_NONBLOCK, 0);
            // SAFETY: add an independent flag to the private test descriptor.
            assert_eq!(
                unsafe { libc::fcntl(output.as_raw_fd(), libc::F_SETFL, flags | libc::O_APPEND) },
                0
            );
            writer.write_all(b"event")
        })
        .unwrap();
        assert_eq!(
            monitor_test_fd_flags(&output),
            original_flags | libc::O_APPEND
        );
        {
            let _writer = CancellableFdWriter::new(&output, &running).unwrap();
            assert_ne!(monitor_test_fd_flags(&output) & libc::O_NONBLOCK, 0);
        }
        assert_eq!(
            monitor_test_fd_flags(&output),
            original_flags | libc::O_APPEND
        );
    }

    #[test]
    #[cfg(unix)]
    fn aliased_monitor_streams_serialize_nonblocking_flag_lifetimes() {
        use std::io::Read;

        let (mut reader, output) = monitor_test_pipe();
        let first = output.try_clone().unwrap();
        let second = output.try_clone().unwrap();
        let original_flags = monitor_test_fd_flags(&output);
        let running = Arc::new(AtomicBool::new(true));
        let first_running = Arc::clone(&running);
        let (first_ready_tx, first_ready_rx) = mpsc::channel();
        let (release_first_tx, release_first_rx) = mpsc::channel();
        let first_write = std::thread::spawn(move || {
            with_output_lock(|| {
                with_cancellable_fd_writer(&first, &first_running, |writer| {
                    assert_ne!(monitor_test_fd_flags(&first) & libc::O_NONBLOCK, 0);
                    first_ready_tx.send(()).unwrap();
                    release_first_rx
                        .recv_timeout(Duration::from_secs(2))
                        .map_err(|error| io::Error::other(error.to_string()))?;
                    writer.write_all(b"first\n")
                })
            })
        });
        first_ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let (second_ready_tx, second_ready_rx) = mpsc::channel();
        let second_write = std::thread::spawn(move || {
            with_output_lock(|| {
                with_cancellable_fd_writer(&second, &running, |writer| {
                    assert_ne!(monitor_test_fd_flags(&second) & libc::O_NONBLOCK, 0);
                    second_ready_tx.send(()).unwrap();
                    writer.write_all(b"second\n")
                })
            })
        });
        let overlapping = second_ready_rx
            .recv_timeout(Duration::from_millis(75))
            .is_ok();
        // The first writer also has a timeout, so a regression cannot leave
        // the shared lock held indefinitely if the test fails early.
        let _ = release_first_tx.send(());
        first_write.join().unwrap().unwrap();
        second_write.join().unwrap().unwrap();
        assert!(!overlapping, "aliased streams changed flags concurrently");
        assert_eq!(monitor_test_fd_flags(&output), original_flags);
        drop(output);
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"first\nsecond\n");
    }

    #[test]
    fn file_records_honor_format_independently_of_stdout() {
        let style = OutputStyle {
            color: false,
            theme: Theme::Mono,
        };
        let event = create_test_event("2026-01-20T12:00:00Z", "connect", Provider::Anthropic);
        for json_stdout in [false, true] {
            for requested in [LogFormat::Auto, LogFormat::Pretty, LogFormat::Json] {
                let file = NamedTempFile::new().unwrap();
                let format = log_format_for_output(json_stdout, requested);
                let writer = Arc::new(LogWriter {
                    file: Mutex::new(file.reopen().unwrap()),
                    format,
                    failed: AtomicBool::new(false),
                });
                emit_event(
                    &event.ts,
                    "connect",
                    "run\"\\\n雪",
                    &event.key,
                    1234,
                    "claude",
                    "--token secret",
                    Some("--token [REDACTED]"),
                    Provider::Anthropic,
                    Some("quote\"\\\t.example"),
                    Some("dns"),
                    None,
                    None,
                    None,
                    "ptr",
                    json_stdout,
                    style,
                    format,
                    Some(&writer),
                );
                emit_alert(
                    &AlertKind::MaxConnections {
                        current: 2,
                        threshold: 1,
                    },
                    AlertSeverity::Warning,
                    None,
                    None,
                    false,
                    json_stdout,
                    style,
                    Some(&writer),
                );
                writer.warning("warning: quote\"\\\n\0雪");
                let mut stats = Stats {
                    connects: 2,
                    active: 2,
                    ..Stats::default()
                };
                summary(
                    &mut stats,
                    json_stdout,
                    5,
                    style,
                    "ptr",
                    Some(&writer),
                    1,
                    0,
                );
                let text = fs::read_to_string(file.path()).unwrap();
                if format == LogFormat::Json {
                    let lines: Vec<_> = text.lines().collect();
                    assert_eq!(
                        lines.len(),
                        4,
                        "stdout={json_stdout}, requested={requested:?}"
                    );
                    assert!(lines[0].contains("[REDACTED]"));
                    assert!(!text.contains("--token secret"));
                    assert!(lines[1].contains("\"type\":\"alert\""));
                    assert!(lines[2].contains("\\u0000"));
                    assert!(lines[3].contains("\"summary\""));
                    assert!(
                        lines
                            .iter()
                            .all(|line| line.starts_with('{') && line.ends_with('}'))
                    );
                } else {
                    assert!(text.starts_with("2026-01-20T12:00:00Z"));
                    assert!(text.contains("[ALERT]"));
                    assert!(text.contains("summary connects=2"));
                    assert!(!text.contains("\"type\":\"alert\""));
                }
            }
        }
    }

    #[test]
    fn report_escapes_all_database_metadata_and_filter_strings() {
        let hostile = "quote\"\\\n\r\t\0雪";
        let mut conn = setup_test_db();
        let mut ctx = RunContext::new(&MonitorArgs::default(), "ptr", None);
        ctx.run_id = hostile.to_string();
        ctx.start_ts = hostile.to_string();
        ctx.host = hostile.to_string();
        ctx.user = hostile.to_string();
        ctx.patterns = hostile.to_string();
        insert_session(&mut conn, &ctx).unwrap();
        let mut event = create_test_event("2026-01-20T12:00:00Z", "connect", Provider::Anthropic);
        event.run_id = ctx.run_id.clone();
        event.domain = Some(hostile.to_string());
        event.domain_source = Some(hostile.to_string());
        write_sqlite_batch(&mut conn, &[event]).unwrap();
        conn.execute("UPDATE events SET provider=?1, remote_ip=?1", [hostile])
            .unwrap();
        conn.execute("UPDATE sessions SET end_ts=?1", [hostile])
            .unwrap();
        let filter = ReportFilter {
            run_id: Some(hostile.to_string()),
            since: None,
            until: None,
        };
        let output = format_report_json(&conn, &filter, 10, true, true).unwrap();
        let escaped = escape_json(hostile);
        for field in [
            "run_id", "start_ts", "end_ts", "host", "user", "patterns", "provider", "domain", "ip",
        ] {
            assert!(
                output.contains(&format!("\"{field}\": \"{escaped}\"")),
                "{field}: {output}"
            );
        }
        assert!(!output.contains(hostile));
        // Unknown source labels are normalized to null by the provenance query.
        assert!(output.contains("\"source\": null"));
        conn.execute("UPDATE events SET domain_source='sni'", [])
            .unwrap();
        assert!(
            format_report_json(&conn, &filter, 10, true, true)
                .unwrap()
                .contains("\"source\": \"sni\"")
        );
    }

    #[test]
    fn json_escaping_covers_control_characters_and_preserves_unicode() {
        for byte in 0u8..=31 {
            assert!(!escape_json(&char::from(byte).to_string()).contains(char::from(byte)));
        }
        assert_eq!(escape_json("雪/\"\\"), "雪/\\\"\\\\");
        assert_eq!(escape_json("\u{7f}\u{85}"), "\\u007f\\u0085");
    }

    #[test]
    fn normalize_patterns_lowercases_and_dedupes() {
        let patterns = vec![
            " Claude ".to_string(),
            "claude".to_string(),
            "OpenAI".to_string(),
            "".to_string(),
        ];
        let normalized = normalize_patterns(patterns);
        assert_eq!(normalized, vec!["claude".to_string(), "openai".to_string()]);
    }

    #[test]
    fn merge_mode_extends_defaults() {
        let config = ProvidersConfig {
            mode: Some("merge".to_string()),
            anthropic: Some(vec!["custom".to_string()]),
            openai: None,
            google: None,
        };
        let mut matcher = ProviderMatcher::default();
        apply_provider_config(&mut matcher, config).expect("config should apply");
        assert!(matcher.anthropic.contains(&"claude".to_string()));
        assert!(matcher.anthropic.contains(&"custom".to_string()));
        assert!(matcher.openai.contains(&"codex".to_string()));
    }

    #[test]
    fn replace_mode_overrides_defaults() {
        let config = ProvidersConfig {
            mode: Some("replace".to_string()),
            anthropic: Some(vec!["only".to_string()]),
            openai: None,
            google: None,
        };
        let mut matcher = ProviderMatcher::default();
        apply_provider_config(&mut matcher, config).expect("config should apply");
        assert_eq!(matcher.anthropic, vec!["only".to_string()]);
        assert!(matcher.openai.is_empty());
        assert!(matcher.google.is_empty());
    }

    #[test]
    fn provider_matcher_uses_custom_patterns() {
        let matcher = ProviderMatcher {
            anthropic: vec!["alpha".to_string()],
            openai: vec!["beta".to_string()],
            google: vec!["gamma".to_string()],
        };
        assert_eq!(
            provider_from_text("beta-runner", "", &matcher),
            Provider::OpenAI
        );
    }

    #[test]
    fn merge_mode_preserves_unspecified_providers() {
        // When merging, providers not mentioned in config should keep defaults
        let config = ProvidersConfig {
            mode: Some("merge".to_string()),
            anthropic: Some(vec!["acme-claude".to_string()]),
            openai: None, // Should keep default "codex", "openai"
            google: None, // Should keep default "gemini", "google"
        };
        let mut matcher = ProviderMatcher::default();
        apply_provider_config(&mut matcher, config).expect("config should apply");
        // anthropic should have both default + custom
        assert!(matcher.anthropic.contains(&"claude".to_string()));
        assert!(matcher.anthropic.contains(&"acme-claude".to_string()));
        // openai and google should have defaults
        assert!(matcher.openai.contains(&"codex".to_string()));
        assert!(matcher.google.contains(&"gemini".to_string()));
    }

    #[test]
    fn invalid_mode_returns_error() {
        let config = ProvidersConfig {
            mode: Some("invalid".to_string()),
            anthropic: None,
            openai: None,
            google: None,
        };
        let mut matcher = ProviderMatcher::default();
        let result = apply_provider_config(&mut matcher, config);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("Invalid providers.mode"));
    }

    #[test]
    fn empty_patterns_are_filtered_out() {
        let config = ProvidersConfig {
            mode: Some("replace".to_string()),
            anthropic: Some(vec!["valid".to_string(), "".to_string(), "  ".to_string()]),
            openai: None,
            google: None,
        };
        let mut matcher = ProviderMatcher::default();
        apply_provider_config(&mut matcher, config).expect("config should apply");
        assert_eq!(matcher.anthropic, vec!["valid".to_string()]);
    }

    #[test]
    fn provider_from_text_returns_unknown_for_no_match() {
        let matcher = ProviderMatcher::default();
        assert_eq!(
            provider_from_text("random-process", "/usr/bin/random", &matcher),
            Provider::Unknown
        );
    }

    #[test]
    fn csv_escape_quotes_and_commas() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_escape("line1\nline2"), "\"line1\nline2\"");
        assert_eq!(csv_escape(""), "");
    }

    #[test]
    fn glob_to_sql_like_converts_wildcards() {
        assert_eq!(glob_to_sql_like("api.*"), "api.%");
        assert_eq!(glob_to_sql_like("a?c"), "a_c");
        assert_eq!(glob_to_sql_like("100%"), "100\\%");
        assert_eq!(glob_to_sql_like("x_y"), "x\\_y");
    }

    #[test]
    fn validate_fields_rejects_unknown() {
        let fields = vec!["ts".to_string(), "nope".to_string()];
        assert!(validate_fields(&fields).is_err());
    }

    #[test]
    fn truncate_ancestry_list_limits_depth() {
        let list = vec![
            "a(1)".to_string(),
            "b(2)".to_string(),
            "c(3)".to_string(),
            "d(4)".to_string(),
            "e(5)".to_string(),
            "f(6)".to_string(),
        ];
        let truncated = truncate_ancestry_list(&list);
        assert_eq!(
            truncated,
            vec!["...".to_string(), "e(5)".to_string(), "f(6)".to_string()]
        );
    }

    #[test]
    fn provider_from_text_matches_case_insensitive() {
        let matcher = ProviderMatcher::default();
        assert_eq!(
            provider_from_text("CLAUDE", "/usr/bin/CLAUDE", &matcher),
            Provider::Anthropic
        );
        assert_eq!(
            provider_from_text("Codex", "/usr/bin/Codex", &matcher),
            Provider::OpenAI
        );
    }

    #[test]
    fn build_summary_query_includes_filters() {
        let filter = ReportFilter {
            run_id: Some("run-1".to_string()),
            since: Some("2026-01-01T00:00:00Z".to_string()),
            until: Some("2026-01-02T00:00:00Z".to_string()),
        };
        let (sql, params) = build_summary_query(&filter, true, "event IN ('connect','close')");
        assert!(sql.contains("run_id = ?"));
        assert!(sql.contains("rano_utc(ts) >= rano_utc(?)"));
        assert!(sql.contains("rano_utc(ts) < rano_utc(?)"));
        assert_eq!(
            params,
            vec![
                "run-1".to_string(),
                "2026-01-01T00:00:00Z".to_string(),
                "2026-01-02T00:00:00Z".to_string()
            ]
        );
    }

    #[test]
    fn build_domains_query_limits_and_filters() {
        let filter = ReportFilter {
            run_id: Some("run-2".to_string()),
            since: None,
            until: None,
        };
        let (sql, params) = build_domains_query(&filter, 5, "event IN ('connect','close')", true);
        assert!(sql.contains("run_id = ?"));
        assert!(sql.contains("LIMIT 5"));
        assert_eq!(params, vec!["run-2".to_string()]);
    }

    #[test]
    fn parse_time_filter_accepts_rfc3339_and_date() {
        let rfc = Some("2026-01-17T12:00:00Z".to_string());
        let parsed = parse_time_filter(&rfc).expect("rfc3339 should parse");
        assert_eq!(parsed, Some("2026-01-17T12:00:00.000000000Z".to_string()));

        let date = Some("2026-01-17".to_string());
        let parsed = parse_time_filter(&date).expect("date should parse");
        assert_eq!(parsed, Some("2026-01-17T00:00:00.000000000Z".to_string()));
    }

    #[test]
    fn parse_time_filter_accepts_relative() {
        let rel = Some("1h".to_string());
        let parsed = parse_time_filter(&rel).expect("relative should parse");
        let value = parsed.expect("relative should return value");
        assert!(value.contains('T'));
        assert!(value.ends_with('Z'));
    }

    #[test]
    fn parse_time_filter_rejects_invalid() {
        let invalid = Some("oops".to_string());
        assert!(parse_time_filter(&invalid).is_err());
    }

    #[test]
    fn utc_calendar_offsets_and_nanoseconds_preserve_exact_instants() {
        assert_eq!(calendar_days(1970, 1, 1), 0);
        assert_eq!(
            parse_utc_timestamp("1969-12-31T23:59:59Z").unwrap(),
            (-1, 0)
        );
        for (input, expected) in [
            ("2000-02-29", "2000-02-29T00:00:00.000000000Z"),
            (
                "2024-03-01T00:15:00+01:00",
                "2024-02-29T23:15:00.000000000Z",
            ),
            (
                "2026-01-01t00:00:00.123456789+02:30",
                "2025-12-31T21:30:00.123456789Z",
            ),
            (
                "2025-12-31T23:30:00.5-01:00",
                "2026-01-01T00:30:00.500000000Z",
            ),
            ("0000-02-29T00:00:00z", "0000-02-29T00:00:00.000000000Z"),
            (
                "9999-12-31T23:59:59.999999999Z",
                "9999-12-31T23:59:59.999999999Z",
            ),
        ] {
            assert_eq!(normalize_utc_timestamp(input).unwrap(), expected);
        }
        assert_eq!(
            format_session_duration("1969-12-31T23:59:59.9Z", "1970-01-01T00:00:01.1Z"),
            Some("1s".to_string())
        );
        assert_eq!(
            format_session_duration("2026-01-01T12:00:00+02:00", "2026-01-01T10:00:01Z"),
            Some("1s".to_string())
        );
    }

    #[test]
    fn malformed_calendar_and_duration_bounds_fail_without_panicking() {
        for input in [
            "2026-99-99",
            "1900-02-29",
            "2023-02-29",
            "2026-04-31",
            "2026-01-00",
            "2026-01-01T24:00:00Z",
            "2026-01-01T12:60:00Z",
            "2026-01-01T12:00:60Z",
            "2026-01-01T12:00:00-00:00",
            "2026-01-01T12:00:00+24:00",
            "2026-01-01T12:00:00",
            "2026-01-01T12:00:00.Z",
            "2026-01-01T12:00:00.1234567890Z",
            "2026-01-01T12:00:00Zjunk",
            "雪雪雪雪雪雪雪",
            "0000-01-01T00:00:00+01:00",
            "9999-12-31T23:59:59-01:00",
        ] {
            assert!(normalize_utc_timestamp(input).is_err(), "accepted {input}");
        }
        for input in [
            "18446744073709551615w",
            "18446744073709551615m",
            "99999999999999999999h",
            "999999999999d",
            "+1h",
        ] {
            assert!(
                parse_time_filter(&Some(input.to_string())).is_err(),
                "accepted {input}"
            );
        }
        let same = Some("2026-01-01T00:00:00.000000000Z".to_string());
        assert!(validate_time_range(&same, &same).is_err());
        assert!(
            validate_time_range(&Some("2026-02-01T00:00:00.000000000Z".to_string()), &same)
                .is_err()
        );
        assert!(validate_time_range(&same, &None).is_ok());
    }

    #[test]
    fn normalized_sql_filters_keep_inclusive_start_exclusive_end_and_fraction_order() {
        let mut conn = setup_test_db();
        let rows = [
            create_test_event(
                "2026-01-01T01:00:00.000000001+01:00",
                "connect",
                Provider::Anthropic,
            ),
            create_test_event(
                "2026-01-01T00:00:00.000000002Z",
                "connect",
                Provider::OpenAI,
            ),
            create_test_event(
                "2025-12-31T19:00:00.000000003-05:00",
                "close",
                Provider::Anthropic,
            ),
        ];
        write_sqlite_batch(&mut conn, &rows).unwrap();
        let filter = ReportFilter {
            run_id: Some("test-run".to_string()),
            since: Some("2026-01-01T00:00:00.000000001Z".to_string()),
            until: Some("2026-01-01T00:00:00.000000003Z".to_string()),
        };
        let result = query_summary(&conn, &filter).unwrap();
        assert_eq!(
            (result.total_events, result.connects, result.closes),
            (2, 2, 0)
        );
        let export_filter = ExportFilter {
            run_id: filter.run_id,
            since: None,
            until: None,
            providers: Vec::new(),
            domain_patterns: Vec::new(),
        };
        let (sql, params) = build_export_query(&export_filter, &["ts".to_string()]);
        let mut stmt = conn.prepare(&sql).unwrap();
        let times: Vec<String> = stmt
            .query_map(params![params[0]], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            times,
            rows.iter().map(|row| row.ts.clone()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn report_insights_use_utc_bins_close_durations_and_carried_window_balance() {
        let mut conn = setup_test_db();
        let cases = [
            (
                "2026-01-01T00:59:59Z",
                "connect",
                Provider::Anthropic,
                "a.test",
                "1.1.1.1",
                Some(999_000),
            ),
            (
                "2026-01-01T01:00:00Z",
                "connect",
                Provider::OpenAI,
                "b.test",
                "2.2.2.2",
                None,
            ),
            (
                "2026-01-01T02:00:00+01:00",
                "close",
                Provider::Anthropic,
                "a.test",
                "1.1.1.1",
                Some(0),
            ),
            (
                "2026-01-01T01:00:01Z",
                "connect",
                Provider::Anthropic,
                "c.test",
                "1.1.1.1",
                None,
            ),
            (
                "2026-01-01T01:00:02Z",
                "close",
                Provider::OpenAI,
                "b.test",
                "2.2.2.2",
                Some(1000),
            ),
            (
                "2026-01-01T01:00:03Z",
                "close",
                Provider::Anthropic,
                "c.test",
                "1.1.1.1",
                Some(2000),
            ),
        ];
        let events: Vec<_> = cases
            .into_iter()
            .map(|(ts, kind, provider, domain, ip, duration)| {
                let mut event = create_test_event(ts, kind, provider);
                event.domain = Some(domain.to_string());
                event.key.remote_ip = ip.parse().unwrap();
                event.duration_ms = duration;
                event
            })
            .collect();
        write_sqlite_batch(&mut conn, &events).unwrap();
        let filter = ReportFilter {
            run_id: Some("test-run".to_string()),
            since: None,
            until: None,
        };
        let summary = query_summary(&conn, &filter).unwrap();
        assert_eq!(
            (summary.total_events, summary.connects, summary.closes),
            (6, 3, 3)
        );
        assert_eq!(
            (
                summary.avg_duration_ms,
                summary.max_duration_ms,
                summary.duration_samples
            ),
            (Some(1000.0), Some(2000), 3)
        );
        assert_eq!(summary.peak_active, Some(2));
        assert_eq!(summary.peak_unavailable, None);
        let (hours, unbucketed) = query_hourly_activity(&conn, &filter).unwrap();
        assert_eq!(unbucketed, 0);
        assert_eq!(hours.len(), 2);
        assert_eq!(hours[0].hour, "2026-01-01T00:00:00Z");
        assert_eq!(hours[0].providers["anthropic"], 1);
        assert_eq!(hours[1].hour, "2026-01-01T01:00:00Z");
        assert_eq!(hours[1].providers["anthropic"], 3);
        assert_eq!(hours[1].providers["openai"], 2);
        let providers = query_providers(&conn, &filter).unwrap();
        assert_eq!(
            (
                providers[0].provider.as_str(),
                providers[0].domains,
                providers[0].ips
            ),
            ("anthropic", 2, 1)
        );
        let clipped = ReportFilter {
            run_id: filter.run_id.clone(),
            since: Some("2026-01-01T01:00:02Z".to_string()),
            until: Some("2026-01-01T01:00:04Z".to_string()),
        };
        let summary = query_summary(&conn, &clipped).unwrap();
        assert_eq!(
            (summary.connects, summary.closes, summary.peak_active),
            (0, 2, Some(2))
        );
        assert_eq!(
            (summary.avg_duration_ms, summary.duration_samples),
            (Some(1500.0), 2)
        );
        let no_close = ReportFilter {
            run_id: filter.run_id.clone(),
            since: Some("2026-01-01T00:59:59Z".to_string()),
            until: Some("2026-01-01T01:00:00Z".to_string()),
        };
        let summary = query_summary(&conn, &no_close).unwrap();
        assert_eq!(
            (
                summary.avg_duration_ms,
                summary.max_duration_ms,
                summary.duration_samples,
                summary.peak_active
            ),
            (None, None, 0, Some(1))
        );
        let zero = ReportFilter {
            run_id: filter.run_id,
            since: Some("2026-01-01T01:00:00Z".to_string()),
            until: Some("2026-01-01T01:00:01Z".to_string()),
        };
        let summary = query_summary(&conn, &zero).unwrap();
        assert_eq!(
            (
                summary.avg_duration_ms,
                summary.max_duration_ms,
                summary.duration_samples
            ),
            (Some(0.0), Some(0), 1)
        );
    }

    #[test]
    fn report_peak_does_not_add_runs_or_invent_missing_history() {
        let mut conn = setup_test_db();
        let mut events = Vec::new();
        for (run, count) in [("first", 2), ("second", 3)] {
            for _ in 0..count {
                let mut event =
                    create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Anthropic);
                event.run_id = run.to_string();
                events.push(event);
            }
        }
        write_sqlite_batch(&mut conn, &events).unwrap();
        let filter = ReportFilter {
            run_id: None,
            since: None,
            until: None,
        };
        assert_eq!(
            query_observed_peak(&conn, &filter).unwrap(),
            (Some(3), None)
        );
        let mut orphan = create_test_event("2026-01-01T00:00:01Z", "close", Provider::OpenAI);
        orphan.run_id = "orphan".to_string();
        write_sqlite_batch(&mut conn, &[orphan]).unwrap();
        assert_eq!(
            query_observed_peak(&conn, &filter).unwrap(),
            (None, Some("unmatched_close_in_history"))
        );
        let empty = ReportFilter {
            run_id: Some("empty".to_string()),
            since: None,
            until: None,
        };
        assert_eq!(
            query_observed_peak(&conn, &empty).unwrap(),
            (None, Some("no_selected_endpoint_events"))
        );
    }

    #[test]
    fn report_ranks_ties_stably_and_invalid_time_duration_remain_explicit() {
        let mut conn = setup_test_db();
        let mut events = Vec::new();
        for (domain, ip, provider) in [
            ("z.test", "2.2.2.2", Provider::OpenAI),
            ("a.test", "1.1.1.1", Provider::Anthropic),
        ] {
            let mut event = create_test_event("2026-01-01T00:00:00Z", "connect", provider);
            event.domain = Some(domain.to_string());
            event.key.remote_ip = ip.parse().unwrap();
            events.push(event);
        }
        write_sqlite_batch(&mut conn, &events).unwrap();
        let filter = ReportFilter {
            run_id: Some("test-run".to_string()),
            since: None,
            until: None,
        };
        assert_eq!(
            query_providers(&conn, &filter).unwrap()[0].provider,
            "anthropic"
        );
        assert_eq!(
            query_top_domains(&conn, &filter, 10).unwrap()[0].domain,
            "a.test"
        );
        assert_eq!(query_top_ips(&conn, &filter, 10).unwrap()[0].ip, "1.1.1.1");
        conn.execute("INSERT INTO events(ts,run_id,event,provider,duration_ms) VALUES('invalid-time','test-run','close','anthropic',-1)",[]).unwrap();
        let summary = query_summary(&conn, &filter).unwrap();
        assert_eq!(
            (
                summary.avg_duration_ms,
                summary.max_duration_ms,
                summary.duration_samples
            ),
            (None, None, 0)
        );
        assert_eq!(summary.peak_unavailable, Some("invalid_event_timestamps"));
        assert_eq!(query_hourly_activity(&conn, &filter).unwrap().1, 1);
    }

    #[test]
    fn latest_empty_metadata_wins_over_later_old_events_and_names_resolve() {
        let mut conn = setup_test_db();
        let mut older = RunContext::new(&MonitorArgs::default(), "off", None);
        older.run_id = "older".to_string();
        older.start_ts = "2026-01-01T23:00:00-01:00".to_string();
        older.session_name = "old-name".to_string();
        insert_session(&mut conn, &older).unwrap();
        let mut newer = older.clone();
        newer.run_id = "empty".to_string();
        newer.start_ts = "2026-01-02T01:00:00Z".to_string();
        newer.session_name = "empty-name".to_string();
        insert_session(&mut conn, &newer).unwrap();
        let mut event = create_test_event("2026-01-03T00:00:00Z", "connect", Provider::Anthropic);
        event.run_id = older.run_id;
        write_sqlite_batch(&mut conn, &[event]).unwrap();
        assert_eq!(
            find_latest_session(&conn).unwrap().as_deref(),
            Some("empty")
        );
        assert_eq!(
            resolve_session_reference(&conn, "empty-name").unwrap(),
            "empty"
        );
        let status = get_status_data(&conn).unwrap();
        assert_eq!(status.session_name.as_deref(), Some("empty-name"));
        assert_eq!((status.total, status.active), (0, 0));
        assert!(compute_session_diff(&conn, "old-name", "empty-name", 10.0).is_ok());
        assert!(resolve_session_reference(&conn, "missing").is_err());
        newer.run_id = "duplicate".to_string();
        insert_session(&mut conn, &newer).unwrap();
        let error = resolve_session_reference(&conn, "empty-name").unwrap_err();
        assert!(
            error.contains("Ambiguous") && error.contains("duplicate") && error.contains("empty")
        );
        assert_eq!(
            find_latest_session(&conn).unwrap().as_deref(),
            Some("empty")
        );
    }

    #[test]
    fn status_counts_mixed_case_providers_and_unknowns_in_one_session() {
        let mut conn = setup_test_db();
        let ctx = RunContext::new(&MonitorArgs::default(), "off", None);
        insert_session(&mut conn, &ctx).unwrap();
        for (provider, event) in [
            ("OpenAI", "connect"),
            ("openai", "connect"),
            ("anthropic", "connect"),
            ("custom", "connect"),
            ("unknown", "connect"),
            ("openai", "close"),
        ] {
            conn.execute(
                "INSERT INTO events(ts,run_id,event,provider) VALUES(?1,?2,?3,?4)",
                params![ctx.start_ts, ctx.run_id, event, provider],
            )
            .unwrap();
        }
        let data = get_status_data(&conn).unwrap();
        assert_eq!(
            (data.total, data.openai, data.anthropic, data.google),
            (5, 2, 1, 0)
        );
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn current_status_requires_fresh_alive_identity_and_keeps_history_after_end() {
        let mut conn = setup_test_db();
        let mut ctx = RunContext::new(&MonitorArgs::default(), "off", None);
        ctx.run_id = "current".to_string();
        insert_session(&mut conn, &ctx).unwrap();
        let mut event = create_test_event(&ctx.start_ts, "connect", Provider::Anthropic);
        event.run_id = ctx.run_id.clone();
        write_sqlite_batch(&mut conn, &[event]).unwrap();
        let counters = SqliteCounters::default();
        let poll = SessionPoll {
            run_id: ctx.run_id.clone(),
            ts: now_rfc3339(),
            active: 7,
            valid: true,
            domain_mode: "off".to_string(),
        };
        publish_session_poll(&mut conn, &poll, &counters, None);
        let status = get_status_data(&conn).unwrap();
        assert_eq!(
            (status.active, status.total, status.state),
            (7, 1, Some("fresh"))
        );
        conn.execute(
            "UPDATE sessions SET last_poll_ts='1970-01-01T00:00:00Z'",
            [],
        )
        .unwrap();
        assert_eq!(get_status_data(&conn).unwrap().state, Some("stale"));
        publish_session_poll(&mut conn, &poll, &counters, None);
        conn.execute("UPDATE sessions SET observer_start_time='0'", [])
            .unwrap();
        assert_eq!(get_status_data(&conn).unwrap().active, 0);
        conn.execute(
            "UPDATE sessions SET observer_start_time=?1,poll_valid=0",
            [ctx.observer.unwrap().start_time.to_string()],
        )
        .unwrap();
        assert_eq!(get_status_data(&conn).unwrap().state, Some("degraded"));
        finalize_session(&mut conn, &ctx.run_id, 1, 0, &counters.outcome()).unwrap();
        let status = get_status_data(&conn).unwrap();
        assert_eq!(
            (status.active, status.total, status.state),
            (0, 1, Some("ended"))
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM events WHERE event='close'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn missing_poll_metadata_and_nonfinite_diff_thresholds_are_explicit() {
        let mut conn = setup_test_db();
        let counters = SqliteCounters::default();
        publish_session_poll(
            &mut conn,
            &SessionPoll {
                run_id: "absent".to_string(),
                ts: now_rfc3339(),
                active: 1,
                valid: true,
                domain_mode: "off".to_string(),
            },
            &counters,
            None,
        );
        let outcome = counters.outcome();
        assert!(outcome.failed);
        assert_eq!(outcome.metadata_lost, 1);
        assert_eq!(outcome.observed, 0);
        for threshold in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(compute_session_diff(&conn, "old", "new", threshold).is_err());
        }
        let mut event = create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Anthropic);
        event.run_id = "same".to_string();
        write_sqlite_batch(&mut conn, &[event]).unwrap();
        assert!(
            compute_session_diff(&conn, "same", "same", 0.0)
                .unwrap()
                .changed_domains
                .is_empty()
        );
    }

    #[test]
    fn session_diff_keeps_one_snapshot_while_another_connection_commits() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("diff.sqlite");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE sessions(run_id TEXT PRIMARY KEY);
                 INSERT INTO sessions VALUES('same');
                 CREATE TABLE observed_events(run_id TEXT,domain TEXT,comm TEXT,provider TEXT);
                 INSERT INTO observed_events VALUES('same','before.test','claude','anthropic');
                 CREATE VIEW events AS SELECT run_id,'connect' AS event,diff_read(domain) AS domain,comm,provider FROM observed_events;",
            )
            .unwrap();
        let reader = Connection::open(&path).unwrap();
        let (request, requested) = mpsc::channel();
        let (finished, complete) = mpsc::channel();
        let writer_thread = std::thread::spawn(move || {
            requested.recv_timeout(Duration::from_secs(5)).unwrap();
            writer
                .execute(
                    "INSERT INTO observed_events VALUES('same','during.test','codex','openai')",
                    [],
                )
                .unwrap();
            finished.send(()).unwrap();
        });
        // The view is a deterministic synchronization seam: commit through a
        // separate real WAL connection while the first domain query is reading.
        // Subsequent domain/process/provider queries must retain that snapshot.
        let notified = AtomicBool::new(false);
        reader
            .create_scalar_function(
                "diff_read",
                1,
                rusqlite::functions::FunctionFlags::SQLITE_UTF8,
                move |context| {
                    if !notified.swap(true, Ordering::SeqCst) {
                        request
                            .send(())
                            .map_err(|error| rusqlite::Error::UserFunctionError(Box::new(error)))?;
                        complete
                            .recv_timeout(Duration::from_secs(5))
                            .map_err(|error| rusqlite::Error::UserFunctionError(Box::new(error)))?;
                    }
                    context.get::<String>(0)
                },
            )
            .unwrap();
        let result = compute_session_diff(&reader, "same", "same", 0.0).unwrap();
        writer_thread.join().unwrap();
        assert!(result.new_domains.is_empty(), "{:?}", result.new_domains);
        assert!(result.removed_domains.is_empty());
        assert!(result.changed_domains.is_empty());
        assert!(result.new_processes.is_empty());
        assert!(result.removed_processes.is_empty());
        assert!(result.provider_changes.is_empty());
        assert_eq!(
            reader
                .query_row("SELECT COUNT(*) FROM observed_events", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            2,
            "the concurrent commit must become visible after the diff completes"
        );
    }

    #[test]
    fn export_cancellation_flushes_partial_records_and_returns_failure() {
        struct CancelAfterWrite<'a> {
            bytes: Vec<u8>,
            writes_left: usize,
            running: &'a AtomicBool,
            flushed: bool,
        }
        impl Write for CancelAfterWrite<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.bytes.extend_from_slice(bytes);
                self.writes_left -= 1;
                if self.writes_left == 0 {
                    self.running.store(false, Ordering::SeqCst);
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                self.flushed = true;
                Ok(())
            }
        }

        let conn = setup_test_db();
        conn.execute_batch(
            "INSERT INTO events(ts,event,provider) VALUES \
             ('2026-01-01T00:00:00Z','connect','anthropic'), \
             ('2026-01-01T00:00:01Z','close','anthropic');",
        )
        .unwrap();
        let fields = vec!["event".to_string()];
        for (format, writes_left, expected) in [
            (ExportFormat::Csv, 2, "event\r\nconnect\r\n"),
            (ExportFormat::Jsonl, 1, "{\"event\":\"connect\"}\n"),
        ] {
            let running = AtomicBool::new(true);
            let mut writer = CancelAfterWrite {
                bytes: Vec::new(),
                writes_left,
                running: &running,
                flushed: false,
            };
            let mut stmt = conn
                .prepare("SELECT event FROM events ORDER BY id")
                .unwrap();
            let mut rows = stmt.query([]).unwrap();
            let error = write_export_rows(&mut rows, &fields, format, false, &mut writer, &running)
                .unwrap_err();
            assert_eq!(error, "Export interrupted; output may be partial");
            assert_eq!(writer.bytes, expected.as_bytes());
            assert!(
                writer.flushed,
                "cancelled output must retain complete buffered rows"
            );

            let mut stmt = conn
                .prepare("SELECT event FROM events ORDER BY id")
                .unwrap();
            let mut rows = stmt.query([]).unwrap();
            let mut untouched = Vec::new();
            assert!(
                write_export_rows(&mut rows, &fields, format, false, &mut untouched, &running)
                    .is_err()
            );
            assert!(
                untouched.is_empty(),
                "pre-cancelled export must not emit a header"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn export_output_keeps_partial_write_counts_and_first_failure_after_reader_resumes() {
        use std::io::Read;

        let (mut reader, output) = monitor_test_pipe();
        let original_flags = monitor_test_fd_flags(&output);
        let running = AtomicBool::new(false);
        let mut writer = ExportOutput {
            file: Some(output),
            running: &running,
            failure: None,
        };
        let bytes = vec![b'x'; 1024 * 1024];
        let accepted = writer.write(&bytes).unwrap();
        assert!(accepted > 0 && accepted < bytes.len());
        assert!(writer.failure.is_none());
        assert_eq!(
            monitor_test_fd_flags(writer.file.as_ref().unwrap()),
            original_flags
        );
        let error = writer.write(&bytes[accepted..]).unwrap_err();
        assert!(error.to_string().contains("output blocked during shutdown"));
        assert!(writer.failure.is_some());
        let flags = monitor_test_fd_flags(&reader);
        // SAFETY: this test exclusively owns the live pipe reader.
        assert_eq!(
            unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        let mut partial = Vec::new();
        let drained = reader.read_to_end(&mut partial).unwrap_err();
        assert_eq!(drained.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(partial, bytes[..accepted]);

        // The consumer has freed the pipe, but a failed export must not
        // resume writing or discard the original error during final flush.
        let retry_error = writer.write(&bytes[accepted..]).unwrap_err();
        assert_eq!(retry_error.kind(), error.kind());
        assert_eq!(retry_error.to_string(), error.to_string());
        let flush_error = writer.flush().unwrap_err();
        assert_eq!(flush_error.kind(), error.kind());
        assert_eq!(flush_error.to_string(), error.to_string());
        drop(writer);
        let mut replayed = Vec::new();
        reader.read_to_end(&mut replayed).unwrap();
        assert!(replayed.is_empty(), "failed export replayed partial bytes");
    }

    #[test]
    fn export_cancellation_interrupts_sql_work_before_first_row() {
        let mut conn = setup_test_db();
        conn.execute_batch(
            "WITH RECURSIVE source(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM source WHERE n<10000) \
             INSERT INTO events(ts,event,provider) \
             SELECT '2026-01-01T00:00:00Z','connect','anthropic' FROM source;",
        )
        .unwrap();

        for sql in [
            "SELECT event FROM events ORDER BY rano_utc(ts),id",
            // LOWER matches the export's actual provider filter and avoids an
            // index-only empty result: every stored row must be inspected, but
            // none reaches either the timestamp function or the row writer.
            "SELECT event FROM events WHERE LOWER(provider)='absent' ORDER BY rano_utc(ts),id",
        ] {
            let running = Arc::new(AtomicBool::new(true));
            let callbacks = Arc::new(AtomicU64::new(0));
            let query_running = running.clone();
            let query_callbacks = callbacks.clone();
            configure_export_cancellation(&mut conn, move || {
                if query_callbacks.fetch_add(1, Ordering::SeqCst) == 1 {
                    query_running.store(false, Ordering::SeqCst);
                }
                query_running.load(Ordering::SeqCst)
            })
            .unwrap();

            {
                let mut stmt = conn.prepare(sql).unwrap();
                let mut rows = stmt.query([]).unwrap();
                let mut output = Vec::new();
                let error = write_export_rows(
                    &mut rows,
                    &["event".to_string()],
                    ExportFormat::Jsonl,
                    true,
                    &mut output,
                    &running,
                )
                .unwrap_err();
                assert_eq!(error, "Export interrupted; output may be partial");
                assert!(
                    output.is_empty(),
                    "cancelled SQL must not return a data row"
                );
            }
            assert_eq!(callbacks.load(Ordering::SeqCst), 2);
            conn.progress_handler(0, None::<fn() -> bool>).unwrap();
        }
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM events", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            10000,
            "cancellation must not modify the archive"
        );
    }

    #[test]
    fn export_checks_cancellation_after_final_flush_and_keeps_write_errors() {
        struct CancelOnFlush<'a>(&'a AtomicBool);
        impl Write for CancelOnFlush<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                self.0.store(false, Ordering::SeqCst);
                Ok(())
            }
        }
        struct BrokenPipe;
        impl Write for BrokenPipe {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "closed export pipe",
                ))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let conn = setup_test_db();
        let mut stmt = conn.prepare("SELECT event FROM events").unwrap();
        let mut rows = stmt.query([]).unwrap();
        let running = AtomicBool::new(true);
        let error = write_export_rows(
            &mut rows,
            &["event".to_string()],
            ExportFormat::Csv,
            false,
            &mut CancelOnFlush(&running),
            &running,
        )
        .unwrap_err();
        assert_eq!(error, "Export interrupted; output may be partial");

        let mut stmt = conn.prepare("SELECT event FROM events").unwrap();
        let mut rows = stmt.query([]).unwrap();
        let error = write_export_rows(
            &mut rows,
            &["event".to_string()],
            ExportFormat::Csv,
            false,
            &mut BrokenPipe,
            &AtomicBool::new(true),
        )
        .unwrap_err();
        assert_eq!(error, "Write error: closed export pipe");

        let mut stmt = conn.prepare("SELECT event FROM events").unwrap();
        let mut rows = stmt.query([]).unwrap();
        let mut output = Vec::new();
        write_export_rows(
            &mut rows,
            &["event".to_string()],
            ExportFormat::Csv,
            false,
            &mut output,
            &AtomicBool::new(true),
        )
        .unwrap();
        assert_eq!(output, b"event\r\n");
    }

    #[test]
    #[cfg(unix)]
    fn export_stalled_pipe_cancels_without_reader_progress_and_keeps_small_rows_intact() {
        use std::io::Read;

        let conn = setup_test_db();
        conn.execute_batch(
            "WITH RECURSIVE source(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM source WHERE n<10000) \
             INSERT INTO events(ts,event,provider,cmdline) \
             SELECT '2026-01-01T00:00:00Z','connect','anthropic','retained row' FROM source;",
        )
        .unwrap();
        let fields = vec!["event".to_string(), "cmdline".to_string()];
        for (format, record) in [
            (ExportFormat::Csv, "connect,retained row\r\n"),
            (
                ExportFormat::Jsonl,
                "{\"cmdline\":\"retained row\",\"event\":\"connect\"}\n",
            ),
        ] {
            let (reader, output) = monitor_test_pipe();
            let running = Arc::new(AtomicBool::new(true));
            let shutdown = Arc::clone(&running);
            let (ready_tx, ready_rx) = mpsc::channel();
            let (finished_tx, finished_rx) = mpsc::channel();
            let release_reader = std::thread::spawn(move || {
                ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
                let returned_before_shutdown =
                    finished_rx.recv_timeout(Duration::from_millis(75)).is_ok();
                shutdown.store(false, Ordering::SeqCst);
                let forced_close = !returned_before_shutdown
                    && finished_rx.recv_timeout(Duration::from_secs(2)).is_err();
                // Only release a stalled regression. A passing export must
                // terminate while its reader remains open and consumes nothing.
                let reader = if forced_close { None } else { Some(reader) };
                (returned_before_shutdown, forced_close, reader)
            });
            let mut writer = ExportOutput {
                file: Some(output),
                running: &running,
                failure: None,
            };
            let mut statement = conn
                .prepare("SELECT event,cmdline FROM events ORDER BY id")
                .unwrap();
            let mut rows = statement.query([]).unwrap();
            ready_tx.send(()).unwrap();
            let result = write_export_rows(&mut rows, &fields, format, true, &mut writer, &running);
            let _ = finished_tx.send(());
            let (returned_before_shutdown, forced_close, reader) = release_reader.join().unwrap();
            assert!(
                !returned_before_shutdown,
                "normal backpressure was discarded"
            );
            assert!(!forced_close, "cancellation required reader progress");
            assert_eq!(
                result.unwrap_err(),
                "Export interrupted; output may be partial"
            );
            drop(writer);
            let mut bytes = Vec::new();
            reader.unwrap().read_to_end(&mut bytes).unwrap();
            assert!(!bytes.is_empty(), "the export must have written real rows");
            assert!(bytes.len() < record.len() * 10000);
            let mut records = bytes.chunks_exact(record.len());
            assert!(records.all(|row| row == record.as_bytes()));
            assert!(records.remainder().is_empty(), "a small row was truncated");
        }
    }

    #[test]
    #[cfg(unix)]
    fn export_regular_file_flushes_buffered_records_after_cancellation() {
        let destination = NamedTempFile::new().unwrap();
        let running = AtomicBool::new(true);
        let mut writer = BufWriter::new(ExportOutput {
            file: Some(destination.reopen().unwrap()),
            running: &running,
            failure: None,
        });
        writer.write_all(b"{\"event\":\"connect\"}\n").unwrap();
        assert!(fs::read(destination.path()).unwrap().is_empty());
        running.store(false, Ordering::SeqCst);
        writer.flush().unwrap();
        assert_eq!(
            fs::read(destination.path()).unwrap(),
            b"{\"event\":\"connect\"}\n"
        );
    }

    #[test]
    #[cfg(unix)]
    fn export_fifo_without_reader_fails_before_waiting_for_a_consumer() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;

        let directory = tempfile::tempdir().unwrap();
        let fifo = directory.path().join("export.fifo");
        let fifo_name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: fifo_name is a valid nul-terminated path in the private fixture.
        assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);
        let output_path = fifo.clone();
        let (result_tx, result_rx) = mpsc::channel();
        let opener = std::thread::spawn(move || {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(false);
            result_tx
                .send(open_output_file(&mut options, &output_path).map(|_| ()))
                .unwrap();
        });
        let result = result_rx.recv_timeout(Duration::from_secs(2));
        let rescue_reader = if result.is_err() {
            Some(
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&fifo)
                    .unwrap(),
            )
        } else {
            None
        };
        opener.join().unwrap();
        assert!(
            rescue_reader.is_none(),
            "opening the FIFO required a reader"
        );
        let error = result.unwrap().unwrap_err();
        assert!(error.to_string().contains("FIFO has no reader"), "{error}");
        assert!(error.to_string().contains("start a reader"), "{error}");
    }

    #[test]
    #[cfg(unix)]
    fn file_export_preserves_database_and_journal_aliases() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("observer.sqlite");
        let mut conn = Connection::open(&database).unwrap();
        init_sqlite(&mut conn).unwrap();
        write_sqlite_batch(
            &mut conn,
            &[create_test_event(
                "2026-01-01T00:00:00Z",
                "connect",
                Provider::Anthropic,
            )],
        )
        .unwrap();
        let wal = directory.path().join("observer.sqlite-wal");
        let shm = directory.path().join("observer.sqlite-shm");
        let journal = directory.path().join("observer.sqlite-journal");
        fs::write(&journal, b"retained rollback journal sentinel").unwrap();
        assert!(
            wal.exists() && shm.exists(),
            "the WAL fixture must be active"
        );
        let source_alias = directory.path().join("source-alias.sqlite");
        symlink(&database, &source_alias).unwrap();

        for source in [&database, &wal, &shm, &journal] {
            let saved = fs::read(source).unwrap();
            let name = source.file_name().unwrap().to_string_lossy();
            let symbolic = directory.path().join(format!("{name}.symlink"));
            let hard = directory.path().join(format!("{name}.hardlink"));
            symlink(source, &symbolic).unwrap();
            fs::hard_link(source, &hard).unwrap();
            for output in [source, &symbolic, &hard] {
                let result = open_export_output(&Some(output.clone()), &source_alias);
                assert!(
                    result.is_err(),
                    "accepted protected output {}",
                    output.display()
                );
                let error = result.err().unwrap();
                assert!(error.contains("SQLite"), "{error}");
                assert_eq!(
                    fs::read(source).unwrap(),
                    saved,
                    "changed {}",
                    source.display()
                );
            }
        }
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM events", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
    }

    #[test]
    #[cfg(unix)]
    fn file_export_rejects_uncreated_sidecars_and_keeps_regular_outputs_working() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("observer.sqlite");
        let conn = Connection::open(&database).unwrap();
        conn.execute_batch(
            "CREATE TABLE retained(value TEXT); INSERT INTO retained VALUES('safe');",
        )
        .unwrap();
        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar = directory.path().join(format!("observer.sqlite{suffix}"));
            let alias = directory.path().join(format!("dangling{suffix}"));
            symlink(&sidecar, &alias).unwrap();
            for output in [&sidecar, &alias] {
                assert!(open_export_output(&Some(output.clone()), &database).is_err());
                assert!(
                    !sidecar.exists(),
                    "created SQLite sidecar {}",
                    sidecar.display()
                );
            }
        }
        let output = directory.path().join("events.csv");
        fs::write(&output, b"replace this longer prior export").unwrap();
        let alias = directory.path().join("export-link.csv");
        symlink(&output, &alias).unwrap();
        let mut writer = open_export_output(&Some(alias), &database).unwrap();
        writer.write_all(b"a,b\r\n1,2\r\n").unwrap();
        writer.flush().unwrap();
        assert_eq!(fs::read(&output).unwrap(), b"a,b\r\n1,2\r\n");
        let fresh = directory.path().join("new.jsonl");
        let mut writer = open_export_output(&Some(fresh.clone()), &database).unwrap();
        writer.write_all(b"{\"event\":\"connect\"}\n").unwrap();
        writer.flush().unwrap();
        assert_eq!(fs::read(&fresh).unwrap(), b"{\"event\":\"connect\"}\n");
        assert_eq!(
            conn.query_row("SELECT value FROM retained", [], |row| row
                .get::<_, String>(0))
                .unwrap(),
            "safe"
        );
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn event_queue_loss_keeps_live_status_degraded_after_writer_recovers() {
        let mut conn = setup_test_db();
        let ctx = RunContext::new(&MonitorArgs::default(), "off", None);
        insert_session(&mut conn, &ctx).unwrap();
        let (sender, receiver) = mpsc::sync_channel(1);
        let counters = Arc::new(SqliteCounters::default());
        let writer = SqliteWriter {
            sender,
            handle: None,
            counters: Arc::clone(&counters),
            drop_state: Mutex::new(DropState {
                last_warn: SystemTime::now(),
                dropped_since_warn: 0,
            }),
            log_writer: None,
        };
        let mut event = create_test_event(&ctx.start_ts, "connect", Provider::Anthropic);
        event.run_id = ctx.run_id.clone();
        writer.enqueue(event.clone());
        event.key.local_port += 1;
        writer.enqueue(event);

        let SqliteMsg::Event(retained) = receiver.try_recv().unwrap() else {
            panic!("expected the retained event");
        };
        flush_sqlite_batch(&mut conn, &[retained], &counters, None);
        // Both heartbeats fit after the writer catches up. Neither may restore
        // a healthy session after the earlier observation was permanently lost.
        for _ in 0..2 {
            writer.publish_poll(&ctx.run_id, 2, true, SystemTime::now(), "off");
            let SqliteMsg::Poll(poll) = receiver.try_recv().unwrap() else {
                panic!("expected the poll state");
            };
            assert!(!poll.valid);
            publish_session_poll(&mut conn, &poll, &counters, None);
            let status = get_status_data(&conn).unwrap();
            assert_eq!(
                (status.active, status.total, status.state),
                (0, 1, Some("degraded"))
            );
        }
        let outcome = counters.outcome();
        assert!(outcome.failed);
        assert_eq!(
            (
                outcome.observed,
                outcome.persisted,
                outcome.queue_lost,
                outcome.write_lost,
                outcome.metadata_lost
            ),
            (2, 1, 1, 0, 0)
        );
        finalize_session(&mut conn, &ctx.run_id, 2, 0, &outcome).unwrap();
        let session = query_session(&conn, &ctx.run_id).unwrap().unwrap();
        let saved = session.sqlite.unwrap();
        assert!(saved.failed);
        assert_eq!(
            (
                saved.observed,
                saved.persisted,
                saved.queue_lost,
                saved.write_lost,
                saved.metadata_lost
            ),
            (2, 1, 1, 0, 0)
        );
        let status = get_status_data(&conn).unwrap();
        assert_eq!(
            (status.active, status.total, status.state),
            (0, 1, Some("ended"))
        );
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn queued_heartbeat_cannot_hide_later_event_queue_loss() {
        let mut conn = setup_test_db();
        let ctx = RunContext::new(&MonitorArgs::default(), "off", None);
        insert_session(&mut conn, &ctx).unwrap();
        let (sender, receiver) = mpsc::sync_channel(1);
        let counters = Arc::new(SqliteCounters::default());
        let writer = SqliteWriter {
            sender,
            handle: None,
            counters: Arc::clone(&counters),
            drop_state: Mutex::new(DropState {
                last_warn: SystemTime::now(),
                dropped_since_warn: 0,
            }),
            log_writer: None,
        };
        writer.publish_poll(&ctx.run_id, 0, true, SystemTime::now(), "off");
        let mut event = create_test_event(&ctx.start_ts, "connect", Provider::Anthropic);
        event.run_id = ctx.run_id.clone();
        writer.enqueue(event);
        let SqliteMsg::Poll(poll) = receiver.try_recv().unwrap() else {
            panic!("expected the earlier poll state");
        };
        assert!(poll.valid, "the heartbeat predates the queue loss");
        publish_session_poll(&mut conn, &poll, &counters, None);
        let status = get_status_data(&conn).unwrap();
        assert_eq!(
            (status.active, status.total, status.state),
            (0, 0, Some("degraded"))
        );
        let outcome = counters.outcome();
        assert_eq!(
            (
                outcome.observed,
                outcome.persisted,
                outcome.queue_lost,
                outcome.write_lost,
                outcome.metadata_lost
            ),
            (1, 0, 1, 0, 0)
        );
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn pending_events_and_recovered_observation_polls_keep_live_status_valid() {
        let mut conn = setup_test_db();
        let ctx = RunContext::new(&MonitorArgs::default(), "off", None);
        insert_session(&mut conn, &ctx).unwrap();
        let (sender, receiver) = mpsc::sync_channel(2);
        let counters = Arc::new(SqliteCounters::default());
        let writer = SqliteWriter {
            sender,
            handle: None,
            counters: Arc::clone(&counters),
            drop_state: Mutex::new(DropState {
                last_warn: SystemTime::now(),
                dropped_since_warn: 0,
            }),
            log_writer: None,
        };
        let mut event = create_test_event(&ctx.start_ts, "connect", Provider::Anthropic);
        event.run_id = ctx.run_id.clone();
        writer.enqueue(event);
        // The accepted event has not reached SQLite yet. That pending work is
        // normal, and must not be confused with a known durability failure.
        writer.publish_poll(&ctx.run_id, 1, true, SystemTime::now(), "off");
        let SqliteMsg::Event(event) = receiver.try_recv().unwrap() else {
            panic!("expected the pending event");
        };
        let SqliteMsg::Poll(poll) = receiver.try_recv().unwrap() else {
            panic!("expected the poll state");
        };
        assert!(poll.valid);
        flush_sqlite_batch(&mut conn, &[event], &counters, None);
        publish_session_poll(&mut conn, &poll, &counters, None);
        let status = get_status_data(&conn).unwrap();
        assert_eq!(
            (status.active, status.total, status.state),
            (1, 1, Some("fresh"))
        );
        // Visibility failures invalidate only their own observations. With no
        // lost durable rows, a later complete poll still restores fresh status.
        for (valid, active, state) in [(false, 0, "degraded"), (true, 1, "fresh")] {
            writer.publish_poll(&ctx.run_id, 1, valid, SystemTime::now(), "off");
            let SqliteMsg::Poll(poll) = receiver.try_recv().unwrap() else {
                panic!("expected the poll state");
            };
            publish_session_poll(&mut conn, &poll, &counters, None);
            let status = get_status_data(&conn).unwrap();
            assert_eq!(
                (status.active, status.total, status.state),
                (active, 1, Some(state))
            );
        }
        let outcome = counters.outcome();
        assert!(!outcome.failed);
        assert_eq!(
            (
                outcome.observed,
                outcome.persisted,
                outcome.queue_lost,
                outcome.write_lost,
                outcome.metadata_lost
            ),
            (1, 1, 0, 0, 0)
        );
    }

    #[test]
    fn poll_publication_preserves_observation_time_and_accounts_metadata_queue_loss() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let counters = Arc::new(SqliteCounters::default());
        let writer = SqliteWriter {
            sender,
            handle: None,
            counters: counters.clone(),
            drop_state: Mutex::new(DropState {
                last_warn: SystemTime::now(),
                dropped_since_warn: 0,
            }),
            log_writer: None,
        };
        let observed = UNIX_EPOCH + Duration::from_secs(1);
        writer.publish_poll("test", 2, true, observed, "off");
        writer.publish_poll("test", 3, true, observed, "off");
        let outcome = counters.outcome();
        assert_eq!(
            (
                outcome.observed,
                outcome.queue_lost,
                outcome.write_lost,
                outcome.metadata_lost
            ),
            (0, 0, 0, 1)
        );
        assert!(outcome.failed);
        let message = receiver.try_recv().unwrap();
        assert!(matches!(&message, SqliteMsg::Poll(_)));
        if let SqliteMsg::Poll(poll) = message {
            assert_eq!(poll.ts, "1970-01-01T00:00:01Z");
            assert_eq!(poll.active, 2);
            assert!(poll.valid);
        }
    }

    #[test]
    fn unicode_report_truncation_and_literal_session_names_are_preserved() {
        assert_eq!(truncate_ascii("長長長", 6), "長...");
        assert_eq!(truncate_ascii("長長長", 4), "...");
        assert_eq!(truncate_ascii("長長", 2), "");
        assert_eq!(truncate_ascii("abcdef", 4), "a...");
        let data = StatusData {
            state: Some("fresh"),
            session_name: Some("{state}:{active}".to_string()),
            ..StatusData::default()
        };
        assert_eq!(
            expand_status_template("{state}|{session_name}", &data),
            "fresh|{state}:{active}"
        );
    }

    #[test]
    fn hostname_corrections_update_one_observation_without_extra_connections() {
        let mut conn = setup_test_db();
        let mut first = create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Anthropic);
        first.observation_id = Some("socket-old".to_string());
        let mut second = first.clone();
        second.observation_id = Some("socket-new".to_string());
        write_sqlite_batch(&mut conn, &[first, second]).unwrap();
        let counters = SqliteCounters::default();
        write_domain_update(
            &mut conn,
            &SqliteDomainUpdate {
                run_id: "test-run".to_string(),
                observation_id: "socket-old".to_string(),
                domain: Some("late.test".to_string()),
                domain_source: Some("sni".to_string()),
                ownership_json: "{\"proof\":\"late\"}".to_string(),
                alert_json: Some("{\"kind\":\"domain_match\"}".to_string()),
            },
            &counters,
            None,
        );
        let counts: (i64, i64, i64) = conn
            .query_row(
                "SELECT COUNT(*),SUM(event='connect'),SUM(provider='anthropic') FROM events",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(counts, (2, 2, 2));
        assert!(!counters.outcome().failed);
        let corrected: (String, String, bool) = conn
            .query_row(
                "SELECT domain,domain_source,alert FROM events WHERE observation_id='socket-old'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            corrected,
            ("late.test".to_string(), "sni".to_string(), true)
        );
        let unaffected: String = conn
            .query_row(
                "SELECT domain FROM events WHERE observation_id='socket-new'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(unaffected, "test.example.com");
    }

    #[test]
    fn hostname_correction_failure_and_missing_identity_are_visible_without_event_loss() {
        let mut conn = setup_test_db();
        let mut event = create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Anthropic);
        event.observation_id = Some("held".to_string());
        write_sqlite_batch(&mut conn, &[event]).unwrap();
        conn.execute_batch("CREATE TRIGGER reject_hostname BEFORE UPDATE OF domain ON events BEGIN SELECT RAISE(ABORT,'forced hostname write failure'); END;").unwrap();
        for observation_id in ["held", "missing"] {
            let counters = SqliteCounters::default();
            write_domain_update(
                &mut conn,
                &SqliteDomainUpdate {
                    run_id: "test-run".to_string(),
                    observation_id: observation_id.to_string(),
                    domain: Some("late.test".to_string()),
                    domain_source: Some("sni".to_string()),
                    ownership_json: "{}".to_string(),
                    alert_json: None,
                },
                &counters,
                None,
            );
            let outcome = counters.outcome();
            assert!(outcome.failed);
            assert_eq!(
                (
                    outcome.observed,
                    outcome.persisted,
                    outcome.queue_lost,
                    outcome.write_lost,
                    outcome.metadata_lost
                ),
                (0, 0, 0, 0, 1)
            );
            assert!(outcome.error.is_some());
        }
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM events WHERE domain='test.example.com'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn report_mixed_sources_never_promote_weaker_observations_to_sni() {
        let mut conn = setup_test_db();
        let mut first = create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Anthropic);
        first.domain_source = Some("sni".to_string());
        let mut second = first.clone();
        second.domain_source = Some("dns".to_string());
        write_sqlite_batch(&mut conn, &[first, second]).unwrap();
        let filter = ReportFilter {
            run_id: Some("test-run".to_string()),
            since: None,
            until: None,
        };
        let domains = query_top_domains(&conn, &filter, 10).unwrap();
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].source.as_deref(), Some("mixed"));
        assert_eq!(domains[0].events, 2);
    }

    // Batching unit tests

    fn create_test_event(ts: &str, event: &str, provider: Provider) -> SqliteEvent {
        SqliteEvent {
            ts: ts.to_string(),
            run_id: "test-run".to_string(),
            event: event.to_string(),
            key: ConnKey {
                inode: 0,
                process: ProcessIdentity {
                    pid: 1234,
                    start_time: 1,
                },
                root: ProcessIdentity {
                    pid: 1234,
                    start_time: 1,
                },
                provider,
                provider_origin: None,
                proto: Proto::Tcp,
                socket_kind: SocketKind::Connection,
                local_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                local_port: 12345,
                remote_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
                remote_port: 443,
            },
            pid: Some(1234),
            comm: "testproc".to_string(),
            cmdline: Arc::from("/usr/bin/testproc"),
            provider,
            domain: Some("test.example.com".to_string()),
            domain_source: None,
            ancestry_path: Some("init:1,testproc:1234".to_string()),
            duration_ms: if event == "close" { Some(1000) } else { None },
            alert: false,
            alert_json: None,
            retry_count: None,
            ownership_json: None,
            observation_id: None,
        }
    }

    fn setup_test_db() -> Connection {
        let mut conn = Connection::open_in_memory().expect("failed to open in-memory db");
        init_sqlite(&mut conn).expect("failed to init schema");
        conn
    }

    #[test]
    fn ignored_event_rolls_back_other_rows_in_the_same_batch() {
        let mut conn = setup_test_db();
        conn.execute_batch("CREATE TRIGGER skip_close BEFORE INSERT ON events WHEN NEW.event='close' BEGIN SELECT RAISE(IGNORE); END").unwrap();
        let counters = SqliteCounters::default();
        let batch = [
            create_test_event("2026-01-20T12:00:00Z", "connect", Provider::Anthropic),
            create_test_event("2026-01-20T12:00:01Z", "close", Provider::Anthropic),
        ];
        counters.observed.store(2, Ordering::Relaxed);
        flush_sqlite_batch(&mut conn, &batch, &counters, None);
        let outcome = counters.outcome();
        assert!(outcome.failed);
        assert_eq!((outcome.persisted, outcome.write_lost), (0, 2));
        let count: i64 = conn
            .query_row("SELECT count(*) FROM events", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn session_end_and_persistence_accounting_commit_together() {
        let mut conn = setup_test_db();
        let ctx = RunContext::new(&MonitorArgs::default(), "off", None);
        insert_session(&mut conn, &ctx).unwrap();
        let outcome = SqliteOutcome {
            observed: 5,
            persisted: 2,
            queue_lost: 1,
            write_lost: 2,
            metadata_lost: 1,
            failed: true,
            error: None,
        };
        conn.execute_batch("CREATE TRIGGER ignore_outcome BEFORE INSERT ON session_sqlite_outcomes BEGIN SELECT RAISE(IGNORE); END").unwrap();
        assert!(finalize_session(&mut conn, &ctx.run_id, 3, 2, &outcome).is_err());
        let session = query_session(&conn, &ctx.run_id).unwrap().unwrap();
        assert!(session.end_ts.is_none());
        assert!(session.sqlite.is_none());
        assert_eq!((session.connects, session.closes), (None, None));
        conn.execute("UPDATE sessions SET connects='damaged'", [])
            .unwrap();
        assert!(query_session(&conn, &ctx.run_id).is_err());
        conn.execute_batch("DROP TRIGGER ignore_outcome").unwrap();
        finalize_session(&mut conn, &ctx.run_id, 3, 2, &outcome).unwrap();
        let session = query_session(&conn, &ctx.run_id).unwrap().unwrap();
        assert!(session.end_ts.is_some());
        let saved = session.sqlite.unwrap();
        assert!(saved.failed);
        assert_eq!(
            (
                saved.observed,
                saved.persisted,
                saved.queue_lost,
                saved.write_lost,
                saved.metadata_lost
            ),
            (5, 2, 1, 2, 1)
        );
    }

    #[test]
    fn session_accounting_rejects_out_of_range_counts_without_partial_updates() {
        let mut conn = setup_test_db();
        let ctx = RunContext::new(&MonitorArgs::default(), "off", None);
        insert_session(&mut conn, &ctx).unwrap();
        let max = i64::MAX as u64;
        let outcome = SqliteOutcome {
            observed: max,
            persisted: max,
            ..SqliteOutcome::default()
        };
        assert!(finalize_session(&mut conn, &ctx.run_id, max + 1, 0, &outcome).is_err());
        let overflowing = SqliteOutcome {
            queue_lost: max + 1,
            ..SqliteOutcome::default()
        };
        assert!(finalize_session(&mut conn, &ctx.run_id, 1, 0, &overflowing).is_err());
        let unfinished = query_session(&conn, &ctx.run_id).unwrap().unwrap();
        assert!(unfinished.end_ts.is_none() && unfinished.sqlite.is_none());
        assert_eq!((unfinished.connects, unfinished.closes), (None, None));
        finalize_session(&mut conn, &ctx.run_id, max, 0, &outcome).unwrap();
        let session = query_session(&conn, &ctx.run_id).unwrap().unwrap();
        assert_eq!(session.connects, Some(max));
        assert_eq!(session.sqlite.unwrap().persisted, max);
        conn.execute("UPDATE sessions SET closes=-1", []).unwrap();
        assert!(query_session(&conn, &ctx.run_id).is_err());
        conn.execute("UPDATE sessions SET closes=0", []).unwrap();
        conn.execute("UPDATE session_sqlite_outcomes SET observed=-1", [])
            .unwrap();
        assert!(query_session(&conn, &ctx.run_id).is_err());
    }

    #[test]
    fn session_writes_detect_missing_rows_and_preserve_colliding_sessions() {
        let mut conn = setup_test_db();
        let ctx = RunContext::new(&MonitorArgs::default(), "off", None);
        assert!(matches!(
            finalize_session(&mut conn, &ctx.run_id, 0, 0, &SqliteOutcome::default()),
            Err(rusqlite::Error::StatementChangedRows(0))
        ));
        insert_session(&mut conn, &ctx).unwrap();
        finalize_session(&mut conn, &ctx.run_id, 8, 3, &SqliteOutcome::default()).unwrap();
        assert!(insert_session(&mut conn, &ctx).is_err());
        let connects: i64 = conn
            .query_row("SELECT connects FROM sessions", [], |row| row.get(0))
            .unwrap();
        assert_eq!(connects, 8);
        conn.execute_batch(
            "CREATE TRIGGER skip_session BEFORE INSERT ON sessions BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
        assert!(matches!(
            insert_session(&mut conn, &ctx),
            Err(rusqlite::Error::StatementChangedRows(0))
        ));
    }

    #[test]
    fn sqlite_failed_transaction_counts_the_entire_rolled_back_batch() {
        let mut conn = setup_test_db();
        conn.execute_batch("CREATE TRIGGER fail_close BEFORE INSERT ON events WHEN NEW.event='close' BEGIN SELECT RAISE(ABORT, 'forced constraint failure'); END;").unwrap();
        let batch = [
            create_test_event("2026-01-20T12:00:00Z", "connect", Provider::Anthropic),
            create_test_event("2026-01-20T12:00:01Z", "close", Provider::Anthropic),
        ];
        let counters = SqliteCounters::default();
        counters.observed.store(2, Ordering::Relaxed);
        flush_sqlite_batch(&mut conn, &batch, &counters, None);
        let outcome = counters.outcome();
        assert_eq!(
            conn.query_row("SELECT count(*) FROM events", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            (
                outcome.observed,
                outcome.persisted,
                outcome.queue_lost,
                outcome.write_lost
            ),
            (2, 0, 0, 2)
        );
        assert!(outcome.failed);
        assert!(
            outcome
                .error
                .unwrap()
                .contains("after 1 attempt(s): forced constraint failure")
        );
    }

    #[test]
    fn sqlite_contention_has_bounded_retry_and_exact_exhaustion_accounting() {
        let (_file, path) = NamedTempFile::new().unwrap().keep().unwrap();
        let mut conn = Connection::open(&path).unwrap();
        init_sqlite(&mut conn).unwrap();
        conn.busy_timeout(Duration::from_millis(20)).unwrap();
        let blocker = Connection::open(&path).unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        let counters = SqliteCounters::default();
        counters.observed.store(1, Ordering::Relaxed);
        let batch = [create_test_event(
            "2026-01-20T12:00:00Z",
            "connect",
            Provider::Anthropic,
        )];
        let start = Instant::now();
        flush_sqlite_batch(&mut conn, &batch, &counters, None);
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(counters.outcome().write_lost, 1);
        assert!(
            counters
                .outcome()
                .error
                .unwrap()
                .contains("after 3 attempt(s)")
        );
        blocker.execute_batch("ROLLBACK").unwrap();
        let recovered = SqliteCounters::default();
        recovered.observed.store(1, Ordering::Relaxed);
        flush_sqlite_batch(&mut conn, &batch, &recovered, None);
        assert_eq!(recovered.outcome().persisted, 1);
        assert!(!recovered.outcome().failed);
    }

    #[test]
    fn sqlite_shutdown_budget_covers_locked_backlog_and_reconciles_losses() {
        let (_file, path) = NamedTempFile::new().unwrap().keep().unwrap();
        let args = MonitorArgs {
            sqlite_path: path.to_string_lossy().into_owned(),
            db_batch_size: 1,
            db_queue_max: 32,
            db_flush_ms: 60_000,
            ..MonitorArgs::default()
        };
        let mut ctx = RunContext::new(&args, "off", None);
        ctx.run_id = "test-run".to_string();
        let writer = start_sqlite_writer(&args, ctx.clone(), None).unwrap();
        let mut retained = create_test_event(&ctx.start_ts, "connect", Provider::Anthropic);
        retained.observation_id = Some("retained".to_string());
        writer.enqueue(retained);
        let ready_deadline = Instant::now() + Duration::from_secs(2);
        while writer.counters.persisted.load(Ordering::Relaxed) != 1 {
            assert!(
                Instant::now() < ready_deadline,
                "initial event did not persist"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        let blocker = Connection::open(&path).unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        for index in 0..8 {
            let mut event = create_test_event(&ctx.start_ts, "connect", Provider::Anthropic);
            event.observation_id = Some(format!("queued-{index}"));
            writer.enqueue(event);
            writer.publish_poll(&ctx.run_id, index + 2, true, SystemTime::now(), "off");
            writer.correct_domain(SqliteDomainUpdate {
                run_id: ctx.run_id.clone(),
                observation_id: "retained".to_string(),
                domain: Some("late.test".to_string()),
                domain_source: Some("sni".to_string()),
                ownership_json: "{}".to_string(),
                alert_json: None,
            });
        }
        // Use a short budget to exercise the production drain deterministically.
        // shutdown must not renew this budget after queue admission blocks.
        writer.counters.begin_shutdown(Duration::from_millis(100));
        let started = Instant::now();
        let outcome = writer.shutdown(ctx.run_id, 9, 0);
        let elapsed = started.elapsed();
        let durable: i64 = blocker
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
            .unwrap();
        let ended: Option<String> = blocker
            .query_row("SELECT end_ts FROM sessions", [], |row| row.get(0))
            .unwrap();
        blocker.execute_batch("ROLLBACK").unwrap();

        assert!(
            elapsed < Duration::from_secs(2),
            "shutdown took {elapsed:?}"
        );
        assert_eq!(durable, 1);
        assert_eq!(
            ended, None,
            "a locked finalization cannot invent an end marker"
        );
        assert_eq!(
            (
                outcome.observed,
                outcome.persisted,
                outcome.queue_lost,
                outcome.write_lost,
                outcome.metadata_lost
            ),
            (9, 1, 0, 8, 16)
        );
        assert!(outcome.failed);
        let error = outcome.error.unwrap();
        assert!(error.contains("database is locked"), "{error}");
        assert!(error.contains("shutdown retry budget exhausted"), "{error}");
        assert!(error.contains("sqlite finalize failed"), "{error}");
    }

    #[test]
    fn sqlite_shutdown_preserves_backlog_when_contention_clears_in_time() {
        let (_file, path) = NamedTempFile::new().unwrap().keep().unwrap();
        let args = MonitorArgs {
            sqlite_path: path.to_string_lossy().into_owned(),
            db_batch_size: 2,
            db_queue_max: 16,
            ..MonitorArgs::default()
        };
        let mut ctx = RunContext::new(&args, "off", None);
        ctx.run_id = "test-run".to_string();
        let writer = start_sqlite_writer(&args, ctx.clone(), None).unwrap();
        let blocker = Connection::open(&path).unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        for index in 0..4 {
            let mut event = create_test_event(&ctx.start_ts, "connect", Provider::Anthropic);
            event.observation_id = Some(format!("queued-{index}"));
            writer.enqueue(event);
        }
        writer.publish_poll(&ctx.run_id, 4, true, SystemTime::now(), "off");
        writer.correct_domain(SqliteDomainUpdate {
            run_id: ctx.run_id.clone(),
            observation_id: "queued-0".to_string(),
            domain: Some("after-lock.test".to_string()),
            domain_source: Some("sni".to_string()),
            ownership_json: "{}".to_string(),
            alert_json: None,
        });
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            blocker.execute_batch("ROLLBACK").unwrap();
        });
        let outcome = writer.shutdown(ctx.run_id, 4, 0);
        release.join().unwrap();
        assert!(!outcome.failed, "{:?}", outcome.error);
        assert_eq!(
            (
                outcome.observed,
                outcome.persisted,
                outcome.queue_lost,
                outcome.write_lost,
                outcome.metadata_lost
            ),
            (4, 4, 0, 0, 0)
        );
        let conn = Connection::open(&path).unwrap();
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM events", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            4
        );
        assert_eq!(
            conn.query_row(
                "SELECT domain FROM events WHERE observation_id='queued-0'",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            "after-lock.test"
        );
        assert!(
            conn.query_row("SELECT end_ts FROM sessions", [], |row| row
                .get::<_, Option<String>>(0))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn sqlite_shutdown_expiry_inside_a_batch_rolls_back_every_row() {
        let mut conn = setup_test_db();
        let counters = Arc::new(SqliteCounters::default());
        let expires = Arc::clone(&counters);
        conn.create_scalar_function(
            "expire_shutdown",
            0,
            rusqlite::functions::FunctionFlags::SQLITE_UTF8,
            move |_| {
                expires.begin_shutdown(Duration::ZERO);
                Ok(0i64)
            },
        )
        .unwrap();
        conn.execute_batch("CREATE TEMP TRIGGER expire_after_insert AFTER INSERT ON events BEGIN SELECT expire_shutdown(); END;").unwrap();
        let batch = [
            create_test_event("2026-01-20T12:00:00Z", "connect", Provider::Anthropic),
            create_test_event("2026-01-20T12:00:01Z", "close", Provider::Anthropic),
        ];
        counters.observed.store(2, Ordering::Relaxed);
        flush_sqlite_batch(&mut conn, &batch, &counters, None);
        let outcome = counters.outcome();
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM events", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            (outcome.observed, outcome.persisted, outcome.write_lost),
            (2, 0, 2)
        );
        assert!(outcome.failed);
        assert!(
            outcome
                .error
                .unwrap()
                .contains("shutdown retry budget exhausted")
        );
    }

    #[test]
    fn sqlite_startup_and_finalization_errors_reach_the_caller() {
        let args = MonitorArgs {
            sqlite_path: "/dev/null/unavailable.sqlite".to_string(),
            ..MonitorArgs::default()
        };
        let ctx = RunContext::new(&args, "ptr", None);
        assert!(
            start_sqlite_writer(&args, ctx, None)
                .err()
                .unwrap()
                .contains("sqlite open failed")
        );
        let (_file, path) = NamedTempFile::new().unwrap().keep().unwrap();
        let args = MonitorArgs {
            sqlite_path: path.to_string_lossy().into_owned(),
            ..MonitorArgs::default()
        };
        let ctx = RunContext::new(&args, "ptr", None);
        let writer =
            start_sqlite_writer(&args, ctx.clone(), None).unwrap_or_else(|err| panic!("{err}"));
        let conn = Connection::open(path).unwrap();
        conn.execute_batch("CREATE TRIGGER fail_finalize BEFORE UPDATE ON sessions BEGIN SELECT RAISE(ABORT, 'forced finalization failure'); END;").unwrap();
        writer.enqueue(create_test_event(
            "2026-01-20T12:00:00Z",
            "connect",
            Provider::Anthropic,
        ));
        let outcome = writer.shutdown(ctx.run_id, 1, 0);
        assert_eq!(
            (outcome.observed, outcome.persisted, outcome.write_lost),
            (1, 1, 0)
        );
        assert!(outcome.failed);
        assert!(
            outcome
                .error
                .unwrap()
                .contains("forced finalization failure")
        );
    }

    #[test]
    fn sqlite_queue_saturation_and_disconnection_reconcile_all_observations() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let writer = SqliteWriter {
            sender,
            handle: None,
            counters: Arc::new(SqliteCounters::default()),
            drop_state: Mutex::new(DropState {
                last_warn: SystemTime::now(),
                dropped_since_warn: 0,
            }),
            log_writer: None,
        };
        writer.enqueue(create_test_event(
            "2026-01-20T12:00:00Z",
            "connect",
            Provider::Anthropic,
        ));
        writer.enqueue(create_test_event(
            "2026-01-20T12:00:01Z",
            "close",
            Provider::Anthropic,
        ));
        assert_eq!(writer.counters.queue_lost.load(Ordering::Relaxed), 1);
        drop(receiver);
        let outcome = writer.shutdown("test-run".to_string(), 1, 1);
        assert_eq!(
            (
                outcome.observed,
                outcome.persisted,
                outcome.queue_lost,
                outcome.write_lost
            ),
            (2, 0, 1, 1)
        );
        assert!(outcome.failed);
    }

    #[test]
    fn requested_file_sink_errors_are_observable() {
        let args = MonitorArgs {
            log_file: Some(PathBuf::from("/dev/null/unavailable.log")),
            ..MonitorArgs::default()
        };
        assert!(open_log_writer(&args, "ptr", LogFormat::Json, "test-run").is_err());
        #[cfg(target_os = "linux")]
        let failing = OpenOptions::new().write(true).open("/dev/full").unwrap();
        // /dev/full is Linux-only; a pipe without a reader fails every write too.
        #[cfg(not(target_os = "linux"))]
        let failing = {
            let (reader, writer) = io::pipe().unwrap();
            drop(reader);
            fs::File::from(std::os::fd::OwnedFd::from(writer))
        };
        let writer = LogWriter {
            file: Mutex::new(failing),
            format: LogFormat::Json,
            failed: AtomicBool::new(false),
        };
        writer.warning("controlled write failure");
        writer.flush();
        assert!(writer.failed.load(Ordering::Relaxed));
    }

    #[cfg(unix)]
    fn create_log_test_fifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;

        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: path is a NUL-terminated pathname in a private test directory.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    }

    #[test]
    #[cfg(unix)]
    fn log_fifo_without_reader_fails_without_waiting_for_a_consumer() {
        use std::os::unix::fs::OpenOptionsExt;

        let directory = tempfile::tempdir().unwrap();
        let fifo = directory.path().join("unread.log");
        create_log_test_fifo(&fifo);
        let rescue_path = fifo.clone();
        let (finished_tx, finished_rx) = mpsc::channel();
        let rescue = std::thread::spawn(move || {
            if finished_rx.recv_timeout(Duration::from_secs(1)).is_ok() {
                return false;
            }
            // A regressed blocking open must fail this test, not hang the suite.
            let _reader = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(rescue_path)
                .unwrap();
            let _ = finished_rx.recv_timeout(Duration::from_secs(2));
            true
        });
        let args = MonitorArgs {
            no_sqlite: true,
            log_file: Some(fifo),
            ..MonitorArgs::default()
        };
        let result = open_log_writer(&args, "disabled", LogFormat::Json, "test-run");
        let _ = finished_tx.send(());
        assert!(
            !rescue.join().unwrap(),
            "opening a log FIFO waited for a reader"
        );
        let error = result.err().expect("a FIFO without a reader must fail");
        assert!(error.contains("cannot open requested log"));
        assert!(error.contains("start a reader"));
    }

    #[test]
    #[cfg(unix)]
    fn stalled_log_pipe_keeps_backpressure_but_cancels_on_shutdown() {
        let (reader, file) = monitor_test_pipe();
        fill_monitor_test_pipe(&file);
        let original_flags = monitor_test_fd_flags(&file);
        let running = Arc::new(AtomicBool::new(true));
        let shutdown = Arc::clone(&running);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = mpsc::channel();
        let rescue = std::thread::spawn(move || {
            ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            let returned_early = finished_rx.recv_timeout(Duration::from_millis(75)).is_ok();
            shutdown.store(false, Ordering::SeqCst);
            let forced_close =
                !returned_early && finished_rx.recv_timeout(Duration::from_secs(2)).is_err();
            drop(reader);
            (returned_early, forced_close)
        });
        let writer = LogWriter {
            file: Mutex::new(file),
            format: LogFormat::Json,
            failed: AtomicBool::new(false),
        };
        writer.with_file("write", |file| {
            ready_tx.send(()).unwrap();
            write_log_line(file, "{\"event\":\"connect\"}", &running)
        });
        let _ = finished_tx.send(());
        let (returned_early, forced_close) = rescue.join().unwrap();
        assert!(!returned_early, "ordinary log backpressure was discarded");
        assert!(
            !forced_close,
            "log shutdown still needed the reader to close"
        );
        assert!(writer.failed.load(Ordering::Relaxed));
        assert_eq!(
            monitor_test_fd_flags(&*writer.file.lock().unwrap()),
            original_flags
        );
    }

    #[test]
    #[cfg(unix)]
    fn failed_log_pipe_stays_failed_when_a_new_reader_attaches() {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;

        let directory = tempfile::tempdir().unwrap();
        let fifo = directory.path().join("disconnected.log");
        create_log_test_fifo(&fifo);
        let reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        let args = MonitorArgs {
            no_sqlite: true,
            log_file: Some(fifo.clone()),
            ..MonitorArgs::default()
        };
        let writer = open_log_writer(&args, "disabled", LogFormat::Json, "test-run")
            .unwrap()
            .unwrap();
        drop(reader);
        writer.write_line("{\"event\":\"connect\"}");
        assert!(writer.failed.load(Ordering::Relaxed));

        let mut replacement = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(fifo)
            .unwrap();
        writer.write_line("{\"event\":\"close\"}");
        writer.flush();
        let mut bytes = [0; 128];
        assert_eq!(
            replacement.read(&mut bytes).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "a failed log must not resume and conceal missing or partial records"
        );
    }

    #[test]
    fn regular_log_append_and_writable_shutdown_output_are_preserved() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("observer.jsonl");
        fs::write(&path, b"{\"existing\":true}\n").unwrap();
        let args = MonitorArgs {
            no_sqlite: true,
            log_file: Some(path.clone()),
            ..MonitorArgs::default()
        };
        let writer = open_log_writer(&args, "disabled", LogFormat::Json, "test-run")
            .unwrap()
            .unwrap();
        writer.write_line("{\"event\":\"connect\"}");
        writer.with_file("write", |file| {
            write_log_line(file, "{\"summary\":true}", &AtomicBool::new(false))
        });
        writer.flush();
        assert!(!writer.failed.load(Ordering::Relaxed));
        assert_eq!(
            fs::read_to_string(path).unwrap(),
            "{\"existing\":true}\n{\"event\":\"connect\"}\n{\"summary\":true}\n"
        );
    }

    #[test]
    fn generated_logs_preserve_occupied_names_and_separate_concurrent_runs() {
        let directory = tempfile::tempdir().unwrap().keep();
        for (format, extension) in [(LogFormat::Json, "jsonl"), (LogFormat::Pretty, "log")] {
            let logs = directory.join(extension);
            fs::create_dir(&logs).unwrap();
            let occupied = logs.join(format!("rano-same-run-disabled.{extension}"));
            fs::write(&occupied, b"retained earlier run\n").unwrap();
            let occupied_directory = logs.join(format!("rano-same-run-disabled-1.{extension}"));
            fs::create_dir(&occupied_directory).unwrap();
            #[cfg(unix)]
            let occupied_symlink = {
                let path = logs.join(format!("rano-same-run-disabled-2.{extension}"));
                std::os::unix::fs::symlink(&occupied, &path).unwrap();
                path
            };

            let args = MonitorArgs {
                no_sqlite: true,
                log_dir: Some(logs.clone()),
                ..MonitorArgs::default()
            };
            let ready = Arc::new(std::sync::Barrier::new(8));
            let writers: Vec<_> = (0..8)
                .map(|index| {
                    let args = args.clone();
                    let ready = Arc::clone(&ready);
                    std::thread::spawn(move || {
                        ready.wait();
                        let writer = open_log_writer(&args, "disabled", format, "same-run")
                            .unwrap()
                            .unwrap();
                        writer.write_line(&format!("{{\"writer\":{index}}}"));
                        writer.flush();
                        assert!(!writer.failed.load(Ordering::Relaxed));
                    })
                })
                .collect();
            for writer in writers {
                writer.join().unwrap();
            }

            assert_eq!(fs::read(&occupied).unwrap(), b"retained earlier run\n");
            assert!(occupied_directory.is_dir());
            #[cfg(unix)]
            assert!(
                fs::symlink_metadata(occupied_symlink)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            let contents: Vec<_> = fs::read_dir(&logs)
                .unwrap()
                .map(Result::unwrap)
                .filter(|entry| entry.path() != occupied && entry.file_type().unwrap().is_file())
                .map(|entry| fs::read_to_string(entry.path()).unwrap())
                .collect();
            assert_eq!(
                contents.len(),
                8,
                "a generated file must belong to just one writer"
            );
            let actual: HashSet<_> = contents.into_iter().collect();
            let expected: HashSet<_> = (0..8)
                .map(|index| format!("{{\"writer\":{index}}}\n"))
                .collect();
            assert_eq!(
                actual, expected,
                "collision handling lost or merged records"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn requested_fifo_log_requires_reader_and_preserves_records() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;

        let directory = tempfile::tempdir().unwrap().keep();
        let path = directory.join("events.fifo");
        let fifo = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: fifo is a NUL-terminated path in this test's own directory.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let args = MonitorArgs {
            no_sqlite: true,
            log_file: Some(path.clone()),
            ..MonitorArgs::default()
        };
        let error = open_log_writer(&args, "disabled", LogFormat::Json, "test-run")
            .err()
            .expect("a FIFO without a reader must fail before monitoring starts");
        assert!(error.contains("cannot open requested log"), "{error}");
        assert!(error.contains("reader"), "{error}");

        let mut reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .unwrap();
        let reader_flags = monitor_test_fd_flags(&reader);
        let writer = open_log_writer(&args, "disabled", LogFormat::Json, "test-run")
            .unwrap()
            .expect("a live FIFO reader must remain a supported log destination");
        assert_ne!(
            monitor_test_fd_flags(&*writer.file.lock().unwrap()) & libc::O_NONBLOCK,
            0,
            "the owned descriptor must not block inside a kernel write"
        );
        writer.write_record(
            r#"{"event":"connect","proof":"reader ready"}"#,
            "connect reader ready",
        );
        writer.warning("retained diagnostic");
        writer.flush();
        let expected = concat!(
            "{\"event\":\"connect\",\"proof\":\"reader ready\"}\n",
            "{\"type\":\"warning\",\"message\":\"retained diagnostic\"}\n"
        );
        let mut received = vec![0; expected.len()];
        reader.read_exact(&mut received).unwrap();
        assert_eq!(received, expected.as_bytes());
        assert!(!writer.failed.load(Ordering::Relaxed));
        assert_eq!(monitor_test_fd_flags(&reader), reader_flags);
        drop(writer);
        assert_eq!(reader.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    #[cfg(unix)]
    fn monitor_log_rejects_database_and_journal_aliases_without_mutation() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("observer.sqlite");
        let mut conn = Connection::open(&database).unwrap();
        init_sqlite(&mut conn).unwrap();
        write_sqlite_batch(
            &mut conn,
            &[create_test_event(
                "2026-01-01T00:00:00Z",
                "connect",
                Provider::Anthropic,
            )],
        )
        .unwrap();
        let journal = directory.path().join("observer.sqlite-journal");
        fs::write(&journal, b"retained rollback journal sentinel").unwrap();
        let protected = [
            database.clone(),
            directory.path().join("observer.sqlite-wal"),
            directory.path().join("observer.sqlite-shm"),
            journal,
        ];
        let saved: Vec<_> = protected
            .iter()
            .map(|path| fs::read(path).expect("SQLite WAL fixture must exist"))
            .collect();
        let source_alias = directory.path().join("source-alias.sqlite");
        symlink(&database, &source_alias).unwrap();

        for source in &protected {
            let name = source.file_name().unwrap().to_string_lossy();
            let symbolic = directory.path().join(format!("{name}.symlink"));
            let hard = directory.path().join(format!("{name}.hardlink"));
            symlink(source, &symbolic).unwrap();
            fs::hard_link(source, &hard).unwrap();
            for output in [source, &symbolic, &hard] {
                let args = MonitorArgs {
                    sqlite_path: source_alias.to_string_lossy().into_owned(),
                    log_file: Some(output.clone()),
                    ..MonitorArgs::default()
                };
                let error = open_log_writer(&args, "ptr", LogFormat::Json, "test-run")
                    .err()
                    .unwrap_or_else(|| panic!("accepted protected log {}", output.display()));
                assert!(error.contains("SQLite"), "{error}");
                for (path, bytes) in protected.iter().zip(&saved) {
                    assert_eq!(
                        fs::read(path).unwrap(),
                        *bytes,
                        "changed {}",
                        path.display()
                    );
                }
            }
        }
        // The opened descriptor is authoritative even if its path no longer
        // points to it when the post-open identity check runs.
        let args = MonitorArgs {
            sqlite_path: database.to_string_lossy().into_owned(),
            ..MonitorArgs::default()
        };
        let file = fs::File::open(&database).unwrap();
        assert!(
            validate_monitor_log_destination(
                &args,
                &directory.path().join("different.jsonl"),
                Some(&file),
                None,
            )
            .is_err()
        );
        assert_eq!(
            conn.query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM events", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
    }

    #[test]
    #[cfg(unix)]
    fn monitor_log_protects_offline_capture_aliases_without_sqlite() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap().keep();
        let capture = directory.join("input.pcap");
        let bytes = include_bytes!("../tests/fixtures/pcap/dns-fixture.pcap");
        fs::write(&capture, bytes).unwrap();
        let symbolic = directory.join("input.symlink");
        let hard = directory.join("input.hardlink");
        symlink(&capture, &symbolic).unwrap();
        fs::hard_link(&capture, &hard).unwrap();
        let separate = directory.join("input.pcap.jsonl");

        for no_sqlite in [false, true] {
            for input in [&capture, &symbolic, &hard] {
                for output in [&capture, &symbolic, &hard] {
                    let args = MonitorArgs {
                        no_sqlite,
                        sqlite_path: directory
                            .join("observer.sqlite")
                            .to_string_lossy()
                            .into_owned(),
                        log_file: Some(output.clone()),
                        ..MonitorArgs::default()
                    };
                    let error = validate_monitor_log_destination(&args, output, None, Some(input))
                        .unwrap_err();
                    assert!(error.contains("offline pcap input"), "{error}");
                    assert_eq!(fs::read(&capture).unwrap(), bytes);
                }
                let args = MonitorArgs {
                    no_sqlite,
                    sqlite_path: directory
                        .join("observer.sqlite")
                        .to_string_lossy()
                        .into_owned(),
                    log_file: Some(separate.clone()),
                    ..MonitorArgs::default()
                };
                assert!(
                    validate_monitor_log_destination(&args, &separate, None, Some(input)).is_ok()
                );
                // A post-open descriptor must not bypass protection even if
                // its path has since been changed to a different destination.
                let opened = fs::File::open(input).unwrap();
                let error =
                    validate_monitor_log_destination(&args, &separate, Some(&opened), Some(input))
                        .unwrap_err();
                assert!(error.contains("offline pcap input"), "{error}");
            }
        }
        assert!(!separate.exists());
        assert!(!directory.join("observer.sqlite").exists());
        assert_eq!(fs::read(&capture).unwrap(), bytes);
    }

    #[test]
    #[cfg(unix)]
    fn monitor_log_protects_missing_offline_inputs_and_nested_directories() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap().keep();
        let missing_parent = directory.join("not-created");
        let capture = missing_parent.join("input.pcap");
        let source_alias = directory.join("source-alias");
        let log_alias = directory.join("log-alias");
        symlink(&capture, &source_alias).unwrap();
        symlink(&capture, &log_alias).unwrap();

        for sqlite_path in ["", ":memory:"] {
            for input in [&capture, &source_alias] {
                for output in [&capture, &log_alias] {
                    let args = MonitorArgs {
                        sqlite_path: sqlite_path.to_string(),
                        log_file: Some(output.clone()),
                        ..MonitorArgs::default()
                    };
                    let error = validate_monitor_log_destination(&args, output, None, Some(input))
                        .unwrap_err();
                    assert!(error.contains("offline pcap input"), "{error}");
                }
                for log_dir in [
                    capture.clone(),
                    capture.join("nested"),
                    log_alias.join("nested"),
                ] {
                    let args = MonitorArgs {
                        no_sqlite: true,
                        log_dir: Some(log_dir.clone()),
                        ..MonitorArgs::default()
                    };
                    let error = validate_monitor_log_destination(
                        &args,
                        &log_dir.join("session.jsonl"),
                        None,
                        Some(input),
                    )
                    .unwrap_err();
                    assert!(error.contains("offline pcap input"), "{error}");
                }
            }
        }
        assert!(!capture.exists());
        assert!(!missing_parent.exists());
    }

    #[test]
    #[cfg(unix)]
    fn monitor_log_rejects_uncreated_sinks_and_dangling_aliases() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let missing_parent = directory.path().join("not-created");
        let database = missing_parent.join("observer.sqlite");
        let source_alias = directory.path().join("database-alias");
        symlink(&database, &source_alias).unwrap();
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let protected = missing_parent.join(format!("observer.sqlite{suffix}"));
            let alias = directory.path().join(format!("dangling{suffix}"));
            symlink(&protected, &alias).unwrap();
            for output in [&protected, &alias] {
                let args = MonitorArgs {
                    sqlite_path: source_alias.to_string_lossy().into_owned(),
                    log_file: Some(output.clone()),
                    ..MonitorArgs::default()
                };
                let error = open_log_writer(&args, "ptr", LogFormat::Json, "test-run")
                    .err()
                    .unwrap();
                assert!(error.contains("SQLite"), "{error}");
                assert!(!protected.exists());
                assert!(!missing_parent.exists());
            }
        }
        // A log directory must not turn a planned database/journal file into
        // a directory, either directly or by creating nested log parents.
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let protected = missing_parent.join(format!("observer.sqlite{suffix}"));
            for log_dir in [protected.clone(), protected.join("nested/logs")] {
                let args = MonitorArgs {
                    sqlite_path: database.to_string_lossy().into_owned(),
                    log_dir: Some(log_dir),
                    ..MonitorArgs::default()
                };
                let error = open_log_writer(&args, "ptr", LogFormat::Json, "test-run")
                    .err()
                    .unwrap();
                assert!(error.contains("SQLite"), "{error}");
                assert!(!missing_parent.exists());
            }
        }

        // A dangling sidecar link can point outside the database directory.
        let existing_database = directory.path().join("existing.sqlite");
        let conn = Connection::open(&existing_database).unwrap();
        conn.execute("CREATE TABLE retained(value TEXT)", [])
            .unwrap();
        let external = missing_parent.join("shared.jsonl");
        symlink(&external, directory.path().join("existing.sqlite-wal")).unwrap();
        let args = MonitorArgs {
            sqlite_path: existing_database.to_string_lossy().into_owned(),
            log_file: Some(external),
            ..MonitorArgs::default()
        };
        assert!(open_log_writer(&args, "ptr", LogFormat::Json, "test-run").is_err());
        assert!(!missing_parent.exists());
    }

    #[test]
    fn monitor_log_preserves_distinct_sinks_and_rejects_ambiguous_sqlite_uris() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("observer.sqlite");
        let log = directory.path().join("events.jsonl");
        fs::write(&log, b"{\"retained\":true}\n").unwrap();
        let args = MonitorArgs {
            sqlite_path: database.to_string_lossy().into_owned(),
            log_file: Some(log.clone()),
            ..MonitorArgs::default()
        };
        let writer = open_log_writer(&args, "ptr", LogFormat::Json, "test-run")
            .unwrap()
            .unwrap();
        writer.warning("separate log");
        writer.flush();
        assert_eq!(
            fs::read_to_string(&log).unwrap(),
            "{\"retained\":true}\n{\"type\":\"warning\",\"message\":\"separate log\"}\n"
        );
        assert!(!database.exists(), "validation must not initialize SQLite");
        for uri in [
            "file:observer.sqlite",
            "file:///tmp/observer.sqlite?mode=rwc",
        ] {
            let args = MonitorArgs {
                sqlite_path: uri.to_string(),
                log_file: Some(log.clone()),
                ..MonitorArgs::default()
            };
            let before = fs::read(&log).unwrap();
            let error = open_log_writer(&args, "ptr", LogFormat::Json, "test-run")
                .err()
                .unwrap();
            assert!(error.contains("filesystem path for --sqlite"), "{error}");
            assert_eq!(fs::read(&log).unwrap(), before);
        }
        let args = MonitorArgs {
            sqlite_path: ":memory:".to_string(),
            log_dir: Some(directory.path().join("new/nested/logs")),
            ..MonitorArgs::default()
        };
        assert!(
            open_log_writer(&args, "ptr", LogFormat::Json, "test-run")
                .unwrap()
                .is_some()
        );
        let args = MonitorArgs {
            sqlite_path: log.to_string_lossy().into_owned(),
            log_file: Some(log),
            no_sqlite: true,
            ..MonitorArgs::default()
        };
        assert!(
            open_log_writer(&args, "ptr", LogFormat::Json, "test-run")
                .unwrap()
                .is_some()
        );
        let args = MonitorArgs {
            sqlite_path: "/dev/null/unavailable.sqlite".to_string(),
            log_file: Some(directory.path().join("degraded-sqlite.jsonl")),
            ..MonitorArgs::default()
        };
        assert!(
            open_log_writer(&args, "ptr", LogFormat::Json, "test-run")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn sqlite_writer_panic_is_not_a_zero_loss_success() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let handle = std::thread::spawn(move || {
            let _ = receiver.recv().unwrap();
            panic!("forced writer failure");
        });
        let writer = SqliteWriter {
            sender,
            handle: Some(handle),
            counters: Arc::new(SqliteCounters::default()),
            drop_state: Mutex::new(DropState {
                last_warn: SystemTime::now(),
                dropped_since_warn: 0,
            }),
            log_writer: None,
        };
        writer.enqueue(create_test_event(
            "2026-01-20T12:00:00Z",
            "connect",
            Provider::Anthropic,
        ));
        let outcome = writer.shutdown("test-run".to_string(), 1, 0);
        assert_eq!(
            (outcome.observed, outcome.persisted, outcome.write_lost),
            (1, 0, 1)
        );
        assert!(outcome.failed);
        assert!(outcome.error.unwrap().contains("forced writer failure"));
    }

    #[test]
    fn init_sqlite_migrates_legacy_schema() {
        // Schema as shipped by older rano builds: missing run_id/duration_ms/ancestry_path/
        // alert/remote_is_private/ip_version/retry_count on events and session_name on
        // sessions. Before the migration these DBs caused insert failures that disabled
        // SQLite logging entirely ("sqlite session insert failed: table sessions has no
        // column named session_name").
        let mut conn = Connection::open_in_memory().expect("failed to open in-memory db");
        conn.execute_batch(
            "
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                event TEXT NOT NULL,
                provider TEXT NOT NULL,
                pid INTEGER,
                comm TEXT,
                cmdline TEXT,
                proto TEXT,
                local_ip TEXT,
                local_port INTEGER,
                remote_ip TEXT,
                remote_port INTEGER,
                domain TEXT
            );
            CREATE TABLE sessions (
                run_id TEXT PRIMARY KEY,
                start_ts TEXT NOT NULL,
                end_ts TEXT,
                host TEXT,
                user TEXT,
                patterns TEXT,
                domain_mode TEXT,
                args TEXT,
                interval_ms INTEGER,
                stats_interval_ms INTEGER,
                connects INTEGER,
                closes INTEGER
            );
            ",
        )
        .expect("legacy schema creation failed");

        init_sqlite(&mut conn).expect("migration of legacy schema failed");

        let ctx = RunContext::new(&MonitorArgs::default(), "ptr", None);
        insert_session(&mut conn, &ctx).expect("session insert failed on migrated legacy db");

        let mut event = create_test_event("2026-01-20T12:00:00Z", "connect", Provider::Anthropic);
        event.alert = true;
        let receipt = format_json_alert(
            "2026-01-20T12:00:00Z",
            &AlertKind::UnknownDomain {
                remote_ip: event.key.remote_ip,
            },
            AlertSeverity::Warning,
            Some(&event.key),
            None,
        );
        event.alert_json = Some(receipt.clone());
        write_sqlite_batch(&mut conn, &[event]).expect("event insert failed on migrated legacy db");
        let stored: String = conn
            .query_row("SELECT alert_json FROM events WHERE alert=1", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(stored, receipt);

        let name: Option<String> = conn
            .query_row("SELECT session_name FROM sessions LIMIT 1", [], |row| {
                row.get(0)
            })
            .expect("session_name query failed");
        assert!(
            name.is_some(),
            "session_name should be populated after migration"
        );
    }

    #[test]
    fn provider_last_hour_migrates_legacy_view_and_normalizes_timestamps() {
        let mut conn = setup_test_db();
        conn.execute_batch(
            "DROP VIEW provider_last_hour;
             CREATE VIEW provider_last_hour AS
                 SELECT provider,COUNT(*) AS events FROM events
                 WHERE ts>=datetime('now','-1 hour') GROUP BY provider;
             INSERT INTO events(ts,event,provider) VALUES
                 (strftime('%Y-%m-%dT%H:%M:%SZ','now','-30 minutes'),'connect','anthropic'),
                 (strftime('%Y-%m-%dT%H:%M:%S','now','+5 hours')||'+05:30','connect','openai'),
                 (datetime('now','-30 minutes'),'connect','google'),
                 (strftime('%Y-%m-%dT%H:%M:%SZ','now','-2 hours'),'connect','too_old'),
                 (strftime('%Y-%m-%dT%H:%M:%SZ','now','+2 hours'),'connect','future'),
                 ('not-a-timestamp','connect','invalid');",
        )
        .unwrap();
        for _ in 0..2 {
            init_sqlite(&mut conn).unwrap();
            let mut statement = conn
                .prepare("SELECT provider,events FROM provider_last_hour ORDER BY provider")
                .unwrap();
            let counts: Vec<(String, i64)> = statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert_eq!(
                counts,
                [
                    ("anthropic".to_string(), 1),
                    ("google".to_string(), 1),
                    ("openai".to_string(), 1)
                ]
            );
            assert_eq!(
                conn.query_row("SELECT COUNT(*) FROM events", [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                6,
                "updating a view must preserve all historical events"
            );
        }
    }

    #[test]
    fn write_sqlite_batch_handles_empty() {
        let mut conn = setup_test_db();
        let batch: Vec<SqliteEvent> = vec![];
        let result = write_sqlite_batch(&mut conn, &batch);
        assert!(result.is_ok());
    }

    #[test]
    fn write_sqlite_batch_writes_single_event() {
        let mut conn = setup_test_db();
        let event = create_test_event("2026-01-20T12:00:00Z", "connect", Provider::Anthropic);
        let batch = vec![event];

        let result = write_sqlite_batch(&mut conn, &batch);
        assert!(result.is_ok());

        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
            .expect("count query failed");
        assert_eq!(count, 1);
    }

    #[test]
    fn write_sqlite_batch_writes_multiple_events() {
        let mut conn = setup_test_db();
        let batch = vec![
            create_test_event("2026-01-20T12:00:00Z", "connect", Provider::Anthropic),
            create_test_event("2026-01-20T12:00:01Z", "connect", Provider::OpenAI),
            create_test_event("2026-01-20T12:00:02Z", "connect", Provider::Google),
            create_test_event("2026-01-20T12:00:03Z", "close", Provider::Anthropic),
        ];

        let result = write_sqlite_batch(&mut conn, &batch);
        assert!(result.is_ok());

        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
            .expect("count query failed");
        assert_eq!(count, 4);

        // Verify providers
        let providers: Vec<String> = {
            let mut stmt = conn
                .prepare("SELECT DISTINCT provider FROM events ORDER BY provider")
                .unwrap();
            stmt.query_map([], |row| row.get(0))
                .unwrap()
                .filter_map(|r| r.ok())
                .collect()
        };
        assert_eq!(providers, vec!["anthropic", "google", "openai"]);
    }

    #[test]
    fn write_sqlite_batch_preserves_event_data() {
        let mut conn = setup_test_db();
        let event = create_test_event("2026-01-20T12:00:00Z", "connect", Provider::Unknown);
        let batch = vec![event];

        write_sqlite_batch(&mut conn, &batch).expect("batch write failed");

        let (ts, event_type, provider, pid, domain): (String, String, String, i64, String) = conn
            .query_row(
                "SELECT ts, event, provider, pid, domain FROM events LIMIT 1",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .expect("query failed");

        assert_eq!(ts, "2026-01-20T12:00:00Z");
        assert_eq!(event_type, "connect");
        assert_eq!(provider, "unknown");
        assert_eq!(pid, 1234);
        assert_eq!(domain, "test.example.com");
    }

    #[test]
    fn write_sqlite_batch_stores_duration_for_close() {
        let mut conn = setup_test_db();
        let event = create_test_event("2026-01-20T12:00:00Z", "close", Provider::Anthropic);
        let batch = vec![event];

        write_sqlite_batch(&mut conn, &batch).expect("batch write failed");

        let duration: Option<i64> = conn
            .query_row("SELECT duration_ms FROM events LIMIT 1", [], |row| {
                row.get(0)
            })
            .expect("query failed");

        assert_eq!(duration, Some(1000));
    }

    #[test]
    fn sqlite_roundtrips_domain_source_provenance() {
        let mut conn = setup_test_db();

        let mut sni_event = create_test_event("2026-01-20T12:00:00Z", "connect", Provider::OpenAI);
        sni_event.domain = Some("api.openai.com".to_string());
        sni_event.domain_source = Some("sni".to_string());

        let mut ptr_event = create_test_event("2026-01-20T12:00:01Z", "connect", Provider::Unknown);
        ptr_event.domain = Some("ip-93-184-216-34.example.net".to_string());
        ptr_event.domain_source = Some("ptr".to_string());

        let mut no_source = create_test_event("2026-01-20T12:00:02Z", "connect", Provider::Google);
        no_source.domain = None;

        write_sqlite_batch(&mut conn, &[sni_event, ptr_event, no_source])
            .expect("batch write failed");

        let sni: Option<String> = conn
            .query_row(
                "SELECT domain_source FROM events WHERE domain = 'api.openai.com'",
                [],
                |row| row.get(0),
            )
            .expect("sni query failed");
        assert_eq!(sni.as_deref(), Some("sni"));

        let ptr: Option<String> = conn
            .query_row(
                "SELECT domain_source FROM events WHERE domain_source = 'ptr'",
                [],
                |row| row.get(0),
            )
            .expect("ptr query failed");
        assert_eq!(ptr.as_deref(), Some("ptr"));

        // PTR-less/unattributed rows store NULL.
        let none: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM events WHERE domain_source IS NULL",
                [],
                |row| row.get(0),
            )
            .expect("null query failed");
        assert_eq!(none, 1);
    }

    #[test]
    fn export_roundtrips_alert_retry_and_null_ancestry() {
        let mut conn = setup_test_db();

        let mut flagged = create_test_event("2026-01-20T12:00:00Z", "close", Provider::Anthropic);
        flagged.alert = true;
        let receipt = format_json_alert(
            "2026-01-20T12:00:00Z",
            &AlertKind::LongDuration {
                duration_ms: 1000,
                threshold_ms: 500,
            },
            AlertSeverity::Warning,
            Some(&flagged.key),
            None,
        );
        flagged.alert_json = Some(receipt.clone());
        flagged.retry_count = Some(3);
        flagged.ancestry_path = Some("init:1,claude:42".to_string());

        let mut plain = create_test_event("2026-01-20T12:00:01Z", "connect", Provider::Google);
        plain.ancestry_path = None; // --show-ancestry disabled => NULL, not ''

        write_sqlite_batch(&mut conn, &[flagged, plain]).expect("batch write failed");

        let fields = default_export_fields();
        let filter = ExportFilter {
            run_id: Some("test-run".to_string()),
            since: None,
            until: None,
            providers: Vec::new(),
            domain_patterns: Vec::new(),
        };
        let (sql, params) = build_export_query(&filter, &fields);
        let mut stmt = conn.prepare(&sql).expect("prepare failed");
        let params_refs: Vec<&dyn rusqlite::ToSql> =
            params.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let rows: Vec<Vec<(String, FieldValue)>> = stmt
            .query_map(params_refs.as_slice(), |row| row_to_values(row, &fields))
            .expect("query failed")
            .map(|r| r.expect("row failed"))
            .collect();
        assert_eq!(rows.len(), 2);

        for values in &rows {
            // CSV round-trips alert/retry_count and renders NULL ancestry empty.
            let csv = format_csv_row(values);
            assert!(csv.contains("test-run"));

            let get = |name: &str| {
                values
                    .iter()
                    .find(|(f, _)| f == name)
                    .map(|(_, v)| v.clone())
                    .expect("field missing")
            };
            match get("event") {
                FieldValue::String(ref e) if e == "close" => {
                    assert_eq!(get("alert"), FieldValue::Integer(1));
                    assert_eq!(get("alert_json"), FieldValue::String(receipt.clone()));
                    assert_eq!(get("retry_count"), FieldValue::Integer(3));
                    assert!(csv.contains("init:1,claude:42"));
                    let exported: String = conn
                        .query_row(
                            "SELECT json_extract(?1,'$.alert_json')",
                            [format_jsonl_row(values)],
                            |row| row.get(0),
                        )
                        .unwrap();
                    assert_eq!(exported, receipt);
                    assert!(csv.contains(&csv_escape(&receipt)));
                }
                _ => {
                    assert_eq!(get("alert"), FieldValue::Integer(0));
                    assert_eq!(get("alert_json"), FieldValue::Null);
                    assert_eq!(get("retry_count"), FieldValue::Null);
                    assert_eq!(get("ancestry_path"), FieldValue::Null);
                }
            }

            // JSONL omits NULL keys entirely.
            if values
                .iter()
                .any(|(f, v)| f == "ancestry_path" && matches!(v, FieldValue::Null))
            {
                let jsonl = format_jsonl_row(values);
                assert!(!jsonl.contains("ancestry_path"));
                assert!(!jsonl.contains("retry_count"));
            }
        }
    }

    #[test]
    fn write_sqlite_batch_multiple_calls_accumulate() {
        let mut conn = setup_test_db();

        // First batch
        let batch1 = vec![create_test_event(
            "2026-01-20T12:00:00Z",
            "connect",
            Provider::Anthropic,
        )];
        write_sqlite_batch(&mut conn, &batch1).expect("batch1 write failed");

        // Second batch
        let batch2 = vec![
            create_test_event("2026-01-20T12:00:01Z", "connect", Provider::OpenAI),
            create_test_event("2026-01-20T12:00:02Z", "close", Provider::Anthropic),
        ];
        write_sqlite_batch(&mut conn, &batch2).expect("batch2 write failed");

        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
            .expect("count query failed");
        assert_eq!(count, 3);
    }

    #[test]
    fn write_sqlite_batch_run_id_consistency() {
        let mut conn = setup_test_db();
        let batch = vec![
            create_test_event("2026-01-20T12:00:00Z", "connect", Provider::Anthropic),
            create_test_event("2026-01-20T12:00:01Z", "connect", Provider::OpenAI),
        ];

        write_sqlite_batch(&mut conn, &batch).expect("batch write failed");

        let distinct_run_ids: i64 = conn
            .query_row("SELECT COUNT(DISTINCT run_id) FROM events", [], |row| {
                row.get(0)
            })
            .expect("count query failed");
        assert_eq!(distinct_run_ids, 1);
    }

    // Alert system unit tests

    #[test]
    fn alert_domain_pattern_match() {
        // Test glob pattern matching for domain alerts
        assert!(glob_match("*.evil.com", "malware.evil.com"));
        assert!(glob_match("*.evil.com", "sub.domain.evil.com"));
        assert!(!glob_match("*.evil.com", "evil.com"));
        assert!(!glob_match("*.evil.com", "noevil.com"));

        // Test single-character wildcard
        assert!(glob_match("api?.example.com", "api1.example.com"));
        assert!(glob_match("api?.example.com", "api2.example.com"));
        assert!(!glob_match("api?.example.com", "api12.example.com"));

        // Test exact match (no wildcards)
        assert!(glob_match("exact.domain.com", "exact.domain.com"));
        assert!(!glob_match("exact.domain.com", "other.domain.com"));
    }

    #[test]
    fn alert_config_is_enabled() {
        // Empty config should be disabled
        let empty_config = AlertConfig {
            domain_patterns: vec![],
            max_connections: None,
            max_per_provider: None,
            duration_threshold_ms: None,
            alert_unknown_domain: false,
            bell: false,
            cooldown_ms: 10000,
            no_alerts: false,
        };
        assert!(!empty_config.is_enabled());

        // Config with domain pattern should be enabled
        let domain_config = AlertConfig {
            domain_patterns: vec!["*.evil.com".to_string()],
            max_connections: None,
            max_per_provider: None,
            duration_threshold_ms: None,
            alert_unknown_domain: false,
            bell: false,
            cooldown_ms: 10000,
            no_alerts: false,
        };
        assert!(domain_config.is_enabled());

        // Config with max_connections should be enabled
        let conn_config = AlertConfig {
            domain_patterns: vec![],
            max_connections: Some(100),
            max_per_provider: None,
            duration_threshold_ms: None,
            alert_unknown_domain: false,
            bell: false,
            cooldown_ms: 10000,
            no_alerts: false,
        };
        assert!(conn_config.is_enabled());

        // Config with no_alerts should be disabled regardless of other settings
        let disabled_config = AlertConfig {
            domain_patterns: vec!["*.evil.com".to_string()],
            max_connections: Some(100),
            max_per_provider: None,
            duration_threshold_ms: None,
            alert_unknown_domain: false,
            bell: false,
            cooldown_ms: 10000,
            no_alerts: true,
        };
        assert!(!disabled_config.is_enabled());
    }

    #[test]
    fn alert_connection_alert_trigger_predicate() {
        let config = AlertConfig {
            domain_patterns: vec!["*.malicious.com".to_string()],
            alert_unknown_domain: true,
            ..AlertConfig::default()
        };

        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4));

        // Domain pattern match should trigger with the matched pattern
        match connection_alert_trigger(&config, Some("evil.malicious.com"), ip) {
            Some(ConnectionAlertTrigger::DomainPattern { pattern, .. }) => {
                assert_eq!(pattern, "*.malicious.com");
            }
            _ => panic!("expected DomainPattern trigger"),
        }

        // Non-matching domain should not trigger
        assert!(connection_alert_trigger(&config, Some("safe.example.com"), ip).is_none());

        // Unknown domain should trigger (when alert_unknown_domain is true)
        match connection_alert_trigger(&config, None, ip) {
            Some(ConnectionAlertTrigger::UnknownDomain { remote_ip }) => {
                assert_eq!(remote_ip, ip);
            }
            _ => panic!("expected UnknownDomain trigger"),
        }
    }

    fn alert_test_connection() -> (SqliteEvent, ConnInfo) {
        let mut opening = create_test_event("2026-01-20T12:00:00Z", "connect", Provider::Anthropic);
        opening.domain = None;
        opening.observation_id = Some("test-run:held".to_string());
        opening.cmdline = Arc::from("claude --token [REDACTED]");
        let info = ConnInfo {
            pid: opening.pid.unwrap(),
            comm: opening.comm.clone(),
            cmdline: ObservedCommandLine {
                display: Arc::from("claude --token secret"),
                durable: Arc::clone(&opening.cmdline),
            },
            ownership_json: "{}".to_string(),
            socket_owners: vec![opening.key.process],
            socket_state: "01".to_string(),
            observation_id: opening.observation_id.clone().unwrap(),
            capture_floor: UNIX_EPOCH,
            domain_evidence: pcap_capture::DomainEvidence::default(),
            provider: opening.provider,
            domain: None,
            domain_source: None,
            ancestry: None,
            ancestry_path: opening.ancestry_path.clone(),
            opened_at: UNIX_EPOCH,
            last_seen: UNIX_EPOCH,
            alert_recorded: false,
        };
        (opening, info)
    }

    #[test]
    fn successive_connection_alerts_keep_distinct_immutable_receipts() {
        let config = AlertConfig {
            domain_patterns: vec!["*.watched.test".to_string()],
            alert_unknown_domain: true,
            cooldown_ms: 60_000,
            ..AlertConfig::default()
        };
        let style = OutputStyle {
            color: false,
            theme: Theme::Mono,
        };
        let mut state = AlertState::default();
        let (mut opening, mut info) = alert_test_connection();
        let first =
            check_connection_alerts(&config, &mut state, &opening.key, &info, true, style, None)
                .unwrap();
        let mut expected = vec![first.json.clone()];
        opening.alert = true;
        opening.alert_json = Some(first.json);
        info.alert_recorded = true;
        let mut conn = setup_test_db();
        write_sqlite_batch(&mut conn, std::slice::from_ref(&opening)).unwrap();
        let counters = SqliteCounters::default();

        for (domain, source) in [
            ("first.watched.test", "ptr"),
            ("second.watched.test", "sni"),
            ("second.watched.test", "sni"),
            ("ordinary.example", "dns"),
        ] {
            info.domain = Some(domain.to_string());
            info.domain_source = Some(source.to_string());
            let receipt = check_connection_alerts(
                &config,
                &mut state,
                &opening.key,
                &info,
                true,
                style,
                None,
            );
            let emitted = receipt.is_some();
            if let Some(receipt) = &receipt {
                expected.push(receipt.json.clone());
            }
            let (update, additional) =
                domain_update_with_alert("test-run", &opening.key, &mut info, receipt);
            assert!(
                update.alert_json.is_none(),
                "the original receipt is immutable"
            );
            assert_eq!(additional.is_some(), emitted);
            write_domain_update(&mut conn, &update, &counters, None);
            if let Some(row) = additional {
                assert_eq!(row.observation_id, opening.observation_id);
                assert_eq!(row.key, opening.key);
                assert_eq!(row.cmdline.as_ref(), "claude --token [REDACTED]");
                write_sqlite_batch(&mut conn, &[row]).unwrap();
            }
        }
        assert_eq!(state.alert_count, 3);
        assert_eq!(state.suppressed_count, 1);
        assert!(!counters.outcome().failed);
        let counts: (i64, i64, i64, i64) = conn.query_row(
            "SELECT COUNT(*),SUM(event='connect'),SUM(alert=1),COUNT(DISTINCT observation_id) FROM events",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).unwrap();
        assert_eq!(
            counts,
            (3, 1, 3, 1),
            "alerts must not invent new connections"
        );
        let latest: String = conn
            .query_row(
                "SELECT domain FROM events WHERE event='connect'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(latest, "ordinary.example");
        let mut stmt = conn
            .prepare("SELECT alert_json FROM events WHERE alert=1 ORDER BY id")
            .unwrap();
        let receipts: Vec<String> = stmt
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            receipts, expected,
            "every emitted payload must survive unchanged"
        );
        let mut stmt = conn.prepare(
            "SELECT json_extract(alert_json,'$.kind'),json_extract(alert_json,'$.domain'),json_extract(alert_json,'$.domain_source'),json_extract(alert_json,'$.severity') FROM events WHERE alert=1 ORDER BY id",
        ).unwrap();
        let decoded: Vec<(String, Option<String>, Option<String>, String)> = stmt
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            decoded,
            vec![
                (
                    "unknown_domain".to_string(),
                    None,
                    None,
                    "warning".to_string()
                ),
                (
                    "domain_match".to_string(),
                    Some("first.watched.test".to_string()),
                    Some("ptr".to_string()),
                    "critical".to_string()
                ),
                (
                    "domain_match".to_string(),
                    Some("second.watched.test".to_string()),
                    Some("sni".to_string()),
                    "critical".to_string()
                ),
            ]
        );
        let identified: i64 = conn.query_row(
            "SELECT COUNT(*) FROM events WHERE alert=1 AND json_valid(alert_json) AND json_extract(alert_json,'$.observation_id')='test-run:held' AND json_extract(alert_json,'$.provider')='anthropic'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(identified, 3);
    }

    #[test]
    fn first_late_alert_and_close_duration_keep_separate_receipts() {
        let config = AlertConfig {
            domain_patterns: vec!["*.watched.test".to_string()],
            duration_threshold_ms: Some(1000),
            cooldown_ms: 60_000,
            ..AlertConfig::default()
        };
        let style = OutputStyle {
            color: false,
            theme: Theme::Mono,
        };
        let mut state = AlertState::default();
        let (opening, mut info) = alert_test_connection();
        let mut conn = setup_test_db();
        write_sqlite_batch(&mut conn, std::slice::from_ref(&opening)).unwrap();
        assert!(
            check_connection_alerts(&config, &mut state, &opening.key, &info, true, style, None,)
                .is_none()
        );
        info.domain = Some("late.watched.test".to_string());
        info.domain_source = Some("sni".to_string());
        let receipt =
            check_connection_alerts(&config, &mut state, &opening.key, &info, true, style, None)
                .unwrap();
        let expected = receipt.json.clone();
        let (update, additional) =
            domain_update_with_alert("test-run", &opening.key, &mut info, Some(receipt));
        assert!(
            additional.is_none(),
            "the unflagged opening row can carry the first alert"
        );
        assert!(info.alert_recorded);
        assert_eq!(update.alert_json.as_deref(), Some(expected.as_str()));
        let counters = SqliteCounters::default();
        write_domain_update(&mut conn, &update, &counters, None);

        info.domain = Some("ordinary.example".to_string());
        let (update, additional) =
            domain_update_with_alert("test-run", &opening.key, &mut info, None);
        assert!(additional.is_none());
        write_domain_update(&mut conn, &update, &counters, None);
        let duration = check_duration_alert(
            &config,
            &mut state,
            &opening.key,
            &info,
            2000,
            true,
            style,
            None,
        )
        .unwrap();
        let mut close = opening.clone();
        close.event = "close".to_string();
        close.ts = duration.ts;
        close.domain = info.domain.clone();
        close.duration_ms = Some(2000);
        close.alert = true;
        close.alert_json = Some(duration.json.clone());
        write_sqlite_batch(&mut conn, &[close]).unwrap();
        let mut stmt = conn
            .prepare("SELECT alert_json FROM events WHERE alert=1 ORDER BY id")
            .unwrap();
        let receipts: Vec<String> = stmt
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(receipts, vec![expected, duration.json.clone()]);
        let decoded: (String, i64, i64, String, String) = conn.query_row(
            "SELECT json_extract(alert_json,'$.kind'),json_extract(alert_json,'$.duration_ms'),json_extract(alert_json,'$.threshold_ms'),json_extract(alert_json,'$.domain'),json_extract(alert_json,'$.observation_id') FROM events WHERE event='close'",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        ).unwrap();
        assert_eq!(
            decoded,
            (
                "long_duration".to_string(),
                2000,
                1000,
                "ordinary.example".to_string(),
                "test-run:held".to_string()
            )
        );
        assert_eq!(state.alert_count, 2);
        assert!(!counters.outcome().failed);
    }

    #[test]
    fn legacy_alert_export_uses_null_metadata_without_migration() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE events (alert INTEGER); INSERT INTO events VALUES (1); PRAGMA query_only=ON;",
        ).unwrap();
        let fields = vec!["alert".to_string(), "alert_json".to_string()];
        validate_fields(&fields).unwrap();
        let projection = export_projection(&conn, &fields).unwrap();
        assert_eq!(projection, vec!["alert", "NULL"]);
        let values = conn
            .query_row(
                &format!("SELECT {} FROM events", projection.join(",")),
                [],
                |row| row_to_values(row, &fields),
            )
            .unwrap();
        assert_eq!(values[1].1, FieldValue::Null);
        assert_eq!(format_csv_row(&values), "1,\r\n");
        let exported = format_jsonl_row(&values);
        let decoded: (i64, Option<String>) = conn
            .query_row(
                "SELECT json_extract(?1,'$.alert'),json_type(?1,'$.alert_json')",
                [&exported],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(decoded, (1, None));
        assert!(!column_exists(&conn, "events", "alert_json").unwrap());
    }

    #[test]
    fn alert_cooldown_suppresses_sqlite_flag_and_counts_suppression() {
        let config = AlertConfig {
            domain_patterns: vec!["*.malicious.com".to_string()],
            cooldown_ms: 60_000,
            ..AlertConfig::default()
        };
        let mut state = AlertState::default();
        let key = ConnKey {
            inode: 0,
            process: ProcessIdentity {
                pid: 4242,
                start_time: 1,
            },
            root: ProcessIdentity {
                pid: 4242,
                start_time: 1,
            },
            provider: Provider::Anthropic,
            provider_origin: None,
            proto: Proto::Tcp,
            socket_kind: SocketKind::Connection,
            local_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            local_port: 40000,
            remote_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34)),
            remote_port: 443,
        };
        let mk_info = || ConnInfo {
            pid: 4242,
            comm: "claude".to_string(),
            cmdline: ObservedCommandLine {
                display: Arc::from("claude"),
                durable: Arc::from("claude"),
            },
            ownership_json: String::new(),
            socket_owners: vec![key.process],
            socket_state: "01".to_string(),
            observation_id: "test-observation".to_string(),
            capture_floor: UNIX_EPOCH,
            domain_evidence: pcap_capture::DomainEvidence::default(),
            provider: Provider::Anthropic,
            domain: Some("evil.malicious.com".to_string()),
            domain_source: Some("dns".to_string()),
            ancestry: None,
            ancestry_path: None,
            opened_at: std::time::SystemTime::now(),
            last_seen: std::time::SystemTime::now(),
            alert_recorded: false,
        };
        let style = OutputStyle {
            color: false,
            theme: Theme::Mono,
        };

        // First occurrence emits and is flagged.
        let first =
            check_connection_alerts(&config, &mut state, &key, &mk_info(), false, style, None)
                .expect("first alert must emit a receipt");
        assert_eq!(state.alert_count, 1);
        assert_eq!(state.suppressed_count, 0);

        // Immediate repeat is cooldown-suppressed: no emission, no durable flag.
        let suppressed =
            check_connection_alerts(&config, &mut state, &key, &mk_info(), false, style, None);
        assert!(suppressed.is_none());
        assert_eq!(state.alert_count, 1);
        assert_eq!(state.suppressed_count, 1);

        // Durable rows mirror what the operator saw: exactly one flagged row.
        let mk_row = |receipt: Option<AlertReceipt>| {
            let mut ev = create_test_event("2026-01-20T12:00:00Z", "connect", Provider::Anthropic);
            ev.alert = receipt.is_some();
            ev.alert_json = receipt.map(|receipt| receipt.json);
            ev.domain = Some("evil.malicious.com".to_string());
            ev
        };
        let mut conn = setup_test_db();
        write_sqlite_batch(&mut conn, &[mk_row(Some(first)), mk_row(suppressed)])
            .expect("batch write failed");
        let flagged: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM events WHERE alert = 1 AND alert_json IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .expect("flagged count query failed");
        assert_eq!(flagged, 1);
        let unflagged: i64 = conn
            .query_row("SELECT COUNT(*) FROM events WHERE alert = 0", [], |row| {
                row.get(0)
            })
            .expect("unflagged count query failed");
        assert_eq!(unflagged, 1);
    }

    #[test]
    fn alert_threshold_breach_writes_queryable_synthesized_row() {
        let config = AlertConfig {
            max_connections: Some(1),
            ..AlertConfig::default()
        };
        let mut state = AlertState::default();
        let stats = Stats {
            connects: 0,
            listens: 0,
            binds: 0,
            closes: 0,
            socket_active: 0,
            socket_closes: 0,
            active: 5,
            peak_active: 5,
            sqlite_dropped: 0,
            sqlite_enabled: false,
            sqlite_outcome: SqliteOutcome::default(),
            log_failed: false,
            stdout_failed: false,
            observation_errors: 0,
            capture_health: None,
            ptr_health: None,
            per_ip: BTreeMap::new(),
            per_port: BTreeMap::new(),
            per_domain: BTreeMap::new(),
            per_pid: BTreeMap::new(),
            per_comm: BTreeMap::new(),
            per_provider: BTreeMap::new(),
            active_per_provider: BTreeMap::new(),
            per_provider_domains: BTreeMap::new(),
            per_provider_ips: BTreeMap::new(),
            duration_ms_total: 0,
            duration_ms_max: 0,
            duration_ms_samples: 0,
        };
        let style = OutputStyle {
            color: false,
            theme: Theme::Mono,
        };

        // Breach emits once and synthesizes a queryable alert row with NULL pid.
        let rows = check_threshold_alerts(&config, &mut state, &stats, "run-x", false, style, None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event, "alert");
        assert!(rows[0].alert);
        assert_eq!(rows[0].pid, None);
        assert_eq!(rows[0].provider.label(), "unknown");

        // Immediate re-check is cooldown-suppressed: no extra rows.
        let rows2 =
            check_threshold_alerts(&config, &mut state, &stats, "run-x", false, style, None);
        assert!(rows2.is_empty());
        assert_eq!(state.suppressed_count, 1);

        let mut conn = setup_test_db();
        write_sqlite_batch(&mut conn, &rows).expect("synthetic alert insert failed");
        let receipt: (String, String, i64, i64, String) = conn.query_row(
            "SELECT json_extract(alert_json,'$.kind'),json_extract(alert_json,'$.severity'),json_extract(alert_json,'$.threshold'),json_extract(alert_json,'$.actual'),json_extract(alert_json,'$.ts') FROM events WHERE alert=1",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        ).unwrap();
        assert_eq!(
            receipt,
            (
                "max_connections".to_string(),
                "warning".to_string(),
                1,
                5,
                rows[0].ts.clone()
            )
        );
        assert!(rows[0].alert_json.is_some());
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM events WHERE alert=1 AND event='alert' AND pid IS NULL",
                [],
                |row| row.get(0),
            )
            .expect("synthetic alert query failed");
        assert_eq!(n, 1);
    }

    #[test]
    fn provider_threshold_uses_concurrent_counts_and_exact_boundary() {
        let mut stats = Stats::default();
        for _ in 0..10 {
            stats.observed_open(Provider::Anthropic, SocketKind::Connection);
            stats.observed_close(Provider::Anthropic, SocketKind::Connection);
        }
        assert_eq!(stats.per_provider[&Provider::Anthropic], 10);
        assert_eq!(stats.active, 0);
        let config = AlertConfig {
            max_per_provider: Some(2),
            ..AlertConfig::default()
        };
        let mut state = AlertState::default();
        let style = OutputStyle {
            color: false,
            theme: Theme::Mono,
        };
        let check = |stats: &Stats, state: &mut AlertState| {
            check_threshold_alerts(&config, state, stats, "run", true, style, None)
        };
        assert!(check(&stats, &mut state).is_empty());
        stats.observed_open(Provider::Anthropic, SocketKind::Connection);
        assert!(check(&stats, &mut state).is_empty());
        stats.observed_open(Provider::Anthropic, SocketKind::Connection);
        assert_eq!(check(&stats, &mut state).len(), 1);
        assert!(check(&stats, &mut state).is_empty());
        assert_eq!(state.suppressed_count, 1);
        stats.observed_close(Provider::Anthropic, SocketKind::Connection);
        assert!(check(&stats, &mut state).is_empty());
        stats.observed_open(Provider::Google, SocketKind::Connection);
        assert!(check(&stats, &mut state).is_empty());
        assert_eq!(stats.active_per_provider[&Provider::Anthropic], 1);
        assert_eq!(stats.active_per_provider[&Provider::Google], 1);
    }

    #[test]
    fn simultaneous_thresholds_repeat_after_cooldown_and_respect_no_alerts() {
        let mut stats = Stats::default();
        stats.observed_open(Provider::OpenAI, SocketKind::Connection);
        stats.observed_open(Provider::OpenAI, SocketKind::Connection);
        let config = AlertConfig {
            max_connections: Some(2),
            max_per_provider: Some(2),
            cooldown_ms: 1000,
            ..AlertConfig::default()
        };
        let mut state = AlertState::default();
        let style = OutputStyle {
            color: false,
            theme: Theme::Mono,
        };
        assert_eq!(
            check_threshold_alerts(&config, &mut state, &stats, "run", true, style, None).len(),
            2
        );
        assert!(
            check_threshold_alerts(&config, &mut state, &stats, "run", true, style, None)
                .is_empty()
        );
        state.expire(
            Instant::now() + Duration::from_secs(2),
            Duration::from_millis(config.cooldown_ms),
        );
        assert_eq!(
            check_threshold_alerts(&config, &mut state, &stats, "run", true, style, None).len(),
            2
        );
        let disabled = AlertConfig {
            no_alerts: true,
            ..config
        };
        assert!(
            check_threshold_alerts(&disabled, &mut state, &stats, "run", true, style, None)
                .is_empty()
        );
        stats.observed_open(Provider::OpenAI, SocketKind::Connection);
        stats.observed_close(Provider::OpenAI, SocketKind::Connection);
        assert_eq!(
            stats.active, 2,
            "a same-poll replacement must be evaluated only after closes"
        );
    }

    #[test]
    fn alert_would_trigger_duration_alert() {
        let config = AlertConfig {
            domain_patterns: vec![],
            max_connections: None,
            max_per_provider: None,
            duration_threshold_ms: Some(30000), // 30 seconds
            alert_unknown_domain: false,
            bell: false,
            cooldown_ms: 10000,
            no_alerts: false,
        };

        // Duration exceeding threshold should trigger
        assert!(would_trigger_duration_alert(&config, Some(40000)));

        // Duration at exactly threshold should not trigger (must exceed)
        assert!(!would_trigger_duration_alert(&config, Some(30000)));

        // Duration under threshold should not trigger
        assert!(!would_trigger_duration_alert(&config, Some(10000)));

        // No duration should not trigger
        assert!(!would_trigger_duration_alert(&config, None));
    }

    #[test]
    fn alert_cooldown_prevents_spam() {
        let mut state = AlertState::default();

        let sig = AlertSignature::MaxConnections;
        let cooldown_ms = 10000; // 10 seconds

        // First alert should emit
        assert!(should_emit_alert(&mut state, &sig, cooldown_ms));
        assert_eq!(state.alert_count, 1);
        assert_eq!(state.suppressed_count, 0);

        // Immediate second alert should be suppressed
        assert!(!should_emit_alert(&mut state, &sig, cooldown_ms));
        assert_eq!(state.alert_count, 1);
        assert_eq!(state.suppressed_count, 1);

        // Different alert type should still emit
        let sig2 = AlertSignature::MaxPerProvider {
            provider: Provider::Anthropic,
        };
        assert!(should_emit_alert(&mut state, &sig2, cooldown_ms));
        assert_eq!(state.alert_count, 2);
    }

    #[test]
    fn alert_check_domain_patterns() {
        let patterns = vec!["*.evil.com".to_string(), "malware.*.org".to_string()];

        // Match first pattern
        let result = check_domain_patterns(Some("sub.evil.com"), &patterns);
        assert!(result.is_some());
        assert_eq!(result.unwrap(), "*.evil.com");

        // Match second pattern
        let result = check_domain_patterns(Some("malware.distribution.org"), &patterns);
        assert!(result.is_some());
        assert_eq!(result.unwrap(), "malware.*.org");

        // No match
        let result = check_domain_patterns(Some("safe.example.com"), &patterns);
        assert!(result.is_none());

        // None domain returns None (never matches patterns)
        let result = check_domain_patterns(None, &patterns);
        assert!(result.is_none());

        // Empty patterns never match
        let result = check_domain_patterns(Some("anything.com"), &[]);
        assert!(result.is_none());
    }

    #[test]
    fn alert_sqlite_stores_alert_flag() {
        let mut conn = setup_test_db();

        // Create event with alert=true
        let mut alert_event =
            create_test_event("2026-01-20T12:00:00Z", "connect", Provider::Unknown);
        alert_event.alert = true;
        alert_event.domain = Some("evil.malicious.com".to_string());

        // Create event with alert=false
        let normal_event =
            create_test_event("2026-01-20T12:00:01Z", "connect", Provider::Anthropic);

        let batch = vec![alert_event, normal_event];
        write_sqlite_batch(&mut conn, &batch).expect("batch write failed");

        // Query and verify alert flags
        let alert_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM events WHERE alert = 1", [], |row| {
                row.get(0)
            })
            .expect("count query failed");
        assert_eq!(alert_count, 1);

        let normal_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM events WHERE alert = 0", [], |row| {
                row.get(0)
            })
            .expect("count query failed");
        assert_eq!(normal_count, 1);

        // Verify the alert event has the expected domain
        let alert_domain: String = conn
            .query_row("SELECT domain FROM events WHERE alert = 1", [], |row| {
                row.get(0)
            })
            .expect("domain query failed");
        assert_eq!(alert_domain, "evil.malicious.com");
    }

    // Export functionality unit tests (bd-uj6)

    #[test]
    fn csv_escape_handles_quotes() {
        // Quotes must be doubled (RFC 4180)
        assert_eq!(csv_escape("say \"hello\""), "\"say \"\"hello\"\"\"");
        assert_eq!(csv_escape("\"quoted\""), "\"\"\"quoted\"\"\"");
        assert_eq!(csv_escape("a\"b\"c"), "\"a\"\"b\"\"c\"");
    }

    #[test]
    fn csv_escape_handles_commas() {
        assert_eq!(csv_escape("a,b,c"), "\"a,b,c\"");
        assert_eq!(csv_escape("foo, bar"), "\"foo, bar\"");
        assert_eq!(csv_escape(",leading"), "\",leading\"");
        assert_eq!(csv_escape("trailing,"), "\"trailing,\"");
    }

    #[test]
    fn csv_escape_handles_newlines() {
        assert_eq!(csv_escape("line1\nline2"), "\"line1\nline2\"");
        assert_eq!(csv_escape("line1\r\nline2"), "\"line1\r\nline2\"");
        assert_eq!(csv_escape("has\rcarriage"), "\"has\rcarriage\"");
    }

    #[test]
    fn csv_escape_combined_special_chars() {
        // Combined: commas, quotes, and newlines
        assert_eq!(csv_escape("a,\"b\"\nc"), "\"a,\"\"b\"\"\nc\"");
    }

    #[test]
    fn csv_header_has_correct_field_order() {
        let fields = vec![
            "ts".to_string(),
            "run_id".to_string(),
            "event".to_string(),
            "provider".to_string(),
        ];
        let header = format_csv_header(&fields);
        assert_eq!(header, "ts,run_id,event,provider\r\n");
    }

    #[test]
    fn csv_row_formats_correctly() {
        let values: Vec<(String, FieldValue)> = vec![
            (
                "ts".to_string(),
                FieldValue::String("2026-01-21T12:00:00Z".to_string()),
            ),
            ("pid".to_string(), FieldValue::Integer(1234)),
            ("domain".to_string(), FieldValue::Null),
        ];
        let row = format_csv_row(&values);
        assert_eq!(row, "2026-01-21T12:00:00Z,1234,\r\n");
    }

    #[test]
    fn jsonl_row_is_valid_json() {
        let values: Vec<(String, FieldValue)> = vec![
            (
                "ts".to_string(),
                FieldValue::String("2026-01-21T12:00:00Z".to_string()),
            ),
            ("pid".to_string(), FieldValue::Integer(1234)),
            ("comm".to_string(), FieldValue::String("test".to_string())),
        ];
        let row = format_jsonl_row(&values);
        // Should be valid JSON ending with newline
        assert!(row.ends_with('\n'));
        // Remove trailing newline and parse
        let json_str = row.trim_end();
        // Verify it starts with { and ends with }
        assert!(json_str.starts_with('{'));
        assert!(json_str.ends_with('}'));
        // Verify expected fields are present
        assert!(json_str.contains("\"ts\":\"2026-01-21T12:00:00Z\""));
        assert!(json_str.contains("\"pid\":1234"));
    }

    #[test]
    fn jsonl_row_omits_null_values() {
        let values: Vec<(String, FieldValue)> = vec![
            (
                "ts".to_string(),
                FieldValue::String("2026-01-21T12:00:00Z".to_string()),
            ),
            ("domain".to_string(), FieldValue::Null),
            ("pid".to_string(), FieldValue::Integer(42)),
        ];
        let row = format_jsonl_row(&values);
        // domain should not appear since it's null
        assert!(!row.contains("domain"));
        assert!(row.contains("ts"));
        assert!(row.contains("pid"));
    }

    #[test]
    fn jsonl_row_escapes_special_json_chars() {
        let values: Vec<(String, FieldValue)> = vec![(
            "comm".to_string(),
            FieldValue::String("test\nwith\ttabs".to_string()),
        )];
        let row = format_jsonl_row(&values);
        // Newlines and tabs must be escaped in JSON
        assert!(row.contains("\\n") || row.contains("\\t") || !row.contains('\t'));
    }

    #[test]
    fn export_query_builds_with_no_filters() {
        let filter = ExportFilter {
            run_id: None,
            since: None,
            until: None,
            providers: vec![],
            domain_patterns: vec![],
        };
        let fields = vec!["ts".to_string(), "event".to_string()];
        let (sql, params) = build_export_query(&filter, &fields);
        assert!(sql.contains("SELECT ts, event FROM events"));
        assert!(sql.contains("WHERE 1=1"));
        assert!(params.is_empty());
    }

    #[test]
    fn export_query_builds_with_run_id_filter() {
        let filter = ExportFilter {
            run_id: Some("run-123".to_string()),
            since: None,
            until: None,
            providers: vec![],
            domain_patterns: vec![],
        };
        let fields = vec!["ts".to_string()];
        let (sql, params) = build_export_query(&filter, &fields);
        assert!(sql.contains("run_id = ?"));
        assert_eq!(params, vec!["run-123"]);
    }

    #[test]
    fn export_query_builds_with_time_filters() {
        let filter = ExportFilter {
            run_id: None,
            since: Some("2026-01-20T00:00:00Z".to_string()),
            until: Some("2026-01-21T00:00:00Z".to_string()),
            providers: vec![],
            domain_patterns: vec![],
        };
        let fields = vec!["ts".to_string()];
        let (sql, params) = build_export_query(&filter, &fields);
        assert!(sql.contains("rano_utc(ts) >= rano_utc(?)"));
        assert!(sql.contains("rano_utc(ts) < rano_utc(?)"));
        assert_eq!(params.len(), 2);
    }

    #[test]
    fn export_query_builds_with_provider_filter() {
        let filter = ExportFilter {
            run_id: None,
            since: None,
            until: None,
            providers: vec!["anthropic".to_string(), "openai".to_string()],
            domain_patterns: vec![],
        };
        let fields = vec!["ts".to_string()];
        let (sql, params) = build_export_query(&filter, &fields);
        assert!(sql.contains("LOWER(provider) IN (?,?)"));
        assert!(params.contains(&"anthropic".to_string()));
        assert!(params.contains(&"openai".to_string()));
    }

    #[test]
    fn export_query_builds_with_domain_filter() {
        let filter = ExportFilter {
            run_id: None,
            since: None,
            until: None,
            providers: vec![],
            domain_patterns: vec!["*.example.com".to_string()],
        };
        let fields = vec!["ts".to_string()];
        let (sql, params) = build_export_query(&filter, &fields);
        assert!(sql.contains("LOWER(domain) LIKE ? ESCAPE"));
        assert!(params.contains(&"%.example.com".to_string()));
    }

    #[test]
    fn validate_fields_accepts_valid_fields() {
        let fields = vec![
            "ts".to_string(),
            "event".to_string(),
            "provider".to_string(),
            "domain".to_string(),
        ];
        assert!(validate_fields(&fields).is_ok());
    }

    #[test]
    fn validate_fields_rejects_invalid_field() {
        let fields = vec!["ts".to_string(), "invalid_field".to_string()];
        assert!(validate_fields(&fields).is_err());
    }

    // =========================================================================
    // Ancestry Tests
    // =========================================================================

    #[test]
    fn format_ancestry_empty_chain() {
        let chain: Vec<(u32, String)> = vec![];
        let result = format_ancestry(&chain);
        assert_eq!(result, "");
    }

    #[test]
    fn format_ancestry_single_process() {
        let chain = vec![(1234, "myprocess".to_string())];
        let result = format_ancestry(&chain);
        assert_eq!(result, "myprocess(1234)");
    }

    #[test]
    fn format_ancestry_two_processes() {
        let chain = vec![(1, "init".to_string()), (1234, "myprocess".to_string())];
        let result = format_ancestry(&chain);
        assert_eq!(result, "init(1) \u{2192} myprocess(1234)");
    }

    #[test]
    fn format_ancestry_three_processes() {
        let chain = vec![
            (1, "init".to_string()),
            (500, "bash".to_string()),
            (1234, "myprocess".to_string()),
        ];
        let result = format_ancestry(&chain);
        assert_eq!(
            result,
            "init(1) \u{2192} bash(500) \u{2192} myprocess(1234)"
        );
    }

    #[test]
    fn format_ancestry_five_processes_no_truncation() {
        let chain = vec![
            (1, "init".to_string()),
            (100, "systemd".to_string()),
            (200, "sshd".to_string()),
            (300, "bash".to_string()),
            (400, "app".to_string()),
        ];
        let result = format_ancestry(&chain);
        assert!(result.contains("init(1)"));
        assert!(result.contains("app(400)"));
        // 5 processes should not truncate
        assert!(!result.contains("..."));
    }

    #[test]
    fn format_ancestry_six_processes_truncates() {
        let chain = vec![
            (1, "init".to_string()),
            (100, "systemd".to_string()),
            (200, "sshd".to_string()),
            (300, "bash".to_string()),
            (400, "python".to_string()),
            (500, "app".to_string()),
        ];
        let result = format_ancestry(&chain);
        // Should truncate to: ... → python(400) → app(500)
        assert!(result.contains("..."));
        assert!(result.contains("python(400)"));
        assert!(result.contains("app(500)"));
        // Should NOT contain the early processes
        assert!(!result.contains("init(1)"));
        assert!(!result.contains("systemd(100)"));
    }

    #[test]
    fn format_ancestry_list_empty() {
        let chain: Vec<(u32, String)> = vec![];
        let result = format_ancestry_list(&chain);
        assert!(result.is_empty());
    }

    #[test]
    fn format_ancestry_list_formats_correctly() {
        let chain = vec![(1, "init".to_string()), (1234, "claude".to_string())];
        let result = format_ancestry_list(&chain);
        assert_eq!(result, vec!["init(1)", "claude(1234)"]);
    }

    #[test]
    fn truncate_ancestry_list_empty() {
        let list: Vec<String> = vec![];
        let result = truncate_ancestry_list(&list);
        assert!(result.is_empty());
    }

    #[test]
    fn truncate_ancestry_list_single() {
        let list = vec!["init(1)".to_string()];
        let result = truncate_ancestry_list(&list);
        assert_eq!(result, vec!["init(1)"]);
    }

    #[test]
    fn truncate_ancestry_list_five_no_truncation() {
        let list = vec![
            "a(1)".to_string(),
            "b(2)".to_string(),
            "c(3)".to_string(),
            "d(4)".to_string(),
            "e(5)".to_string(),
        ];
        let result = truncate_ancestry_list(&list);
        assert_eq!(result.len(), 5);
        assert_eq!(result, list);
    }

    #[test]
    fn truncate_ancestry_list_six_truncates() {
        let list = vec![
            "a(1)".to_string(),
            "b(2)".to_string(),
            "c(3)".to_string(),
            "d(4)".to_string(),
            "e(5)".to_string(),
            "f(6)".to_string(),
        ];
        let result = truncate_ancestry_list(&list);
        assert_eq!(result.len(), 3);
        assert_eq!(result[0], "...");
        assert_eq!(result[1], "e(5)");
        assert_eq!(result[2], "f(6)");
    }

    #[test]
    fn truncate_ancestry_list_ten_truncates() {
        let list: Vec<String> = (1..=10).map(|i| format!("p{i}({i})")).collect();
        let result = truncate_ancestry_list(&list);
        assert_eq!(result.len(), 3);
        assert_eq!(result[0], "...");
        assert_eq!(result[1], "p9(9)");
        assert_eq!(result[2], "p10(10)");
    }

    #[test]
    fn ancestry_chain_to_path_empty() {
        let chain: Vec<(u32, String)> = vec![];
        let result = ancestry_chain_to_path(&chain);
        assert_eq!(result, "");
    }

    #[test]
    fn ancestry_chain_to_path_single() {
        let chain = vec![(1234, "app".to_string())];
        let result = ancestry_chain_to_path(&chain);
        assert_eq!(result, "app:1234");
    }

    #[test]
    fn ancestry_chain_to_path_multiple() {
        let chain = vec![
            (1, "init".to_string()),
            (500, "bash".to_string()),
            (1234, "claude".to_string()),
        ];
        let result = ancestry_chain_to_path(&chain);
        assert_eq!(result, "init:1,bash:500,claude:1234");
    }

    #[test]
    fn ancestry_cache_new_has_empty_cache() {
        let cache = AncestryCache::new(Duration::from_secs(30));
        assert!(cache.cache.is_empty());
    }

    #[test]
    fn ancestry_cache_ttl_is_set() {
        let ttl = Duration::from_secs(60);
        let cache = AncestryCache::new(ttl);
        assert_eq!(cache.ttl, ttl);
    }

    #[test]
    fn proc_stat_parses_complete_comm_and_kernel_identity() {
        let tail = "R 42 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 987";
        for comm in ["normal", "odd name)", " ) nested (comm)\n"] {
            let stat = parse_proc_stat(&format!("123 ({comm}) {tail}")).unwrap();
            assert_eq!(stat.comm, comm);
            assert_eq!(stat.ppid, 42);
            assert_eq!(
                stat.identity,
                ProcessIdentity {
                    pid: 123,
                    start_time: 987
                }
            );
        }
        let max = parse_proc_stat(
            "4294967295 () S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 18446744073709551615",
        )
        .unwrap();
        assert_eq!(max.identity.pid, u32::MAX);
        assert_eq!(max.identity.start_time, u64::MAX);
        for malformed in [
            "",
            "123",
            "123 (incomplete",
            "-1 (name) R 0",
            "1 (name)R 0",
            "1 (name) ?? 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1",
            "1 (name) R bad 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1",
        ] {
            assert!(
                parse_proc_stat(malformed).is_none(),
                "malformed stat accepted"
            );
        }
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn socket_inode_requires_the_kernel_link_shape() {
        assert_eq!(parse_socket_inode("socket:[42]"), Some(42));
        assert_eq!(
            parse_socket_inode("socket:[18446744073709551615]"),
            Some(u64::MAX)
        );
        for link in [
            "/tmp/socket:[42]",
            "socket:[42]suffix",
            "socket:[]",
            "socket:[+42]",
            "socket:[x]",
            "socket:[18446744073709551616]",
        ] {
            assert_eq!(
                parse_socket_inode(link),
                None,
                "non-socket descriptor accepted"
            );
        }
    }

    fn topology_fixture(rows: &[(u32, u32, u64, &str)]) -> ProcessSnapshot {
        let mut snapshot = ProcessSnapshot::default();
        for &(pid, ppid, start_time, comm) in rows {
            snapshot.stat.insert(
                pid,
                ProcStat {
                    identity: ProcessIdentity { pid, start_time },
                    ppid,
                    comm: comm.to_string(),
                },
            );
            snapshot.meta.insert(
                pid,
                PidMeta {
                    comm: comm.to_string(),
                    cmdline: comm.to_string(),
                    argv: vec![comm.to_string()],
                    provider: Provider::Unknown,
                    provider_origin: None,
                },
            );
        }
        snapshot
    }

    #[test]
    fn exclusions_prune_subtrees_including_explicit_and_nested_roots() {
        let snapshot = topology_fixture(&[
            (1, 0, 1, "init"),
            (2, 1, 2, "claude"),
            (3, 2, 3, "skip-this"),
            (4, 3, 4, "claude"),
            (5, 2, 5, "worker"),
        ]);
        let excluded = excluded_processes(&["SKIP".to_string()], &snapshot);
        assert_eq!(excluded, HashSet::from([3, 4]));
        let roots = find_root_pids(&["claude".to_string()], &excluded, &[4], &snapshot);
        assert_eq!(roots, [2]);
        let monitored = monitored_roots(&roots, false, &snapshot, &excluded);
        assert_eq!(
            monitored.keys().copied().collect::<HashSet<_>>(),
            HashSet::from([2, 5])
        );
        assert_eq!(monitored[&5], snapshot.stat[&2].identity);
        assert_eq!(
            monitored_roots(&roots, true, &snapshot, &excluded)
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            [2]
        );
    }

    #[test]
    fn observer_is_not_selected_by_its_pattern_arguments_or_explicit_pid() {
        let observer = std::process::id();
        let parent = observer + 1;
        let peer = observer + 2;
        let mut snapshot = topology_fixture(&[
            (parent, 0, 10, "claude"),
            (observer, parent, 20, "rano"),
            (peer, parent, 30, "claude"),
        ]);
        let meta = snapshot.meta.get_mut(&observer).unwrap();
        meta.argv = vec![
            "rano".to_string(),
            "--pattern".to_string(),
            "claude".to_string(),
        ];
        meta.cmdline = meta.argv.join(" ");
        let pattern = ["claude".to_string()];
        assert!(matches_process(meta, &pattern));
        let excluded = HashSet::new();
        assert_eq!(
            find_root_pids(&pattern, &excluded, &[observer], &snapshot),
            [parent, peer]
        );
        assert_eq!(
            find_root_pids(&[], &excluded, &[observer, peer], &snapshot),
            [peer]
        );
        assert!(find_root_pids(&[], &excluded, &[observer], &snapshot).is_empty());
        for no_descendants in [false, true] {
            assert!(monitored_roots(&[observer], no_descendants, &snapshot, &excluded).is_empty());
        }
    }

    #[test]
    fn observer_exclusion_preserves_its_monitored_parent_and_other_descendants() {
        let observer = std::process::id();
        let parent = observer + 1;
        let sibling = observer + 2;
        let sibling_child = observer + 3;
        let observer_child = observer + 4;
        let snapshot = topology_fixture(&[
            (parent, 0, 10, "claude"),
            (observer, parent, 20, "rano"),
            (sibling, parent, 30, "helper"),
            (sibling_child, sibling, 40, "worker"),
            (observer_child, observer, 50, "child"),
        ]);
        let excluded = HashSet::new();
        let selected = monitored_roots(&[parent, observer], false, &snapshot, &excluded);
        assert_eq!(
            selected.keys().copied().collect::<HashSet<_>>(),
            HashSet::from([parent, sibling, sibling_child, observer_child])
        );
        for identity in selected.values() {
            assert_eq!(*identity, snapshot.stat[&parent].identity);
        }
        assert_eq!(
            monitored_roots(&[parent, observer], true, &snapshot, &excluded),
            HashMap::from([(parent, snapshot.stat[&parent].identity)])
        );
        assert_eq!(
            monitored_roots(
                &[parent],
                false,
                &snapshot,
                &HashSet::from([sibling, sibling_child])
            )
            .keys()
            .copied()
            .collect::<HashSet<_>>(),
            HashSet::from([parent, observer_child])
        );
    }

    #[test]
    fn nested_roots_choose_the_nearest_and_ignore_unrelated_processes() {
        let snapshot = topology_fixture(&[
            (1, 0, 1, "init"),
            (2, 1, 2, "root"),
            (3, 2, 3, "nested"),
            (4, 3, 4, "worker"),
            (5, 1, 5, "unrelated"),
        ]);
        let monitored = monitored_roots(&[3, 2], false, &snapshot, &HashSet::new());
        assert_eq!(monitored[&2], snapshot.stat[&2].identity);
        assert_eq!(monitored[&3], snapshot.stat[&3].identity);
        assert_eq!(monitored[&4], snapshot.stat[&3].identity);
        assert!(!monitored.contains_key(&5));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn reused_parent_does_not_adopt_an_older_child_or_its_subtree() {
        let mut snapshot = topology_fixture(&[
            (1, 0, 1, "init"),
            (10, 1, 300, "claude"),
            (20, 10, 200, "helper"),
            (21, 20, 220, "worker"),
            (30, 10, 310, "valid-child"),
            (5, 10, 320, "pid-wrapped-child"),
            (40, 1, 100, "codex"),
            (41, 40, 110, "other-worker"),
        ]);
        classify_fixture(&mut snapshot, &ProviderMatcher::default());
        assert_eq!(
            collect_descendants(&[10], &snapshot),
            HashSet::from([5, 10, 30])
        );
        assert_eq!(
            excluded_processes(&["claude".to_string()], &snapshot),
            HashSet::from([5, 10, 30]),
            "a replacement parent cannot exclude an unrelated older subtree"
        );
        assert_eq!(
            excluded_processes(&["helper".to_string()], &snapshot),
            HashSet::from([20, 21]),
            "the older subtree keeps its own valid exclusion boundary"
        );
        let selected = monitored_roots(&[10, 40], false, &snapshot, &HashSet::new());
        assert_eq!(
            selected.keys().copied().collect::<HashSet<_>>(),
            HashSet::from([5, 10, 30, 40, 41])
        );

        // Explicitly selecting the older child still observes it, but cannot
        // borrow the unrelated replacement parent's provider or root identity.
        let selected = monitored_roots(&[10, 20, 40], false, &snapshot, &HashSet::new());
        assert_eq!(selected[&20], snapshot.stat[&20].identity);
        assert_eq!(selected[&21], snapshot.stat[&20].identity);
        let providers = resolve_provider_meta(&selected, &snapshot);
        for pid in [20, 21] {
            assert_eq!(providers[&pid].provider, Provider::Unknown);
            assert_eq!(providers[&pid].provider_origin, None);
        }
        assert_eq!(providers[&30].provider, Provider::Anthropic);
        assert_eq!(providers[&5].provider, Provider::Anthropic);
        assert_eq!(providers[&41].provider, Provider::OpenAI);
        assert_eq!(
            ancestry_identities(21, &snapshot),
            [snapshot.stat[&20].identity, snapshot.stat[&21].identity]
        );
    }

    #[test]
    fn equal_start_ticks_and_missing_parents_keep_observed_subtrees() {
        let mut snapshot = topology_fixture(&[
            (10, 0, 200, "claude"),
            (20, 10, 200, "same-tick-child"),
            (30, 20, 201, "worker"),
            (40, 99, 300, "gemini"),
            (41, 40, 310, "orphan-child"),
        ]);
        classify_fixture(&mut snapshot, &ProviderMatcher::default());
        let selected = monitored_roots(&[10, 40], false, &snapshot, &HashSet::new());
        assert_eq!(
            selected.keys().copied().collect::<HashSet<_>>(),
            HashSet::from([10, 20, 30, 40, 41])
        );
        let providers = resolve_provider_meta(&selected, &snapshot);
        assert_eq!(providers[&20].provider, Provider::Anthropic);
        assert_eq!(providers[&30].provider, Provider::Anthropic);
        assert_eq!(providers[&41].provider, Provider::Google);
        assert_eq!(
            ancestry_identities(30, &snapshot),
            [
                snapshot.stat[&10].identity,
                snapshot.stat[&20].identity,
                snapshot.stat[&30].identity,
            ]
        );
        assert_eq!(
            ancestry_identities(41, &snapshot),
            [snapshot.stat[&40].identity, snapshot.stat[&41].identity]
        );
        let process = snapshot.stat[&41].identity;
        let root = snapshot.stat[&40].identity;
        let targets = selected.keys().copied().collect();
        let identities = [(process, root, Some(root))];
        assert!(
            unobservable_processes(identities.into_iter(), &snapshot, &targets, None, |_| true)
                .is_empty(),
            "an unmonitored ancestor is irrelevant without exclusions"
        );
        let errors = unobservable_processes(
            identities.into_iter(),
            &snapshot,
            &targets,
            Some(&HashSet::new()),
            |_| true,
        );
        assert_eq!(errors.len(), 1);
        assert!(errors[0].1.contains("live PID 99 is missing"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn inconsistent_intermediate_parent_preserves_only_possible_previous_attribution() {
        let mut snapshot = topology_fixture(&[
            (10, 0, 100, "claude"),
            (20, 10, 400, "gemini"),
            (30, 20, 300, "socket-owner"),
        ]);
        classify_fixture(&mut snapshot, &ProviderMatcher::default());
        let mut key = create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Anthropic).key;
        key.process = snapshot.stat[&30].identity;
        key.root = snapshot.stat[&10].identity;
        key.provider_origin = Some(key.root);
        let selected = monitored_roots(&[10], false, &snapshot, &HashSet::new());
        assert!(!selected.contains_key(&30));
        let targets = selected.keys().copied().collect();
        let errors = unobservable_processes(
            [(key.process, key.root, key.provider_origin)].into_iter(),
            &snapshot,
            &targets,
            None,
            |_| panic!("all identities in the inconsistent path are visible"),
        );
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].0, 30);
        assert!(
            errors[0]
                .1
                .contains("parent PID 20 started after child PID 30")
        );
        let unobservable = errors.into_iter().map(|(pid, _)| pid).collect();
        assert!(
            preserve_unobservable_keys([key.clone()].iter(), &unobservable, &snapshot)
                .contains(&key),
            "an inconsistent intermediate snapshot cannot prove that a held socket closed"
        );

        let newer_identity = snapshot.stat[&20].identity;
        let impossible_keys = [
            ConnKey {
                root: newer_identity,
                ..key.clone()
            },
            ConnKey {
                provider_origin: Some(newer_identity),
                ..key.clone()
            },
        ];
        assert!(
            preserve_unobservable_keys(impossible_keys.iter(), &unobservable, &snapshot).is_empty(),
            "unreadable sockets cannot preserve a younger root or provider ancestor"
        );
        let reused_origin = ConnKey {
            provider_origin: Some(ProcessIdentity {
                pid: 20,
                start_time: 200,
            }),
            ..key
        };
        assert!(
            preserve_unobservable_keys([reused_origin].iter(), &unobservable, &snapshot).is_empty(),
            "the old provider generation cannot be retained after its PID is reused"
        );

        // A separately selected process can rely on its direct identity, but
        // configured exclusions require a coherent path above that identity.
        let owner = snapshot.stat[&30].identity;
        let only_owner = HashSet::from([30]);
        assert!(
            unobservable_processes(
                [(owner, owner, None)].into_iter(),
                &snapshot,
                &only_owner,
                None,
                |_| true
            )
            .is_empty()
        );
        let errors = unobservable_processes(
            [(owner, owner, None)].into_iter(),
            &snapshot,
            &only_owner,
            Some(&HashSet::new()),
            |_| true,
        );
        assert_eq!(errors.len(), 1);
        assert!(
            errors[0]
                .1
                .contains("parent PID 20 started after child PID 30")
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn wall_clock_start_times_do_not_prune_darwin_lineage() {
        let mut snapshot = topology_fixture(&[(10, 0, 300, "claude"), (20, 10, 200, "helper")]);
        classify_fixture(&mut snapshot, &ProviderMatcher::default());
        let selected = monitored_roots(&[10], false, &snapshot, &HashSet::new());
        assert_eq!(selected[&20], snapshot.stat[&10].identity);
        assert_eq!(
            resolve_provider_meta(&selected, &snapshot)[&20].provider,
            Provider::Anthropic
        );
        assert_eq!(
            ancestry_identities(20, &snapshot),
            [snapshot.stat[&10].identity, snapshot.stat[&20].identity]
        );
    }

    fn classify_fixture(snapshot: &mut ProcessSnapshot, matcher: &ProviderMatcher) {
        for (&pid, meta) in &mut snapshot.meta {
            meta.provider = provider_from_text(&meta.comm, &meta.cmdline, matcher);
            meta.provider_origin =
                (meta.provider != Provider::Unknown).then_some(snapshot.stat[&pid].identity);
        }
    }

    #[test]
    fn unknown_leaves_inherit_each_provider_without_changing_original_argv() {
        for (name, provider) in [
            ("claude", Provider::Anthropic),
            ("codex", Provider::OpenAI),
            ("gemini", Provider::Google),
        ] {
            let mut snapshot = topology_fixture(&[
                (1, 0, 1, "init"),
                (2, 1, 2, name),
                (3, 2, 3, "socket-helper"),
            ]);
            snapshot.meta.get_mut(&3).unwrap().argv = vec![
                "socket-helper".to_string(),
                "--password".to_string(),
                "FAKE WORDS CREDENTIAL".to_string(),
            ];
            classify_fixture(&mut snapshot, &ProviderMatcher::default());
            let monitored = monitored_roots(&[2], false, &snapshot, &HashSet::new());
            let resolved = resolve_provider_meta(&monitored, &snapshot);
            assert_eq!(resolved[&3].provider, provider);
            assert_eq!(
                resolved[&3].provider_origin,
                Some(snapshot.stat[&2].identity)
            );
            assert_eq!(resolved[&3].argv, snapshot.meta[&3].argv);
            assert_eq!(
                redact_argv(&resolved[&3].argv, RedactMode::Secrets),
                "socket-helper --password <redacted>"
            );
        }
    }

    #[test]
    fn direct_unique_provider_wins_and_nested_origins_stay_distinct() {
        let mut snapshot = topology_fixture(&[
            (1, 0, 1, "init"),
            (2, 1, 2, "claude"),
            (3, 2, 3, "codex"),
            (4, 3, 4, "helper"),
            (5, 2, 5, "gemini"),
            (6, 1, 6, "unrelated"),
        ]);
        classify_fixture(&mut snapshot, &ProviderMatcher::default());
        let monitored = monitored_roots(&[2, 3, 6], false, &snapshot, &HashSet::new());
        let resolved = resolve_provider_meta(&monitored, &snapshot);
        assert_eq!(resolved[&3].provider, Provider::OpenAI);
        assert_eq!(
            resolved[&3].provider_origin,
            Some(snapshot.stat[&3].identity)
        );
        assert_eq!(resolved[&4].provider, Provider::OpenAI);
        assert_eq!(
            resolved[&4].provider_origin,
            Some(snapshot.stat[&3].identity)
        );
        assert_eq!(resolved[&5].provider, Provider::Google);
        assert_eq!(
            resolved[&5].provider_origin,
            Some(snapshot.stat[&5].identity)
        );
        assert_eq!(resolved[&6].provider, Provider::Unknown);
        assert_eq!(resolved[&6].provider_origin, None);
        let isolated = monitored_roots(&[4], true, &snapshot, &HashSet::new());
        assert_eq!(
            resolve_provider_meta(&isolated, &snapshot)[&4].provider,
            Provider::Unknown,
            "unmonitored ancestors cannot supply provider attribution"
        );
    }

    #[test]
    fn ambiguous_leaf_inherits_unique_ancestor_and_custom_patterns_apply() {
        let matcher = ProviderMatcher {
            anthropic: vec!["custom-root".to_string()],
            openai: vec!["open-marker".to_string()],
            google: vec!["other-marker".to_string()],
        };
        let mut snapshot = topology_fixture(&[
            (1, 0, 1, "init"),
            (2, 1, 2, "CUSTOM-ROOT"),
            (3, 2, 3, "open-marker other-marker"),
        ]);
        classify_fixture(&mut snapshot, &matcher);
        assert_eq!(snapshot.meta[&3].provider, Provider::Unknown);
        let monitored = monitored_roots(&[2], false, &snapshot, &HashSet::new());
        let resolved = resolve_provider_meta(&monitored, &snapshot);
        assert_eq!(resolved[&3].provider, Provider::Anthropic);
        assert_eq!(
            resolved[&3].provider_origin,
            Some(snapshot.stat[&2].identity)
        );
        assert_eq!(
            provider_from_text("helper", "claude codex", &ProviderMatcher::default()),
            Provider::Unknown
        );
    }

    #[test]
    fn ancestry_cache_invalidates_identical_comm_pid_reuse_and_reparenting() {
        let original = topology_fixture(&[
            (1, 0, 1, "init"),
            (2, 1, 2, "old-parent"),
            (3, 2, 3, "same-name"),
        ]);
        let mut cache = AncestryCache::new(Duration::from_secs(30));
        assert_eq!(
            cache.get_or_compute(3, &original),
            [
                (1, "init".to_string()),
                (2, "old-parent".to_string()),
                (3, "same-name".to_string())
            ]
        );
        let reused = topology_fixture(&[
            (1, 0, 1, "init"),
            (4, 1, 4, "new-parent"),
            (3, 4, 30, "same-name"),
        ]);
        let chain = cache.get_or_compute(3, &reused);
        assert_eq!(chain[1], (4, "new-parent".to_string()));
        assert_eq!(cache.cache[&3].identities.last().unwrap().start_time, 30);
        let reparented = topology_fixture(&[(1, 0, 1, "init"), (3, 1, 30, "same-name")]);
        assert_eq!(cache.get_or_compute(3, &reparented).len(), 2);
        cache.retain_live(&ProcessSnapshot::default());
        assert!(cache.cache.is_empty());
    }

    #[test]
    fn shared_inode_owners_are_sorted_deduplicated_and_identity_bound() {
        let mut owners = HashMap::from([(
            99,
            vec![
                ProcessIdentity {
                    pid: 5,
                    start_time: 50,
                },
                ProcessIdentity {
                    pid: 2,
                    start_time: 20,
                },
                ProcessIdentity {
                    pid: 2,
                    start_time: 20,
                },
            ],
        )]);
        canonicalize_inode_owners(&mut owners);
        assert_eq!(
            owners[&99],
            [
                ProcessIdentity {
                    pid: 2,
                    start_time: 20
                },
                ProcessIdentity {
                    pid: 5,
                    start_time: 50
                }
            ]
        );
        let json = format_ownership_json(
            99,
            owners[&99][0],
            ProcessIdentity {
                pid: 1,
                start_time: 10,
            },
            &owners[&99],
            None,
        );
        assert_eq!(
            json,
            "{\"inode\":\"99\",\"pid\":2,\"start_time\":\"20\",\"root_pid\":1,\"root_start_time\":\"10\",\"owners\":[{\"pid\":2,\"start_time\":\"20\"},{\"pid\":5,\"start_time\":\"50\"}],\"provider_origin\":null}"
        );
        let first = ConnKey {
            inode: 99,
            process: owners[&99][0],
            root: ProcessIdentity {
                pid: 1,
                start_time: 10,
            },
            provider: Provider::Unknown,
            provider_origin: None,
            proto: Proto::Tcp,
            socket_kind: SocketKind::Connection,
            local_ip: "127.0.0.1".parse().unwrap(),
            local_port: 123,
            remote_ip: "127.0.0.1".parse().unwrap(),
            remote_port: 456,
        };
        let reused = ConnKey {
            process: ProcessIdentity {
                pid: 2,
                start_time: 21,
            },
            ..first.clone()
        };
        let replaced_socket = ConnKey {
            inode: 100,
            ..first.clone()
        };
        assert_ne!(first, reused);
        assert_ne!(first, replaced_socket);
    }

    #[test]
    fn format_ancestry_special_chars_in_comm() {
        // Process names with special characters
        let chain = vec![(1, "init".to_string()), (1234, "my-proc_v2".to_string())];
        let result = format_ancestry(&chain);
        assert_eq!(result, "init(1) \u{2192} my-proc_v2(1234)");
    }

    #[test]
    fn ancestry_chain_to_path_special_chars_in_comm() {
        let chain = vec![(1, "init".to_string()), (1234, "my-proc_v2".to_string())];
        let result = ancestry_chain_to_path(&chain);
        assert_eq!(result, "init:1,my-proc_v2:1234");
    }

    #[test]
    fn ancestry_reserved_delimiters_roundtrip_into_report_roots() {
        let name = "root%2c,part:role\n雪";
        let path = ancestry_chain_to_path(&[(1, name.to_string()), (2, "child".to_string())]);
        assert_eq!(path, "root%252c%2cpart%3arole%0a雪:1,child:2");
        let mut conn = setup_test_db();
        let mut event = create_test_event("2026-01-20T12:00:00Z", "connect", Provider::Anthropic);
        event.ancestry_path = Some(path);
        write_sqlite_batch(&mut conn, &[event]).unwrap();
        let roots = query_ancestry_roots(
            &conn,
            &ReportFilter {
                run_id: None,
                since: None,
                until: None,
            },
            10,
            true,
        )
        .unwrap();
        assert_eq!(roots[0].root, name);
        assert_eq!(roots[0].connects, 1);
    }

    // =========================================================================
    // Preset Tests
    // =========================================================================

    #[test]
    fn config_sources_preserve_ordered_lists_aliases_and_cli_precedence() {
        let mut args = MonitorArgs::default();
        let loader = PresetLoader::new();
        let first = loader
            .parse_preset_content(
                "pattern=first\npattern=second\nstats_view=domain\npcap=true\ndomain_mode=ptr\n",
            )
            .unwrap();
        apply_preset_values(&first, &mut args).unwrap();
        assert_eq!(args.patterns, ["first", "second"]);
        assert_eq!(args.domain_mode, DomainMode::Ptr);
        assert!(!args.pcap);
        let second = loader
            .parse_preset_content("pattern=third\nstats_view=port,process\n")
            .unwrap();
        apply_preset_values(&second, &mut args).unwrap();
        assert_eq!(args.patterns, ["third"]);
        assert_eq!(args.stats_views, [StatsView::Port, StatsView::Process]);
        let args = apply_monitor_cli(
            &[
                "--pattern".to_string(),
                "cli-a".to_string(),
                "--pattern".to_string(),
                "cli-b".to_string(),
                "--stats-view".to_string(),
                "provider".to_string(),
                "--pcap".to_string(),
                "--domain-mode".to_string(),
                "ptr".to_string(),
            ],
            args,
        )
        .unwrap();
        assert_eq!(args.patterns, ["cli-a", "cli-b"]);
        assert_eq!(args.stats_views, [StatsView::Provider]);
        assert_eq!(args.domain_mode, DomainMode::Ptr);
        assert!(!args.pcap);
        assert_eq!(args.config_origins["pattern"], "cli");
    }

    #[test]
    fn user_preset_overrides_builtin_and_preserves_repeated_keys() {
        let directory = tempfile::tempdir().unwrap().keep();
        fs::write(
            directory.join("audit.conf"),
            "summary_only=false\ninclude_udp=false\npattern=first\npattern=second\n",
        )
        .unwrap();
        let mut loader = PresetLoader::new();
        loader.user_preset_dirs = vec![directory];
        let values = loader.load_preset("audit").unwrap();
        let mut args = MonitorArgs::default();
        apply_preset_values(&values, &mut args).unwrap();
        assert!(!args.summary_only && !args.include_udp);
        assert_eq!(args.patterns, ["first", "second"]);
        assert!(loader.load_preset("../audit").is_err());
    }

    #[test]
    fn config_flag_values_are_never_reinterpreted_as_control_options() {
        let options: Vec<_> = [
            "--pattern",
            "--no-config",
            "--config",
            "actual.conf",
            "--preset",
            "live",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let paths = find_config_flag(&options);
        assert!(paths.use_config);
        assert_eq!(paths.kv_path, Some(PathBuf::from("actual.conf")));
        assert_eq!(find_preset_flags(&options), ["live"]);
        let args = load_monitor_args(&[
            "--no-config".to_string(),
            "--pattern".to_string(),
            "--help".to_string(),
        ])
        .unwrap();
        assert_eq!(args.patterns, ["--help"]);
        let request = parse_config_args(&[
            "show".to_string(),
            "--json".to_string(),
            "--no-config".to_string(),
            "--pattern".to_string(),
            "--json".to_string(),
        ])
        .unwrap();
        assert_eq!(
            request.subcommand,
            ConfigSubcommand::Show {
                json: true,
                options: ["--no-config", "--pattern", "--json"]
                    .into_iter()
                    .map(str::to_string)
                    .collect()
            }
        );
    }

    #[test]
    fn effective_configuration_has_typed_defaults_and_masks_introspection() {
        let mut args = load_monitor_args(&["--no-config".to_string()]).unwrap();
        let values = effective_config_values(&args);
        for key in config_validation::KNOWN_CONFIG_KEYS {
            assert!(values.contains_key(key), "missing supported setting {key}");
        }
        assert_eq!(values["db_flush_ms"], "1000");
        assert_eq!(values["include_udp"], "true");
        assert_eq!(values["stats_view"], "[\"provider\"]");
        assert_eq!(values["pcap_cache_max"], "10000");
        args.patterns = vec![
            "claude --password multi word secret".to_string(),
            "  two  spaces \t".to_string(),
            "sk-ant-api03-not-a-real-credential".to_string(),
        ];
        args.session_name = Some("API_KEY=not-a-real-secret".to_string());
        args.log_file = Some(PathBuf::from(
            "/tmp/ConfigSource12345678901234567890/actual.jsonl",
        ));
        args.sqlite_path = "/tmp/ConfigSource12345678901234567890/actual.sqlite".to_string();
        args.config_origins.insert(
            "pattern".to_string(),
            "/tmp/ConfigSource12345678901234567890/actual.conf".to_string(),
        );
        let rendered = format_effective_config_json(&args);
        for secret in [
            "multi word secret",
            "sk-ant-api03-not-a-real-credential",
            "not-a-real-secret",
        ] {
            assert!(
                !rendered.contains(secret),
                "introspection disclosed credential"
            );
        }
        assert!(rendered.contains("  two  spaces \\t"));
        assert!(rendered.contains("<redacted>"));
        for path in [
            "/tmp/ConfigSource12345678901234567890/actual.jsonl",
            "/tmp/ConfigSource12345678901234567890/actual.sqlite",
            "/tmp/ConfigSource12345678901234567890/actual.conf",
        ] {
            assert!(
                rendered.contains(path),
                "ordinary diagnostic path was masked"
            );
        }
        assert_eq!(args.patterns[0], "claude --password multi word secret");
        assert_eq!(config_json_text("quote\"\n\\"), "\"quote\\\"\\n\\\\\"");
    }

    #[test]
    fn typed_config_bounds_reject_zero_overflow_and_invalid_values() {
        for (key, value) in [
            ("pid", "0"),
            ("pid", "4294967296"),
            ("db_flush_ms", "0"),
            ("db_batch_size", "0"),
            ("db_queue_max", "0"),
            ("stats_top", "0"),
            ("pcap_cache_max", "99"),
            ("retry_threshold", "0"),
            ("retry_window_ms", "0"),
            ("alert_max_connections", "0"),
            ("alert_max_per_provider", "0"),
            ("alert_duration_ms", "0"),
            ("interval_ms", "18446744073709551616"),
            ("interval_ms", "-1"),
            ("json", "maybe"),
            ("domain_mode", "invalid"),
            ("stats_view", "port,invalid"),
            ("pcap_interface", "   "),
            ("pattern", ""),
            ("log_format", "xml"),
        ] {
            assert!(
                apply_config_value(key, value, &mut MonitorArgs::default()).is_err(),
                "accepted {key}={value}"
            );
        }
        let mut args = MonitorArgs::default();
        for (key, value) in [
            ("pid", "4294967295"),
            ("interval_ms", "18446744073709551615"),
            ("stats_interval_ms", "0"),
            ("stats_cycle_ms", "0"),
            ("alert_cooldown_ms", "0"),
            ("pcap_cache_max", "100"),
        ] {
            assert!(
                apply_config_value(key, value, &mut args).unwrap(),
                "rejected {key}={value}"
            );
        }
        assert_eq!(args.interval_ms, u64::MAX);
        assert_eq!(args.pids, [u32::MAX]);
    }

    #[test]
    fn descendant_scope_reads_selected_argv_and_ancestor_exclusions_only() {
        let mut topology = topology_fixture(&[
            (1, 0, 1, "launcher"),
            (10, 1, 10, "agent"),
            (11, 10, 11, "helper"),
            (12, 10, 12, "nested"),
            (13, 12, 13, "worker"),
            (14, 10, 14, "skip-worker"),
            (15, 14, 15, "excluded-child"),
            (20, 1, 20, "unrelated"),
            (21, 20, 21, "unrelated-child"),
        ]);
        topology.meta.clear();
        let expected = topology.stat.clone();
        let matcher = ProviderMatcher::default();
        let mut reads = HashSet::new();
        let snapshot = populate_process_scope(topology, &[10, 12], |pid, snapshot| {
            assert!(reads.insert(pid), "process arguments read twice");
            assert!(pid != 20 && pid != 21, "read unrelated process arguments");
            let argv = match pid {
                1 => vec!["launcher", "--group", "excluded-ancestor"],
                10 => vec!["agent", "claude", "--password", "FAKE MULTIWORD SECRET"],
                12 => vec!["nested", "codex"],
                14 => vec!["helper", "--group", "excluded-subtree"],
                _ => vec!["helper"],
            }
            .into_iter()
            .map(str::to_string)
            .collect();
            record_process(expected[&pid].clone(), argv, &matcher, snapshot);
        });
        assert_eq!(reads, HashSet::from([1, 10, 11, 12, 13, 14, 15]));
        assert_eq!(snapshot.meta.len(), reads.len());
        assert_eq!(snapshot.stat, expected, "compact topology was discarded");
        assert_eq!(
            snapshot.meta[&10].argv,
            ["agent", "claude", "--password", "FAKE MULTIWORD SECRET"]
        );
        assert_eq!(
            redact_argv(&snapshot.meta[&10].argv, RedactMode::Secrets),
            "agent claude --password <redacted>"
        );
        let excluded = excluded_processes(&["excluded-subtree".to_string()], &snapshot);
        assert_eq!(excluded, HashSet::from([14, 15]));
        let roots = find_root_pids(&[], &excluded, &[10, 12], &snapshot);
        let monitored = monitored_roots(&roots, false, &snapshot, &excluded);
        assert_eq!(
            monitored.keys().copied().collect::<HashSet<_>>(),
            HashSet::from([10, 11, 12, 13])
        );
        assert_eq!(monitored[&11], expected[&10].identity);
        assert_eq!(monitored[&13], expected[&12].identity);
        let resolved = resolve_provider_meta(&monitored, &snapshot);
        assert_eq!(resolved[&11].provider, Provider::Anthropic);
        assert_eq!(resolved[&11].provider_origin, Some(expected[&10].identity));
        assert_eq!(resolved[&13].provider, Provider::OpenAI);
        assert_eq!(resolved[&13].provider_origin, Some(expected[&12].identity));
        assert_eq!(
            ancestry_identities(13, &snapshot),
            [1, 10, 12, 13].map(|pid| expected[&pid].identity)
        );
        let ancestor_excluded = excluded_processes(&["excluded-ancestor".to_string()], &snapshot);
        assert!(find_root_pids(&[], &ancestor_excluded, &[10, 12], &snapshot).is_empty());
    }

    #[test]
    fn explicit_roots_missing_from_listing_keep_narrow_scope_and_ancestor_exclusions() {
        let mut topology = topology_fixture(&[
            (1, 0, 1, "init"),
            (40, 1, 40, "leader"),
            (50, 1, 50, "unrelated"),
        ]);
        topology.meta.clear();
        let unlisted = topology_fixture(&[(9, 1, 9, "launcher"), (42, 9, 42, "worker")]);
        let mut stat_reads = HashSet::new();
        populate_explicit_processes(&mut topology, &[42, 42, 0, 999], |pid, snapshot| {
            assert!(stat_reads.insert(pid), "explicit identity sampled twice");
            let stat = unlisted.stat.get(&pid)?.clone();
            let parent = stat.ppid;
            snapshot.stat.insert(pid, stat);
            Some(parent)
        });
        assert_eq!(stat_reads, HashSet::from([9, 42, 999]));
        assert!(!topology.stat.contains_key(&999));
        let expected = topology.stat.clone();
        let mut argument_reads = HashSet::new();
        let snapshot = populate_process_scope(topology, &[42], |pid, snapshot| {
            assert!(argument_reads.insert(pid));
            let argv = match pid {
                9 => vec!["launcher", "excluded-parent"],
                42 => vec!["worker", "claude"],
                _ => vec!["init"],
            }
            .into_iter()
            .map(str::to_string)
            .collect();
            record_process(
                expected[&pid].clone(),
                argv,
                &ProviderMatcher::default(),
                snapshot,
            );
        });
        assert_eq!(argument_reads, HashSet::from([1, 9, 42]));
        assert_eq!(snapshot.stat, expected);
        let roots = find_root_pids(&[], &HashSet::new(), &[42], &snapshot);
        assert_eq!(roots, [42]);
        let monitored = monitored_roots(&roots, false, &snapshot, &HashSet::new());
        assert_eq!(monitored, HashMap::from([(42, expected[&42].identity)]));
        let meta = resolve_provider_meta(&monitored, &snapshot);
        assert_eq!(meta[&42].provider, Provider::Anthropic);
        assert_eq!(meta[&42].provider_origin, Some(expected[&42].identity));
        assert_eq!(
            ancestry_identities(42, &snapshot),
            [1, 9, 42].map(|pid| expected[&pid].identity)
        );
        let excluded = excluded_processes(&["excluded-parent".to_string()], &snapshot);
        assert!(find_root_pids(&[], &excluded, &[42], &snapshot).is_empty());

        let mut failed = ProcessSnapshot {
            enumeration_error: Some("process table unavailable".to_string()),
            ..ProcessSnapshot::default()
        };
        populate_explicit_processes(&mut failed, &[42], |_, _| {
            panic!("explicit roots must not hide failed process enumeration")
        });
        assert_eq!(
            failed.enumeration_error.as_deref(),
            Some("process table unavailable")
        );
        assert!(failed.stat.is_empty());
    }

    #[test]
    fn explicit_unlisted_roots_still_require_coherent_argument_phase_identity() {
        for change in ["identity", "parent", "unreadable"] {
            let mut topology = topology_fixture(&[(1, 0, 1, "init"), (20, 1, 2, "other-parent")]);
            topology.meta.clear();
            let unlisted = topology_fixture(&[(42, 1, 42, "worker")]);
            populate_explicit_processes(&mut topology, &[42], |pid, snapshot| {
                let stat = unlisted.stat.get(&pid)?.clone();
                let parent = stat.ppid;
                snapshot.stat.insert(pid, stat);
                Some(parent)
            });
            let original = topology.stat.clone();
            let snapshot = populate_process_scope(topology, &[42], |pid, snapshot| {
                let mut stat = original[&pid].clone();
                if pid == 42 {
                    match change {
                        "identity" => stat.identity.start_time += 1,
                        "parent" => stat.ppid = 20,
                        _ => return,
                    }
                }
                record_process(
                    stat,
                    vec!["worker".to_string()],
                    &ProviderMatcher::default(),
                    snapshot,
                );
            });
            assert!(!snapshot.stat.contains_key(&42), "{change}");
            assert!(!snapshot.meta.contains_key(&42), "{change}");
            assert!(find_root_pids(&[], &HashSet::new(), &[42], &snapshot).is_empty());
            let mut key =
                create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Unknown).key;
            key.process = original[&42].identity;
            key.root = key.process;
            key.provider_origin = None;
            let errors = unobservable_processes(
                [(key.process, key.root, None)].into_iter(),
                &snapshot,
                &HashSet::new(),
                None,
                |_| true,
            );
            assert_eq!(errors.len(), 1, "{change}: missing visibility failure");
            let unobservable = errors.into_iter().map(|(pid, _)| pid).collect();
            assert!(
                preserve_unobservable_keys([key.clone()].iter(), &unobservable, &snapshot)
                    .contains(&key)
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn explicit_nonleader_task_is_selected_in_every_process_snapshot_mode() {
        // The Rust test runs on its own stable nonleader task. It is directly
        // addressable in /proc but absent from directory enumeration.
        // SAFETY: gettid takes no arguments and has no side effects.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) as u32 };
        assert_ne!(tid, std::process::id());
        assert!(!list_pids(Path::new("/proc")).unwrap().contains(&tid));
        let expected = read_proc_stat(tid).unwrap();
        let unrelated = format!("rano-unmatched-{tid}-{}", expected.identity.start_time);
        for no_descendants in [false, true] {
            for patterns in [Vec::new(), vec![unrelated.clone()]] {
                let args = MonitorArgs {
                    pids: vec![tid],
                    patterns,
                    no_descendants,
                    ..MonitorArgs::default()
                };
                let snapshot =
                    collect_process_snapshot_for_scope(&ProviderMatcher::default(), &args);
                assert_eq!(snapshot.stat.get(&tid), Some(&expected));
                assert!(snapshot.meta.contains_key(&tid));
                let roots = find_root_pids(&args.patterns, &HashSet::new(), &args.pids, &snapshot);
                assert_eq!(roots, [tid]);
                assert_eq!(
                    monitored_roots(&roots, no_descendants, &snapshot, &HashSet::new()),
                    HashMap::from([(tid, expected.identity)])
                );
                if args.patterns.is_empty() {
                    assert!(
                        !snapshot.meta.contains_key(&std::process::id()),
                        "read unselected thread-group leader arguments"
                    );
                }
            }
        }
    }

    #[test]
    fn descendant_scope_rejects_changed_or_unreadable_processes_without_false_closes() {
        for change in ["identity", "parent", "unreadable"] {
            let mut topology = topology_fixture(&[
                (1, 0, 1, "init"),
                (10, 1, 10, "claude"),
                (11, 10, 11, "helper"),
                (20, 1, 2, "other-parent"),
            ]);
            topology.meta.clear();
            let original = topology.stat.clone();
            let snapshot = populate_process_scope(topology, &[10], |pid, snapshot| {
                let mut stat = original[&pid].clone();
                if pid == 11 {
                    match change {
                        "identity" => stat.identity.start_time += 1,
                        "parent" => stat.ppid = 20,
                        _ => return,
                    }
                }
                record_process(
                    stat,
                    vec![original[&pid].comm.clone()],
                    &ProviderMatcher::default(),
                    snapshot,
                );
            });
            assert!(!snapshot.stat.contains_key(&11));
            assert!(!snapshot.meta.contains_key(&11));
            let mut key =
                create_test_event("2026-01-01T00:00:00Z", "connect", Provider::Anthropic).key;
            key.process = original[&11].identity;
            key.root = original[&10].identity;
            key.provider_origin = Some(key.root);
            let monitored = monitored_roots(&[10], false, &snapshot, &HashSet::new());
            let targets = monitored.keys().copied().collect();
            let errors = unobservable_processes(
                [(key.process, key.root, key.provider_origin)].into_iter(),
                &snapshot,
                &targets,
                None,
                |_| true,
            );
            assert_eq!(errors.len(), 1, "{change}: missing visibility failure");
            let unobservable = errors.into_iter().map(|(pid, _)| pid).collect();
            assert!(
                preserve_unobservable_keys([key.clone()].iter(), &unobservable, &snapshot)
                    .contains(&key)
            );
        }
    }

    #[test]
    fn descendant_scope_keeps_reparented_process_identity_without_reading_its_argv() {
        let mut topology = topology_fixture(&[
            (1, 0, 1, "init"),
            (10, 1, 10, "claude"),
            (11, 20, 11, "helper"),
            (20, 1, 2, "other-parent"),
        ]);
        topology.meta.clear();
        let original = topology.stat.clone();
        let mut reads = HashSet::new();
        let snapshot = populate_process_scope(topology, &[10], |pid, snapshot| {
            reads.insert(pid);
            record_process(
                original[&pid].clone(),
                vec![original[&pid].comm.clone()],
                &ProviderMatcher::default(),
                snapshot,
            );
        });
        assert_eq!(reads, HashSet::from([1, 10]));
        assert_eq!(snapshot.stat[&11], original[&11]);
        assert!(!snapshot.meta.contains_key(&11));
        let process = original[&11].identity;
        let root = original[&10].identity;
        let targets = HashSet::from([10]);
        assert!(
            unobservable_processes(
                [(process, root, Some(root))].into_iter(),
                &snapshot,
                &targets,
                Some(&HashSet::new()),
                |_| true,
            )
            .is_empty(),
            "a readable out-of-scope process was mistaken for missing evidence"
        );
        assert!(!socket_close_is_observable(
            process,
            &targets,
            &HashSet::new(),
            &snapshot,
            |_| true,
        ));
    }

    #[test]
    fn descendant_scope_preserves_argument_and_enumeration_failures() {
        let mut topology = topology_fixture(&[
            (1, 0, 1, "init"),
            (10, 1, 10, "claude"),
            (11, 10, 11, "helper"),
        ]);
        topology.meta.clear();
        let original = topology.stat.clone();
        let snapshot = populate_process_scope(topology, &[10, 999], |pid, snapshot| {
            let argv = if pid == 10 {
                snapshot.unreadable_arguments.insert(pid);
                Vec::new()
            } else {
                vec![original[&pid].comm.clone()]
            };
            record_process(
                original[&pid].clone(),
                argv,
                &ProviderMatcher::default(),
                snapshot,
            );
        });
        assert!(!snapshot.stat.contains_key(&999));
        assert_eq!(snapshot.unreadable_arguments, HashSet::from([10]));
        let root = original[&10].identity;
        let errors = unobservable_processes(
            [(original[&11].identity, root, Some(root))].into_iter(),
            &snapshot,
            &HashSet::from([10, 11]),
            Some(&HashSet::new()),
            |_| true,
        );
        assert_eq!(errors.len(), 1);
        assert!(
            errors[0]
                .1
                .contains("arguments of live PID 10 are unreadable")
        );

        let failed = ProcessSnapshot {
            enumeration_error: Some("process table unavailable".to_string()),
            ..ProcessSnapshot::default()
        };
        let failed = populate_process_scope(failed, &[10], |_, _| {
            panic!("attempted argument reads after an enumeration failure")
        });
        assert_eq!(
            failed.enumeration_error.as_deref(),
            Some("process table unavailable")
        );
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn explicit_pid_descendant_snapshot_omits_unrelated_argv_and_keeps_provider_tree() {
        let mut root = ProcessCommand::new("sh")
            .args([
                "-c",
                "sleep 60 & child=$!; trap 'kill \"$child\" 2>/dev/null; wait \"$child\" 2>/dev/null || :' EXIT; printf '%s\\n' \"$child\"; read -r stop || :",
                "rano-scoped-claude",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut control = ProcessCommand::new("sleep").arg("60").spawn().unwrap();
        let mut output = BufReader::new(root.stdout.take().unwrap());
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let child_pid: u32 = line.trim().parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let ready = loop {
            if read_proc_stat(child_pid)
                .is_some_and(|stat| stat.ppid == root.id() && stat.comm == "sleep")
            {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let args = MonitorArgs {
            pids: vec![root.id()],
            ..MonitorArgs::default()
        };
        let snapshot = collect_process_snapshot_for_scope(&ProviderMatcher::default(), &args);
        drop(root.stdin.take());
        let root_status = root.wait().unwrap();
        control.kill().unwrap();
        control.wait().unwrap();
        assert!(ready, "child never reached its stable sleep identity");
        assert!(root_status.success(), "provider fixture failed");
        assert!(snapshot.stat.contains_key(&control.id()));
        assert!(
            !snapshot.meta.contains_key(&control.id()),
            "explicit PID monitoring retained unrelated argv"
        );
        assert_eq!(snapshot.meta[&child_pid].argv, ["sleep", "60"]);
        let root_identity = snapshot.stat[&root.id()].identity;
        let monitored = monitored_roots(&[root.id()], false, &snapshot, &HashSet::new());
        assert_eq!(monitored[&child_pid], root_identity);
        let resolved = resolve_provider_meta(&monitored, &snapshot);
        assert_eq!(resolved[&child_pid].provider, Provider::Anthropic);
        assert_eq!(resolved[&child_pid].provider_origin, Some(root_identity));
        let ancestry = ancestry_identities(child_pid, &snapshot);
        assert!(ancestry.ends_with(&[root_identity, snapshot.stat[&child_pid].identity]));
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn explicit_pid_snapshot_retains_real_ancestors_and_omits_unselected_children() {
        let mut child = ProcessCommand::new("sleep").arg("10").spawn().unwrap();
        let args = MonitorArgs {
            pids: vec![std::process::id()],
            no_descendants: true,
            ..MonitorArgs::default()
        };
        let snapshot = collect_process_snapshot_for_scope(&ProviderMatcher::default(), &args);
        let target = snapshot
            .stat
            .get(&std::process::id())
            .map(|stat| stat.identity);
        let child_present = snapshot.stat.contains_key(&child.id());
        let ancestry = ancestry_identities(std::process::id(), &snapshot);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(target.is_some(), "requested live process absent");
        assert!(!child_present, "no-descendants included an actual child");
        assert_eq!(ancestry.last().copied(), target);
        assert_eq!(
            snapshot.stat.len(),
            ancestry.len(),
            "unrelated processes entered scoped snapshot"
        );
    }

    #[test]
    fn preset_loader_has_builtin_presets() {
        let loader = PresetLoader::new();
        assert!(loader.builtin_presets.contains_key("audit"));
        assert!(loader.builtin_presets.contains_key("quiet"));
        assert!(loader.builtin_presets.contains_key("live"));
        assert!(loader.builtin_presets.contains_key("verbose"));
    }

    #[test]
    fn preset_loader_loads_audit_preset() {
        let loader = PresetLoader::new();
        let values = loader
            .load_preset("audit")
            .expect("audit preset should exist");
        let values: BTreeMap<_, _> = values.into_iter().collect();
        assert_eq!(values.get("summary_only"), Some(&"true".to_string()));
        assert_eq!(values.get("stats_interval_ms"), Some(&"0".to_string()));
    }

    #[test]
    fn preset_loader_loads_quiet_preset() {
        let loader = PresetLoader::new();
        let values = loader
            .load_preset("quiet")
            .expect("quiet preset should exist");
        let values: BTreeMap<_, _> = values.into_iter().collect();
        assert_eq!(values.get("summary_only"), Some(&"true".to_string()));
        assert_eq!(values.get("no_banner"), Some(&"true".to_string()));
    }

    #[test]
    fn preset_loader_loads_live_preset() {
        let loader = PresetLoader::new();
        let values = loader
            .load_preset("live")
            .expect("live preset should exist");
        let values: BTreeMap<_, _> = values.into_iter().collect();
        assert_eq!(values.get("stats_interval_ms"), Some(&"500".to_string()));
        assert_eq!(values.get("stats_top"), Some(&"10".to_string()));
    }

    #[test]
    fn preset_loader_loads_verbose_preset() {
        let loader = PresetLoader::new();
        let values = loader
            .load_preset("verbose")
            .expect("verbose preset should exist");
        let values: BTreeMap<_, _> = values.into_iter().collect();
        assert_eq!(values.get("include_udp"), Some(&"true".to_string()));
        assert_eq!(values.get("include_listening"), Some(&"true".to_string()));
    }

    #[test]
    fn preset_loader_unknown_preset_returns_error() {
        let loader = PresetLoader::new();
        let result = loader.load_preset("nonexistent");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("Unknown preset 'nonexistent'"));
        assert!(err.contains("audit")); // Should list available presets
    }

    #[test]
    fn preset_loader_list_presets_includes_all_builtins() {
        let loader = PresetLoader::new();
        let presets = loader.list_presets();
        let names: Vec<&str> = presets.iter().map(|p| p.name.as_str()).collect();
        assert!(names.contains(&"audit"));
        assert!(names.contains(&"quiet"));
        assert!(names.contains(&"live"));
        assert!(names.contains(&"verbose"));
    }

    #[test]
    fn preset_loader_extracts_description() {
        let loader = PresetLoader::new();
        let presets = loader.list_presets();
        let audit = presets
            .iter()
            .find(|p| p.name == "audit")
            .expect("audit preset should exist");
        assert_eq!(audit.description, "Security review / minimal noise");
    }

    #[test]
    fn preset_parse_content_handles_empty_lines() {
        let loader = PresetLoader::new();
        let content = "# Comment\n\nkey1=value1\n\n# Another comment\nkey2=value2\n";
        let values = loader
            .parse_preset_content(content)
            .expect("parse should succeed");
        let values: BTreeMap<_, _> = values.into_iter().collect();
        assert_eq!(values.get("key1"), Some(&"value1".to_string()));
        assert_eq!(values.get("key2"), Some(&"value2".to_string()));
    }

    #[test]
    fn preset_parse_content_strips_inline_comments() {
        let loader = PresetLoader::new();
        let content = "key1=value1 # inline comment\n";
        let values = loader
            .parse_preset_content(content)
            .expect("parse should succeed");
        let values: BTreeMap<_, _> = values.into_iter().collect();
        // Note: current implementation treats everything after # as comment
        // so "value1 " (with trailing space) is the value
        assert!(values.contains_key("key1"));
    }

    #[test]
    fn apply_preset_values_sets_summary_only() {
        let mut args = MonitorArgs::default();
        let values = vec![("summary_only".to_string(), "true".to_string())];

        apply_preset_values(&values, &mut args).expect("apply should succeed");
        assert!(args.summary_only);
    }

    #[test]
    fn apply_preset_values_sets_stats_interval() {
        let mut args = MonitorArgs::default();
        let values = vec![("stats_interval_ms".to_string(), "5000".to_string())];

        apply_preset_values(&values, &mut args).expect("apply should succeed");
        assert_eq!(args.stats_interval_ms, 5000);
    }

    #[test]
    fn apply_preset_values_sets_include_udp() {
        let mut args = MonitorArgs::default();
        let values = vec![("include_udp".to_string(), "true".to_string())];

        apply_preset_values(&values, &mut args).expect("apply should succeed");
        assert!(args.include_udp);
    }

    #[test]
    fn apply_preset_values_multiple_values() {
        let mut args = MonitorArgs::default();
        let values = vec![
            ("summary_only".to_string(), "true".to_string()),
            ("no_banner".to_string(), "true".to_string()),
            ("stats_interval_ms".to_string(), "0".to_string()),
        ];

        apply_preset_values(&values, &mut args).expect("apply should succeed");
        assert!(args.summary_only);
        assert!(args.no_banner);
        assert_eq!(args.stats_interval_ms, 0);
    }

    #[test]
    fn apply_preset_values_ignores_unknown_keys() {
        let mut args = MonitorArgs::default();
        let values = vec![("unknown_key_xyz".to_string(), "some_value".to_string())];

        // Should not error, just warn (to stderr)
        let result = apply_preset_values(&values, &mut args);
        assert!(result.is_ok());
    }

    #[test]
    fn preset_loader_list_preset_names() {
        let loader = PresetLoader::new();
        let names = loader.list_preset_names();
        assert!(names.contains(&"audit".to_string()));
        assert!(names.contains(&"quiet".to_string()));
        assert!(names.contains(&"live".to_string()));
        assert!(names.contains(&"verbose".to_string()));
    }

    #[test]
    fn poll_wait_preserves_interval_and_responds_to_shutdown() {
        let running = Arc::new(AtomicBool::new(true));
        wait_for_next_poll(Duration::ZERO, &running);
        let started = Instant::now();
        let interval = Duration::from_millis(20);
        wait_for_next_poll(interval, &running);
        assert!(started.elapsed() >= interval);

        let worker_running = Arc::clone(&running);
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (finished_tx, finished_rx) = mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            wait_for_next_poll(Duration::from_secs(60), &worker_running);
            let _ = finished_tx.send(());
        });
        started_rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        running.store(false, Ordering::SeqCst);
        finished_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("shutdown must interrupt a long poll wait");
        worker.join().unwrap();

        // A pre-existing shutdown request must also bypass even huge intervals.
        wait_for_next_poll(Duration::MAX, &running);
    }

    type ConnKeyChange = (&'static str, fn(&mut ConnKey));

    #[test]
    fn socket_continuity_survives_current_attribution_turnover() {
        let mut original =
            create_test_event("2026-10-13T20:00:00Z", "connect", Provider::Anthropic).key;
        original.inode = 123;
        let changes: [ConnKeyChange; 7] = [
            ("primary owner", |key| key.process.pid += 1),
            ("process start time", |key| key.process.start_time += 1),
            ("monitored root", |key| key.root.pid += 1),
            ("root start time", |key| key.root.start_time += 1),
            ("provider", |key| key.provider = Provider::OpenAI),
            ("provider origin", |key| {
                key.provider_origin = Some(key.root)
            }),
            ("mapped IPv4 spelling", |key| {
                key.local_ip = "::ffff:127.0.0.1".parse().unwrap();
                key.remote_ip = "::ffff:8.8.8.8".parse().unwrap();
            }),
        ];
        for (label, change) in changes {
            let mut current = original.clone();
            change(&mut current);
            let seen_keys = HashSet::from([current]);
            assert!(
                !seen_keys.contains(&original),
                "{label} must still start a new attribution episode"
            );
            let seen_sockets: HashSet<_> = seen_keys.iter().map(observed_socket_key).collect();
            assert!(
                seen_sockets.contains(&observed_socket_key(&original)),
                "{label} alone must not retire the flow or enter retry history"
            );
        }
    }

    #[test]
    fn socket_continuity_requires_current_inode_transport_kind_and_full_flow() {
        let mut original =
            create_test_event("2026-10-13T20:00:00Z", "connect", Provider::Anthropic).key;
        original.inode = 123;
        let mut stale_owner = original.clone();
        stale_owner.process.pid += 1;
        let active = HashSet::from([original.clone(), stale_owner]);
        let seen_keys: HashSet<ConnKey> = HashSet::new();
        let seen_sockets: HashSet<_> = seen_keys.iter().map(observed_socket_key).collect();
        for key in &active {
            assert!(
                !seen_sockets.contains(&observed_socket_key(key)),
                "another stale attribution episode is not current socket evidence"
            );
        }

        let changes: [ConnKeyChange; 8] = [
            ("inode", |key| key.inode += 1),
            ("transport", |key| key.proto = Proto::Udp),
            ("socket kind", |key| key.socket_kind = SocketKind::Listener),
            ("local IP", |key| {
                key.local_ip = "127.0.0.2".parse().unwrap()
            }),
            ("local port", |key| key.local_port += 1),
            ("remote IP", |key| {
                key.remote_ip = "8.8.4.4".parse().unwrap()
            }),
            ("remote port", |key| key.remote_port += 1),
            ("native IPv6", |key| {
                key.local_ip = "2001:db8::1".parse().unwrap();
                key.remote_ip = "2001:db8::2".parse().unwrap();
            }),
        ];
        for (label, change) in changes {
            let mut current = original.clone();
            change(&mut current);
            let seen_keys = HashSet::from([current]);
            let seen_sockets: HashSet<_> = seen_keys.iter().map(observed_socket_key).collect();
            assert!(
                !seen_sockets.contains(&observed_socket_key(&original)),
                "a different {label} must not hide a sampled socket closure"
            );
        }
    }

    #[test]
    fn socket_closes_require_observed_descriptors_or_a_retired_process_generation() {
        let snapshot = topology_fixture(&[(30, 0, 100, "claude")]);
        let process = snapshot.stat[&30].identity;
        let targets = HashSet::from([30]);
        let empty = HashSet::new();
        assert!(socket_close_is_observable(
            process,
            &targets,
            &empty,
            &snapshot,
            |_| panic!("the selected process already has a stable snapshot"),
        ));
        assert!(!socket_close_is_observable(
            process,
            &empty,
            &empty,
            &snapshot,
            |_| panic!("losing selection does not establish process exit"),
        ));
        assert!(!socket_close_is_observable(
            process,
            &targets,
            &targets,
            &snapshot,
            |_| panic!("unreadable descriptors are not closure evidence"),
        ));

        let absent = ProcessSnapshot::default();
        let mut checked_pid = None;
        assert!(!socket_close_is_observable(
            process,
            &empty,
            &empty,
            &absent,
            |pid| {
                checked_pid = Some(pid);
                true
            },
        ));
        assert_eq!(checked_pid, Some(process.pid));
        assert!(socket_close_is_observable(
            process,
            &empty,
            &empty,
            &absent,
            |_| false,
        ));

        let replacement = topology_fixture(&[(30, 0, 200, "claude")]);
        assert!(socket_close_is_observable(
            process,
            &empty,
            &targets,
            &replacement,
            |_| panic!("a replacement proves the old generation has exited"),
        ));
        assert!(!socket_close_is_observable(
            replacement.stat[&30].identity,
            &empty,
            &empty,
            &replacement,
            |_| true,
        ));
    }

    #[test]
    fn test_retry_detection_triggers_at_threshold() {
        let mut tracker = RetryTracker::new(3, 60000);
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));
        let port = 443;
        let process = ProcessIdentity {
            pid: 1234,
            start_time: 1,
        };

        // First two connections should not trigger warning
        let w1 = tracker.track_connection(ip, port, Proto::Tcp, process);
        assert!(w1.is_none(), "First connection should not trigger warning");

        let w2 = tracker.track_connection(ip, port, Proto::Tcp, process);
        assert!(w2.is_none(), "Second connection should not trigger warning");

        // Third connection (at threshold) should trigger warning
        let w3 = tracker.track_connection(ip, port, Proto::Tcp, process);
        assert!(w3.is_some(), "Third connection should trigger warning");
        let warning = w3.unwrap();
        assert_eq!(warning.count, 3);
        assert_eq!(warning.endpoint, (ip, port));
        assert_eq!(warning.window_seconds, 60.0);
        assert_eq!(warning.proto, Proto::Tcp);
        assert_eq!(warning.process, process);
        let json = format_json_retry_warning(&warning);
        assert!(json.contains("\"proto\":\"tcp\""));
        assert!(json.contains("\"pid\":1234"));
        assert!(json.contains("\"process_start_time\":\"1\""));
    }

    #[test]
    fn test_retry_detection_window_expiry() {
        // Use a 100ms window for testing
        let mut tracker = RetryTracker::new(3, 100);
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));
        let port = 443;
        let process = ProcessIdentity {
            pid: 1234,
            start_time: 1,
        };

        // Add two connections
        tracker.track_connection(ip, port, Proto::Tcp, process);
        tracker.track_connection(ip, port, Proto::Tcp, process);

        // Wait for window to expire
        std::thread::sleep(std::time::Duration::from_millis(150));

        // This should be treated as first connection after expiry
        let w = tracker.track_connection(ip, port, Proto::Tcp, process);
        assert!(
            w.is_none(),
            "Connection after window expiry should not trigger warning"
        );
    }

    #[test]
    fn test_retry_detection_per_endpoint() {
        let mut tracker = RetryTracker::new(3, 60000);
        let ip1 = std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));
        let ip2 = std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        let port1 = 443;
        let port2 = 80;
        let process1 = ProcessIdentity {
            pid: 1234,
            start_time: 1,
        };
        let process2 = ProcessIdentity {
            pid: 5678,
            start_time: 2,
        };

        // Different IPs should be tracked separately
        tracker.track_connection(ip1, port1, Proto::Tcp, process1);
        tracker.track_connection(ip1, port1, Proto::Tcp, process1);
        tracker.track_connection(ip2, port1, Proto::Tcp, process1);
        let w = tracker.track_connection(ip2, port1, Proto::Tcp, process1);
        assert!(w.is_none(), "Different IPs should not cross-trigger");

        // Different ports should be tracked separately
        tracker.track_connection(ip1, port2, Proto::Tcp, process1);
        let w2 = tracker.track_connection(ip1, port1, Proto::Tcp, process1);
        assert!(w2.is_some(), "Same IP:port should trigger");
        assert_eq!(w2.unwrap().count, 3);

        // Different PIDs should be tracked separately
        tracker.track_connection(ip1, port1, Proto::Tcp, process2);
        tracker.track_connection(ip1, port1, Proto::Tcp, process2);
        let w3 = tracker.track_connection(ip1, port1, Proto::Tcp, process2);
        assert!(
            w3.is_some(),
            "Same endpoint with different PID should trigger at threshold"
        );
        assert_eq!(w3.unwrap().count, 3);
    }

    #[test]
    fn retry_detection_isolates_reused_process_ids() {
        let mut tracker = RetryTracker::new(3, 60_000);
        let first = create_test_event("2026-10-13T20:00:00Z", "connect", Provider::Anthropic).key;
        let mut reused = first.clone();
        reused.process.start_time += 1;
        let track = |tracker: &mut RetryTracker, key: &ConnKey| {
            tracker.track_connection(key.remote_ip, key.remote_port, key.proto, key.process)
        };

        assert!(track(&mut tracker, &first).is_none());
        assert!(track(&mut tracker, &first).is_none());
        assert!(
            track(&mut tracker, &reused).is_none(),
            "a reused PID must not inherit its previous process's retry history"
        );
        assert!(track(&mut tracker, &reused).is_none());
        assert_eq!(track(&mut tracker, &reused).unwrap().count, 3);
        assert_eq!(
            track(&mut tracker, &first).unwrap().count,
            3,
            "a different process identity must not suppress this process's warning"
        );
    }

    #[test]
    fn retry_detection_isolates_transport_protocols() {
        let mut tracker = RetryTracker::new(3, 60_000);
        let tcp = create_test_event("2026-10-13T20:00:00Z", "connect", Provider::Anthropic).key;
        let mut udp = tcp.clone();
        udp.proto = Proto::Udp;
        let track = |tracker: &mut RetryTracker, key: &ConnKey| {
            tracker.track_connection(key.remote_ip, key.remote_port, key.proto, key.process)
        };

        assert!(track(&mut tracker, &tcp).is_none());
        assert!(track(&mut tracker, &tcp).is_none());
        assert!(
            track(&mut tracker, &udp).is_none(),
            "TCP and UDP observations at the same endpoint are separate retry streams"
        );
        assert!(track(&mut tracker, &udp).is_none());
        assert_eq!(track(&mut tracker, &udp).unwrap().count, 3);
        assert_eq!(
            track(&mut tracker, &tcp).unwrap().count,
            3,
            "UDP warning cooldown must not suppress the TCP warning"
        );
    }

    #[test]
    fn alert_expiry_discards_idle_signatures_and_zero_cooldown_stores_none() {
        let mut state = AlertState::default();
        for address in 0..6000u32 {
            let sig = AlertSignature::UnknownDomain {
                remote_ip: IpAddr::V4(Ipv4Addr::from(address)),
            };
            assert!(should_emit_alert(&mut state, &sig, 60_000));
            assert!(!should_emit_alert(&mut state, &sig, 60_000));
        }
        assert_eq!((state.cooling.len(), state.emitted.len()), (6000, 6000));
        state.expire(
            Instant::now() + Duration::from_secs(60),
            Duration::from_secs(60),
        );
        assert!(state.cooling.is_empty() && state.emitted.is_empty());
        for _ in 0..2 {
            assert!(should_emit_alert(
                &mut state,
                &AlertSignature::MaxConnections,
                0
            ));
        }
        assert!(state.cooling.is_empty() && state.emitted.is_empty());
        assert_eq!((state.alert_count, state.suppressed_count), (6002, 6000));
    }

    #[test]
    fn retry_burst_keeps_one_count_per_sample_and_expires_at_window_boundary() {
        let mut tracker = RetryTracker::new(3, 1000);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let process = ProcessIdentity {
            pid: 7,
            start_time: 1,
        };
        let start = Instant::now();
        let track = |tracker: &mut RetryTracker, now| {
            tracker.track_connection_at(ip, 443, Proto::Tcp, process, now)
        };
        let key = (ip, 443, Proto::Tcp, process);
        let emitted: Vec<_> = (0..10_000)
            .filter_map(|_| track(&mut tracker, start).map(|warning| warning.count))
            .collect();
        assert_eq!(emitted, [3]);
        assert_eq!(tracker.recent[&key].polls.len(), 1);
        assert_eq!(tracker.recent[&key].total, 10_000);
        let later = start + Duration::from_millis(900);
        for _ in 0..5 {
            assert!(track(&mut tracker, later).is_none());
        }
        assert_eq!(tracker.recent[&key].polls.len(), 2);
        // The first batch and its warning expire precisely at 1000 ms; the five
        // closes seen in the next sample still contribute to the new warning.
        let warning = track(&mut tracker, start + Duration::from_secs(1)).unwrap();
        assert_eq!(warning.count, 6);
        assert_eq!(tracker.recent[&key].polls.len(), 2);
    }

    #[test]
    fn retry_cooldown_suppresses_repeated_warnings() {
        let mut tracker = RetryTracker::new(2, 40);
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9));
        let port = 443;
        let process = ProcessIdentity {
            pid: 7,
            start_time: 1,
        };

        assert!(
            tracker
                .track_connection(ip, port, Proto::Tcp, process)
                .is_none()
        );
        assert!(
            tracker
                .track_connection(ip, port, Proto::Tcp, process)
                .is_some(),
            "first breach warns"
        );
        // Sustained storm: cooldown equal to window suppresses immediate re-warnings.
        assert!(
            tracker
                .track_connection(ip, port, Proto::Tcp, process)
                .is_none(),
            "cooldown suppresses"
        );
        assert!(
            tracker
                .track_connection(ip, port, Proto::Tcp, process)
                .is_none(),
            "cooldown suppresses"
        );
        std::thread::sleep(std::time::Duration::from_millis(60));
        // Cooldown AND detection window have both elapsed: fresh storm re-warns.
        assert!(
            tracker
                .track_connection(ip, port, Proto::Tcp, process)
                .is_none()
        );
        assert!(
            tracker
                .track_connection(ip, port, Proto::Tcp, process)
                .is_some(),
            "warning re-emits after cooldown elapses"
        );
    }
    #[test]
    fn retry_tracker_bounds_endpoint_map_growth() {
        // Zero-width windows expire every timestamp immediately; the periodic
        // poll cleanup must then remove every inactive source and cooldown.
        let mut tracker = RetryTracker::new(1, 0);
        for i in 0..200u32 {
            let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, (i >> 8) as u8, i as u8));
            let _ = tracker.track_connection(
                ip,
                80,
                Proto::Tcp,
                ProcessIdentity {
                    pid: i,
                    start_time: 1,
                },
            );
        }
        assert!(
            tracker.recent.is_empty(),
            "expired endpoints must not accumulate timestamps"
        );
        tracker.prune_stale();
        assert!(tracker.recent.is_empty());
        assert!(
            tracker.last_warn.is_empty(),
            "expired warning cooldowns must not accumulate"
        );

        // Live entries are retained.
        let mut live = RetryTracker::new(1, 60_000);
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 1, 1));
        let _ = live.track_connection(
            ip,
            443,
            Proto::Tcp,
            ProcessIdentity {
                pid: 1,
                start_time: 1,
            },
        );
        assert_eq!(live.recent.len(), 1);
    }

    #[test]
    fn format_json_alert_escapes_quotes_in_strings() {
        let kind = AlertKind::DomainMatch {
            domain: "evil\".com".to_string(),
            pattern: "*.ev\"il.com\\x".to_string(),
        };
        let json = format_json_alert(
            "2026-08-23T00:00:00Z",
            &kind,
            AlertSeverity::Critical,
            None,
            None,
        );
        assert!(
            !json.contains("evil\".com"),
            "raw quote must not leak into JSON"
        );
        assert!(json.contains("evil\\\".com"), "quote must be escaped");
        assert!(
            json.contains("*.ev\\\"il.com\\\\x"),
            "backslash must be escaped"
        );
    }

    #[test]
    fn suppressed_banner_note_lines_plain_and_json() {
        let notes = vec!["pcap capture unavailable: perm".to_string()];
        let plain = suppressed_banner_note_lines(&notes, false);
        assert_eq!(
            plain,
            vec!["warning: pcap capture unavailable: perm".to_string()]
        );

        let quoted = vec!["note with \"quote\"".to_string()];
        let json_lines = suppressed_banner_note_lines(&quoted, true);
        assert_eq!(json_lines.len(), 2);
        assert_eq!(json_lines[0], "warning: note with \"quote\"");
        assert!(
            json_lines[1].contains("note with \\\"quote\\\""),
            "json message must escape quotes: {}",
            json_lines[1]
        );
    }

    // ============================================================
    // Stats Panel Tests - Aggregation and Rendering
    // ============================================================

    #[test]
    fn test_top_n_string_sorts_descending_by_count() {
        let mut map: BTreeMap<String, u64> = BTreeMap::new();
        map.insert("alpha".to_string(), 10);
        map.insert("beta".to_string(), 50);
        map.insert("gamma".to_string(), 30);
        map.insert("delta".to_string(), 20);

        let result = top_n_string(&map, 4);

        assert_eq!(result.len(), 4);
        assert_eq!(result[0], ("beta".to_string(), 50));
        assert_eq!(result[1], ("gamma".to_string(), 30));
        assert_eq!(result[2], ("delta".to_string(), 20));
        assert_eq!(result[3], ("alpha".to_string(), 10));
    }

    #[test]
    fn test_top_n_string_truncates_to_n() {
        let mut map: BTreeMap<String, u64> = BTreeMap::new();
        map.insert("a".to_string(), 100);
        map.insert("b".to_string(), 90);
        map.insert("c".to_string(), 80);
        map.insert("d".to_string(), 70);
        map.insert("e".to_string(), 60);

        let result = top_n_string(&map, 3);

        assert_eq!(result.len(), 3);
        assert_eq!(result[0].0, "a");
        assert_eq!(result[1].0, "b");
        assert_eq!(result[2].0, "c");
    }

    #[test]
    fn test_top_n_string_ties_sorted_by_key() {
        let mut map: BTreeMap<String, u64> = BTreeMap::new();
        map.insert("zebra".to_string(), 50);
        map.insert("apple".to_string(), 50);
        map.insert("mango".to_string(), 50);

        let result = top_n_string(&map, 3);

        // Same count, should sort by key ascending
        assert_eq!(result[0].0, "apple");
        assert_eq!(result[1].0, "mango");
        assert_eq!(result[2].0, "zebra");
    }

    #[test]
    fn test_top_n_string_empty_map() {
        let map: BTreeMap<String, u64> = BTreeMap::new();
        let result = top_n_string(&map, 5);
        assert!(result.is_empty());
    }

    #[test]
    fn test_top_n_string_with_port_keys() {
        let mut map: BTreeMap<u16, u64> = BTreeMap::new();
        map.insert(443, 100);
        map.insert(80, 80);
        map.insert(8080, 50);

        let result = top_n_string(&map, 3);

        assert_eq!(result[0], ("443".to_string(), 100));
        assert_eq!(result[1], ("80".to_string(), 80));
        assert_eq!(result[2], ("8080".to_string(), 50));
    }

    #[test]
    fn test_render_stats_bar_full_bar() {
        let style = OutputStyle {
            color: false,
            theme: Theme::Vivid,
        };
        let bar = render_stats_bar(100, 100, 10, style);
        assert_eq!(bar, "██████████");
    }

    #[test]
    fn test_render_stats_bar_half_bar() {
        let style = OutputStyle {
            color: false,
            theme: Theme::Vivid,
        };
        let bar = render_stats_bar(50, 100, 10, style);
        // 50/100 = 0.5, 0.5 * 10 = 5 blocks
        assert_eq!(bar.trim_end(), "█████");
    }

    #[test]
    fn test_render_stats_bar_zero_count() {
        let style = OutputStyle {
            color: false,
            theme: Theme::Vivid,
        };
        let bar = render_stats_bar(0, 100, 10, style);
        // Should be all spaces (width padding)
        assert_eq!(bar.len(), 10);
        assert!(bar.chars().all(|c| c == ' '));
    }

    #[test]
    fn test_render_stats_bar_zero_width() {
        let style = OutputStyle {
            color: false,
            theme: Theme::Vivid,
        };
        let bar = render_stats_bar(50, 100, 0, style);
        assert!(bar.is_empty());
    }

    #[test]
    fn test_render_stats_bar_zero_max_is_bounded() {
        // Regression: `render_stats_bar(count, 0, width, …)` used to hit a
        // floating-point divide by zero, round the resulting `+inf` to
        // `usize::MAX`, and then `"█".repeat(usize::MAX)` would abort the
        // process trying to allocate ~3 × usize::MAX bytes. The function
        // now emits a width-padded blank string for `max == 0`.
        let style = OutputStyle {
            color: false,
            theme: Theme::Vivid,
        };
        let bar = render_stats_bar(5, 0, 10, style);
        assert_eq!(bar.len(), 10, "zero-max output must be width-padded");
        assert!(
            bar.chars().all(|c| c == ' '),
            "zero-max output must contain no bar characters, got {bar:?}"
        );
    }

    #[test]
    fn test_render_stats_bar_count_exceeds_max_is_clamped() {
        // Regression: `count > max` is possible under non-atomic stats
        // snapshots (e.g. a stats thread reading per-provider counts and
        // the max independently). The rendered bar must not exceed the
        // requested width, and the repeat allocation must stay bounded.
        let style = OutputStyle {
            color: false,
            theme: Theme::Vivid,
        };
        let bar = render_stats_bar(1_000, 10, 10, style);
        // Bar is clamped to width; the full-width bar is 10 block chars.
        assert_eq!(
            bar.chars().filter(|c| *c == '█').count(),
            10,
            "oversized count must saturate at width, got {bar:?}"
        );
    }

    #[test]
    fn test_render_stats_bar_with_color() {
        let style = OutputStyle {
            color: true,
            theme: Theme::Vivid,
        };
        let bar = render_stats_bar(100, 100, 5, style);
        // Should contain ANSI escape sequences
        assert!(bar.contains("\x1b["));
        // Should still have the right block count when stripped
        let stripped = strip_ansi(&bar);
        assert_eq!(stripped, "█████");
    }

    #[test]
    fn display_fields_escape_controls_and_preserve_printable_unicode() {
        assert!(matches!(
            display_text("café 雪 → 🦀"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(display_text("café 雪 → 🦀"), "café 雪 → 🦀");
        assert_eq!(
            display_text("name\n\r\t\\n\x1b]52;c;FAKE\x07\u{85}\u{2028}\u{2029}\u{202e}\u{2066}"),
            "name\\n\\r\\t\\\\n\\u{1b}]52;c;FAKE\\u{7}\\u{85}\\u{2028}\\u{2029}\\u{202e}\\u{2066}"
        );
        for ch in (0u8..=159).map(char::from).filter(|ch| ch.is_control()) {
            let input = format!("before{ch}after");
            let escaped = display_text(&input);
            assert!(!escaped.contains(ch), "unescaped control {ch:?}");
            assert!(escaped.starts_with("before") && escaped.ends_with("after"));
        }
        assert_ne!(display_text("line\nnext"), display_text("line\\nnext"));
        assert!(display_text("").is_empty());
    }

    #[test]
    fn pretty_events_and_alerts_keep_hostile_fields_in_one_literal_record() {
        let hostile = "fake\r\n[ALERT]\t\x1b]52;c;FAKE\x07\u{2028}\u{202e}雪";
        let escaped = "fake\\r\\n[ALERT]\\t\\u{1b}]52;c;FAKE\\u{7}\\u{2028}\\u{202e}雪";
        let ancestry = vec!["parent".to_string(), hostile.to_string()];
        for chain in [None, Some(ancestry.as_slice())] {
            let render = |color| {
                format_pretty_event(
                    "2026-01-20T12:00:00Z",
                    "connect",
                    7,
                    hostile,
                    "tcp",
                    "127.0.0.1:1234",
                    "127.0.0.1:443",
                    hostile,
                    Provider::Anthropic,
                    chain,
                    None,
                    Some(OutputStyle {
                        color,
                        theme: Theme::Vivid,
                    }),
                )
            };
            let plain = render(false);
            assert!(!plain.chars().any(char::is_control));
            assert!(!plain.contains('\u{2028}') && !plain.contains('\u{202e}'));
            assert!(plain.contains(escaped));
            assert!(plain.contains("127.0.0.1:1234 <-> 127.0.0.1:443"));
            let colored = render(true);
            assert!(colored.contains("\x1b["), "intentional styling disappeared");
            assert_eq!(strip_ansi(&colored), plain);
        }

        let (mut opening, mut info) = alert_test_connection();
        opening.comm = hostile.to_string();
        info.comm = hostile.to_string();
        let kind = AlertKind::DomainMatch {
            domain: hostile.to_string(),
            pattern: hostile.to_string(),
        };
        let plain = format_pretty_alert(
            "now",
            &kind,
            AlertSeverity::Critical,
            Some(&opening.key),
            Some(&info),
            OutputStyle {
                color: false,
                theme: Theme::Mono,
            },
        );
        assert!(!plain.chars().any(char::is_control));
        assert!(plain.contains(escaped));
        let json = format_json_alert(
            "now",
            &kind,
            AlertSeverity::Critical,
            Some(&opening.key),
            Some(&info),
        );
        assert!(json.contains(&format!("\"comm\":\"{}\"", escape_json(hostile))));
        let mut database = setup_test_db();
        write_sqlite_batch(&mut database, &[opening]).unwrap();
        let stored: String = database
            .query_row("SELECT comm FROM events", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            stored, hostile,
            "display escaping must not rewrite durable evidence"
        );
    }

    #[test]
    fn display_labels_status_values_and_pretty_warnings_are_literal() {
        let hostile = "name\n\t\x1b]0;FAKE\x07\u{2029}";
        let escaped = "name\\n\\t\\u{1b}]0;FAKE\\u{7}\\u{2029}";
        let data = StatusData {
            session_name: Some(hostile.to_string()),
            total: 2,
            ..StatusData::default()
        };
        assert_eq!(
            expand_status_template("\x1b[32m{session_name}\x1b[0m/{total}", &data),
            format!("\x1b[32m{escaped}\x1b[0m/2"),
            "escape session data while preserving the operator's template"
        );
        assert_eq!(provider_label(hostile, false), escaped);
        assert_eq!(strip_ansi(&provider_label(hostile, true)), escaped);
        assert_eq!(truncate_ascii(hostile, 1000), escaped);
        assert!(!truncate_ascii(hostile, 12).chars().any(char::is_control));

        let file = tempfile::NamedTempFile::new().unwrap();
        let writer = LogWriter {
            file: Mutex::new(file.reopen().unwrap()),
            format: LogFormat::Pretty,
            failed: AtomicBool::new(false),
        };
        writer.warning(hostile);
        writer.flush();
        assert!(!writer.failed.load(Ordering::Relaxed));
        assert_eq!(
            fs::read_to_string(file.path()).unwrap(),
            format!("{escaped}\n")
        );
        let notes = suppressed_banner_note_lines(&[hostile.to_string()], true);
        assert_eq!(notes[0], format!("warning: {escaped}"));
        assert!(notes[1].contains(&format!("\"message\":\"{}\"", escape_json(hostile))));
    }

    #[test]
    fn test_strip_ansi_removes_color_codes() {
        let colored = "\x1b[31mred text\x1b[0m";
        let stripped = strip_ansi(colored);
        assert_eq!(stripped, "red text");
    }

    #[test]
    fn test_strip_ansi_handles_multiple_codes() {
        let colored = "\x1b[1;31mbold red\x1b[0m normal \x1b[32mgreen\x1b[0m";
        let stripped = strip_ansi(colored);
        assert_eq!(stripped, "bold red normal green");
    }

    #[test]
    fn test_strip_ansi_preserves_plain_text() {
        let plain = "no color codes here";
        let stripped = strip_ansi(plain);
        assert_eq!(stripped, plain);
    }

    #[test]
    fn test_strip_ansi_empty_string() {
        let empty = "";
        let stripped = strip_ansi(empty);
        assert!(stripped.is_empty());
    }

    #[test]
    fn test_paint_no_color_returns_plain() {
        let result = paint("hello", None, false, false, false);
        assert_eq!(result, "hello");
    }

    #[test]
    fn test_paint_with_color() {
        let result = paint("hello", Some(AnsiColor::Red), false, false, true);
        assert!(result.starts_with("\x1b["));
        assert!(result.contains("31")); // Red color code
        assert!(result.ends_with("\x1b[0m"));
        assert!(result.contains("hello"));
    }

    #[test]
    fn test_paint_with_bold() {
        let result = paint("hello", None, true, false, true);
        assert!(result.contains("1m") || result.contains(";1")); // Bold code
    }

    #[test]
    fn test_paint_disabled_returns_plain() {
        let result = paint("hello", Some(AnsiColor::Blue), true, true, false);
        assert_eq!(result, "hello");
    }

    #[test]
    fn test_stats_view_parse() {
        assert_eq!(parse_stats_view("provider"), Ok(StatsView::Provider));
        assert_eq!(parse_stats_view("domain"), Ok(StatsView::Domain));
        assert_eq!(parse_stats_view("port"), Ok(StatsView::Port));
        assert_eq!(parse_stats_view("process"), Ok(StatsView::Process));
        assert!(parse_stats_view("invalid").is_err());
    }

    #[test]
    fn test_provider_label() {
        assert_eq!(Provider::Anthropic.label(), "anthropic");
        assert_eq!(Provider::OpenAI.label(), "openai");
        assert_eq!(Provider::Google.label(), "google");
        assert_eq!(Provider::Unknown.label(), "unknown");
    }

    #[test]
    fn test_output_style_provider_color() {
        let style = OutputStyle {
            color: true,
            theme: Theme::Vivid,
        };
        assert_eq!(
            style.provider_color(Provider::Anthropic),
            Some(AnsiColor::Magenta)
        );
        assert_eq!(
            style.provider_color(Provider::OpenAI),
            Some(AnsiColor::BrightGreen)
        );
        assert_eq!(
            style.provider_color(Provider::Google),
            Some(AnsiColor::BrightBlue)
        );
        assert_eq!(
            style.provider_color(Provider::Unknown),
            Some(AnsiColor::BrightBlack)
        );
    }

    #[test]
    fn test_output_style_accent_color() {
        let style_color = OutputStyle {
            color: true,
            theme: Theme::Vivid,
        };
        let style_no_color = OutputStyle {
            color: false,
            theme: Theme::Vivid,
        };
        assert_eq!(style_color.accent(), Some(AnsiColor::BrightCyan));
        assert_eq!(style_no_color.accent(), None);
    }

    #[test]
    fn test_stats_default() {
        let stats = Stats::default();
        assert_eq!(stats.connects, 0);
        assert_eq!(stats.closes, 0);
        assert_eq!(stats.active, 0);
        assert_eq!(stats.peak_active, 0);
        assert!(stats.per_provider.is_empty());
        assert!(stats.per_domain.is_empty());
        assert!(stats.per_port.is_empty());
        assert!(stats.per_comm.is_empty());
    }

    #[test]
    fn test_stats_aggregation_per_provider() {
        let mut stats = Stats::default();

        // Simulate aggregating provider stats
        *stats.per_provider.entry(Provider::Anthropic).or_insert(0) += 1;
        *stats.per_provider.entry(Provider::Anthropic).or_insert(0) += 1;
        *stats.per_provider.entry(Provider::OpenAI).or_insert(0) += 1;

        assert_eq!(stats.per_provider.get(&Provider::Anthropic), Some(&2));
        assert_eq!(stats.per_provider.get(&Provider::OpenAI), Some(&1));
        assert_eq!(stats.per_provider.get(&Provider::Google), None);
    }

    #[test]
    fn test_stats_aggregation_per_domain() {
        let mut stats = Stats::default();

        *stats
            .per_domain
            .entry("api.anthropic.com".to_string())
            .or_insert(0) += 5;
        *stats
            .per_domain
            .entry("api.openai.com".to_string())
            .or_insert(0) += 3;
        *stats
            .per_domain
            .entry("api.anthropic.com".to_string())
            .or_insert(0) += 2;

        assert_eq!(stats.per_domain.get("api.anthropic.com"), Some(&7));
        assert_eq!(stats.per_domain.get("api.openai.com"), Some(&3));
    }

    #[test]
    fn test_stats_aggregation_per_port() {
        let mut stats = Stats::default();

        *stats.per_port.entry(443).or_insert(0) += 10;
        *stats.per_port.entry(80).or_insert(0) += 5;
        *stats.per_port.entry(443).or_insert(0) += 3;

        assert_eq!(stats.per_port.get(&443), Some(&13));
        assert_eq!(stats.per_port.get(&80), Some(&5));
    }

    #[test]
    fn test_stats_aggregation_per_comm() {
        let mut stats = Stats::default();

        *stats.per_comm.entry("claude-code".to_string()).or_insert(0) += 20;
        *stats.per_comm.entry("codex".to_string()).or_insert(0) += 10;

        let items = top_n_string(&stats.per_comm, 2);
        assert_eq!(items[0], ("claude-code".to_string(), 20));
        assert_eq!(items[1], ("codex".to_string(), 10));
    }

    #[test]
    fn test_ansi_color_codes() {
        assert_eq!(AnsiColor::Red.code(), "31");
        assert_eq!(AnsiColor::Green.code(), "32");
        assert_eq!(AnsiColor::BrightCyan.code(), "96");
        assert_eq!(AnsiColor::BrightBlack.code(), "90");
    }

    // Colorblind theme tests

    #[test]
    fn test_colorblind_theme_provider_symbols() {
        let style = OutputStyle {
            color: true,
            theme: Theme::Colorblind,
        };
        // Each provider should have a distinct symbol
        assert_eq!(style.provider_symbol(Provider::Anthropic), "●"); // Filled circle
        assert_eq!(style.provider_symbol(Provider::OpenAI), "◆"); // Diamond
        assert_eq!(style.provider_symbol(Provider::Google), "▲"); // Triangle
        assert_eq!(style.provider_symbol(Provider::Unknown), "○"); // Empty circle
    }

    #[test]
    fn test_colorblind_theme_bar_chars() {
        let style_colorblind = OutputStyle {
            color: true,
            theme: Theme::Colorblind,
        };
        let style_vivid = OutputStyle {
            color: true,
            theme: Theme::Vivid,
        };

        // Colorblind theme uses different fill chars per provider
        assert_eq!(style_colorblind.provider_bar_char(Provider::Anthropic), '█');
        assert_eq!(style_colorblind.provider_bar_char(Provider::OpenAI), '▓');
        assert_eq!(style_colorblind.provider_bar_char(Provider::Google), '▒');
        assert_eq!(style_colorblind.provider_bar_char(Provider::Unknown), '░');

        // Vivid theme uses same char for all providers
        assert_eq!(style_vivid.provider_bar_char(Provider::Anthropic), '█');
        assert_eq!(style_vivid.provider_bar_char(Provider::OpenAI), '█');
        assert_eq!(style_vivid.provider_bar_char(Provider::Google), '█');
        assert_eq!(style_vivid.provider_bar_char(Provider::Unknown), '█');
    }

    #[test]
    fn test_colorblind_theme_high_contrast_colors() {
        let style = OutputStyle {
            color: true,
            theme: Theme::Colorblind,
        };

        // Colorblind theme uses high-contrast colors (blue/yellow/white/gray)
        assert_eq!(
            style.provider_color(Provider::Anthropic),
            Some(AnsiColor::BrightBlue)
        );
        assert_eq!(
            style.provider_color(Provider::OpenAI),
            Some(AnsiColor::Yellow)
        );
        assert_eq!(
            style.provider_color(Provider::Google),
            Some(AnsiColor::White)
        );
        assert_eq!(
            style.provider_color(Provider::Unknown),
            Some(AnsiColor::BrightBlack)
        );
    }

    #[test]
    fn test_vivid_theme_provider_colors() {
        let style = OutputStyle {
            color: true,
            theme: Theme::Vivid,
        };

        // Vivid theme uses distinct saturated colors
        assert_eq!(
            style.provider_color(Provider::Anthropic),
            Some(AnsiColor::Magenta)
        );
        assert_eq!(
            style.provider_color(Provider::OpenAI),
            Some(AnsiColor::BrightGreen)
        );
        assert_eq!(
            style.provider_color(Provider::Google),
            Some(AnsiColor::BrightBlue)
        );
        assert_eq!(
            style.provider_color(Provider::Unknown),
            Some(AnsiColor::BrightBlack)
        );
    }

    #[test]
    fn test_mono_theme_no_colors() {
        let style = OutputStyle {
            color: true,
            theme: Theme::Mono,
        };

        // Mono theme returns None for all providers
        assert_eq!(style.provider_color(Provider::Anthropic), None);
        assert_eq!(style.provider_color(Provider::OpenAI), None);
        assert_eq!(style.provider_color(Provider::Google), None);
        assert_eq!(style.provider_color(Provider::Unknown), None);
    }

    #[test]
    fn test_parse_theme_colorblind() {
        assert!(matches!(parse_theme("colorblind"), Ok(Theme::Colorblind)));
        assert!(matches!(parse_theme("COLORBLIND"), Ok(Theme::Colorblind)));
        assert!(matches!(parse_theme("Colorblind"), Ok(Theme::Colorblind)));
    }

    #[test]
    fn test_parse_theme_all_values() {
        assert!(matches!(parse_theme("vivid"), Ok(Theme::Vivid)));
        assert!(matches!(parse_theme("mono"), Ok(Theme::Mono)));
        assert!(matches!(parse_theme("colorblind"), Ok(Theme::Colorblind)));
        assert!(parse_theme("invalid").is_err());
    }

    #[test]
    fn test_top_level_help_lists_all_subcommands() {
        let help = top_level_help_text();

        let usage_entries = [
            "rano report [options]",
            "rano export [options]",
            "rano diff --old <id> --new <id> [options]",
            "rano status [options]",
            "rano config <subcommand>",
            "rano update [options]",
        ];
        for usage in usage_entries {
            assert!(
                help.contains(usage),
                "top-level help missing usage entry: {}",
                usage
            );
        }

        let command_entries = ["report", "export", "diff", "status", "config", "update"];
        for command in command_entries {
            assert!(
                help.contains(&format!("\n  {}", command)),
                "top-level help missing command entry: {}",
                command
            );
        }
    }

    // Session diff tests

    #[test]
    fn test_diff_result_empty() {
        let result = DiffResult {
            new_domains: vec![],
            removed_domains: vec![],
            changed_domains: vec![],
            new_processes: vec![],
            removed_processes: vec![],
            provider_changes: HashMap::new(),
            old_run_id: "old-123".to_string(),
            new_run_id: "new-456".to_string(),
        };

        assert!(result.new_domains.is_empty());
        assert!(result.removed_domains.is_empty());
        assert!(result.changed_domains.is_empty());
        assert!(result.new_processes.is_empty());
        assert!(result.removed_processes.is_empty());
        assert!(result.provider_changes.is_empty());
    }

    #[test]
    fn test_diff_result_with_changes() {
        let mut provider_changes = HashMap::new();
        provider_changes.insert("anthropic".to_string(), (10, 20));
        provider_changes.insert("openai".to_string(), (5, 3));

        let result = DiffResult {
            new_domains: vec!["new.example.com".to_string()],
            removed_domains: vec!["old.example.com".to_string()],
            changed_domains: vec![("api.anthropic.com".to_string(), 100, 150)],
            new_processes: vec!["new-process".to_string()],
            removed_processes: vec!["old-process".to_string()],
            provider_changes,
            old_run_id: "session-a".to_string(),
            new_run_id: "session-b".to_string(),
        };

        assert_eq!(result.new_domains.len(), 1);
        assert_eq!(result.removed_domains.len(), 1);
        assert_eq!(result.changed_domains.len(), 1);
        assert_eq!(result.new_processes.len(), 1);
        assert_eq!(result.removed_processes.len(), 1);
        assert_eq!(result.provider_changes.len(), 2);

        // Verify provider changes
        assert_eq!(result.provider_changes.get("anthropic"), Some(&(10, 20)));
        assert_eq!(result.provider_changes.get("openai"), Some(&(5, 3)));

        // Verify changed domain tuple
        let (domain, old, new) = &result.changed_domains[0];
        assert_eq!(domain, "api.anthropic.com");
        assert_eq!(*old, 100);
        assert_eq!(*new, 150);
    }

    #[test]
    fn test_diff_result_run_ids() {
        let result = DiffResult {
            new_domains: vec![],
            removed_domains: vec![],
            changed_domains: vec![],
            new_processes: vec![],
            removed_processes: vec![],
            provider_changes: HashMap::new(),
            old_run_id: "1234-1705512345000".to_string(),
            new_run_id: "5678-1705598745000".to_string(),
        };

        assert_eq!(result.old_run_id, "1234-1705512345000");
        assert_eq!(result.new_run_id, "5678-1705598745000");
    }

    #[test]
    fn test_diff_args_default() {
        let args = DiffArgs::default();
        assert!(args.old_id.is_empty());
        assert!(args.new_id.is_empty());
        assert_eq!(args.sqlite_path, "observer.sqlite");
        assert!((args.threshold_pct - 50.0).abs() < f64::EPSILON);
        assert!(!args.json);
        assert_eq!(args.color, ColorMode::Auto);
    }

    #[test]
    fn test_parse_diff_args_flags() {
        let args = parse_diff_args(&[
            "--old".to_string(),
            "run-1".to_string(),
            "--new".to_string(),
            "run-2".to_string(),
            "--no-color".to_string(),
            "--threshold".to_string(),
            "25".to_string(),
            "--json".to_string(),
        ])
        .expect("should parse diff args");

        assert_eq!(args.old_id, "run-1");
        assert_eq!(args.new_id, "run-2");
        assert_eq!(args.color, ColorMode::Never);
        assert!((args.threshold_pct - 25.0).abs() < f64::EPSILON);
        assert!(args.json);
    }

    // Session name generation tests

    #[test]
    fn test_generate_session_name_format() {
        let patterns = vec!["claude".to_string()];
        let name = generate_session_name(&patterns, Provider::Anthropic);

        // Should be in format: {time}-{provider}-{pattern}-{date}
        let parts: Vec<&str> = name.split('-').collect();
        assert!(
            parts.len() >= 4,
            "Expected at least 4 parts separated by '-', got: {}",
            name
        );

        // First part should be time of day
        let time_parts = ["night", "morning", "afternoon", "evening"];
        assert!(
            time_parts.contains(&parts[0]),
            "Expected time of day (night/morning/afternoon/evening), got: {}",
            parts[0]
        );
    }

    #[test]
    fn test_generate_session_name_provider_labels() {
        let patterns = vec!["test".to_string()];

        let name_anthropic = generate_session_name(&patterns, Provider::Anthropic);
        assert!(
            name_anthropic.contains("-anthropic-"),
            "Anthropic should have 'anthropic' label"
        );

        let name_openai = generate_session_name(&patterns, Provider::OpenAI);
        assert!(
            name_openai.contains("-openai-"),
            "OpenAI should have 'openai' label"
        );

        let name_google = generate_session_name(&patterns, Provider::Google);
        assert!(
            name_google.contains("-google-"),
            "Google should have 'google' label"
        );

        let name_unknown = generate_session_name(&patterns, Provider::Unknown);
        assert!(
            name_unknown.contains("-mixed-"),
            "Unknown should have 'mixed' label"
        );
    }

    #[test]
    fn test_generate_session_name_pattern() {
        let patterns = vec!["MyApp".to_string()];
        let name = generate_session_name(&patterns, Provider::Anthropic);
        // Pattern should be lowercase
        assert!(name.contains("-myapp-"), "Pattern should be lowercased");
    }

    #[test]
    fn test_generate_session_name_default_pattern() {
        let patterns: Vec<String> = vec![];
        let name = generate_session_name(&patterns, Provider::Anthropic);
        assert!(
            name.contains("-default-"),
            "Empty patterns should use 'default'"
        );
    }

    #[test]
    fn test_generate_session_name_date_format() {
        let patterns = vec!["test".to_string()];
        let name = generate_session_name(&patterns, Provider::Anthropic);

        // Last part should be YYYY-MM-DD date format
        let parts: Vec<&str> = name.split('-').collect();
        let year_part = parts[parts.len() - 3];
        let month_part = parts[parts.len() - 2];
        let day_part = parts[parts.len() - 1];

        // Year should be 4 digits
        assert_eq!(year_part.len(), 4, "Year should be 4 digits");
        assert!(
            year_part.chars().all(|c| c.is_ascii_digit()),
            "Year should be all digits"
        );

        // Month should be 2 digits
        assert_eq!(month_part.len(), 2, "Month should be 2 digits");
        let month: u32 = month_part.parse().expect("Month should be numeric");
        assert!((1..=12).contains(&month), "Month should be 1-12");

        // Day should be 2 digits
        assert_eq!(day_part.len(), 2, "Day should be 2 digits");
        let day: u32 = day_part.parse().expect("Day should be numeric");
        assert!((1..=31).contains(&day), "Day should be 1-31");
    }

    // Status template expansion tests

    #[test]
    fn test_expand_status_template_basic() {
        let data = StatusData {
            active: 5,
            total: 100,
            anthropic: 50,
            openai: 30,
            google: 20,
            session_name: Some("morning-anthropic-claude-2026-01-21".to_string()),
            state: None,
        };

        let output = expand_status_template("{active} active | total:{total}", &data);
        assert_eq!(output, "5 active | total:100");
    }

    #[test]
    fn test_expand_status_template_providers() {
        let data = StatusData {
            active: 10,
            total: 50,
            anthropic: 25,
            openai: 15,
            google: 10,
            session_name: None,
            state: None,
        };

        let output = expand_status_template("A:{anthropic} O:{openai} G:{google}", &data);
        assert_eq!(output, "A:25 O:15 G:10");
    }

    #[test]
    fn test_expand_status_template_session_name() {
        let data = StatusData {
            active: 0,
            total: 0,
            anthropic: 0,
            openai: 0,
            google: 0,
            session_name: Some("my-session".to_string()),
            state: None,
        };

        let output = expand_status_template("session: {session_name}", &data);
        assert_eq!(output, "session: my-session");
    }

    #[test]
    fn test_expand_status_template_session_name_none() {
        let data = StatusData {
            active: 0,
            total: 0,
            anthropic: 0,
            openai: 0,
            google: 0,
            session_name: None,
            state: None,
        };

        let output = expand_status_template("session: {session_name}", &data);
        assert_eq!(output, "session: ");
    }

    #[test]
    fn test_expand_status_template_default_format() {
        let data = StatusData {
            active: 3,
            total: 10,
            anthropic: 5,
            openai: 3,
            google: 2,
            session_name: None,
            state: None,
        };

        let output = expand_status_template(STATUS_DEFAULT_FORMAT, &data);
        assert_eq!(output, "3 active | anthropic:5 openai:3");
    }

    #[test]
    fn test_status_data_default() {
        let data = StatusData::default();
        assert_eq!(data.active, 0);
        assert_eq!(data.total, 0);
        assert_eq!(data.anthropic, 0);
        assert_eq!(data.openai, 0);
        assert_eq!(data.google, 0);
        assert!(data.session_name.is_none());
    }

    #[test]
    fn test_status_args_default() {
        let args = StatusArgs::default();
        assert!(!args.one_line);
        assert!(args.format.is_none());
        assert_eq!(args.sqlite_path, "observer.sqlite");
    }

    #[test]
    fn test_parse_status_args_flags() {
        let args = parse_status_args(&[
            "--one-line".to_string(),
            "--format".to_string(),
            "{active} conns | {anthropic} anthropic".to_string(),
            "--sqlite".to_string(),
            "/tmp/test.sqlite".to_string(),
        ])
        .expect("should parse status args");

        assert!(args.one_line);
        assert_eq!(
            args.format.as_deref(),
            Some("{active} conns | {anthropic} anthropic")
        );
        assert_eq!(args.sqlite_path, "/tmp/test.sqlite");
    }

    #[test]
    fn pcap_cli_rejects_small_cache_max() {
        let err = load_monitor_args(&["--pcap-cache-max".to_string(), "50".to_string()])
            .expect_err("cache max below 100 must be rejected");
        assert!(err.contains("--pcap-cache-max"), "unexpected error: {err}");
    }

    #[test]
    fn pcap_cli_accepts_valid_knobs() {
        let args = load_monitor_args(&[
            "--pcap-cache-max".to_string(),
            "250".to_string(),
            "--pcap-interface".to_string(),
            "lo".to_string(),
        ])
        .expect("valid pcap knobs must parse");
        assert_eq!(args.pcap_cache_max, Some(250));
        assert_eq!(args.pcap_interface.as_deref(), Some("lo"));
    }

    #[test]
    fn pcap_cli_rejects_empty_interface() {
        let err = load_monitor_args(&["--pcap-interface".to_string(), String::new()])
            .expect_err("empty interface name must be rejected");
        assert!(
            err.contains("--pcap-interface must be a non-empty"),
            "unexpected error: {err}"
        );
    }

    #[cfg(feature = "pcap")]
    #[test]
    fn pcap_options_plumb_from_monitor_args() {
        let args = load_monitor_args(&[
            "--pcap-interface".to_string(),
            "eth9".to_string(),
            "--pcap-cache-max".to_string(),
            "1000".to_string(),
        ])
        .expect("valid knobs must parse");
        let opts = pcap_options_from_args(&args);
        assert_eq!(opts.interface.as_deref(), Some("eth9"));

        // Default stays None so the libpcap default device applies.
        assert!(
            pcap_options_from_args(&MonitorArgs::default())
                .interface
                .is_none()
        );
    }

    #[test]
    fn pcap_cache_with_max_entries_respects_cap() {
        let mut cache = pcap_capture::DomainCache::with_max_entries(120);
        let now = SystemTime::now();
        for i in 0..150u32 {
            let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::from_bits(i));
            cache.apply_msg(pcap_capture::PcapMsg::DnsMapping {
                ip,
                hostname: format!("host{i}.example.com"),
                captured_at: now - Duration::from_millis(u64::from(150 - i)),
                ttl_seconds: 300,
                offline: false,
            });
        }
        let evidence = cache.lookup(
            pcap_capture::FlowKey {
                local_ip: "127.0.0.1".parse().unwrap(),
                local_port: 12345,
                remote_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::from_bits(149)),
                remote_port: 0,
            },
            1,
            UNIX_EPOCH,
        );
        assert_eq!(
            evidence.dns_candidates,
            ["host149.example.com"],
            "newest entry survives pruning"
        );
        assert_eq!(evidence.dns_candidate_count, 1);
        assert!(evidence.dns_incomplete);
        assert!(evidence.hostname.is_none() && evidence.source.is_none());
        let retained: usize = (0..150u32)
            .map(|i| {
                cache
                    .lookup_dns(std::net::IpAddr::V4(std::net::Ipv4Addr::from_bits(i)))
                    .dns_candidate_count
            })
            .sum();
        assert_eq!(retained, 120, "retention obeys the configured bound");
    }

    #[test]
    fn config_check_reports_invalid_override_path() {
        let file = NamedTempFile::new().expect("tempfile failed");
        std::fs::write(file.path(), "interval_ms=notanumber\n").expect("write failed");
        let code = run_config_check(&[
            "--config".to_string(),
            file.path().to_string_lossy().into_owned(),
        ]);
        assert_eq!(code, 1, "invalid override must exit nonzero");
    }

    #[test]
    fn config_check_accepts_valid_override_path() {
        let file = NamedTempFile::new().expect("tempfile failed");
        std::fs::write(file.path(), "interval_ms=1000\njson=true\n").expect("write failed");
        let code = run_config_check(&[
            "--config".to_string(),
            file.path().to_string_lossy().into_owned(),
        ]);
        assert_eq!(code, 0, "valid override must pass");
    }

    #[test]
    fn config_check_missing_override_path_is_error() {
        let missing = std::path::Path::new("/nonexistent/rano-test-does-not-exist.conf");
        assert_ne!(
            run_config_check(&[
                "--config".to_string(),
                missing.to_string_lossy().into_owned()
            ]),
            0
        );
    }

    #[test]
    fn parse_config_check_args_flags() {
        let args = parse_config_check_args(&[
            "--config".to_string(),
            "/tmp/a.conf".to_string(),
            "--config-toml".to_string(),
            "/tmp/b.toml".to_string(),
        ])
        .expect("flags should parse");
        match args.subcommand {
            ConfigSubcommand::Check { options } => {
                assert_eq!(
                    options,
                    ["--config", "/tmp/a.conf", "--config-toml", "/tmp/b.toml"]
                );
            }
            other => panic!("unexpected subcommand: {other:?}"),
        }

        assert!(parse_config_check_args(&["--bogus".to_string()]).is_err());
    }

    #[test]
    fn test_parse_config_args_subcommands() {
        let args_show = parse_config_args(&["show".to_string(), "--json".to_string()])
            .expect("should parse show --json");
        assert_eq!(
            args_show.subcommand,
            ConfigSubcommand::Show {
                json: true,
                options: Vec::new()
            }
        );

        let args_paths = parse_config_args(&["paths".to_string()]).expect("should parse paths");
        assert_eq!(args_paths.subcommand, ConfigSubcommand::Paths);

        let err_show = parse_config_args(&["show".to_string(), "--unknown".to_string()]);
        assert!(err_show.is_err());

        let err_paths = parse_config_args(&["paths".to_string(), "extra".to_string()]);
        assert!(err_paths.is_err());

        let err_sub = parse_config_args(&["unknown-cmd".to_string()]);
        assert!(err_sub.is_err());
    }

    #[test]
    fn live_command_lines_share_storage_and_keep_episode_specific_redaction() {
        let snapshot = topology_fixture(&[(1, 0, 100, "agent")]);
        let process = snapshot.stat[&1].identity;
        let mut meta = snapshot.meta[&1].clone();
        meta.argv = ["agent", "--password", "first tail"]
            .map(String::from)
            .into();
        meta.cmdline = meta.argv.join(" ");
        let mut pool = CommandLinePool::default();
        let first = pool.observed(process, &meta, RedactMode::Secrets).clone();
        // Simulate independent active sockets and an outstanding writer batch.
        let queued = Arc::clone(&first.durable);
        for _ in 0..1024 {
            let sibling = pool.observed(process, &meta, RedactMode::Secrets);
            assert!(Arc::ptr_eq(&first.display, &sibling.display));
            assert!(Arc::ptr_eq(&queued, &sibling.durable));
        }
        pool.begin_poll();
        let later = pool.observed(process, &meta, RedactMode::Secrets);
        assert!(Arc::ptr_eq(&first.display, &later.display));
        assert!(Arc::ptr_eq(&first.durable, &later.durable));

        pool.begin_poll();
        meta.argv = ["agent", "--password", "first", "tail"]
            .map(String::from)
            .into();
        let changed = pool.observed(process, &meta, RedactMode::Secrets);
        assert!(Arc::ptr_eq(&first.display, &changed.display));
        assert_eq!(&*changed.durable, "agent --password <redacted> tail");
        assert_eq!(&*first.durable, "agent --password <redacted>");
        drop(first);
        pool.begin_poll();
        assert_eq!(pool.strings.len(), 1);
        assert!(pool.strings.contains(queued.as_ref()));
        drop(queued);
        pool.begin_poll();
        assert!(pool.strings.is_empty());
        let plain = pool.observed(process, &meta, RedactMode::Off);
        assert!(Arc::ptr_eq(&plain.display, &plain.durable));
    }

    #[test]
    fn redact_secrets_masks_credentials_but_not_normal_args() {
        let cases: &[(&str, &str)] = &[
            // env-prefix style assignments
            (
                "ANTHROPIC_API_KEY=sk-ant-api03-abcdef claude --model opus",
                "ANTHROPIC_API_KEY=<redacted> claude --model opus",
            ),
            // secret flag with separate value
            (
                "codex --api-key sk-proj-0123456789abcdefghij serve",
                "codex --api-key <redacted> serve",
            ),
            // --flag=value form
            (
                "tool --token=ghp_0123456789abcdefghijklmnopqrstuvwxyz run",
                "tool --token=<redacted> run",
            ),
            // JWT-shaped bearer token
            (
                "curl -H eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c api",
                "curl -H <redacted> api",
            ),
            // ordinary argv must survive untouched
            (
                "claude --model opus --verbose",
                "claude --model opus --verbose",
            ),
            ("codex serve --port 8080", "codex serve --port 8080"),
        ];
        for (input, expected) in cases {
            let argv: Vec<_> = input.split_whitespace().collect();
            assert_eq!(&redact_argv(&argv, RedactMode::Secrets), expected);
        }
    }

    #[test]
    fn redact_all_replaces_whole_cmdline() {
        assert_eq!(
            redact_argv(&["claude", "--model", "opus"], RedactMode::All),
            "<redacted:3 args>"
        );
    }

    #[test]
    fn argv_boundaries_preserve_empty_and_non_utf8_arguments() {
        let argv = decode_argv(b"claude\0\0--password\0FAKE WORDS\nCREDENTIAL\xff\0");
        assert_eq!(argv.len(), 4);
        assert_eq!(argv[1], "");
        assert!(argv[3].ends_with('\u{fffd}'));
        assert_eq!(
            redact_argv(&argv, RedactMode::Secrets),
            "claude  --password <redacted>"
        );
        assert_eq!(redact_argv(&argv, RedactMode::All), "<redacted:4 args>");
        assert_eq!(redact_argv(&argv, RedactMode::Off), argv.join(" "));
        assert!(decode_argv(b"").is_empty());
        assert_eq!(decode_argv(b"\0"), [""]);
        assert_eq!(decode_argv(b"claude\0\0"), ["claude", ""]);
    }

    #[test]
    fn secrets_mask_complete_values_without_changing_benign_arguments() {
        let argv = [
            "claude",
            "--password",
            "FAKE WORDS\n雪 CREDENTIAL",
            "--model",
            "two words",
            "API_KEY=FAKE WORDS VALUE",
            "--token=FAKE WORDS VALUE",
            "",
        ];
        assert_eq!(
            redact_argv(&argv, RedactMode::Secrets),
            "claude --password <redacted> --model two words API_KEY=<redacted> --token=<redacted> "
        );
        assert_eq!(redact_argv(&argv, RedactMode::All), "<redacted:8 args>");
        assert_eq!(redact_argv::<&str>(&[], RedactMode::Secrets), "");
        assert_eq!(
            redact_argv(&["--password"], RedactMode::Secrets),
            "--password"
        );
    }

    #[test]
    fn composite_values_cannot_leak_recognized_credentials_into_metadata() {
        for text in [
            "claude --password quiet apricot",
            "KEY=quiet apricot",
            "wrapper TOKEN=quiet\napricot",
            "tool --password quiet --token=apricot",
        ] {
            assert_eq!(redact_config_text(text), REDACTED_PLACEHOLDER);
            let argv = ["rano", "--pattern", text, "--session-name", text];
            let durable = redact_argv(&argv, RedactMode::Secrets);
            assert!(!durable.contains("quiet"));
            assert!(!durable.contains("apricot"));
            let ctx = RunContext::new(
                &MonitorArgs {
                    patterns: vec![text.to_string()],
                    session_name: Some(text.to_string()),
                    redact_cmdline: RedactMode::Secrets,
                    ..MonitorArgs::default()
                },
                "off",
                None,
            );
            assert!(!ctx.patterns.contains("apricot"));
            assert!(!ctx.session_name.contains("apricot"));
            assert_eq!(redact_argv(&argv, RedactMode::Off), argv.join(" "));
        }
        assert_eq!(mask_token("model=quiet apricot"), "model=quiet apricot");
        assert_eq!(
            redact_config_text("model=quiet apricot"),
            "model=quiet apricot"
        );
    }

    #[test]
    fn credential_headers_redact_the_entire_value_and_preserve_benign_fields() {
        let argv = [
            "curl",
            "-H",
            "AUTHORIZATION: Bearer quiet\nblue",
            "--header",
            "Cookie: uid=plain; sid=secret",
            "-HProxy-Authorization: Basic short",
            "--header=Set-Cookie: session=low; Path=/",
            "--proxy-header=x-api-key: tiny",
            "Api-Key: abc",
            "-H",
            "Accept: text/plain",
            "--header=X-Request-Id: hello",
        ];
        assert_eq!(
            redact_argv(&argv, RedactMode::Secrets),
            "curl -H AUTHORIZATION: <redacted> --header Cookie: <redacted> -HProxy-Authorization: <redacted> --header=Set-Cookie: <redacted> --proxy-header=x-api-key: <redacted> Api-Key: <redacted> -H Accept: text/plain --header=X-Request-Id: hello"
        );
        assert_eq!(redact_argv(&argv, RedactMode::Off), argv.join(" "));
        for value in [
            "aUtHoRiZaTiOn: Bearer quiet blue",
            "curl --header='Cookie: session=low; Path=/'",
            "curl -H \"Authorization: Basic short\"",
        ] {
            assert_eq!(redact_config_text(value), REDACTED_PLACEHOLDER);
        }
        for value in [
            "Accept: text/plain",
            "/tmp/Authorization: archive",
            "CookieJar: plain",
        ] {
            assert_eq!(redact_config_text(value), value);
        }
    }

    #[test]
    fn oauth_credentials_are_masked_with_separate_and_attached_option_values() {
        for flag in [
            "--client-secret",
            "--client_secret",
            "--refresh-token",
            "--oauth2-bearer",
            "--access_token",
        ] {
            assert_eq!(
                redact_argv(
                    &[flag, "short secret", "--model", "demo"],
                    RedactMode::Secrets
                ),
                format!("{flag} <redacted> --model demo")
            );
            assert_eq!(
                mask_token(&format!("{flag}=short secret")),
                format!("{flag}=<redacted>")
            );
        }
        assert_eq!(
            redact_argv(
                &["--client-id", "demo", "--max-tokens", "100"],
                RedactMode::Secrets
            ),
            "--client-id demo --max-tokens 100"
        );
    }

    #[test]
    fn http_credentials_are_masked_in_basic_auth_and_password_options() {
        for flag in [
            "--user",
            "--proxy-user",
            "--http-password",
            "--ftp-password",
            "--proxy-password",
        ] {
            assert_eq!(
                redact_argv(
                    &["client", flag, "guest:quiet snow\n雪", "--verbose"],
                    RedactMode::Secrets
                ),
                format!("client {flag} <redacted> --verbose")
            );
            assert_eq!(
                mask_token(&format!("{flag}=guest:quiet snow")),
                format!("{flag}=<redacted>")
            );
        }
        for flag in ["-u", "-U"] {
            assert_eq!(
                redact_argv(
                    &["curl", flag, "guest:quiet snow\n雪", "https://example.test"],
                    RedactMode::Secrets
                ),
                format!("curl {flag} <redacted> https://example.test")
            );
            assert_eq!(
                mask_token(&format!("{flag}guest:quiet snow")),
                format!("{flag}<redacted>")
            );
            assert_eq!(
                redact_argv(&["curl", flag, "guest:"], RedactMode::Secrets),
                format!("curl {flag} <redacted>")
            );
        }
        for argv in [
            vec!["python", "-u", "-c", "pass"],
            vec!["tool", "-u"],
            vec!["tool", "-U", "guest"],
            vec!["tool", "--username", "guest"],
        ] {
            assert_eq!(redact_argv(&argv, RedactMode::Secrets), argv.join(" "));
        }
        let argv = ["curl", "-u", "guest:quiet snow", "--user=guest:short"];
        assert_eq!(redact_argv(&argv, RedactMode::Off), argv.join(" "));
        assert_eq!(redact_argv(&argv, RedactMode::All), "<redacted:4 args>");
    }

    #[test]
    fn credential_urls_hide_complete_values_without_mistaking_path_or_query_for_userinfo() {
        for (token, expected) in [
            ("https://guest:quiet@example.test/path", "<redacted>"),
            ("https://guest:@example.test/path", "<redacted>"),
            ("ssh://guest@example.test/repo", "<redacted>"),
            (
                "--url=https://guest:quiet@example.test/path?password=also-secret",
                "--url=<redacted>",
            ),
            (
                "HTTPS_PROXY=http://guest:quiet@[::1]:8080",
                "HTTPS_PROXY=<redacted>",
            ),
            (
                "--proxy=socks5h://guest:p%40ss%3Aword@[::1]:1080",
                "--proxy=<redacted>",
            ),
            (
                "PASSWORD=quiet=https://guest:also-quiet@example.test",
                "PASSWORD=<redacted>",
            ),
        ] {
            assert_eq!(mask_token(token), expected);
            assert_eq!(redact_argv(&[token], RedactMode::Off), token);
        }
        for token in [
            "https://example.test/path@version",
            "--url=https://example.test/?email=guest@example.test",
            "https://example.test/#guest@example.test",
            "--proxy=http://[::1]:8080",
            "/tmp/archive://guest@host",
            "git@example.test:owner/repo",
        ] {
            assert_eq!(mask_token(token), token);
        }
        assert_eq!(
            redact_config_text("--url=https://guest:quiet@example.test/path"),
            REDACTED_PLACEHOLDER
        );
        assert_eq!(
            redact_config_text("curl -u guest:quiet snow"),
            REDACTED_PLACEHOLDER
        );
    }

    #[test]
    fn credential_url_parameters_mask_every_position_and_encoded_names() {
        for url in [
            "https://example.test/?access_token=quiet",
            "https://example.test/?page=one&access_token=quiet&view=full",
            "https://example.test/?page=one;api_key=quiet",
            "https://example.test/?page=one&%61ccess%5ftoken=quiet",
            "https://example.test/?page=one&%41UTHORIZATION=quiet",
            "https://example.test/?page=one&X-Amz-Signature=quiet",
            "https://example.test/?page=one&X-Goog-Signature=quiet",
            "https://example.test/?page=one&sig=quiet",
            "https://example.test/?page=one&code=quiet",
            "https://example.test/?page=one&password=",
            "https://example.test/#token=quiet&view=full",
            "https://example.test/#/callback?view=full&client_secret=quiet",
            "https://example.test/?page=one#view=full&auth=quiet",
            "https://example.test/?bad%=value&token=quiet",
        ] {
            for prefix in ["", "--url=", "ENDPOINT="] {
                let token = format!("{prefix}{url}");
                assert_eq!(mask_token(&token), format!("{prefix}<redacted>"));
                assert_eq!(redact_argv(&[&token], RedactMode::Off), token);
                assert_eq!(redact_argv(&[&token], RedactMode::All), "<redacted:1 args>");
                assert_eq!(redact_config_text(&token), REDACTED_PLACEHOLDER);
            }
        }
    }

    #[test]
    fn credential_url_parameter_detection_keeps_benign_urls_and_value_boundaries() {
        for token in [
            "https://example.test/?page=one&view=full#chapter",
            "--url=https://example.test/?q=access_token%3dquiet",
            "https://example.test/?next=callback%3ftoken%3dquiet",
            "https://example.test/?q=word%26token%3dquiet",
            "https://example.test/?q=why?code=example",
            "https://example.test/#q=why?code=example",
            "https://example.test/#/route?q=why?code=example",
            "https://example.test/?codebook=quiet",
            "https://example.test/?%=quiet&%a=quiet&%gg=quiet",
            "https://example.test/?雪=quiet",
            "/tmp/archive://host/?page=one&auth=quiet",
        ] {
            assert_eq!(mask_token(token), token);
        }
        for name in ["token", "%74oken", "api%5fkey", "auth", "sig", "code"] {
            assert!(is_credential_url_parameter(name));
        }
        for name in ["", "%", "%a", "%gg", "page", "codebook", "%2574oken"] {
            assert!(!is_credential_url_parameter(name));
        }
        // Paths are outside this URL rule. The existing assignment heuristic
        // can independently mask a token-shaped path before an equals sign.
        assert!(credential_url_prefix("https://example.test/path/token=quiet").is_none());
        assert_eq!(
            mask_token("https://example.test/path/token=quiet"),
            "https://example.test/path/token=<redacted>"
        );
    }

    #[test]
    fn credential_urls_in_quoted_shell_arguments_mask_the_whole_command() {
        for command in [
            "curl 'https://example.test/?page=one&access_token=quiet-azalea'",
            "curl \"https://example.test/?page=one&access_token=quiet-azalea\"",
            "curl '--url=https://example.test/?page=one&access_token=quiet-azalea'",
            "curl 'https://example.test/#/callback?view=full&client_secret=quiet-azalea'",
        ] {
            assert_eq!(
                redact_argv(&["sh", "-c", command], RedactMode::Secrets),
                "sh -c <redacted>"
            );
            assert_eq!(redact_config_text(command), REDACTED_PLACEHOLDER);
            assert_eq!(redact_argv(&[command], RedactMode::Off), command);
        }
    }

    #[test]
    fn git_extra_headers_mask_values_including_url_scoped_authorization() {
        let argv = [
            "git",
            "-c",
            "http.extraHeader=Authorization: Basic quiet snow\n雪",
            "-c",
            "http.https://example.test/.extraHeader=proxy-authorization: Basic short",
            "-c",
            "HTTP.EXTRAHEADER=Cookie: sid=plain",
            "-c",
            "http.extraHeader=Accept: text/plain",
            "-chttp.extraHeader=Authorization: Bearer quiet",
            "fetch",
        ];
        assert_eq!(
            redact_argv(&argv, RedactMode::Secrets),
            "git -c http.extraHeader=Authorization: <redacted> -c http.https://example.test/.extraHeader=proxy-authorization: <redacted> -c HTTP.EXTRAHEADER=Cookie: <redacted> -c http.extraHeader=Accept: text/plain -chttp.extraHeader=Authorization: <redacted> fetch"
        );
        assert_eq!(redact_argv(&argv, RedactMode::Off), argv.join(" "));
        assert_eq!(redact_config_text(argv[2]), REDACTED_PLACEHOLDER);
        assert_eq!(redact_config_text(argv[4]), REDACTED_PLACEHOLDER);
        assert_eq!(redact_config_text(argv[8]), argv[8]);
    }

    #[test]
    fn redacted_session_metadata_does_not_reintroduce_pattern_credentials() {
        let fake = "sk-ant-api03-FAKE0123456789abcdef";
        let args = MonitorArgs {
            patterns: vec![fake.to_string()],
            redact_cmdline: RedactMode::Secrets,
            ..MonitorArgs::default()
        };
        let ctx = RunContext::new(&args, "ptr", None);
        assert_eq!(ctx.patterns, REDACTED_PLACEHOLDER);
        assert!(!ctx.session_name.contains(fake));
        let all = RunContext::new(
            &MonitorArgs {
                redact_cmdline: RedactMode::All,
                ..args
            },
            "ptr",
            None,
        );
        assert_eq!(all.patterns, "<redacted:1 patterns>");
        assert_eq!(all.session_name, REDACTED_PLACEHOLDER);
        assert!(all.args_snapshot.starts_with("<redacted:"));
    }

    #[test]
    fn redact_off_is_identity() {
        let raw = "ANTHROPIC_API_KEY=sk-123 claude";
        assert_eq!(
            redact_argv(&["ANTHROPIC_API_KEY=sk-123", "claude"], RedactMode::Off),
            raw
        );
    }

    #[test]
    fn provider_classification_uses_original_cmdline_before_redaction() {
        let raw = "ANTHROPIC_API_KEY=sk-ant-api03-secret claude --model opus";
        let matcher = ProviderMatcher::default();
        assert_eq!(
            provider_from_text("claude", raw, &matcher),
            Provider::Anthropic,
            "attribution must classify on the original argv"
        );

        let masked = redact_argv(
            &raw.split_whitespace().collect::<Vec<_>>(),
            RedactMode::Secrets,
        );
        assert!(masked.contains("<redacted>"));
        assert!(masked.contains("claude"));
    }

    #[test]
    fn test_load_monitor_args_extended_flags() {
        let args = load_monitor_args(&[
            "--no-config".to_string(),
            "--no-udp".to_string(),
            "--include-listening".to_string(),
            "--show-ancestry".to_string(),
            "--stats-top".to_string(),
            "7".to_string(),
            "--stats-view".to_string(),
            "domain".to_string(),
            "--stats-width".to_string(),
            "65".to_string(),
            "--stats-cycle-ms".to_string(),
            "3500".to_string(),
        ])
        .expect("should parse flags");

        assert!(!args.include_udp);
        assert!(args.include_listening);
        assert!(args.show_ancestry);
        assert_eq!(args.stats_top, 7);
        assert_eq!(args.stats_views, vec![StatsView::Domain]);
        assert_eq!(args.stats_width, 65);
        assert!(args.stats_width_set);
        assert_eq!(args.stats_cycle_ms, 3500);

        // Missing value errors
        assert!(load_monitor_args(&["--config".to_string()]).is_err());
        assert!(load_monitor_args(&["--config-toml".to_string()]).is_err());
        assert!(load_monitor_args(&["--preset".to_string()]).is_err());
    }

    #[test]
    fn test_parse_report_args_flags() {
        let args = parse_report_args(&[
            "--sqlite".to_string(),
            "/tmp/custom-report.sqlite".to_string(),
            "--latest".to_string(),
            "--since".to_string(),
            "2026-01-01".to_string(),
            "--until".to_string(),
            "2026-01-02".to_string(),
            "--json".to_string(),
            "--top".to_string(),
            "15".to_string(),
            "--no-color".to_string(),
        ])
        .expect("should parse report args");

        assert_eq!(args.sqlite_path, "/tmp/custom-report.sqlite");
        assert!(args.latest);
        assert_eq!(args.since.as_deref(), Some("2026-01-01"));
        assert_eq!(args.until.as_deref(), Some("2026-01-02"));
        assert!(args.json);
        assert_eq!(args.top, 15);
        assert_eq!(args.color, ColorMode::Never);

        // Mutually exclusive latest and run-id
        let err = parse_report_args(&[
            "--latest".to_string(),
            "--run-id".to_string(),
            "run-123".to_string(),
        ])
        .expect_err("should reject mutually exclusive latest and run-id");
        assert!(err.contains("mutually exclusive"));
    }

    #[test]
    fn test_parse_export_args_flags() {
        let args = parse_export_args(&[
            "--format".to_string(),
            "csv".to_string(),
            "--sqlite".to_string(),
            "/tmp/custom-export.sqlite".to_string(),
            "--since".to_string(),
            "1h".to_string(),
            "--until".to_string(),
            "now".to_string(),
            "--run-id".to_string(),
            "run-abc".to_string(),
            "--provider".to_string(),
            "anthropic".to_string(),
            "--provider".to_string(),
            "openai".to_string(),
            "--domain".to_string(),
            "*.anthropic.com".to_string(),
            "--fields".to_string(),
            "ts,provider,domain".to_string(),
            "--no-header".to_string(),
            "-o".to_string(),
            "/tmp/out.csv".to_string(),
        ])
        .expect("should parse export args");

        assert_eq!(args.format, ExportFormat::Csv);
        assert_eq!(args.sqlite_path, "/tmp/custom-export.sqlite");
        assert_eq!(args.since.as_deref(), Some("1h"));
        assert_eq!(args.until.as_deref(), Some("now"));
        assert_eq!(args.run_id.as_deref(), Some("run-abc"));
        assert_eq!(args.providers, vec!["anthropic", "openai"]);
        assert_eq!(args.domain_patterns, vec!["*.anthropic.com"]);
        assert_eq!(
            args.fields.as_deref(),
            Some(
                &[
                    "ts".to_string(),
                    "provider".to_string(),
                    "domain".to_string()
                ][..]
            )
        );
        assert!(args.no_header);
        assert_eq!(args.output, Some(PathBuf::from("/tmp/out.csv")));

        // Missing format error
        let err = parse_export_args(&["--sqlite".to_string(), "test.sqlite".to_string()])
            .expect_err("should require --format");
        assert!(err.contains("--format is required"));
    }

    #[test]
    fn test_parse_update_args_flags() {
        let cmd = parse_update_args(&[
            "--version".to_string(),
            "v0.3.0".to_string(),
            "--system".to_string(),
            "--easy-mode".to_string(),
            "--dest".to_string(),
            "/custom/bin".to_string(),
            "--from-source".to_string(),
            "--verify".to_string(),
            "--quiet".to_string(),
            "--no-gum".to_string(),
            "--owner".to_string(),
            "custom-owner".to_string(),
            "--repo".to_string(),
            "custom-repo".to_string(),
            "--branch".to_string(),
            "main".to_string(),
        ])
        .expect("should parse update args");

        assert_eq!(cmd.version.as_deref(), Some("v0.3.0"));
        assert!(cmd.system);
        assert!(cmd.easy_mode);
        assert_eq!(cmd.dest, Some(PathBuf::from("/custom/bin")));
        assert!(cmd.from_source);
        assert!(cmd.verify);
        assert!(cmd.quiet);
        assert!(cmd.no_gum);
        assert_eq!(cmd.owner.as_deref(), Some("custom-owner"));
        assert_eq!(cmd.repo.as_deref(), Some("custom-repo"));
        assert_eq!(cmd.branch.as_deref(), Some("main"));
    }

    #[test]
    fn report_endpoint_metrics_exclude_listener_bind_and_threshold_lifetimes() {
        let conn = setup_test_db();
        conn.execute_batch(
            r#"INSERT INTO events(ts,run_id,event,provider,remote_ip,remote_port,domain,duration_ms,ownership_json,ancestry_path) VALUES
                ('2026-01-01T00:00:00Z','mixed','listen','anthropic','0.0.0.0',0,NULL,NULL,'{"socket_kind":"listener","remote_present":false}','local:1'),
                ('2026-01-01T00:00:01Z','mixed','bind','anthropic','::',0,NULL,NULL,'{"socket_kind":"bound_udp","remote_present":false}','local:1'),
                ('2026-01-01T00:00:02Z','mixed','connect','anthropic','8.8.8.8',443,'peer.test',NULL,'{"socket_kind":"endpoint","remote_present":true}','agent:2'),
                ('2026-01-01T00:00:03Z','mixed','close','anthropic','0.0.0.0',0,NULL,9000,'{"socket_kind":"listener","remote_present":false}','local:1'),
                ('2026-01-01T00:00:04Z','mixed','close','anthropic','::',0,NULL,12000,'{"socket_kind":"bound_udp","remote_present":false}','local:1'),
                ('2026-01-01T00:00:05Z','mixed','close','anthropic','8.8.8.8',443,'peer.test',1000,'{"socket_kind":"endpoint","remote_present":true}','agent:2'),
                ('2026-01-01T00:00:06Z','mixed','alert','anthropic','0.0.0.0',0,'unknown',NULL,NULL,NULL);"#,
        )
        .unwrap();
        let filter = ReportFilter {
            run_id: Some("mixed".to_string()),
            since: None,
            until: None,
        };
        let summary = query_summary(&conn, &filter).unwrap();
        assert_eq!(
            (summary.total_events, summary.connects, summary.closes),
            (7, 1, 1)
        );
        assert_eq!(summary.peak_active, Some(1));
        assert_eq!(summary.peak_unavailable, None);
        assert_eq!(
            (
                summary.avg_duration_ms,
                summary.max_duration_ms,
                summary.duration_samples
            ),
            (Some(1000.0), Some(1000), 1)
        );
        let providers = query_providers(&conn, &filter).unwrap();
        assert_eq!(providers.len(), 1);
        assert_eq!(
            (
                providers[0].events,
                providers[0].connects,
                providers[0].closes,
                providers[0].domains,
                providers[0].ips
            ),
            (7, 1, 1, 1, 1)
        );
        let domains = query_top_domains(&conn, &filter, 10).unwrap();
        assert_eq!(domains.len(), 1);
        assert_eq!(
            (domains[0].domain.as_str(), domains[0].events),
            ("peer.test", 2)
        );
        let ips = query_top_ips(&conn, &filter, 10).unwrap();
        assert_eq!(ips.len(), 1);
        assert_eq!((ips[0].ip.as_str(), ips[0].events), ("8.8.8.8", 2));
        let roots = query_ancestry_roots(&conn, &filter, 10, true).unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!((roots[0].root.as_str(), roots[0].connects), ("agent", 1));
        let (hourly, unbucketed) = query_hourly_activity(&conn, &filter).unwrap();
        assert_eq!(unbucketed, 0);
        assert_eq!(hourly[0].providers["anthropic"], 7);

        let clipped = ReportFilter {
            run_id: filter.run_id.clone(),
            since: Some("2026-01-01T00:00:03Z".to_string()),
            until: Some("2026-01-01T00:00:06Z".to_string()),
        };
        let summary = query_summary(&conn, &clipped).unwrap();
        assert_eq!(
            (
                summary.total_events,
                summary.connects,
                summary.closes,
                summary.peak_active,
                summary.duration_samples
            ),
            (3, 0, 1, Some(1), 1)
        );
        let only_local = ReportFilter {
            run_id: filter.run_id,
            since: Some("2026-01-01T00:00:03Z".to_string()),
            until: Some("2026-01-01T00:00:05Z".to_string()),
        };
        let summary = query_summary(&conn, &only_local).unwrap();
        assert_eq!(
            (
                summary.total_events,
                summary.connects,
                summary.closes,
                summary.duration_samples,
                summary.avg_duration_ms,
                summary.peak_active
            ),
            (2, 0, 0, 0, None, None)
        );
        assert_eq!(
            summary.peak_unavailable,
            Some("no_selected_endpoint_events")
        );
    }

    #[test]
    fn report_endpoint_evidence_preserves_legacy_rows_and_rejects_absent_peers() {
        let conn = setup_test_db();
        conn.execute_batch(
            r#"INSERT INTO events(id,ts,run_id,event,provider,remote_ip,remote_port,ownership_json) VALUES
                (1,'2026-01-01T00:00:00Z','r','connect','unknown','1.1.1.1',443,NULL),
                (2,'2026-01-01T00:00:01Z','r','close','unknown','1.1.1.1',443,'malformed legacy metadata'),
                (3,'2026-01-01T00:00:02Z','r','close','unknown','1.1.1.1',0,NULL),
                (4,'2026-01-01T00:00:03Z','r','close','unknown','1.1.1.1',443,'{"remote_present":false}'),
                (5,'2026-01-01T00:00:04Z','r','close','unknown','1.1.1.1',443,'{"socket_kind":"listener"}'),
                (6,'2026-01-01T00:00:05Z','r','close','unknown','1.1.1.1',443,'{"socket_kind":"bound_udp"}'),
                (7,'2026-01-01T00:00:06Z','r','close','unknown',NULL,NULL,NULL),
                (8,'2026-01-01T00:00:07Z','r','listen','unknown','1.1.1.1',443,'{"socket_kind":"endpoint","remote_present":true}'),
                (9,'2026-01-01T00:00:08Z','r','alert','unknown','1.1.1.1',443,NULL),
                (10,'2026-01-01T00:00:09Z','r','close','unknown','1.1.1.1',-1,NULL),
                (11,'2026-01-01T00:00:10Z','r','close','unknown','1.1.1.1',65536,NULL),
                (12,'2026-01-01T00:00:11Z','r','close','unknown','::',NULL,NULL),
                (13,'2026-01-01T00:00:12Z','r','connect','unknown','2001:db8::1',53,'{"socket_kind":"endpoint","remote_present":true}');"#,
        )
        .unwrap();
        let predicate = report_endpoint_predicate(&conn).unwrap();
        let mut statement = conn
            .prepare(&format!(
                "SELECT id FROM events WHERE {predicate} ORDER BY id"
            ))
            .unwrap();
        let eligible: Vec<i64> = statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(eligible, [1, 2, 7, 13]);

        let legacy = Connection::open_in_memory().unwrap();
        configure_query_connection(&legacy).unwrap();
        legacy
            .execute_batch(
                "CREATE TABLE events(ts TEXT,run_id TEXT,event TEXT,provider TEXT,remote_ip TEXT,domain TEXT,duration_ms INTEGER);
                 INSERT INTO events VALUES
                    ('2026-01-01T00:00:00Z','legacy','connect','unknown','1.1.1.1','legacy.test',NULL),
                    ('2026-01-01T00:00:01Z','legacy','close','unknown','0.0.0.0',NULL,9000),
                    ('2026-01-01T00:00:02Z','legacy','close','unknown','::',NULL,12000),
                    ('2026-01-01T00:00:03Z','legacy','close','unknown','1.1.1.1','legacy.test',1000);",
            )
            .unwrap();
        let summary = query_summary(
            &legacy,
            &ReportFilter {
                run_id: Some("legacy".to_string()),
                since: None,
                until: None,
            },
        )
        .unwrap();
        assert_eq!(
            (
                summary.total_events,
                summary.connects,
                summary.closes,
                summary.peak_active,
                summary.duration_samples,
                summary.avg_duration_ms
            ),
            (4, 1, 1, Some(1), 1, Some(1000.0))
        );
    }

    #[test]
    fn report_endpoint_views_migrate_without_rewriting_observations() {
        let mut conn = setup_test_db();
        conn.execute_batch(
            "DROP VIEW provider_counts;
             CREATE VIEW provider_counts AS SELECT provider,COUNT(*) AS events,
                SUM(event='connect') AS connects,SUM(event='close') AS closes FROM events GROUP BY provider;
             DROP VIEW session_summary;
             CREATE VIEW session_summary AS SELECT run_id,COUNT(*) AS events,
                SUM(event='connect') AS connects,SUM(event='close') AS closes FROM events GROUP BY run_id;
             INSERT INTO sessions(run_id,start_ts) VALUES('mixed','2026-01-01T00:00:00Z');
             INSERT INTO sessions(run_id,start_ts) VALUES('empty','2026-01-01T00:00:00Z');
             INSERT INTO events(ts,run_id,event,provider,remote_ip,remote_port) VALUES
                ('2026-01-01T00:00:00Z','mixed','listen','anthropic','0.0.0.0',0),
                ('2026-01-01T00:00:01Z','mixed','connect','anthropic','1.1.1.1',443),
                ('2026-01-01T00:00:02Z','mixed','close','anthropic','0.0.0.0',0),
                ('2026-01-01T00:00:03Z','mixed','close','anthropic','1.1.1.1',443);",
        )
        .unwrap();
        for _ in 0..2 {
            init_sqlite(&mut conn).unwrap();
            for query in [
                "SELECT events,connects,closes FROM provider_counts WHERE provider='anthropic'",
                "SELECT events,connects,closes FROM session_summary WHERE run_id='mixed'",
            ] {
                let counts: (i64, i64, i64) = conn
                    .query_row(query, [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                    .unwrap();
                assert_eq!(counts, (4, 1, 1));
            }
            let empty: (i64, i64, i64) = conn
                .query_row(
                    "SELECT events,connects,closes FROM session_summary WHERE run_id='empty'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            assert_eq!(empty, (0, 0, 0));
            assert_eq!(
                conn.query_row("SELECT COUNT(*) FROM events", [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                4
            );
        }
    }

    #[test]
    fn report_endpoint_domain_diff_ignores_local_and_unattributed_churn() {
        let conn = setup_test_db();
        conn.execute_batch(
            "INSERT INTO events(ts,run_id,event,provider,remote_ip,remote_port,domain,comm) VALUES
                ('2026-01-01T00:00:00Z','old','connect','anthropic','1.1.1.1',443,'stable.test','agent'),
                ('2026-01-01T00:00:01Z','old','close','anthropic','1.1.1.1',443,'stable.test','agent'),
                ('2026-01-01T00:00:02Z','old','connect','anthropic','2.2.2.2',443,'unknown','agent'),
                ('2026-01-01T01:00:00Z','new','connect','anthropic','1.1.1.1',443,'stable.test','agent'),
                ('2026-01-01T01:00:01Z','new','close','anthropic','1.1.1.1',443,'stable.test','agent'),
                ('2026-01-01T01:00:02Z','new','listen','anthropic','0.0.0.0',0,NULL,'local-server'),
                ('2026-01-01T01:00:03Z','new','close','anthropic','0.0.0.0',0,NULL,'local-server'),
                ('2026-01-01T01:00:04Z','new','alert','anthropic','0.0.0.0',0,'unknown',NULL),
                ('2026-01-01T01:00:05Z','new','connect','anthropic','2.2.2.2',443,'unknown','agent'),
                ('2026-01-01T01:00:06Z','new','close','anthropic','2.2.2.2',443,'unknown','agent'),
                ('2026-01-01T01:00:07Z','new','connect','anthropic','3.3.3.3',443,'new.test','agent');",
        )
        .unwrap();
        assert_eq!(
            get_session_domain_counts(&conn, "old").unwrap(),
            HashMap::from([("stable.test".to_string(), 2)])
        );
        let comparison = compute_session_diff(&conn, "old", "new", 0.0).unwrap();
        assert_eq!(comparison.new_domains, ["new.test"]);
        assert!(comparison.removed_domains.is_empty());
        assert!(comparison.changed_domains.is_empty());
        assert_eq!(comparison.new_processes, ["local-server"]);
        assert_eq!(comparison.provider_changes["anthropic"], (3, 8));
    }
}
