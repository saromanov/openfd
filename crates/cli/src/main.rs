//! openfd: lsof that answers instantly.
//!
//! Streams every open file descriptor of every visible process from `/proc`
//! and prints it in a human-friendly table, terse pid list, NDJSON or CSV.

use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;

use openfd_core::scanner::{denied_processes, hidden_sockets};
use openfd_core::{Backend, FdEntry, FdSink, ProcessFilter, ProcessInfo, ScanOptions, SockInfo};

use openfd::Args;
use openfd::args::Command;
use openfd::color::{ColorMode, Colors};
use openfd::filters::Filters;
use openfd::output::{Format, Printer};
use openfd::sanitize::printable;

fn main() -> ExitCode {
    let mut args = Args::parse();

    if let Some(nice) = args.nice {
        // Lower our own priority before any scanning work starts. Failure is
        // not fatal (an unprivileged nice increase always succeeds; the value
        // is capped at 19 by the value parser).
        let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, nice as i32) };
        if rc != 0 {
            eprintln!("openfd: warning: could not set nice {nice}");
        }
    }

    if let Some(command) = args.subcommand.take() {
        return match command {
            Command::Why(why) => openfd::why::run(why),
            Command::Leak(leak) => openfd::leak::run(leak),
        };
    }

    if let Some(shell) = args.completions {
        clap_complete::generate(
            shell,
            &mut openfd::cli_command(),
            "openfd",
            &mut io::stdout(),
        );
        return ExitCode::SUCCESS;
    }

    let mut filters = Filters::default();
    if args.tree && (args.summary || args.terse || args.json || args.csv) {
        eprintln!("openfd: --tree works with the table output only (not -s/-t/-j/--csv)");
        return ExitCode::from(2);
    }
    if args.summary && (args.terse || args.json || args.csv) {
        eprintln!("openfd: --summary is a report of its own (not with -t/-j/--csv)");
        return ExitCode::from(2);
    }
    if let Some(spec) = &args.pid
        && let Err(e) = filters.set_pids(spec)
    {
        eprintln!("openfd: {e}");
        return ExitCode::from(2);
    }
    if let Some(spec) = &args.fd
        && let Err(e) = filters.set_fds(spec)
    {
        eprintln!("openfd: {e}");
        return ExitCode::from(2);
    }
    if let Some(spec) = &args.user {
        filters.set_users(spec);
    }
    if let Some(spec) = &args.command {
        filters.set_commands(spec);
    }
    if let Some(spec) = &args.path {
        filters.set_paths(spec);
    }
    if let Some(dir) = &args.dir {
        filters.set_dir(dir);
    }
    if let Some(spec) = &args.inet
        && let Err(e) = filters.set_inet(spec)
    {
        eprintln!("openfd: {e}");
        return ExitCode::from(2);
    }
    if args.deleted {
        filters.set_deleted();
    }

    let color_mode = match ColorMode::parse(&args.color) {
        Some(m) => m,
        None => {
            eprintln!("openfd: --color must be auto, always or never");
            return ExitCode::from(2);
        }
    };
    let colors = Colors::new(color_mode.effective());

    let mut opts = ScanOptions::new();
    if args.numeric {
        opts = opts.numeric();
    }
    if args.sizes {
        opts = opts.stat_all();
    }
    // Machine formats expose pos/flags and need fdinfo; human modes never
    // show them, and skipping the read cuts scan CPU roughly in half.
    let format = args.format();
    if !matches!(format, Format::Json | Format::Csv) {
        opts = opts.no_fdinfo();
    }

    // Push the filters into the scan: rejected processes never get their fd
    // directory opened, rejected fds never trigger the fdinfo read.
    let shared_filters = Arc::new(filters);
    opts = opts
        .sock_scope(shared_filters.sock_scope())
        .process_filter(shared_filters.clone() as Arc<dyn ProcessFilter>)
        .fd_filter({
            let f = shared_filters.clone();
            Arc::new(move |entry: &FdEntry| f.matches_entry(entry))
        });

    let backend = openfd_core::default_backend();
    if args.wait {
        if args.interval <= 0.0 {
            eprintln!("openfd: --interval must be positive");
            return ExitCode::from(2);
        }
        return wait_loop(backend.as_ref(), &opts, &shared_filters, args.interval);
    }
    if let Some(spec) = &args.top {
        let n = match spec.parse::<usize>() {
            Ok(n) if n > 0 => n,
            _ => {
                eprintln!("openfd: --top expects a positive number, got {spec:?}");
                return ExitCode::from(2);
            }
        };
        if args.interval <= 0.0 {
            eprintln!("openfd: --interval must be positive");
            return ExitCode::from(2);
        }
        return run_top(backend.as_ref(), &opts, n, args.interval);
    }
    if args.watch {
        if args.interval <= 0.0 {
            eprintln!("openfd: --interval must be positive");
            return ExitCode::from(2);
        }
        return run_watch(backend.as_ref(), &opts, args.interval, colors);
    }

    let stdout = Box::new(io::stdout()) as Box<dyn io::Write + Send>;
    let printer = Arc::new(Printer::new(
        format,
        args.summary,
        args.tree,
        args.sizes,
        colors,
        stdout,
    ));

    {
        let sink = scan_sink(Arc::clone(&printer));
        if let Err(e) = backend.scan(&opts, &sink) {
            eprintln!("openfd: scan failed: {e}");
            return ExitCode::FAILURE;
        }
    }
    printer.finish();
    ExitCode::SUCCESS
}

/// Block until no entry matches the filters, then exit 0. Useful for
/// waiting on released files/ports during deploys: `openfd --wait --path X`.
///
/// "No visible match" is not "released": sockets of other users stay in the
/// kernel's table, so the wait goes on for them. For files there is no such
/// table, and the best we can do is to say that the answer is partial.
fn wait_loop(
    backend: &dyn Backend,
    opts: &ScanOptions,
    filters: &Filters,
    interval: f64,
) -> ExitCode {
    let mut warned = false;
    loop {
        let matched = std::sync::atomic::AtomicU64::new(0);
        let sink = |_info: &std::sync::Arc<ProcessInfo>, _entry: &FdEntry| {
            matched.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        };
        if let Err(e) = backend.scan(opts, &sink) {
            eprintln!("openfd: scan failed: {e}");
            return ExitCode::FAILURE;
        }
        if matched.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            match hidden_match(opts, filters) {
                Ok(Hidden::No) => return ExitCode::SUCCESS,
                Ok(Hidden::Unknown(n)) => {
                    eprintln!(
                        "openfd: warning: {n} processes could not be inspected (permission denied); \
                         they may still hold a match, run as root to be sure"
                    );
                    return ExitCode::SUCCESS;
                }
                Ok(Hidden::Socket(sock)) => {
                    if !warned {
                        eprintln!(
                            "openfd: still waiting: {} {} is held by a process you cannot inspect \
                             (run as root to see it)",
                            sock.proto.tag(),
                            sock.local
                        );
                        warned = true;
                    }
                }
                Err(e) => {
                    eprintln!("openfd: cannot tell whether a match is left: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_secs_f64(interval.max(0.05)));
    }
}

/// What an empty scan may have missed for lack of permissions.
enum Hidden {
    No,
    Socket(SockInfo),
    Unknown(u64),
}

fn hidden_match(opts: &ScanOptions, filters: &Filters) -> io::Result<Hidden> {
    if !filters.has_inet() {
        return Ok(match denied_processes(opts)? {
            0 => Hidden::No,
            n => Hidden::Unknown(n),
        });
    }
    let hidden = hidden_sockets(filters.sock_scope(), &|sock| filters.accepts_socket(sock))?;
    let Some(sock) = hidden.into_iter().next() else {
        return Ok(Hidden::No);
    };
    // With -p/-c/-u the socket counts only if one of the selected processes
    // is itself unreadable; otherwise somebody else holds it.
    if filters.selects_processes() && denied_processes(opts)? == 0 {
        return Ok(Hidden::No);
    }
    Ok(Hidden::Socket(sock))
}

type FdCounts = std::collections::HashMap<u32, (String, String, u64)>;

/// One fd of one process, identity for the watch diff.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FdKey {
    pid: u32,
    fd: i32,
}

#[derive(Debug, Clone)]
struct FdState {
    comm: String,
    kind: &'static str,
    target: String,
    inode: Option<u64>,
    deleted: bool,
}

impl FdState {
    /// The same fd number may point to another file by the next tick
    /// (dup2, close + open, log rotation). Unlinking is not a reopen.
    fn same_file(&self, other: &FdState) -> bool {
        self.kind == other.kind
            && self.target == other.target
            && match (self.inode, other.inode) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
    }
}

fn snapshot_once(backend: &dyn Backend, opts: &ScanOptions) -> io::Result<Snapshot> {
    let map = std::sync::Mutex::new(std::collections::BTreeMap::new());
    let sink = |info: &std::sync::Arc<ProcessInfo>, entry: &FdEntry| {
        map.lock().unwrap().insert(
            FdKey {
                pid: info.pid,
                fd: entry.fd,
            },
            FdState {
                comm: info.comm.clone(),
                kind: entry.kind.tag(),
                target: entry.target.clone(),
                inode: entry.inode,
                deleted: entry.deleted,
            },
        );
    };
    backend.scan(opts, &sink)?;
    Ok(map.into_inner().unwrap())
}

/// `--watch`: diff two consecutive scans every tick and print newly opened
/// (`+`) and closed (`-`) descriptors. Runs until interrupted: Ctrl-C uses
/// the default SIGINT disposition and terminates the process (exit 130).
fn run_watch(backend: &dyn Backend, opts: &ScanOptions, interval: f64, colors: Colors) -> ExitCode {
    let sleep = std::time::Duration::from_secs_f64(interval.max(0.05));
    let mut prev = match snapshot_once(backend, opts) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("openfd: scan failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    loop {
        std::thread::sleep(sleep);
        let next = match snapshot_once(backend, opts) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("openfd: scan failed: {e}");
                return ExitCode::FAILURE;
            }
        };

        if let Err(e) = write_diff(&mut io::stdout().lock(), &prev, &next, &colors) {
            // The reader is gone (`openfd --watch | head`): nothing left to do.
            if e.kind() == io::ErrorKind::BrokenPipe {
                return ExitCode::SUCCESS;
            }
            eprintln!("openfd: write failed: {e}");
            return ExitCode::FAILURE;
        }
        prev = next;
    }
}

type Snapshot = std::collections::BTreeMap<FdKey, FdState>;

fn write_diff(
    out: &mut dyn Write,
    prev: &Snapshot,
    next: &Snapshot,
    colors: &Colors,
) -> io::Result<()> {
    let gone = |from: &Snapshot, key: &FdKey, state: &FdState| {
        from.get(key).is_none_or(|other| !other.same_file(state))
    };
    let closed = prev.iter().filter(|(k, s)| gone(next, k, s));
    let opened = next.iter().filter(|(k, s)| gone(prev, k, s));
    let rows = closed
        .map(|row| (colors.closed("-"), row))
        .chain(opened.map(|row| (colors.opened("+"), row)));
    for (sign, (key, state)) in rows {
        writeln!(
            out,
            "{sign} {:>6} {:<5} {:<19} {:<8} {}",
            key.pid,
            key.fd,
            printable(&state.comm),
            state.kind,
            printable(&watch_target(state))
        )?;
    }
    out.flush()
}

fn watch_target(state: &FdState) -> String {
    if state.deleted {
        format!("{} (deleted)", state.target)
    } else {
        state.target.clone()
    }
}

fn count_once(backend: &dyn Backend, opts: &ScanOptions) -> io::Result<FdCounts> {
    let counts: std::sync::Mutex<FdCounts> =
        std::sync::Mutex::new(std::collections::HashMap::new());
    let sink = |info: &std::sync::Arc<ProcessInfo>, _entry: &FdEntry| {
        let user = match &info.username {
            Some(name) => name.clone(),
            None => info.uid.to_string(),
        };
        counts
            .lock()
            .unwrap()
            .entry(info.pid)
            .and_modify(|(comm, u, c)| {
                *c += 1;
                *comm = info.comm.clone();
                *u = user.clone();
            })
            .or_insert((info.comm.clone(), user, 1));
    };
    backend.scan(opts, &sink)?;
    Ok(counts.into_inner().unwrap())
}

/// `--top`: two scans `interval` seconds apart; report the processes whose
/// fd count grew the most. A leak shows up as steady growth - run it again
/// with a larger interval to confirm the trend.
fn run_top(backend: &dyn Backend, opts: &ScanOptions, n: usize, interval: f64) -> ExitCode {
    let first = match count_once(backend, opts) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("openfd: scan failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    std::thread::sleep(std::time::Duration::from_secs_f64(interval.max(0.05)));
    let second = match count_once(backend, opts) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("openfd: scan failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut rows: Vec<(u32, String, String, u64, i64)> = second
        .iter()
        .map(|(pid, (comm, user, count))| {
            let before = first.get(pid).map(|(_, _, c)| *c).unwrap_or(0);
            let delta = *count as i64 - before as i64;
            (*pid, comm.clone(), user.clone(), *count, delta)
        })
        .filter(|(_, _, _, _, delta)| *delta != 0)
        .collect();
    rows.sort_by(|a, b| b.4.cmp(&a.4).then_with(|| a.0.cmp(&b.0)));
    rows.truncate(n);

    let mut out = io::stdout().lock();
    let _ = writeln!(
        out,
        "{:<7} {:<12} {:<19} {:>6} {:>7}",
        "PID", "USER", "COMMAND", "FDS", "DELTA"
    );
    for (pid, comm, user, count, delta) in rows {
        let comm = printable(&comm).chars().take(19).collect::<String>();
        let user = user.chars().take(12).collect::<String>();
        let _ = writeln!(out, "{pid:<7} {user:<12} {comm:<19} {count:>6} {delta:>+7}");
    }
    ExitCode::SUCCESS
}

fn scan_sink(printer: Arc<Printer>) -> Box<FdSink<'static>> {
    Box::new(move |info, entry| {
        printer.write_row(info, entry);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(target: &str, inode: u64, deleted: bool) -> Snapshot {
        let state = FdState {
            comm: "x".to_string(),
            kind: "file",
            target: target.to_string(),
            inode: Some(inode),
            deleted,
        };
        [(FdKey { pid: 1, fd: 3 }, state)].into()
    }

    fn diff(a: &Snapshot, b: &Snapshot) -> Vec<String> {
        let mut out = Vec::new();
        write_diff(&mut out, a, b, &Colors::new(false)).unwrap();
        let text = String::from_utf8(out).unwrap();
        text.lines().map(str::to_string).collect()
    }

    #[test]
    fn a_reused_fd_number_is_a_close_and_an_open() {
        let rows = diff(&snapshot("/a", 1, false), &snapshot("/b", 2, false));
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows[0].starts_with('-') && rows[0].ends_with("/a"));
        assert!(rows[1].starts_with('+') && rows[1].ends_with("/b"));

        // Same path, new file: a rotated log.
        let rows = diff(&snapshot("/a", 1, false), &snapshot("/a", 2, false));
        assert_eq!(rows.len(), 2, "{rows:?}");
    }

    #[test]
    fn unlinking_an_open_file_is_not_an_event() {
        let rows = diff(&snapshot("/a", 1, false), &snapshot("/a", 1, true));
        assert!(rows.is_empty(), "{rows:?}");
    }
}
