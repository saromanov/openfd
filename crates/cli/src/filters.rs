//! Argument parsing and filters for the openfd CLI.

use std::collections::HashSet;
use std::net::IpAddr;

use openfd_core::{FdEntry, ProcessFilter, ProcessInfo, SockAddr, SockInfo, SockProto, SockScope};

/// Parsed `-i` filter: lsof-style `[proto][:port][@addr]`, restricted to
/// literal IPs (no DNS - openfd performs no network access).
#[derive(Debug, Default, Clone)]
pub struct InetFilter {
    proto: Option<SockProto>,
    port: Option<u16>,
    addr: Option<IpAddr>,
    unix: bool,
}

impl InetFilter {
    /// `""` = any internet socket (like bare lsof `-i`).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut f = InetFilter::default();
        if spec.is_empty() {
            return Ok(f);
        }
        let mut rest = spec;
        if let Some(r) = strip_proto(rest, "tcp") {
            f.proto = Some(SockProto::Tcp);
            rest = r;
        } else if let Some(r) = strip_proto(rest, "udp") {
            f.proto = Some(SockProto::Udp);
            rest = r;
        } else if let Some(r) = strip_proto(rest, "unix") {
            f.unix = true;
            rest = r;
        }
        if f.unix {
            if rest.starts_with(':') || rest.starts_with('@') {
                return Err("unix sockets accept only `unix` (no port/addr)".to_string());
            }
            if !rest.is_empty() {
                return Err(format!("unsupported -i suffix: {rest}"));
            }
            return Ok(f);
        }
        if rest.is_empty() {
            return Ok(f);
        }
        // optional @addr with optional :port (lsof order), or :port alone
        // ("tcp:443")
        if let Some(r) = rest.strip_prefix('@') {
            // IPv6 with a port needs brackets: @[::1]:80. A bare address
            // (@::1) is taken whole.
            let (host, tail) = if let Some(v6) = r.strip_prefix('[') {
                let (host, tail) = v6
                    .split_once(']')
                    .ok_or_else(|| format!("missing ']' in {spec}"))?;
                if tail.is_empty() {
                    (host, None)
                } else {
                    let port = tail
                        .strip_prefix(':')
                        .ok_or_else(|| format!("unsupported -i syntax: {spec}"))?;
                    (host, Some(port))
                }
            } else if r.parse::<IpAddr>().is_ok() {
                (r, None)
            } else {
                match r.split_once(':') {
                    Some((h, t)) => (h, Some(t)),
                    None => (r, None),
                }
            };
            if host.is_empty() {
                return Err("empty address after '@'".to_string());
            }
            f.addr = Some(
                host.parse()
                    .map_err(|_| format!("not a literal IP: {host}"))?,
            );
            if let Some(port_str) = tail {
                f.port = Some(
                    port_str
                        .parse()
                        .map_err(|_| format!("invalid port: {port_str}"))?,
                );
            }
            return Ok(f);
        }
        if let Some(port_str) = rest.strip_prefix(':') {
            f.port = Some(
                port_str
                    .parse()
                    .map_err(|_| format!("invalid port: {port_str}"))?,
            );
            rest = "";
        }
        if !rest.is_empty() {
            return Err(format!("unsupported -i syntax: {spec}"));
        }
        Ok(f)
    }

    /// Protocol selected by the `-i` spec, if any.
    pub fn proto(&self) -> Option<SockProto> {
        self.proto
    }

    /// Port selected by the `-i` spec, if any.
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// Address selected by the `-i` spec, if any.
    pub fn addr(&self) -> Option<IpAddr> {
        self.addr
    }

    /// `-i unix`: the spec selects unix sockets, which have no port.
    pub fn is_unix(&self) -> bool {
        self.unix
    }

    fn matches_sock(&self, sock: &SockInfo) -> bool {
        if self.unix {
            return sock.proto == SockProto::Unix;
        }
        if sock.proto == SockProto::Unix {
            return false;
        }
        if let Some(p) = self.proto
            && sock.proto != p
        {
            return false;
        }
        if let Some(want_port) = self.port {
            let port_hit = match &sock.local {
                SockAddr::Inet { port, .. } => *port == want_port,
                _ => false,
            } || sock.remote.as_ref().is_some_and(|r| match r {
                SockAddr::Inet { port, .. } => *port == want_port,
                _ => false,
            });
            if !port_hit {
                return false;
            }
        }
        if let Some(want_addr) = self.addr {
            let addr_hit = match &sock.local {
                SockAddr::Inet { addr, .. } => *addr == want_addr,
                _ => false,
            } || sock.remote.as_ref().is_some_and(|r| match r {
                SockAddr::Inet { addr, .. } => *addr == want_addr,
                _ => false,
            });
            if !addr_hit {
                return false;
            }
        }
        true
    }
}

/// Case-insensitive protocol prefix: lsof accepts `TCP:80` as well.
fn strip_proto<'a>(spec: &'a str, proto: &str) -> Option<&'a str> {
    let head = spec.get(..proto.len())?;
    head.eq_ignore_ascii_case(proto)
        .then(|| &spec[proto.len()..])
}

/// Subset of the lsof 80/20 flag surface, AND-composed between groups,
/// OR-composed inside one group (like lsof).
#[derive(Debug, Default, Clone)]
pub struct Filters {
    pids: HashSet<u32>,
    users: HashSet<String>,
    commands: Vec<String>,
    paths: Vec<String>,
    dirs: Vec<String>,
    fds: HashSet<i32>,
    only_deleted: bool,
    inet: Option<InetFilter>,
}

impl Filters {
    /// Process-level part of the filter: everything that depends only on
    /// the process (pids, users, commands). The scanner calls this through
    /// [`ProcessFilter`] before opening the process' fd directory.
    pub fn matches_process(&self, info: &ProcessInfo) -> bool {
        if !self.pids.is_empty() && !self.pids.contains(&info.pid) {
            return false;
        }
        if !self.users.is_empty() {
            let uid_str = info.uid.to_string();
            let hit = self.users.iter().any(|want| match &info.username {
                Some(name) => name.eq_ignore_ascii_case(want) || want.as_str() == uid_str,
                None => want.as_str() == uid_str,
            });
            if !hit {
                return false;
            }
        }
        self.commands.is_empty() || self.commands.iter().any(|c| command_matches(c, info))
    }

    /// Fd-level part of the filter: fds, deleted, paths, dirs, inet. Safe to
    /// call on an entry whose fdinfo/stat fields are not populated yet.
    pub fn matches_entry(&self, entry: &FdEntry) -> bool {
        if self.only_deleted && !entry.deleted {
            return false;
        }
        if !self.fds.is_empty() && !self.fds.contains(&entry.fd) {
            return false;
        }
        if !self.paths.is_empty() && !self.paths.iter().any(|p| entry.target.contains(p)) {
            return false;
        }
        if !self.dirs.is_empty() && !self.dirs.iter().any(|d| dir_contains(d, &entry.target)) {
            return false;
        }
        if let Some(inet) = &self.inet {
            match &entry.sock {
                Some(sock) if inet.matches_sock(sock) => {}
                _ => return false,
            }
        }
        true
    }

    pub fn matches(&self, info: &ProcessInfo, entry: &FdEntry) -> bool {
        self.matches_process(info) && self.matches_entry(entry)
    }

    /// Could an fd with this socket pass the entry filters, as far as the
    /// socket alone can tell? Used for sockets whose owner is not visible.
    pub fn accepts_socket(&self, sock: &SockInfo) -> bool {
        // A socket has no path and is never "deleted".
        let path_filters = !self.paths.is_empty() || !self.dirs.is_empty() || self.only_deleted;
        !path_filters && self.inet.as_ref().is_some_and(|f| f.matches_sock(sock))
    }

    pub fn has_inet(&self) -> bool {
        self.inet.is_some()
    }

    /// Is the scan restricted to some processes (`-p`, `-c`, `-u`)?
    pub fn selects_processes(&self) -> bool {
        !self.pids.is_empty() || !self.users.is_empty() || !self.commands.is_empty()
    }

    /// lsof `+D` equivalent: match paths strictly under (or equal to) DIR.
    pub fn set_dir(&mut self, dir: &str) {
        let mut d = dir.trim().to_string();
        while d.len() > 1 && d.ends_with('/') {
            d.pop();
        }
        self.dirs.push(d);
    }

    pub fn set_pids(&mut self, spec: &str) -> Result<(), String> {
        for part in spec.split(',') {
            let pid: u32 = part
                .trim()
                .parse()
                .map_err(|_| format!("invalid pid: {part}"))?;
            self.pids.insert(pid);
        }
        Ok(())
    }

    pub fn set_fds(&mut self, spec: &str) -> Result<(), String> {
        for part in spec.split(',') {
            let fd: i32 = part
                .trim()
                .parse()
                .map_err(|_| format!("invalid fd: {part}"))?;
            self.fds.insert(fd);
        }
        Ok(())
    }

    pub fn set_users(&mut self, spec: &str) {
        for part in spec.split(',') {
            let u = part.trim();
            if !u.is_empty() {
                self.users.insert(u.to_string());
            }
        }
    }

    pub fn set_commands(&mut self, spec: &str) {
        for part in spec.split(',') {
            let c = part.trim();
            if !c.is_empty() {
                self.commands.push(c.to_string());
            }
        }
    }

    pub fn set_paths(&mut self, spec: &str) {
        for part in spec.split(',') {
            let p = part.trim();
            if !p.is_empty() {
                self.paths.push(p.to_string());
            }
        }
    }

    pub fn set_deleted(&mut self) {
        self.only_deleted = true;
    }

    pub fn set_inet(&mut self, spec: &str) -> Result<(), String> {
        self.inet = Some(InetFilter::parse(spec)?);
        Ok(())
    }

    /// Which netlink SOCK_DIAG tables the scan needs for this filter:
    /// `-i tcp` dumps TCP only, `-i unix` dumps unix only, no `-i` dumps all.
    pub fn sock_scope(&self) -> SockScope {
        match &self.inet {
            None => SockScope::all(),
            Some(f) if f.unix => SockScope::unix_only(),
            Some(f) => SockScope::inet_only(
                f.proto.is_none() || f.proto == Some(SockProto::Tcp),
                f.proto.is_none() || f.proto == Some(SockProto::Udp),
            ),
        }
    }
}

/// Push the process-level part of the filter into the scanner: rejected
/// processes never get their fd directory opened.
impl ProcessFilter for Filters {
    fn accepts_pid(&self, pid: u32) -> bool {
        self.pids.is_empty() || self.pids.contains(&pid)
    }

    fn accepts(&self, info: &ProcessInfo) -> bool {
        self.matches_process(info)
    }
}

/// `-c` semantics: case-insensitive match against comm and, when available,
/// the basename of the first cmdline element.
fn command_matches(want: &str, info: &ProcessInfo) -> bool {
    if info.comm.eq_ignore_ascii_case(want) {
        return true;
    }
    if let Some(cmd0) = &info.cmdline0 {
        let base = cmd0.rsplit('/').next().unwrap_or(cmd0);
        if base.eq_ignore_ascii_case(want) {
            return true;
        }
    }
    false
}

/// true when `target` equals `dir` or lives under it (path-prefix, no
/// component confusion: /var/log does not match /var/logx). Trailing
/// slashes on `dir` are tolerated.
fn dir_contains(dir: &str, target: &str) -> bool {
    let dir = dir.trim_end_matches('/');
    let dir = if dir.is_empty() { "/" } else { dir };
    if target == dir {
        return true;
    }
    if dir == "/" {
        return target.starts_with('/');
    }
    target.starts_with(dir) && target[dir.len()..].starts_with('/')
}

#[cfg(test)]
mod tests {
    use super::*;
    use openfd_core::FdKind;

    fn info(pid: u32, uid: u32, comm: &str, cmdline0: Option<&str>) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: None,
            comm: comm.to_string(),
            cmdline0: cmdline0.map(str::to_string),
            uid,
            username: Some(format!("user{uid}")),
        }
    }

    fn entry(fd: i32, target: &str, deleted: bool) -> FdEntry {
        FdEntry {
            fd,
            kind: FdKind::File,
            target: target.to_string(),
            anon_subtype: None,
            deleted,
            size: Some(10),
            reclaimable: None,
            pos: None,
            flags: None,
            inode: None,
            mode: None,
            dev: None,
            mnt_id: None,
            sock: None,
        }
    }

    #[test]
    fn empty_filters_match_everything() {
        let f = Filters::default();
        assert!(f.matches(&info(1, 0, "init", None), &entry(3, "/tmp/x", false)));
    }

    #[test]
    fn pid_filter() {
        let mut f = Filters::default();
        f.set_pids("1,42").unwrap();
        assert!(f.matches(&info(42, 0, "x", None), &entry(0, "/tmp", false)));
        assert!(!f.matches(&info(43, 0, "x", None), &entry(0, "/tmp", false)));
    }

    #[test]
    fn pid_filter_rejects_garbage() {
        let mut f = Filters::default();
        assert!(f.set_pids("1,oops").is_err());
    }

    #[test]
    fn deleted_filter() {
        let mut f = Filters::default();
        f.set_deleted();
        assert!(f.matches(&info(1, 0, "x", None), &entry(3, "/tmp/x", true)));
        assert!(!f.matches(&info(1, 0, "x", None), &entry(3, "/tmp/x", false)));
    }

    #[test]
    fn user_filter_by_name_and_uid() {
        let mut f = Filters::default();
        f.set_users("user7,1000");
        let mut i = info(1, 7, "x", None);
        assert!(f.matches(&i, &entry(0, "/tmp", false)));
        i.uid = 1000;
        i.username = None;
        assert!(
            f.matches(&i, &entry(0, "/tmp", false)),
            "uid fallback when name is None"
        );
    }

    #[test]
    fn command_filter_matches_comm_and_basename() {
        let mut f = Filters::default();
        f.set_commands("nginx");
        assert!(f.matches(&info(1, 0, "nginx", None), &entry(0, "/tmp", false)));
        assert!(f.matches(
            &info(1, 0, "nginx: worker", Some("/usr/sbin/nginx")),
            &entry(0, "/tmp", false)
        ));
        assert!(!f.matches(&info(1, 0, "postgres", None), &entry(0, "/tmp", false)));
    }

    #[test]
    fn sock_scope_follows_inet_filter() {
        assert_eq!(Filters::default().sock_scope(), SockScope::all());
        let mut f = Filters::default();
        f.set_inet("tcp").unwrap();
        assert_eq!(f.sock_scope(), SockScope::inet_only(true, false));
        let mut f = Filters::default();
        f.set_inet("udp:53").unwrap();
        assert_eq!(f.sock_scope(), SockScope::inet_only(false, true));
        let mut f = Filters::default();
        f.set_inet("").unwrap();
        assert_eq!(f.sock_scope(), SockScope::inet_only(true, true));
        let mut f = Filters::default();
        f.set_inet("unix").unwrap();
        assert_eq!(f.sock_scope(), SockScope::unix_only());
    }

    #[test]
    fn process_and_entry_splits_compose() {
        let mut f = Filters::default();
        f.set_pids("42").unwrap();
        f.set_users("user0");
        f.set_commands("nginx");
        f.set_paths("/var/log");
        let i = info(42, 0, "nginx", None);
        assert!(f.matches_process(&i));
        assert!(f.matches_entry(&entry(3, "/var/log/syslog", false)));
        assert!(f.matches(&i, &entry(3, "/var/log/syslog", false)));
        // entry rejects, process accepts
        assert!(!f.matches_entry(&entry(3, "/etc/hosts", false)));
        // process rejects, entry accepts
        let other = info(43, 0, "nginx", None);
        assert!(!f.matches_process(&other));
        assert!(
            !f.matches(&other, &entry(3, "/var/log/syslog", false)),
            "combined match needs both halves"
        );
    }

    #[test]
    fn path_filter_and_groups() {
        let mut f = Filters::default();
        f.set_paths("/var/log");
        let _ = f.set_fds("2");
        assert!(f.matches(&info(1, 0, "x", None), &entry(2, "/var/log/syslog", false)));
        assert!(!f.matches(&info(1, 0, "x", None), &entry(2, "/etc/hosts", false)));
        assert!(!f.matches(&info(1, 0, "x", None), &entry(1, "/var/log/syslog", false)));
    }
}

#[cfg(test)]
mod dir_tests {
    use super::*;
    use openfd_core::FdKind;

    fn info(pid: u32) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: None,
            comm: "x".to_string(),
            cmdline0: None,
            uid: 0,
            username: None,
        }
    }

    fn entry(fd: i32, target: &str) -> FdEntry {
        FdEntry {
            fd,
            kind: FdKind::File,
            target: target.to_string(),
            anon_subtype: None,
            deleted: false,
            size: None,
            reclaimable: None,
            pos: None,
            flags: None,
            inode: None,
            mode: None,
            dev: None,
            mnt_id: None,
            sock: None,
        }
    }

    #[test]
    fn dir_contains_boundaries() {
        assert!(dir_contains("/var/log", "/var/log"));
        assert!(dir_contains("/var/log", "/var/log/syslog"));
        assert!(!dir_contains("/var/log", "/var/logx"));
        assert!(!dir_contains("/var/log", "/var"));
        assert!(dir_contains("/", "/anything/here"));
        assert!(
            dir_contains("/var/log/", "/var/log/syslog"),
            "trailing slash normalized"
        );
    }

    #[test]
    fn dir_filter_matches_and_rejects() {
        let mut f = Filters::default();
        f.set_dir("/var/log");
        let i = info(1);
        assert!(f.matches(&i, &entry(3, "/var/log/syslog")));
        assert!(f.matches(&i, &entry(3, "/var/log")));
        assert!(!f.matches(&i, &entry(3, "/var/logx")));
        assert!(!f.matches(&i, &entry(3, "/tmp/x")));
    }
}

#[cfg(test)]
mod inet_tests {
    use super::*;
    use openfd_core::{AddrFamily, FdKind};

    fn info() -> ProcessInfo {
        ProcessInfo {
            pid: 1,
            ppid: None,
            comm: "x".to_string(),
            cmdline0: None,
            uid: 0,
            username: Some("root".to_string()),
        }
    }

    fn inet(addr: &str, port: u16) -> SockAddr {
        SockAddr::Inet {
            addr: addr.parse().unwrap(),
            port,
        }
    }

    fn sock_entry(proto: SockProto, local: SockAddr, remote: Option<SockAddr>) -> FdEntry {
        FdEntry {
            fd: 3,
            kind: FdKind::Socket,
            target: "socket:[1]".to_string(),
            anon_subtype: None,
            deleted: false,
            size: None,
            reclaimable: None,
            pos: None,
            flags: None,
            inode: Some(1),
            mode: None,
            dev: None,
            mnt_id: None,
            sock: Some(SockInfo {
                proto,
                family: if proto == SockProto::Unix {
                    AddrFamily::Unix
                } else {
                    AddrFamily::V4
                },
                local,
                remote,
                state: None,
            }),
        }
    }

    #[test]
    fn parse_rejects_bad_suffixes() {
        assert!(InetFilter::parse("unix:80").is_err());
        assert!(InetFilter::parse("unix@127.0.0.1").is_err());
        assert!(InetFilter::parse("unixbogus").is_err());
        assert!(InetFilter::parse("@").is_err());
        assert!(InetFilter::parse("@:80").is_err());
        assert!(InetFilter::parse("tcp:notaport").is_err());
        assert!(InetFilter::parse("tcp1.2.3.4").is_err());
        assert!(InetFilter::parse("1.2.3.4").is_err());
        assert!(InetFilter::parse("@example.com").is_err(), "no DNS allowed");
        assert!(InetFilter::parse("@[::1").is_err());
        assert!(InetFilter::parse("@[::1]80").is_err());
        assert!(
            InetFilter::parse("tc\u{440}").is_err(),
            "no char-boundary panic"
        );
    }

    #[test]
    fn parse_accepts_the_lsof_shapes() {
        let any = InetFilter::parse("").unwrap();
        assert!(!any.unix && any.proto.is_none() && any.port.is_none() && any.addr.is_none());

        let addr_only = InetFilter::parse("@127.0.0.1").unwrap();
        assert_eq!(addr_only.addr, Some("127.0.0.1".parse().unwrap()));
        assert!(addr_only.port.is_none());

        let both = InetFilter::parse("tcp@127.0.0.1:443").unwrap();
        assert_eq!(both.proto, Some(SockProto::Tcp));
        assert_eq!(both.port, Some(443));
        assert_eq!(both.addr, Some("127.0.0.1".parse().unwrap()));

        for (spec, port) in [("@::1", None), ("@[::1]", None), ("TCP@[::1]:80", Some(80))] {
            let v6 = InetFilter::parse(spec).unwrap();
            assert_eq!(v6.addr, Some("::1".parse().unwrap()), "{spec}");
            assert_eq!(v6.port, port, "{spec}");
        }

        let port = InetFilter::parse(":8080").unwrap();
        assert_eq!(port.port, Some(8080));
        assert!(port.proto.is_none());
    }

    #[test]
    fn inet_filter_excludes_unix_sockets() {
        let mut f = Filters::default();
        f.set_inet("").unwrap();
        let unix = sock_entry(
            SockProto::Unix,
            SockAddr::Unix("/run/x.sock".to_string()),
            None,
        );
        assert!(!f.matches(&info(), &unix), "bare -i means inet only");
    }

    #[test]
    fn hidden_sockets_respect_the_other_filters() {
        let sock = sock_entry(SockProto::Tcp, inet("127.0.0.1", 80), None)
            .sock
            .unwrap();
        let mut f = Filters::default();
        assert!(!f.accepts_socket(&sock), "no -i, nothing to report");
        f.set_inet(":80").unwrap();
        assert!(f.accepts_socket(&sock));
        assert!(!f.selects_processes());
        f.set_commands("nginx");
        assert!(f.selects_processes());
        f.set_paths("/var");
        assert!(!f.accepts_socket(&sock), "a socket has no path");
    }

    #[test]
    fn proto_filter_rejects_other_transport() {
        let mut f = Filters::default();
        f.set_inet("tcp").unwrap();
        let udp = sock_entry(SockProto::Udp, inet("127.0.0.1", 53), None);
        assert!(!f.matches(&info(), &udp));
        let tcp = sock_entry(SockProto::Tcp, inet("127.0.0.1", 53), None);
        assert!(f.matches(&info(), &tcp));
    }

    #[test]
    fn port_filter_matches_local_or_remote() {
        let mut f = Filters::default();
        f.set_inet(":443").unwrap();
        let remote_hit = sock_entry(
            SockProto::Tcp,
            inet("10.0.0.1", 51_000),
            Some(inet("10.0.0.2", 443)),
        );
        assert!(f.matches(&info(), &remote_hit), "remote port counts");
        let miss = sock_entry(SockProto::Tcp, inet("10.0.0.1", 80), None);
        assert!(!f.matches(&info(), &miss));
        // A non-inet local address cannot match a port filter.
        let odd = sock_entry(SockProto::Tcp, SockAddr::Unix("x".to_string()), None);
        assert!(!f.matches(&info(), &odd));
    }

    #[test]
    fn addr_filter_matches_local_or_remote() {
        let mut f = Filters::default();
        f.set_inet("tcp@127.0.0.1").unwrap();
        let local_hit = sock_entry(SockProto::Tcp, inet("127.0.0.1", 80), None);
        assert!(f.matches(&info(), &local_hit));
        let remote_hit = sock_entry(
            SockProto::Tcp,
            inet("10.0.0.1", 80),
            Some(inet("127.0.0.1", 80)),
        );
        assert!(f.matches(&info(), &remote_hit), "remote address counts");
        let miss = sock_entry(SockProto::Tcp, inet("10.0.0.1", 80), None);
        assert!(!f.matches(&info(), &miss));
        // Non-inet endpoints never match an address filter.
        let odd = sock_entry(SockProto::Tcp, SockAddr::Unix("x".to_string()), None);
        assert!(!f.matches(&info(), &odd));
    }

    #[test]
    fn entry_without_socket_is_rejected_by_inet_filter() {
        let mut f = Filters::default();
        f.set_inet("tcp").unwrap();
        let plain = FdEntry {
            fd: 3,
            kind: FdKind::File,
            target: "/tmp/x".to_string(),
            anon_subtype: None,
            deleted: false,
            size: None,
            reclaimable: None,
            pos: None,
            flags: None,
            inode: None,
            mode: None,
            dev: None,
            mnt_id: None,
            sock: None,
        };
        assert!(!f.matches(&info(), &plain));
    }

    #[test]
    fn user_filter_rejects_other_names() {
        let mut f = Filters::default();
        f.set_users("bob");
        assert!(!f.matches_process(&info()));
    }

    #[test]
    fn dir_filter_tolerates_repeated_trailing_slashes() {
        let mut f = Filters::default();
        f.set_dir("/var/log///");
        let entry = FdEntry {
            fd: 3,
            kind: FdKind::File,
            target: "/var/log/syslog".to_string(),
            anon_subtype: None,
            deleted: false,
            size: None,
            reclaimable: None,
            pos: None,
            flags: None,
            inode: None,
            mode: None,
            dev: None,
            mnt_id: None,
            sock: None,
        };
        assert!(f.matches(&info(), &entry));
    }

    #[test]
    fn accepts_pid_mirrors_the_pid_filter() {
        let mut f = Filters::default();
        assert!(
            ProcessFilter::accepts_pid(&f, 42),
            "no pid filter accepts all"
        );
        f.set_pids("42").unwrap();
        assert!(ProcessFilter::accepts_pid(&f, 42));
        assert!(!ProcessFilter::accepts_pid(&f, 43));
    }
}
