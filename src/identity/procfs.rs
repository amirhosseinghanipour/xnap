use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use tracing::debug;

use crate::ProcessInfo;

pub struct ProcScanner {}

struct SocketEntry {
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    inode: u64,
}

impl ProcScanner {
    pub fn new() -> Self {
        Self {}
    }

    pub fn find_process_for_socket(
        &self,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        protocol: &str,
    ) -> Option<ProcessInfo> {
        let entries = match protocol {
            "tcp" => {
                let mut v = parse_proc_net("/proc/net/tcp");
                v.extend(parse_proc_net("/proc/net/tcp6"));
                v
            }
            "udp" => {
                let mut v = parse_proc_net("/proc/net/udp");
                v.extend(parse_proc_net("/proc/net/udp6"));
                v
            }
            _ => return None,
        };

        let inode = entries.iter().find(|e| {
            e.local_ip == local_addr.ip()
                && e.local_port == local_addr.port()
                && e.remote_ip == remote_addr.ip()
                && e.remote_port == remote_addr.port()
        })?;

        let pid = find_pid_for_inode(inode.inode)?;
        let proc_path = PathBuf::from(format!("/proc/{pid}"));

        let comm = fs::read_to_string(proc_path.join("comm"))
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        let exe_path = fs::read_link(proc_path.join("exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned());

        let exe_hash = exe_path.as_ref().and_then(|p| {
            let data = fs::read(p).ok()?;
            Some(blake3::hash(&data).to_hex().to_string())
        });

        let cmdline = fs::read(proc_path.join("cmdline")).ok().map(|data| {
            data.split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        });

        let (uid, gid) = parse_status_uid_gid(&proc_path);

        let cgroup = super::container::detect_cgroup(pid);
        let container_id = super::container::detect_container_id(pid);

        debug!(pid, %comm, "identified process for socket");

        Some(ProcessInfo {
            pid,
            uid,
            gid,
            comm,
            exe_path,
            exe_hash,
            cmdline,
            container_id,
            cgroup,
            username: None,
        })
    }
}

impl Default for ProcScanner {
    fn default() -> Self {
        Self::new()
    }
}

fn parse_status_uid_gid(proc_path: &Path) -> (u32, u32) {
    let status = match fs::read_to_string(proc_path.join("status")) {
        Ok(s) => s,
        Err(_) => return (0, 0),
    };

    let mut uid = 0u32;
    let mut gid = 0u32;

    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if let Some(val) = rest.split_whitespace().next() {
                uid = val.parse().unwrap_or(0);
            }
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            if let Some(val) = rest.split_whitespace().next() {
                gid = val.parse().unwrap_or(0);
            }
        }
    }

    (uid, gid)
}

fn parse_proc_net(path: &str) -> Vec<SocketEntry> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };

    let mut entries = Vec::new();
    let is_v6 = path.contains('6');

    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }

        let local = match parse_addr_field(fields[1], is_v6) {
            Some(v) => v,
            None => continue,
        };
        let remote = match parse_addr_field(fields[2], is_v6) {
            Some(v) => v,
            None => continue,
        };
        let inode: u64 = match fields[9].parse() {
            Ok(v) => v,
            Err(_) => continue,
        };

        entries.push(SocketEntry {
            local_ip: local.0,
            local_port: local.1,
            remote_ip: remote.0,
            remote_port: remote.1,
            inode,
        });
    }

    entries
}

fn parse_addr_field(field: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = field.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    let ip = if is_v6 {
        parse_ipv6_hex(addr_hex)?
    } else {
        parse_ipv4_hex(addr_hex)?
    };

    Some((ip, port))
}

fn parse_ipv4_hex(hex: &str) -> Option<IpAddr> {
    let val = u32::from_str_radix(hex, 16).ok()?;
    Some(IpAddr::V4(Ipv4Addr::from(val.to_be())))
}

fn parse_ipv6_hex(hex: &str) -> Option<IpAddr> {
    if hex.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for i in 0..4 {
        let word_hex = &hex[i * 8..(i + 1) * 8];
        let word = u32::from_str_radix(word_hex, 16).ok()?;
        let be = word.to_be_bytes();
        octets[i * 4] = be[3];
        octets[i * 4 + 1] = be[2];
        octets[i * 4 + 2] = be[1];
        octets[i * 4 + 3] = be[0];
    }
    Some(IpAddr::V6(Ipv6Addr::from(octets)))
}

fn find_pid_for_inode(inode: u64) -> Option<u32> {
    let target = format!("socket:[{inode}]");

    let proc_dir = match fs::read_dir("/proc") {
        Ok(d) => d,
        Err(_) => return None,
    };

    for entry in proc_dir.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let pid: u32 = match name_str.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };

        let fd_path = format!("/proc/{pid}/fd");
        let fd_dir = match fs::read_dir(&fd_path) {
            Ok(d) => d,
            Err(_) => continue,
        };

        for fd_entry in fd_dir.flatten() {
            if let Ok(link) = fs::read_link(fd_entry.path()) {
                if link.to_string_lossy() == target {
                    return Some(pid);
                }
            }
        }
    }

    None
}
