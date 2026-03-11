use std::fs;

pub fn detect_container_id(pid: u32) -> Option<String> {
    let cgroup_content = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;

    for line in cgroup_content.lines() {
        let path = line.rsplit(':').next()?;

        if let Some(id) = extract_docker_id(path) {
            return Some(id);
        }
        if let Some(id) = extract_containerd_id(path) {
            return Some(id);
        }
        if let Some(id) = extract_cri_containerd_id(path) {
            return Some(id);
        }
    }

    None
}

pub fn detect_cgroup(pid: u32) -> Option<String> {
    let content = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;

    for line in content.lines() {
        if line.starts_with("0::") {
            let path = &line[3..];
            if !path.is_empty() && path != "/" {
                return Some(path.to_string());
            }
        }
    }

    for line in content.lines() {
        let path = line.rsplit(':').next().unwrap_or("");
        if !path.is_empty() && path != "/" {
            return Some(path.to_string());
        }
    }

    None
}

fn extract_docker_id(path: &str) -> Option<String> {
    let marker = "/docker/";
    let idx = path.find(marker)?;
    let after = &path[idx + marker.len()..];
    extract_hex_id(after, 64)
}

fn extract_containerd_id(path: &str) -> Option<String> {
    let marker = "/containerd/";
    let idx = path.find(marker)?;
    let after = &path[idx + marker.len()..];
    extract_hex_id(after, 64)
}

fn extract_cri_containerd_id(path: &str) -> Option<String> {
    let marker = "/cri-containerd-";
    let idx = path.find(marker)?;
    let after = &path[idx + marker.len()..];
    extract_hex_id(after, 64)
}

fn extract_hex_id(s: &str, expected_len: usize) -> Option<String> {
    let id: String = s.chars().take_while(|c| c.is_ascii_hexdigit()).collect();

    if id.len() >= expected_len {
        Some(id[..expected_len].to_string())
    } else if id.len() >= 12 {
        Some(id)
    } else {
        None
    }
}
