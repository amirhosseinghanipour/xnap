use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::{FlowKey, RawPacket};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileIndex {
    pub file_path: String,
    pub created: DateTime<Utc>,
    pub packet_count: u64,
    pub byte_count: u64,
    pub time_start: DateTime<Utc>,
    pub time_end: DateTime<Utc>,
    pub unique_src_ips: u64,
    pub unique_dst_ips: u64,
    pub protocol_counts: HashMap<String, u64>,
    pub top_talkers: Vec<(String, u64)>,
    pub flow_keys_seen: u64,
    pub blake3_hash: String,
}

pub struct IndexBuilder {
    packet_count: u64,
    byte_count: u64,
    time_start: Option<SystemTime>,
    time_end: Option<SystemTime>,
    src_ips: HashSet<IpAddr>,
    dst_ips: HashSet<IpAddr>,
    protocol_counts: HashMap<String, u64>,
    ip_packet_counts: HashMap<IpAddr, u64>,
    flow_keys_seen: HashSet<u64>,
}

impl IndexBuilder {
    pub fn new() -> Self {
        Self {
            packet_count: 0,
            byte_count: 0,
            time_start: None,
            time_end: None,
            src_ips: HashSet::new(),
            dst_ips: HashSet::new(),
            protocol_counts: HashMap::new(),
            ip_packet_counts: HashMap::new(),
            flow_keys_seen: HashSet::new(),
        }
    }

    pub fn add_packet(&mut self, packet: &RawPacket, flow_key: Option<&FlowKey>) {
        self.packet_count += 1;
        self.byte_count += packet.data.len() as u64;

        match self.time_start {
            None => self.time_start = Some(packet.timestamp),
            Some(t) if packet.timestamp < t => self.time_start = Some(packet.timestamp),
            _ => {}
        }
        match self.time_end {
            None => self.time_end = Some(packet.timestamp),
            Some(t) if packet.timestamp > t => self.time_end = Some(packet.timestamp),
            _ => {}
        }

        if let Some(fk) = flow_key {
            self.src_ips.insert(fk.src_ip);
            self.dst_ips.insert(fk.dst_ip);

            *self
                .protocol_counts
                .entry(fk.protocol.to_string())
                .or_default() += 1;

            *self.ip_packet_counts.entry(fk.src_ip).or_default() += 1;
            *self.ip_packet_counts.entry(fk.dst_ip).or_default() += 1;

            let fk_hash = {
                use std::hash::{Hash, Hasher};
                let mut h = std::collections::hash_map::DefaultHasher::new();
                fk.canonical().hash(&mut h);
                h.finish()
            };
            self.flow_keys_seen.insert(fk_hash);
        }
    }

    pub fn finalize(&self, file_path: &Path) -> anyhow::Result<FileIndex> {
        let blake3_hash = super::integrity::compute_file_hash(file_path)?;

        let time_start = self
            .time_start
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(Utc::now);
        let time_end = self
            .time_end
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(Utc::now);

        let mut talkers: Vec<_> = self
            .ip_packet_counts
            .iter()
            .map(|(ip, &count)| (ip.to_string(), count))
            .collect();
        talkers.sort_by(|a, b| b.1.cmp(&a.1));
        talkers.truncate(100);

        Ok(FileIndex {
            file_path: file_path.to_string_lossy().into_owned(),
            created: Utc::now(),
            packet_count: self.packet_count,
            byte_count: self.byte_count,
            time_start,
            time_end,
            unique_src_ips: self.src_ips.len() as u64,
            unique_dst_ips: self.dst_ips.len() as u64,
            protocol_counts: self.protocol_counts.clone(),
            top_talkers: talkers,
            flow_keys_seen: self.flow_keys_seen.len() as u64,
            blake3_hash,
        })
    }

    pub fn write_index(index: &FileIndex, path: &Path) -> anyhow::Result<()> {
        let json = serde_json::to_string_pretty(index)?;
        std::fs::write(path, json)?;
        Ok(())
    }
}

impl Default for IndexBuilder {
    fn default() -> Self {
        Self::new()
    }
}

pub fn load_index(path: &Path) -> anyhow::Result<FileIndex> {
    let content = std::fs::read_to_string(path)?;
    let index: FileIndex = serde_json::from_str(&content)?;
    Ok(index)
}

pub fn scan_indices(dir: &Path) -> anyhow::Result<Vec<FileIndex>> {
    let mut indices = Vec::new();
    if !dir.exists() {
        return Ok(indices);
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("idx") {
            match load_index(&path) {
                Ok(idx) => indices.push(idx),
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "failed to load index file")
                }
            }
        }
    }
    indices.sort_by(|a, b| a.time_start.cmp(&b.time_start));
    Ok(indices)
}
