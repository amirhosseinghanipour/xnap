use std::net::IpAddr;
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};

use crate::Flow;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FlowFilter {
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub protocol: Option<String>,
    pub l7_protocol: Option<String>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub dns_name: Option<String>,
    pub sni: Option<String>,
    pub process_name: Option<String>,
    pub time_start: Option<String>,
    pub time_end: Option<String>,
    pub min_bytes: Option<u64>,
    pub max_rtt_ms: Option<u64>,
}

impl FlowFilter {
    pub fn matches(&self, flow: &Flow) -> bool {
        if let Some(ref s) = self.src_ip {
            if !ip_matches(s, &flow.key.src_ip) {
                return false;
            }
        }
        if let Some(ref s) = self.dst_ip {
            if !ip_matches(s, &flow.key.dst_ip) {
                return false;
            }
        }
        if let Some(sp) = self.src_port {
            if flow.key.src_port != sp {
                return false;
            }
        }
        if let Some(dp) = self.dst_port {
            if flow.key.dst_port != dp {
                return false;
            }
        }
        if let Some(ref proto) = self.protocol {
            if flow.key.protocol.to_string().to_lowercase() != proto.to_lowercase() {
                return false;
            }
        }
        if let Some(ref l7) = self.l7_protocol {
            let detected = flow
                .enrichment
                .detected_app
                .map(|a| format!("{a:?}").to_lowercase());
            if detected.as_deref() != Some(&l7.to_lowercase()) {
                return false;
            }
        }
        if let Some(ref name) = self.dns_name {
            let dns = flow.enrichment.dns_name.as_deref().unwrap_or("");
            if !dns.to_lowercase().contains(&name.to_lowercase()) {
                return false;
            }
        }
        if let Some(ref sni) = self.sni {
            let s = flow
                .enrichment
                .server_name_indication
                .as_deref()
                .unwrap_or("");
            if !s.to_lowercase().contains(&sni.to_lowercase()) {
                return false;
            }
        }
        if let Some(ref proc_name) = self.process_name {
            let comm = flow.process.as_ref().map(|p| p.comm.as_str()).unwrap_or("");
            if !comm.to_lowercase().contains(&proc_name.to_lowercase()) {
                return false;
            }
        }
        if let Some(ref ts) = self.time_start {
            if let Ok(t) = ts.parse::<DateTime<Utc>>() {
                let threshold = SystemTime::from(t);
                if flow.last_seen < threshold {
                    return false;
                }
            }
        }
        if let Some(ref ts) = self.time_end {
            if let Ok(t) = ts.parse::<DateTime<Utc>>() {
                let threshold = SystemTime::from(t);
                if flow.first_seen > threshold {
                    return false;
                }
            }
        }
        if let Some(min_b) = self.min_bytes {
            let total = flow.stats.bytes_fwd + flow.stats.bytes_rev;
            if total < min_b {
                return false;
            }
        }
        if let Some(max_rtt) = self.max_rtt_ms {
            if let Some(rtt) = flow.rtt {
                if rtt.as_millis() as u64 > max_rtt {
                    return false;
                }
            }
        }
        true
    }
}

fn ip_matches(pattern: &str, ip: &IpAddr) -> bool {
    if let Ok(network) = pattern.parse::<IpNetwork>() {
        return network.contains(*ip);
    }
    if let Ok(exact) = pattern.parse::<IpAddr>() {
        return *ip == exact;
    }
    false
}
