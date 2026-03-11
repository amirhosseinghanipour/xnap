use std::net::IpAddr;
use std::path::Path;

use ipnetwork::IpNetwork;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::{Flow, L4Protocol};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicySet {
    pub name: String,
    pub rules: Vec<PolicyRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    pub description: String,
    pub action: Action,
    pub match_criteria: MatchCriteria,
    pub severity: Severity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Allow,
    Deny,
    Alert,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchCriteria {
    pub src_nets: Vec<String>,
    pub dst_nets: Vec<String>,
    pub src_ports: Vec<u16>,
    pub dst_ports: Vec<u16>,
    pub protocols: Vec<String>,
    pub dns_names: Vec<String>,
    pub processes: Vec<String>,
}

impl PolicySet {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let policy_set: PolicySet = serde_json::from_str(&content)?;
        Ok(policy_set)
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        let content = serde_json::to_string_pretty(self)?;
        std::fs::write(path, content)?;
        Ok(())
    }
}

impl PolicyRule {
    pub fn matches(&self, flow: &Flow) -> bool {
        let mc = &self.match_criteria;

        if !mc.src_nets.is_empty() && !ip_matches_any(&flow.key.src_ip, &mc.src_nets) {
            return false;
        }
        if !mc.dst_nets.is_empty() && !ip_matches_any(&flow.key.dst_ip, &mc.dst_nets) {
            return false;
        }
        if !mc.src_ports.is_empty() && !mc.src_ports.contains(&flow.key.src_port) {
            return false;
        }
        if !mc.dst_ports.is_empty() && !mc.dst_ports.contains(&flow.key.dst_port) {
            return false;
        }
        if !mc.protocols.is_empty() {
            let flow_proto = protocol_str(flow.key.protocol);
            if !mc
                .protocols
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&flow_proto))
            {
                return false;
            }
        }
        if !mc.dns_names.is_empty() {
            let name = flow
                .enrichment
                .dns_name
                .as_deref()
                .or(flow.enrichment.server_name_indication.as_deref())
                .unwrap_or("");
            if !mc.dns_names.iter().any(|pat| regex_matches(pat, name)) {
                return false;
            }
        }
        if !mc.processes.is_empty() {
            let proc_name = flow.process.as_ref().map(|p| p.comm.as_str()).unwrap_or("");
            if !mc.processes.iter().any(|pat| regex_matches(pat, proc_name)) {
                return false;
            }
        }

        true
    }
}

fn ip_matches_any(ip: &IpAddr, nets: &[String]) -> bool {
    for net_str in nets {
        if let Ok(network) = net_str.parse::<IpNetwork>() {
            if network.contains(*ip) {
                return true;
            }
        } else if let Ok(exact) = net_str.parse::<IpAddr>() {
            if *ip == exact {
                return true;
            }
        }
    }
    false
}

fn regex_matches(pattern: &str, text: &str) -> bool {
    Regex::new(pattern)
        .map(|re| re.is_match(text))
        .unwrap_or(false)
}

fn protocol_str(proto: L4Protocol) -> String {
    match proto {
        L4Protocol::Tcp => "TCP".to_string(),
        L4Protocol::Udp => "UDP".to_string(),
        L4Protocol::Icmp => "ICMP".to_string(),
        L4Protocol::Icmpv6 => "ICMPv6".to_string(),
        L4Protocol::Sctp => "SCTP".to_string(),
        L4Protocol::Other(n) => format!("proto({n})"),
    }
}
