use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::Flow;

use super::filter::FlowFilter;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowSummary {
    pub total_flows: usize,
    pub total_packets: u64,
    pub total_bytes: u64,
    pub protocols: Vec<(String, usize)>,
    pub top_sources: Vec<(IpAddr, u64)>,
    pub top_destinations: Vec<(IpAddr, u64)>,
    pub top_ports: Vec<(u16, u64)>,
}

pub struct QueryEngine;

#[derive(Debug)]
pub struct QueryResult {
    pub flows: Vec<Flow>,
    pub total_matched: usize,
    pub query_time_ms: u64,
}

impl QueryEngine {
    pub fn new() -> Self {
        Self
    }

    pub fn summary(&self, flows: &[Flow]) -> FlowSummary {
        let mut protocols: HashMap<String, usize> = HashMap::new();
        let mut sources: HashMap<IpAddr, u64> = HashMap::new();
        let mut destinations: HashMap<IpAddr, u64> = HashMap::new();
        let mut ports: HashMap<u16, u64> = HashMap::new();
        let mut total_packets: u64 = 0;
        let mut total_bytes: u64 = 0;

        for flow in flows {
            *protocols.entry(flow.key.protocol.to_string()).or_default() += 1;
            let fwd_bytes = flow.stats.bytes_fwd;
            let rev_bytes = flow.stats.bytes_rev;
            *sources.entry(flow.key.src_ip).or_default() += fwd_bytes;
            *destinations.entry(flow.key.dst_ip).or_default() += rev_bytes;
            if flow.key.dst_port != 0 {
                *ports.entry(flow.key.dst_port).or_default() += fwd_bytes + rev_bytes;
            }
            total_packets += flow.stats.packets_fwd + flow.stats.packets_rev;
            total_bytes += fwd_bytes + rev_bytes;
        }

        let mut protocols: Vec<_> = protocols.into_iter().collect();
        protocols.sort_by(|a, b| b.1.cmp(&a.1));

        let mut top_sources: Vec<_> = sources.into_iter().collect();
        top_sources.sort_by(|a, b| b.1.cmp(&a.1));
        top_sources.truncate(10);

        let mut top_destinations: Vec<_> = destinations.into_iter().collect();
        top_destinations.sort_by(|a, b| b.1.cmp(&a.1));
        top_destinations.truncate(10);

        let mut top_ports: Vec<_> = ports.into_iter().collect();
        top_ports.sort_by(|a, b| b.1.cmp(&a.1));
        top_ports.truncate(10);

        FlowSummary {
            total_flows: flows.len(),
            total_packets,
            total_bytes,
            protocols,
            top_sources,
            top_destinations,
            top_ports,
        }
    }

    pub fn query(
        &self,
        flows: &[Flow],
        filter: &FlowFilter,
        limit: usize,
        offset: usize,
    ) -> QueryResult {
        let start = Instant::now();

        let matched: Vec<Flow> = flows
            .iter()
            .filter(|f| filter.matches(f))
            .cloned()
            .collect();

        let total_matched = matched.len();
        let result_flows: Vec<Flow> = matched.into_iter().skip(offset).take(limit).collect();

        QueryResult {
            flows: result_flows,
            total_matched,
            query_time_ms: start.elapsed().as_millis() as u64,
        }
    }
}
