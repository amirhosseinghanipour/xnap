use std::collections::HashSet;
use std::net::IpAddr;
use std::time::SystemTime;

use crate::{Flow, FlowKey, L4Protocol};

pub struct NetworkBaseline {
    known_destinations: HashSet<(IpAddr, u16)>,
    known_protocols: HashSet<L4Protocol>,
    known_dns_names: HashSet<String>,
    known_processes: HashSet<String>,
    learning: bool,
}

#[derive(Debug, Clone)]
pub struct Anomaly {
    pub anomaly_type: AnomalyType,
    pub description: String,
    pub flow_key: FlowKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnomalyType {
    NewDestination,
    NewPort,
    NewProtocol,
    NewDnsName,
    NewProcess,
    BeaconPattern,
    DnsTunnelingIndicator,
}

impl NetworkBaseline {
    pub fn new() -> Self {
        Self {
            known_destinations: HashSet::new(),
            known_protocols: HashSet::new(),
            known_dns_names: HashSet::new(),
            known_processes: HashSet::new(),
            learning: true,
        }
    }

    pub fn learn(&mut self, flow: &Flow) {
        self.known_destinations
            .insert((flow.key.dst_ip, flow.key.dst_port));
        self.known_protocols.insert(flow.key.protocol);

        if let Some(name) = &flow.enrichment.dns_name {
            self.known_dns_names.insert(name.clone());
        }
        if let Some(sni) = &flow.enrichment.server_name_indication {
            self.known_dns_names.insert(sni.clone());
        }
        if let Some(proc) = &flow.process {
            self.known_processes.insert(proc.comm.clone());
        }
    }

    pub fn is_learning(&self) -> bool {
        self.learning
    }

    pub fn stop_learning(&mut self) {
        self.learning = false;
    }

    pub fn check(&self, flow: &Flow) -> Vec<Anomaly> {
        if self.learning {
            return Vec::new();
        }

        let mut anomalies = Vec::new();
        let dest = (flow.key.dst_ip, flow.key.dst_port);

        if !self.known_destinations.contains(&dest) {
            anomalies.push(Anomaly {
                anomaly_type: AnomalyType::NewDestination,
                description: format!(
                    "New destination {}:{} not seen during baseline",
                    flow.key.dst_ip, flow.key.dst_port
                ),
                flow_key: flow.key,
            });
        }

        if !self.known_protocols.contains(&flow.key.protocol) {
            anomalies.push(Anomaly {
                anomaly_type: AnomalyType::NewProtocol,
                description: format!(
                    "New protocol {} not seen during baseline",
                    flow.key.protocol
                ),
                flow_key: flow.key,
            });
        }

        if let Some(name) = flow
            .enrichment
            .dns_name
            .as_ref()
            .or(flow.enrichment.server_name_indication.as_ref())
        {
            if !self.known_dns_names.contains(name) {
                anomalies.push(Anomaly {
                    anomaly_type: AnomalyType::NewDnsName,
                    description: format!("New DNS name '{name}' not seen during baseline"),
                    flow_key: flow.key,
                });
            }
        }

        if let Some(proc) = &flow.process {
            if !self.known_processes.contains(&proc.comm) {
                anomalies.push(Anomaly {
                    anomaly_type: AnomalyType::NewProcess,
                    description: format!("New process '{}' not seen during baseline", proc.comm),
                    flow_key: flow.key,
                });
            }
        }

        anomalies
    }

    pub fn detect_beacon_pattern(flows: &[Flow]) -> Vec<Anomaly> {
        use std::collections::HashMap;

        let mut by_dest: HashMap<(IpAddr, u16), Vec<SystemTime>> = HashMap::new();
        for flow in flows {
            by_dest
                .entry((flow.key.dst_ip, flow.key.dst_port))
                .or_default()
                .push(flow.first_seen);
        }

        let mut anomalies = Vec::new();

        for ((ip, port), mut times) in by_dest {
            if times.len() < 5 {
                continue;
            }
            times.sort();

            let gaps: Vec<f64> = times
                .windows(2)
                .filter_map(|w| w[1].duration_since(w[0]).ok().map(|d| d.as_secs_f64()))
                .collect();

            if gaps.is_empty() {
                continue;
            }

            let n = gaps.len() as f64;
            let mean = gaps.iter().sum::<f64>() / n;
            if mean < 1.0 {
                continue;
            }
            let variance = gaps.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / n;
            let stddev = variance.sqrt();
            let cv = stddev / mean;

            if cv < 0.2 {
                let dummy_key = flows
                    .iter()
                    .find(|f| f.key.dst_ip == ip && f.key.dst_port == port)
                    .map(|f| f.key)
                    .unwrap();
                anomalies.push(Anomaly {
                    anomaly_type: AnomalyType::BeaconPattern,
                    description: format!(
                        "Beacon pattern to {ip}:{port}: mean interval {mean:.1}s, CV={cv:.3} ({} connections)",
                        times.len()
                    ),
                    flow_key: dummy_key,
                });
            }
        }

        anomalies
    }

    pub fn detect_dns_tunneling(dns_queries: &[String]) -> Vec<Anomaly> {
        let mut anomalies = Vec::new();
        let dummy_key = FlowKey {
            src_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            dst_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            src_port: 0,
            dst_port: 53,
            protocol: L4Protocol::Udp,
            vlan_id: None,
        };

        for query in dns_queries {
            let labels: Vec<&str> = query.split('.').collect();

            let has_long_label = labels.iter().any(|l| l.len() > 52);

            let has_high_entropy = labels.iter().any(|label| {
                if label.len() < 8 {
                    return false;
                }
                shannon_entropy(label) > 3.5
            });

            if has_long_label || has_high_entropy {
                anomalies.push(Anomaly {
                    anomaly_type: AnomalyType::DnsTunnelingIndicator,
                    description: format!(
                        "DNS tunneling indicator in '{query}': {}{}",
                        if has_long_label {
                            "long subdomain label"
                        } else {
                            ""
                        },
                        if has_high_entropy {
                            if has_long_label {
                                " + high entropy"
                            } else {
                                "high entropy"
                            }
                        } else {
                            ""
                        },
                    ),
                    flow_key: dummy_key,
                });
            }
        }

        anomalies
    }
}

impl Default for NetworkBaseline {
    fn default() -> Self {
        Self::new()
    }
}

fn shannon_entropy(s: &str) -> f64 {
    use std::collections::HashMap;
    let mut freq: HashMap<char, usize> = HashMap::new();
    let len = s.len() as f64;
    for c in s.chars() {
        *freq.entry(c).or_default() += 1;
    }
    freq.values()
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}
