use std::time::{Duration, SystemTime};

use crossbeam::channel::{self, Receiver, Sender};
use dashmap::DashMap;
use tracing::{debug, warn};

use crate::{DecodedPacket, Flow, FlowKey, L4Protocol, TcpFlags, TcpState};

use super::{FlowEvent, FlowTable};

struct TcpAuxState {
    max_seq_fwd: u32,
    max_seq_rev: u32,
    syn_timestamp: Option<SystemTime>,
}

pub struct FlowTracker {
    table: FlowTable,
    tcp_aux: DashMap<FlowKey, TcpAuxState>,
    tcp_timeout: Duration,
    udp_timeout: Duration,
    icmp_timeout: Duration,
    max_flows: usize,
    event_tx: Sender<FlowEvent>,
    event_rx: Receiver<FlowEvent>,
}

impl FlowTracker {
    pub fn new(max_flows: usize) -> Self {
        let (event_tx, event_rx) = channel::bounded(10_000);
        Self {
            table: FlowTable::new(),
            tcp_aux: DashMap::new(),
            tcp_timeout: Duration::from_secs(120),
            udp_timeout: Duration::from_secs(60),
            icmp_timeout: Duration::from_secs(30),
            max_flows,
            event_tx,
            event_rx,
        }
    }

    pub fn event_receiver(&self) -> Receiver<FlowEvent> {
        self.event_rx.clone()
    }

    pub fn table(&self) -> &FlowTable {
        &self.table
    }

    pub fn process_packet(&self, packet: &DecodedPacket) -> Vec<FlowEvent> {
        let raw_key = match packet.flow_key {
            Some(k) => k,
            None => return Vec::new(),
        };
        let canonical = raw_key.canonical();

        if self.table.get(&canonical).is_none() && self.table.active_count() >= self.max_flows {
            warn!(max = self.max_flows, "flow table full, dropping new flow");
            return Vec::new();
        }

        let mut events = Vec::new();

        let is_new;
        {
            let mut flow_ref = self.table.get_or_create(canonical, packet.timestamp);
            let flow = flow_ref.value_mut();

            is_new = flow.first_seen == flow.last_seen
                && flow.stats.packets_fwd == 0
                && flow.stats.packets_rev == 0;

            let is_forward = packet_src_ip(packet) == Some(canonical.src_ip);
            let pkt_bytes = packet.orig_len as u64;

            if is_forward {
                flow.stats.packets_fwd += 1;
                flow.stats.bytes_fwd += pkt_bytes;
            } else {
                flow.stats.packets_rev += 1;
                flow.stats.bytes_rev += pkt_bytes;
            }
            flow.last_seen = packet.timestamp;

            if canonical.protocol == L4Protocol::Tcp {
                if let Some(ref tcp) = packet.tcp {
                    if let Some((old, new)) = self.tcp_state_machine(flow, tcp.flags, is_forward) {
                        if old == TcpState::SynSent && new == TcpState::SynReceived {
                            if let Some(aux) = self.tcp_aux.get(&canonical) {
                                if let Some(syn_ts) = aux.syn_timestamp {
                                    flow.rtt = packet.timestamp.duration_since(syn_ts).ok();
                                }
                            }
                        }
                        events.push(FlowEvent::StateChange {
                            key: canonical,
                            old,
                            new,
                        });
                    }

                    if self.detect_retransmission(&canonical, tcp.seq, is_forward) {
                        if is_forward {
                            flow.stats.retransmissions_fwd += 1;
                        } else {
                            flow.stats.retransmissions_rev += 1;
                        }
                    }
                }
            }
        }

        if is_new {
            debug!(%canonical, "new flow");
            events.push(FlowEvent::New(canonical));
        } else {
            events.push(FlowEvent::Updated(canonical));
        }

        for ev in &events {
            let _ = self.event_tx.try_send(ev.clone());
        }

        events
    }

    pub fn tick(&self) -> Vec<FlowEvent> {
        let mut all_expired = Vec::new();

        let tcp_expired = self.table.expire_idle(self.tcp_timeout);
        let udp_expired = self.table.expire_idle(self.udp_timeout);
        let icmp_expired = self.table.expire_idle(self.icmp_timeout);

        for flow in tcp_expired
            .into_iter()
            .chain(udp_expired)
            .chain(icmp_expired)
        {
            self.tcp_aux.remove(&flow.key);
            let ev = FlowEvent::Expired(flow);
            let _ = self.event_tx.try_send(ev.clone());
            all_expired.push(ev);
        }

        all_expired
    }

    fn tcp_state_machine(
        &self,
        flow: &mut Flow,
        flags: TcpFlags,
        is_forward: bool,
    ) -> Option<(TcpState, TcpState)> {
        let old = flow.state;
        let new = match old {
            TcpState::New if flags.contains(TcpFlags::SYN) && !flags.contains(TcpFlags::ACK) => {
                self.tcp_aux.entry(flow.key).or_insert_with(|| TcpAuxState {
                    max_seq_fwd: 0,
                    max_seq_rev: 0,
                    syn_timestamp: Some(flow.last_seen),
                });
                TcpState::SynSent
            }
            TcpState::SynSent
                if !is_forward
                    && flags.contains(TcpFlags::SYN)
                    && flags.contains(TcpFlags::ACK) =>
            {
                TcpState::SynReceived
            }
            TcpState::SynReceived if flags.contains(TcpFlags::ACK) => TcpState::Established,
            TcpState::Established if flags.contains(TcpFlags::FIN) => TcpState::FinWait,
            TcpState::Established if flags.contains(TcpFlags::RST) => TcpState::Reset,
            TcpState::FinWait if !is_forward && flags.contains(TcpFlags::FIN) => {
                TcpState::CloseWait
            }
            TcpState::CloseWait if flags.contains(TcpFlags::ACK) => TcpState::Closed,
            _ if flags.contains(TcpFlags::RST)
                && !matches!(old, TcpState::New | TcpState::Reset | TcpState::Closed) =>
            {
                TcpState::Reset
            }
            _ => return None,
        };

        flow.state = new;
        Some((old, new))
    }

    fn detect_retransmission(&self, canonical_key: &FlowKey, seq: u32, is_forward: bool) -> bool {
        let mut aux = self
            .tcp_aux
            .entry(*canonical_key)
            .or_insert_with(|| TcpAuxState {
                max_seq_fwd: 0,
                max_seq_rev: 0,
                syn_timestamp: None,
            });

        let max_seq = if is_forward {
            &mut aux.max_seq_fwd
        } else {
            &mut aux.max_seq_rev
        };

        if *max_seq == 0 {
            *max_seq = seq;
            return false;
        }

        let is_retransmit = seq != *max_seq && seq.wrapping_sub(*max_seq) > (u32::MAX / 2);

        if !is_retransmit {
            *max_seq = seq;
        }

        is_retransmit
    }
}

fn packet_src_ip(pkt: &DecodedPacket) -> Option<std::net::IpAddr> {
    if let Some(ref v4) = pkt.ipv4 {
        return Some(std::net::IpAddr::V4(v4.src_ip));
    }
    if let Some(ref v6) = pkt.ipv6 {
        return Some(std::net::IpAddr::V6(v6.src_ip));
    }
    None
}
