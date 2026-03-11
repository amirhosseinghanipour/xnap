pub mod capture;
pub mod config;
pub mod decode;
pub mod enrich;
pub mod flow;
pub mod identity;
pub mod policy;
pub mod query;
pub mod store;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub struct RawPacket {
    pub timestamp: SystemTime,
    pub if_index: u32,
    pub if_name: Option<String>,
    pub orig_len: u32,
    pub snap_len: u32,
    pub hw_vlan: Option<u16>,
    pub data: Bytes,
    pub link_type: u32,
}

impl fmt::Debug for RawPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawPacket")
            .field("timestamp", &self.timestamp)
            .field("if_index", &self.if_index)
            .field("orig_len", &self.orig_len)
            .field("snap_len", &self.snap_len)
            .field("data_len", &self.data.len())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum L3Protocol {
    IPv4,
    IPv6,
    Arp,
    Other(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum L4Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Sctp,
    Other(u8),
}

impl fmt::Display for L4Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => write!(f, "TCP"),
            Self::Udp => write!(f, "UDP"),
            Self::Icmp => write!(f, "ICMP"),
            Self::Icmpv6 => write!(f, "ICMPv6"),
            Self::Sctp => write!(f, "SCTP"),
            Self::Other(n) => write!(f, "proto({n})"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum L7Protocol {
    Dns,
    Tls,
    Http,
    Quic,
    Ssh,
    Smtp,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowKey {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: L4Protocol,
    pub vlan_id: Option<u16>,
}

impl FlowKey {
    pub fn canonical(&self) -> Self {
        if (self.src_ip, self.src_port) <= (self.dst_ip, self.dst_port) {
            *self
        } else {
            FlowKey {
                src_ip: self.dst_ip,
                dst_ip: self.src_ip,
                src_port: self.dst_port,
                dst_port: self.src_port,
                protocol: self.protocol,
                vlan_id: self.vlan_id,
            }
        }
    }
}

impl fmt::Display for FlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{} → {}:{} [{}]",
            self.src_ip, self.src_port, self.dst_ip, self.dst_port, self.protocol
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TcpState {
    New,
    SynSent,
    SynReceived,
    Established,
    FinWait,
    CloseWait,
    Closed,
    Reset,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowStats {
    pub packets_fwd: u64,
    pub packets_rev: u64,
    pub bytes_fwd: u64,
    pub bytes_rev: u64,
    pub retransmissions_fwd: u32,
    pub retransmissions_rev: u32,
}

impl Default for FlowStats {
    fn default() -> Self {
        Self {
            packets_fwd: 0,
            packets_rev: 0,
            bytes_fwd: 0,
            bytes_rev: 0,
            retransmissions_fwd: 0,
            retransmissions_rev: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Flow {
    pub id: uuid::Uuid,
    pub key: FlowKey,
    pub state: TcpState,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
    pub stats: FlowStats,
    pub rtt: Option<Duration>,
    pub enrichment: FlowEnrichment,
    pub process: Option<ProcessInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FlowEnrichment {
    pub dns_name: Option<String>,
    pub server_name_indication: Option<String>,
    pub tls_version: Option<String>,
    pub ja3_hash: Option<String>,
    pub ja3s_hash: Option<String>,
    pub ja4_hash: Option<String>,
    pub cert_subject: Option<String>,
    pub cert_issuer: Option<String>,
    pub cert_fingerprint: Option<String>,
    pub src_geo: Option<GeoInfo>,
    pub dst_geo: Option<GeoInfo>,
    pub http_host: Option<String>,
    pub http_method: Option<String>,
    pub http_uri: Option<String>,
    pub http_user_agent: Option<String>,
    pub detected_app: Option<L7Protocol>,
    pub os_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoInfo {
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: String,
    pub exe_path: Option<String>,
    pub exe_hash: Option<String>,
    pub cmdline: Option<String>,
    pub container_id: Option<String>,
    pub cgroup: Option<String>,
    pub username: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CaptureStats {
    pub packets_received: u64,
    pub packets_dropped: u64,
    pub packets_if_dropped: u64,
    pub bytes_received: u64,
}

impl fmt::Display for CaptureStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let drop_pct = if self.packets_received > 0 {
            (self.packets_dropped as f64 / self.packets_received as f64) * 100.0
        } else {
            0.0
        };
        write!(
            f,
            "recv={} drop={} ({:.2}%) if_drop={} bytes={}",
            self.packets_received,
            self.packets_dropped,
            drop_pct,
            self.packets_if_dropped,
            self.bytes_received,
        )
    }
}

#[derive(Debug, Clone)]
pub struct EthernetHeader {
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub ether_type: u16,
    pub vlan_tags: Vec<VlanTag>,
}

#[derive(Debug, Clone, Copy)]
pub struct VlanTag {
    pub priority: u8,
    pub dei: bool,
    pub vlan_id: u16,
    pub tpid: u16,
}

#[derive(Debug, Clone)]
pub struct Ipv4Header {
    pub version: u8,
    pub ihl: u8,
    pub dscp: u8,
    pub ecn: u8,
    pub total_length: u16,
    pub identification: u16,
    pub flags: u8,
    pub fragment_offset: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub options_len: usize,
}

#[derive(Debug, Clone)]
pub struct Ipv6Header {
    pub version: u8,
    pub traffic_class: u8,
    pub flow_label: u32,
    pub payload_length: u16,
    pub next_header: u8,
    pub hop_limit: u8,
    pub src_ip: Ipv6Addr,
    pub dst_ip: Ipv6Addr,
}

#[derive(Debug, Clone)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_offset: u8,
    pub flags: TcpFlags,
    pub window: u16,
    pub checksum: u16,
    pub urgent_ptr: u16,
    pub options: Vec<TcpOption>,
    pub payload_offset: usize,
    pub payload_len: usize,
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct TcpFlags: u16 {
        const FIN = 0x001;
        const SYN = 0x002;
        const RST = 0x004;
        const PSH = 0x008;
        const ACK = 0x010;
        const URG = 0x020;
        const ECE = 0x040;
        const CWR = 0x080;
        const NS  = 0x100;
    }
}

impl Serialize for TcpFlags {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.bits().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TcpFlags {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bits = u16::deserialize(deserializer)?;
        TcpFlags::from_bits(bits)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid TcpFlags bits: {bits:#x}")))
    }
}

#[derive(Debug, Clone)]
pub enum TcpOption {
    Mss(u16),
    WindowScale(u8),
    SackPermitted,
    Sack(Vec<(u32, u32)>),
    Timestamp { tsval: u32, tsecr: u32 },
    Nop,
    EndOfList,
    Unknown { kind: u8, data: Vec<u8> },
}

#[derive(Debug, Clone)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
    pub checksum: u16,
    pub payload_offset: usize,
    pub payload_len: usize,
}

#[derive(Debug, Clone)]
pub struct IcmpHeader {
    pub icmp_type: u8,
    pub code: u8,
    pub checksum: u16,
    pub payload_offset: usize,
}

#[derive(Debug, Clone)]
pub struct ArpPacket {
    pub hw_type: u16,
    pub proto_type: u16,
    pub operation: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
    pub target_mac: [u8; 6],
    pub target_ip: Ipv4Addr,
}

#[derive(Debug, Clone)]
pub struct DecodedPacket {
    pub timestamp: SystemTime,
    pub orig_len: u32,
    pub ethernet: Option<EthernetHeader>,
    pub arp: Option<ArpPacket>,
    pub ipv4: Option<Ipv4Header>,
    pub ipv6: Option<Ipv6Header>,
    pub tcp: Option<TcpHeader>,
    pub udp: Option<UdpHeader>,
    pub icmp: Option<IcmpHeader>,
    pub l7_protocol: Option<L7Protocol>,
    pub dns: Option<decode::dns::DnsMessage>,
    pub tls: Option<decode::tls::TlsInfo>,
    pub http: Option<decode::http::HttpInfo>,
    pub flow_key: Option<FlowKey>,
    pub payload_offset: Option<usize>,
    pub raw_data: Bytes,
}
