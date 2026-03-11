pub mod arp;
pub mod dns;
pub mod ethernet;
pub mod http;
pub mod icmp;
pub mod ipv4;
pub mod ipv6;
pub mod tcp;
pub mod tls;
pub mod udp;

use std::net::IpAddr;
use std::time::SystemTime;

use bytes::Bytes;
use thiserror::Error;

use crate::*;

#[derive(Debug, Error)]
pub enum DecodeError {
    #[error("packet truncated: needed {needed} bytes, got {available}")]
    Truncated { needed: usize, available: usize },
    #[error("invalid header: {0}")]
    InvalidHeader(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
}

pub type Result<T> = std::result::Result<T, DecodeError>;

pub fn decode_packet(
    data: Bytes,
    timestamp: SystemTime,
    orig_len: u32,
) -> anyhow::Result<DecodedPacket> {
    let mut pkt = DecodedPacket {
        timestamp,
        orig_len,
        ethernet: None,
        arp: None,
        ipv4: None,
        ipv6: None,
        tcp: None,
        udp: None,
        icmp: None,
        l7_protocol: None,
        dns: None,
        tls: None,
        http: None,
        flow_key: None,
        payload_offset: None,
        raw_data: data.clone(),
    };
    let data: &[u8] = &data;

    let (eth, mut offset) = ethernet::parse_ethernet(data)?;
    let ether_type = eth.ether_type;
    let vlan_id = eth.vlan_tags.first().map(|v| v.vlan_id);
    pkt.ethernet = Some(eth);

    match ether_type {
        0x0806 => {
            if let Ok(arp) = arp::parse_arp(&data[offset..]) {
                pkt.arp = Some(arp);
            }
            return Ok(pkt);
        }
        0x0800 => {
            let ip_data = &data[offset..];
            let (ip_hdr, ip_hdr_len) = match ipv4::parse_ipv4(ip_data) {
                Ok(v) => v,
                Err(_) => return Ok(pkt),
            };
            let ip_payload_len = (ip_hdr.total_length as usize).saturating_sub(ip_hdr_len);
            let protocol = ip_hdr.protocol;
            let src_ip = IpAddr::V4(ip_hdr.src_ip);
            let dst_ip = IpAddr::V4(ip_hdr.dst_ip);
            pkt.ipv4 = Some(ip_hdr);
            offset += ip_hdr_len;

            parse_transport(
                &mut pkt,
                data,
                offset,
                protocol,
                ip_payload_len,
                src_ip,
                dst_ip,
                vlan_id,
            );
        }
        0x86DD => {
            let ip_data = &data[offset..];
            let (ip_hdr, final_nh, transport_offset) = match ipv6::parse_ipv6(ip_data) {
                Ok(v) => v,
                Err(_) => return Ok(pkt),
            };
            let ip_payload_len =
                (ip_hdr.payload_length as usize).saturating_sub(transport_offset - 40);
            let src_ip = IpAddr::V6(ip_hdr.src_ip);
            let dst_ip = IpAddr::V6(ip_hdr.dst_ip);
            pkt.ipv6 = Some(ip_hdr);
            offset += transport_offset;

            parse_transport(
                &mut pkt,
                data,
                offset,
                final_nh,
                ip_payload_len,
                src_ip,
                dst_ip,
                vlan_id,
            );
        }
        _ => {}
    }

    Ok(pkt)
}

#[allow(clippy::too_many_arguments)]
fn parse_transport(
    pkt: &mut DecodedPacket,
    data: &[u8],
    offset: usize,
    protocol: u8,
    ip_payload_len: usize,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    vlan_id: Option<u16>,
) {
    let transport_data = &data[offset..];
    let mut src_port: u16 = 0;
    let mut dst_port: u16 = 0;
    let mut payload_start: Option<usize> = None;
    let mut payload_len: usize = 0;

    let l4 = match protocol {
        6 => {
            if let Ok(tcp_hdr) = tcp::parse_tcp(transport_data, ip_payload_len) {
                src_port = tcp_hdr.src_port;
                dst_port = tcp_hdr.dst_port;
                payload_start = Some(offset + tcp_hdr.payload_offset);
                payload_len = tcp_hdr.payload_len;
                pkt.tcp = Some(tcp_hdr);
            }
            L4Protocol::Tcp
        }
        17 => {
            if let Ok(udp_hdr) = udp::parse_udp(transport_data) {
                src_port = udp_hdr.src_port;
                dst_port = udp_hdr.dst_port;
                payload_start = Some(offset + udp_hdr.payload_offset);
                payload_len = udp_hdr.payload_len;
                pkt.udp = Some(udp_hdr);
            }
            L4Protocol::Udp
        }
        1 => {
            if let Ok(icmp_hdr) = icmp::parse_icmp(transport_data) {
                pkt.icmp = Some(icmp_hdr);
            }
            L4Protocol::Icmp
        }
        58 => {
            if let Ok(icmp_hdr) = icmp::parse_icmp(transport_data) {
                pkt.icmp = Some(icmp_hdr);
            }
            L4Protocol::Icmpv6
        }
        other => L4Protocol::Other(other),
    };

    pkt.flow_key = Some(FlowKey {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol: l4,
        vlan_id,
    });

    if let Some(start) = payload_start {
        if payload_len > 0 && start < data.len() {
            pkt.payload_offset = Some(start);
            let app_data = &data[start..data.len().min(start + payload_len)];
            detect_l7(pkt, app_data, src_port, dst_port);
        }
    }
}

fn detect_l7(pkt: &mut DecodedPacket, payload: &[u8], src_port: u16, dst_port: u16) {
    if payload.is_empty() {
        return;
    }

    if src_port == 53 || dst_port == 53 {
        if let Ok(dns_msg) = dns::parse_dns(payload) {
            pkt.dns = Some(dns_msg);
            pkt.l7_protocol = Some(L7Protocol::Dns);
            return;
        }
    }

    if payload[0] == 22 {
        if let Ok(tls_info) = tls::parse_tls(payload) {
            pkt.tls = Some(tls_info);
            pkt.l7_protocol = Some(L7Protocol::Tls);
            return;
        }
    }

    if is_http_start(payload) {
        if let Ok(http_info) = http::parse_http(payload) {
            pkt.http = Some(http_info);
            pkt.l7_protocol = Some(L7Protocol::Http);
        }
    }
}

fn is_http_start(data: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"PATCH ",
        b"HEAD ",
        b"OPTIONS ",
        b"CONNECT ",
        b"TRACE ",
        b"HTTP/",
    ];
    for m in METHODS {
        if data.len() >= m.len() && &data[..m.len()] == *m {
            return true;
        }
    }
    false
}
