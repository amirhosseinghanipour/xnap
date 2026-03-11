use byteorder::{BigEndian, ByteOrder};
use std::net::Ipv4Addr;

use crate::ArpPacket;

use super::{DecodeError, Result};

const ARP_ETH_IPV4_LEN: usize = 28;

pub fn parse_arp(data: &[u8]) -> Result<ArpPacket> {
    if data.len() < 8 {
        return Err(DecodeError::Truncated {
            needed: 8,
            available: data.len(),
        });
    }

    let hw_type = BigEndian::read_u16(&data[0..2]);
    let proto_type = BigEndian::read_u16(&data[2..4]);
    let hw_len = data[4];
    let proto_len = data[5];

    if hw_len != 6 || proto_len != 4 {
        return Err(DecodeError::Unsupported(format!(
            "ARP hw_len={hw_len} proto_len={proto_len} (only Ethernet/IPv4 supported)"
        )));
    }

    if data.len() < ARP_ETH_IPV4_LEN {
        return Err(DecodeError::Truncated {
            needed: ARP_ETH_IPV4_LEN,
            available: data.len(),
        });
    }

    let operation = BigEndian::read_u16(&data[6..8]);

    let mut sender_mac = [0u8; 6];
    sender_mac.copy_from_slice(&data[8..14]);
    let sender_ip = Ipv4Addr::new(data[14], data[15], data[16], data[17]);

    let mut target_mac = [0u8; 6];
    target_mac.copy_from_slice(&data[18..24]);
    let target_ip = Ipv4Addr::new(data[24], data[25], data[26], data[27]);

    Ok(ArpPacket {
        hw_type,
        proto_type,
        operation,
        sender_mac,
        sender_ip,
        target_mac,
        target_ip,
    })
}
