use byteorder::{BigEndian, ByteOrder};
use std::net::Ipv4Addr;

use crate::Ipv4Header;

use super::{DecodeError, Result};

const IPV4_MIN_HEADER_LEN: usize = 20;

pub fn parse_ipv4(data: &[u8]) -> Result<(Ipv4Header, usize)> {
    if data.len() < IPV4_MIN_HEADER_LEN {
        return Err(DecodeError::Truncated {
            needed: IPV4_MIN_HEADER_LEN,
            available: data.len(),
        });
    }

    let version_ihl = data[0];
    let version = version_ihl >> 4;
    let ihl = version_ihl & 0x0F;

    if version != 4 {
        return Err(DecodeError::InvalidHeader(format!(
            "IPv4 version field is {version}, expected 4"
        )));
    }
    if ihl < 5 {
        return Err(DecodeError::InvalidHeader(format!(
            "IPv4 IHL is {ihl}, minimum is 5"
        )));
    }

    let header_len = (ihl as usize) * 4;
    if data.len() < header_len {
        return Err(DecodeError::Truncated {
            needed: header_len,
            available: data.len(),
        });
    }

    let dscp_ecn = data[1];
    let dscp = dscp_ecn >> 2;
    let ecn = dscp_ecn & 0x03;
    let total_length = BigEndian::read_u16(&data[2..4]);
    let identification = BigEndian::read_u16(&data[4..6]);
    let flags_frag = BigEndian::read_u16(&data[6..8]);
    let flags = (flags_frag >> 13) as u8;
    let fragment_offset = flags_frag & 0x1FFF;
    let ttl = data[8];
    let protocol = data[9];
    let checksum = BigEndian::read_u16(&data[10..12]);
    let src_ip = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    let dst_ip = Ipv4Addr::new(data[16], data[17], data[18], data[19]);
    let options_len = header_len - IPV4_MIN_HEADER_LEN;

    Ok((
        Ipv4Header {
            version,
            ihl,
            dscp,
            ecn,
            total_length,
            identification,
            flags,
            fragment_offset,
            ttl,
            protocol,
            checksum,
            src_ip,
            dst_ip,
            options_len,
        },
        header_len,
    ))
}
