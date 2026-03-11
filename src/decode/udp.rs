use byteorder::{BigEndian, ByteOrder};

use crate::UdpHeader;

use super::{DecodeError, Result};

const UDP_HEADER_LEN: usize = 8;

pub fn parse_udp(data: &[u8]) -> Result<UdpHeader> {
    if data.len() < UDP_HEADER_LEN {
        return Err(DecodeError::Truncated {
            needed: UDP_HEADER_LEN,
            available: data.len(),
        });
    }

    let src_port = BigEndian::read_u16(&data[0..2]);
    let dst_port = BigEndian::read_u16(&data[2..4]);
    let length = BigEndian::read_u16(&data[4..6]);
    let checksum = BigEndian::read_u16(&data[6..8]);

    let payload_len = (length as usize)
        .saturating_sub(UDP_HEADER_LEN)
        .min(data.len().saturating_sub(UDP_HEADER_LEN));

    Ok(UdpHeader {
        src_port,
        dst_port,
        length,
        checksum,
        payload_offset: UDP_HEADER_LEN,
        payload_len,
    })
}
