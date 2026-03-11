use byteorder::{BigEndian, ByteOrder};

use crate::IcmpHeader;

use super::{DecodeError, Result};

const ICMP_MIN_LEN: usize = 8;

pub fn parse_icmp(data: &[u8]) -> Result<IcmpHeader> {
    if data.len() < 4 {
        return Err(DecodeError::Truncated {
            needed: 4,
            available: data.len(),
        });
    }

    let icmp_type = data[0];
    let code = data[1];
    let checksum = BigEndian::read_u16(&data[2..4]);

    let payload_offset = if data.len() >= ICMP_MIN_LEN {
        ICMP_MIN_LEN
    } else {
        4
    };

    Ok(IcmpHeader {
        icmp_type,
        code,
        checksum,
        payload_offset,
    })
}
