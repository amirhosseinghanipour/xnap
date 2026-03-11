use byteorder::{BigEndian, ByteOrder};
use std::net::Ipv6Addr;

use crate::Ipv6Header;

use super::{DecodeError, Result};

const IPV6_HEADER_LEN: usize = 40;

pub fn parse_ipv6(data: &[u8]) -> Result<(Ipv6Header, u8, usize)> {
    if data.len() < IPV6_HEADER_LEN {
        return Err(DecodeError::Truncated {
            needed: IPV6_HEADER_LEN,
            available: data.len(),
        });
    }

    let first_word = BigEndian::read_u32(&data[0..4]);
    let version = (first_word >> 28) as u8;
    let traffic_class = ((first_word >> 20) & 0xFF) as u8;
    let flow_label = first_word & 0x000F_FFFF;

    if version != 6 {
        return Err(DecodeError::InvalidHeader(format!(
            "IPv6 version field is {version}, expected 6"
        )));
    }

    let payload_length = BigEndian::read_u16(&data[4..6]);
    let next_header = data[6];
    let hop_limit = data[7];

    let src_bytes: [u8; 16] = data[8..24].try_into().map_err(|_| DecodeError::Truncated {
        needed: 24,
        available: data.len(),
    })?;
    let dst_bytes: [u8; 16] = data[24..40]
        .try_into()
        .map_err(|_| DecodeError::Truncated {
            needed: 40,
            available: data.len(),
        })?;

    let header = Ipv6Header {
        version,
        traffic_class,
        flow_label,
        payload_length,
        next_header,
        hop_limit,
        src_ip: Ipv6Addr::from(src_bytes),
        dst_ip: Ipv6Addr::from(dst_bytes),
    };

    let (final_nh, offset) = walk_extension_headers(data, IPV6_HEADER_LEN, next_header)?;
    Ok((header, final_nh, offset))
}

fn walk_extension_headers(
    data: &[u8],
    mut offset: usize,
    mut next_header: u8,
) -> Result<(u8, usize)> {
    loop {
        match next_header {
            0 | 43 | 60 => {
                if data.len() < offset + 2 {
                    return Err(DecodeError::Truncated {
                        needed: offset + 2,
                        available: data.len(),
                    });
                }
                next_header = data[offset];
                let ext_len = (data[offset + 1] as usize + 1) * 8;
                if data.len() < offset + ext_len {
                    return Err(DecodeError::Truncated {
                        needed: offset + ext_len,
                        available: data.len(),
                    });
                }
                offset += ext_len;
            }
            44 => {
                if data.len() < offset + 8 {
                    return Err(DecodeError::Truncated {
                        needed: offset + 8,
                        available: data.len(),
                    });
                }
                next_header = data[offset];
                offset += 8;
            }
            _ => return Ok((next_header, offset)),
        }
    }
}
