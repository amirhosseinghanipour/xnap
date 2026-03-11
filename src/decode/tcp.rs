use byteorder::{BigEndian, ByteOrder};

use crate::{TcpFlags, TcpHeader, TcpOption};

use super::{DecodeError, Result};

const TCP_MIN_HEADER_LEN: usize = 20;

pub fn parse_tcp(data: &[u8], ip_payload_len: usize) -> Result<TcpHeader> {
    if data.len() < TCP_MIN_HEADER_LEN {
        return Err(DecodeError::Truncated {
            needed: TCP_MIN_HEADER_LEN,
            available: data.len(),
        });
    }

    let src_port = BigEndian::read_u16(&data[0..2]);
    let dst_port = BigEndian::read_u16(&data[2..4]);
    let seq = BigEndian::read_u32(&data[4..8]);
    let ack = BigEndian::read_u32(&data[8..12]);

    let offset_and_flags = BigEndian::read_u16(&data[12..14]);
    let data_offset = (offset_and_flags >> 12) as u8;
    let raw_flags = offset_and_flags & 0x01FF;
    let flags = TcpFlags::from_bits_truncate(raw_flags);

    let header_len = (data_offset as usize) * 4;
    if header_len < TCP_MIN_HEADER_LEN {
        return Err(DecodeError::InvalidHeader(format!(
            "TCP data offset {data_offset} implies header length {header_len} < 20"
        )));
    }
    if data.len() < header_len {
        return Err(DecodeError::Truncated {
            needed: header_len,
            available: data.len(),
        });
    }

    let window = BigEndian::read_u16(&data[14..16]);
    let checksum = BigEndian::read_u16(&data[16..18]);
    let urgent_ptr = BigEndian::read_u16(&data[18..20]);

    let options = if header_len > TCP_MIN_HEADER_LEN {
        parse_tcp_options(&data[TCP_MIN_HEADER_LEN..header_len])
    } else {
        Vec::new()
    };

    let payload_offset = header_len;
    let payload_len = ip_payload_len.saturating_sub(header_len);

    Ok(TcpHeader {
        src_port,
        dst_port,
        seq,
        ack,
        data_offset,
        flags,
        window,
        checksum,
        urgent_ptr,
        options,
        payload_offset,
        payload_len,
    })
}

fn parse_tcp_options(data: &[u8]) -> Vec<TcpOption> {
    let mut options = Vec::new();
    let mut i = 0;

    while i < data.len() {
        let kind = data[i];
        match kind {
            0 => {
                options.push(TcpOption::EndOfList);
                break;
            }
            1 => {
                options.push(TcpOption::Nop);
                i += 1;
            }
            _ => {
                if i + 1 >= data.len() {
                    break;
                }
                let len = data[i + 1] as usize;
                if len < 2 || i + len > data.len() {
                    break;
                }
                let opt_data = &data[i + 2..i + len];
                let opt = match kind {
                    2 if opt_data.len() == 2 => TcpOption::Mss(BigEndian::read_u16(opt_data)),
                    3 if opt_data.len() == 1 => TcpOption::WindowScale(opt_data[0]),
                    4 if len == 2 => TcpOption::SackPermitted,
                    5 if opt_data.len() >= 8 && opt_data.len() % 8 == 0 => {
                        let blocks = opt_data
                            .chunks_exact(8)
                            .map(|c| (BigEndian::read_u32(&c[0..4]), BigEndian::read_u32(&c[4..8])))
                            .collect();
                        TcpOption::Sack(blocks)
                    }
                    8 if opt_data.len() == 8 => TcpOption::Timestamp {
                        tsval: BigEndian::read_u32(&opt_data[0..4]),
                        tsecr: BigEndian::read_u32(&opt_data[4..8]),
                    },
                    _ => TcpOption::Unknown {
                        kind,
                        data: opt_data.to_vec(),
                    },
                };
                options.push(opt);
                i += len;
            }
        }
    }

    options
}
