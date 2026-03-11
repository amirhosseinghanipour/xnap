use byteorder::{BigEndian, ByteOrder};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

use super::{DecodeError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsMessage {
    pub id: u16,
    pub is_response: bool,
    pub opcode: u8,
    pub rcode: u8,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
    pub authorities: Vec<DnsRecord>,
    pub additionals: Vec<DnsRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub rdata: DnsRdata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DnsRdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Mx {
        preference: u16,
        exchange: String,
    },
    Ns(String),
    Ptr(String),
    Txt(String),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Soa {
        mname: String,
        rname: String,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Other(Vec<u8>),
}

const DNS_HEADER_LEN: usize = 12;

pub fn parse_dns(data: &[u8]) -> Result<DnsMessage> {
    if data.len() < DNS_HEADER_LEN {
        return Err(DecodeError::Truncated {
            needed: DNS_HEADER_LEN,
            available: data.len(),
        });
    }

    let id = BigEndian::read_u16(&data[0..2]);
    let flags = BigEndian::read_u16(&data[2..4]);
    let is_response = (flags >> 15) & 1 == 1;
    let opcode = ((flags >> 11) & 0x0F) as u8;
    let rcode = (flags & 0x0F) as u8;

    let qd_count = BigEndian::read_u16(&data[4..6]) as usize;
    let an_count = BigEndian::read_u16(&data[6..8]) as usize;
    let ns_count = BigEndian::read_u16(&data[8..10]) as usize;
    let ar_count = BigEndian::read_u16(&data[10..12]) as usize;

    let mut offset = DNS_HEADER_LEN;

    let mut questions = Vec::with_capacity(qd_count);
    for _ in 0..qd_count {
        let (name, new_offset) = read_dns_name(data, offset)?;
        offset = new_offset;
        if offset + 4 > data.len() {
            return Err(DecodeError::Truncated {
                needed: offset + 4,
                available: data.len(),
            });
        }
        let qtype = BigEndian::read_u16(&data[offset..]);
        let qclass = BigEndian::read_u16(&data[offset + 2..]);
        offset += 4;
        questions.push(DnsQuestion {
            name,
            qtype,
            qclass,
        });
    }

    let mut answers = Vec::with_capacity(an_count);
    for _ in 0..an_count {
        let (record, new_offset) = read_dns_record(data, offset)?;
        offset = new_offset;
        answers.push(record);
    }

    let mut authorities = Vec::with_capacity(ns_count);
    for _ in 0..ns_count {
        let (record, new_offset) = read_dns_record(data, offset)?;
        offset = new_offset;
        authorities.push(record);
    }

    let mut additionals = Vec::with_capacity(ar_count);
    for _ in 0..ar_count {
        let (record, new_offset) = read_dns_record(data, offset)?;
        offset = new_offset;
        additionals.push(record);
    }

    Ok(DnsMessage {
        id,
        is_response,
        opcode,
        rcode,
        questions,
        answers,
        authorities,
        additionals,
    })
}

fn read_dns_record(data: &[u8], offset: usize) -> Result<(DnsRecord, usize)> {
    let (name, mut offset) = read_dns_name(data, offset)?;

    if offset + 10 > data.len() {
        return Err(DecodeError::Truncated {
            needed: offset + 10,
            available: data.len(),
        });
    }

    let rtype = BigEndian::read_u16(&data[offset..]);
    let rclass = BigEndian::read_u16(&data[offset + 2..]);
    let ttl = BigEndian::read_u32(&data[offset + 4..]);
    let rdlength = BigEndian::read_u16(&data[offset + 8..]) as usize;
    offset += 10;

    if offset + rdlength > data.len() {
        return Err(DecodeError::Truncated {
            needed: offset + rdlength,
            available: data.len(),
        });
    }

    let rdata_slice = &data[offset..offset + rdlength];
    let rdata = parse_rdata(data, offset, rtype, rdlength, rdata_slice)?;
    offset += rdlength;

    Ok((
        DnsRecord {
            name,
            rtype,
            rclass,
            ttl,
            rdata,
        },
        offset,
    ))
}

fn parse_rdata(
    packet: &[u8],
    rdata_offset: usize,
    rtype: u16,
    rdlength: usize,
    rdata: &[u8],
) -> Result<DnsRdata> {
    match rtype {
        1 => {
            if rdlength != 4 {
                return Ok(DnsRdata::Other(rdata.to_vec()));
            }
            Ok(DnsRdata::A(Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            )))
        }
        28 => {
            if rdlength != 16 {
                return Ok(DnsRdata::Other(rdata.to_vec()));
            }
            let bytes: [u8; 16] = rdata.try_into().unwrap();
            Ok(DnsRdata::Aaaa(Ipv6Addr::from(bytes)))
        }
        5 => {
            let (name, _) = read_dns_name(packet, rdata_offset)?;
            Ok(DnsRdata::Cname(name))
        }
        2 => {
            let (name, _) = read_dns_name(packet, rdata_offset)?;
            Ok(DnsRdata::Ns(name))
        }
        12 => {
            let (name, _) = read_dns_name(packet, rdata_offset)?;
            Ok(DnsRdata::Ptr(name))
        }
        15 => {
            if rdlength < 3 {
                return Ok(DnsRdata::Other(rdata.to_vec()));
            }
            let preference = BigEndian::read_u16(rdata);
            let (exchange, _) = read_dns_name(packet, rdata_offset + 2)?;
            Ok(DnsRdata::Mx {
                preference,
                exchange,
            })
        }
        16 => {
            let mut txt = String::new();
            let mut pos = 0;
            while pos < rdlength {
                if pos >= rdata.len() {
                    break;
                }
                let txt_len = rdata[pos] as usize;
                pos += 1;
                if pos + txt_len > rdata.len() {
                    break;
                }
                if !txt.is_empty() {
                    txt.push(' ');
                }
                txt.push_str(&String::from_utf8_lossy(&rdata[pos..pos + txt_len]));
                pos += txt_len;
            }
            Ok(DnsRdata::Txt(txt))
        }
        33 => {
            if rdlength < 7 {
                return Ok(DnsRdata::Other(rdata.to_vec()));
            }
            let priority = BigEndian::read_u16(rdata);
            let weight = BigEndian::read_u16(&rdata[2..]);
            let port = BigEndian::read_u16(&rdata[4..]);
            let (target, _) = read_dns_name(packet, rdata_offset + 6)?;
            Ok(DnsRdata::Srv {
                priority,
                weight,
                port,
                target,
            })
        }
        6 => {
            let (mname, off) = read_dns_name(packet, rdata_offset)?;
            let (rname, off) = read_dns_name(packet, off)?;
            if off + 20 > packet.len() {
                return Ok(DnsRdata::Other(rdata.to_vec()));
            }
            let serial = BigEndian::read_u32(&packet[off..]);
            let refresh = BigEndian::read_u32(&packet[off + 4..]);
            let retry = BigEndian::read_u32(&packet[off + 8..]);
            let expire = BigEndian::read_u32(&packet[off + 12..]);
            let minimum = BigEndian::read_u32(&packet[off + 16..]);
            Ok(DnsRdata::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            })
        }
        _ => Ok(DnsRdata::Other(rdata.to_vec())),
    }
}

fn read_dns_name(data: &[u8], mut offset: usize) -> Result<(String, usize)> {
    let mut parts: Vec<String> = Vec::new();
    let mut jumped = false;
    let mut return_offset = 0;
    let mut pointer_count = 0;

    loop {
        if offset >= data.len() {
            return Err(DecodeError::Truncated {
                needed: offset + 1,
                available: data.len(),
            });
        }

        let len_byte = data[offset];

        if len_byte == 0 {
            if !jumped {
                return_offset = offset + 1;
            }
            break;
        }

        if (len_byte & 0xC0) == 0xC0 {
            if offset + 1 >= data.len() {
                return Err(DecodeError::Truncated {
                    needed: offset + 2,
                    available: data.len(),
                });
            }
            if !jumped {
                return_offset = offset + 2;
            }
            let ptr = (((len_byte & 0x3F) as usize) << 8) | (data[offset + 1] as usize);
            offset = ptr;
            jumped = true;
            pointer_count += 1;
            if pointer_count > 64 {
                return Err(DecodeError::InvalidHeader(
                    "DNS name compression loop detected".into(),
                ));
            }
            continue;
        }

        let label_len = len_byte as usize;
        offset += 1;
        if offset + label_len > data.len() {
            return Err(DecodeError::Truncated {
                needed: offset + label_len,
                available: data.len(),
            });
        }
        parts.push(String::from_utf8_lossy(&data[offset..offset + label_len]).into_owned());
        offset += label_len;
    }

    let name = if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join(".")
    };

    Ok((name, return_offset))
}
