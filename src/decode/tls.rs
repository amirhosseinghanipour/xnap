use byteorder::{BigEndian, ByteOrder};
use md5::Digest;
use serde::{Deserialize, Serialize};

use super::{DecodeError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsInfo {
    pub record_version: (u8, u8),
    pub handshake_version: (u8, u8),
    pub sni: Option<String>,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<TlsExtension>,
    pub is_client_hello: bool,
    pub selected_cipher: Option<u16>,
    pub ja3_string: Option<String>,
    pub ja3_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsExtension {
    pub ext_type: u16,
    pub data: Vec<u8>,
}

fn is_grease(val: u16) -> bool {
    let hi = (val >> 8) as u8;
    let lo = (val & 0xFF) as u8;
    hi == lo && (lo & 0x0F) == 0x0A
}

pub fn parse_tls(data: &[u8]) -> Result<TlsInfo> {
    if data.len() < 5 {
        return Err(DecodeError::Truncated {
            needed: 5,
            available: data.len(),
        });
    }

    let content_type = data[0];
    if content_type != 22 {
        return Err(DecodeError::InvalidHeader(format!(
            "TLS content_type is {content_type}, expected 22 (handshake)"
        )));
    }

    let record_major = data[1];
    let record_minor = data[2];
    let record_len = BigEndian::read_u16(&data[3..5]) as usize;

    if data.len() < 5 + record_len {
        return Err(DecodeError::Truncated {
            needed: 5 + record_len,
            available: data.len(),
        });
    }

    let hs_data = &data[5..5 + record_len];

    if hs_data.is_empty() {
        return Err(DecodeError::Truncated {
            needed: 1,
            available: 0,
        });
    }

    let hs_type = hs_data[0];
    if hs_data.len() < 4 {
        return Err(DecodeError::Truncated {
            needed: 4,
            available: hs_data.len(),
        });
    }
    let hs_len =
        ((hs_data[1] as usize) << 16) | ((hs_data[2] as usize) << 8) | (hs_data[3] as usize);
    if hs_data.len() < 4 + hs_len {
        return Err(DecodeError::Truncated {
            needed: 4 + hs_len,
            available: hs_data.len(),
        });
    }

    let body = &hs_data[4..4 + hs_len];

    match hs_type {
        1 => parse_client_hello(body, (record_major, record_minor)),
        2 => parse_server_hello(body, (record_major, record_minor)),
        _ => Err(DecodeError::Unsupported(format!(
            "TLS handshake type {hs_type} not supported"
        ))),
    }
}

fn parse_client_hello(body: &[u8], record_version: (u8, u8)) -> Result<TlsInfo> {
    if body.len() < 34 {
        return Err(DecodeError::Truncated {
            needed: 34,
            available: body.len(),
        });
    }

    let hs_major = body[0];
    let hs_minor = body[1];
    let mut offset = 34;

    if offset >= body.len() {
        return Err(DecodeError::Truncated {
            needed: offset + 1,
            available: body.len(),
        });
    }
    let session_id_len = body[offset] as usize;
    offset += 1 + session_id_len;

    if offset + 2 > body.len() {
        return Err(DecodeError::Truncated {
            needed: offset + 2,
            available: body.len(),
        });
    }
    let cs_len = BigEndian::read_u16(&body[offset..]) as usize;
    offset += 2;
    if offset + cs_len > body.len() {
        return Err(DecodeError::Truncated {
            needed: offset + cs_len,
            available: body.len(),
        });
    }

    let mut cipher_suites = Vec::with_capacity(cs_len / 2);
    let mut i = 0;
    while i + 1 < cs_len {
        cipher_suites.push(BigEndian::read_u16(&body[offset + i..]));
        i += 2;
    }
    offset += cs_len;

    if offset >= body.len() {
        return Err(DecodeError::Truncated {
            needed: offset + 1,
            available: body.len(),
        });
    }
    let comp_len = body[offset] as usize;
    offset += 1 + comp_len;

    let mut extensions = Vec::new();
    let mut sni: Option<String> = None;
    let mut elliptic_curves: Vec<u16> = Vec::new();
    let mut ec_point_formats: Vec<u8> = Vec::new();

    if offset + 2 <= body.len() {
        let ext_total_len = BigEndian::read_u16(&body[offset..]) as usize;
        offset += 2;
        let ext_end = (offset + ext_total_len).min(body.len());

        while offset + 4 <= ext_end {
            let ext_type = BigEndian::read_u16(&body[offset..]);
            let ext_len = BigEndian::read_u16(&body[offset + 2..]) as usize;
            offset += 4;
            if offset + ext_len > ext_end {
                break;
            }
            let ext_data = &body[offset..offset + ext_len];

            if ext_type == 0x0000 && ext_len >= 2 {
                sni = parse_sni(ext_data);
            }

            if ext_type == 0x000a && ext_len >= 2 {
                let list_len = BigEndian::read_u16(ext_data) as usize;
                let mut p = 2;
                while p + 1 < 2 + list_len && p + 1 < ext_data.len() {
                    elliptic_curves.push(BigEndian::read_u16(&ext_data[p..]));
                    p += 2;
                }
            }

            if ext_type == 0x000b && !ext_data.is_empty() {
                let fmt_len = ext_data[0] as usize;
                for j in 0..fmt_len {
                    if 1 + j < ext_data.len() {
                        ec_point_formats.push(ext_data[1 + j]);
                    }
                }
            }

            extensions.push(TlsExtension {
                ext_type,
                data: ext_data.to_vec(),
            });

            offset += ext_len;
        }
    }

    let tls_version_decimal = (hs_major as u16) * 256 + (hs_minor as u16);

    let ciphers_str: String = cipher_suites
        .iter()
        .filter(|c| !is_grease(**c))
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join("-");

    let ext_str: String = extensions
        .iter()
        .filter(|e| !is_grease(e.ext_type))
        .map(|e| e.ext_type.to_string())
        .collect::<Vec<_>>()
        .join("-");

    let ec_str: String = elliptic_curves
        .iter()
        .filter(|v| !is_grease(**v))
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("-");

    let ecpf_str: String = ec_point_formats
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("-");

    let ja3_string = format!("{tls_version_decimal},{ciphers_str},{ext_str},{ec_str},{ecpf_str}");

    let mut hasher = md5::Md5::new();
    hasher.update(ja3_string.as_bytes());
    let ja3_hash = format!("{:x}", hasher.finalize());

    Ok(TlsInfo {
        record_version,
        handshake_version: (hs_major, hs_minor),
        sni,
        cipher_suites,
        extensions,
        is_client_hello: true,
        selected_cipher: None,
        ja3_string: Some(ja3_string),
        ja3_hash: Some(ja3_hash),
    })
}

fn parse_server_hello(body: &[u8], record_version: (u8, u8)) -> Result<TlsInfo> {
    if body.len() < 34 {
        return Err(DecodeError::Truncated {
            needed: 34,
            available: body.len(),
        });
    }

    let hs_major = body[0];
    let hs_minor = body[1];
    let mut offset = 34;

    if offset >= body.len() {
        return Err(DecodeError::Truncated {
            needed: offset + 1,
            available: body.len(),
        });
    }
    let session_id_len = body[offset] as usize;
    offset += 1 + session_id_len;

    if offset + 2 > body.len() {
        return Err(DecodeError::Truncated {
            needed: offset + 2,
            available: body.len(),
        });
    }
    let selected_cipher = BigEndian::read_u16(&body[offset..]);
    offset += 2;

    if offset >= body.len() {
        return Err(DecodeError::Truncated {
            needed: offset + 1,
            available: body.len(),
        });
    }
    offset += 1;

    let mut extensions = Vec::new();
    let mut sni: Option<String> = None;

    if offset + 2 <= body.len() {
        let ext_total_len = BigEndian::read_u16(&body[offset..]) as usize;
        offset += 2;
        let ext_end = (offset + ext_total_len).min(body.len());

        while offset + 4 <= ext_end {
            let ext_type = BigEndian::read_u16(&body[offset..]);
            let ext_len = BigEndian::read_u16(&body[offset + 2..]) as usize;
            offset += 4;
            if offset + ext_len > ext_end {
                break;
            }
            let ext_data = &body[offset..offset + ext_len];

            if ext_type == 0x0000 && ext_len >= 2 {
                sni = parse_sni(ext_data);
            }

            extensions.push(TlsExtension {
                ext_type,
                data: ext_data.to_vec(),
            });

            offset += ext_len;
        }
    }

    Ok(TlsInfo {
        record_version,
        handshake_version: (hs_major, hs_minor),
        sni,
        cipher_suites: Vec::new(),
        extensions,
        is_client_hello: false,
        selected_cipher: Some(selected_cipher),
        ja3_string: None,
        ja3_hash: None,
    })
}

fn parse_sni(ext_data: &[u8]) -> Option<String> {
    if ext_data.len() < 2 {
        return None;
    }
    let sni_list_len = BigEndian::read_u16(ext_data) as usize;
    let mut pos = 2;
    let end = (2 + sni_list_len).min(ext_data.len());

    while pos + 3 <= end {
        let name_type = ext_data[pos];
        let name_len = BigEndian::read_u16(&ext_data[pos + 1..]) as usize;
        pos += 3;
        if pos + name_len > end {
            break;
        }
        if name_type == 0 {
            return Some(String::from_utf8_lossy(&ext_data[pos..pos + name_len]).into_owned());
        }
        pos += name_len;
    }
    None
}
