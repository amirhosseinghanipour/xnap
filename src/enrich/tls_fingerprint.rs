use md5::{Digest, Md5};

use crate::decode::tls::TlsInfo;

pub fn compute_ja3(client_hello: &TlsInfo) -> Option<(String, String)> {
    if !client_hello.is_client_hello {
        return None;
    }

    if let (Some(s), Some(h)) = (&client_hello.ja3_string, &client_hello.ja3_hash) {
        return Some((s.clone(), h.clone()));
    }

    None
}

pub fn compute_ja3s(server_hello: &TlsInfo) -> Option<(String, String)> {
    if server_hello.is_client_hello {
        return None;
    }

    let version =
        (server_hello.handshake_version.0 as u16) * 256 + (server_hello.handshake_version.1 as u16);
    let cipher = server_hello.selected_cipher.unwrap_or(0);

    let extensions: String = server_hello
        .extensions
        .iter()
        .map(|e| e.ext_type)
        .filter(|e| !is_grease(*e))
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join("-");

    let ja3s_string = format!("{version},{cipher},{extensions}");
    let ja3s_hash = format!("{:x}", Md5::digest(ja3s_string.as_bytes()));

    Some((ja3s_string, ja3s_hash))
}

fn is_grease(value: u16) -> bool {
    let hi = (value >> 8) as u8;
    let lo = (value & 0xFF) as u8;
    hi == lo && (lo & 0x0F) == 0x0A
}
