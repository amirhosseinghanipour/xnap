use crate::{Ipv4Header, TcpHeader, TcpOption};

pub fn fingerprint_os(tcp: &TcpHeader, ipv4: Option<&Ipv4Header>) -> Option<String> {
    if !tcp.flags.contains(crate::TcpFlags::SYN) || tcp.flags.contains(crate::TcpFlags::ACK) {
        return None;
    }

    let ttl = ipv4.map(|h| h.ttl).unwrap_or(0);
    let df = ipv4.map(|h| h.flags & 0x02 != 0).unwrap_or(false);
    let window = tcp.window;
    let mss = tcp.options.iter().find_map(|o| match o {
        TcpOption::Mss(v) => Some(*v),
        _ => None,
    });
    let has_wscale = tcp
        .options
        .iter()
        .any(|o| matches!(o, TcpOption::WindowScale(_)));
    let has_sack = tcp
        .options
        .iter()
        .any(|o| matches!(o, TcpOption::SackPermitted));
    let has_timestamp = tcp
        .options
        .iter()
        .any(|o| matches!(o, TcpOption::Timestamp { .. }));

    let initial_ttl = normalize_ttl(ttl);

    if initial_ttl == 128 {
        let os = if window == 65535 && df {
            "Windows (XP/7/8)"
        } else if window == 8192 && df {
            "Windows (Vista/Server)"
        } else if df {
            "Windows"
        } else {
            "Windows (legacy)"
        };
        return Some(os.to_string());
    }

    if initial_ttl == 64 {
        if has_wscale && has_sack && has_timestamp {
            if window == 65535 && df {
                if option_order_is_macos(&tcp.options) {
                    return Some("macOS".to_string());
                }
                return Some("macOS/FreeBSD".to_string());
            }
            if matches!(mss, Some(1460) | Some(1448) | Some(1380)) && df {
                return Some("Linux".to_string());
            }
            return Some("Linux/Unix".to_string());
        }

        if window == 65535 && df && !has_timestamp {
            return Some("FreeBSD".to_string());
        }

        return Some("Unix-like (TTL=64)".to_string());
    }

    if initial_ttl == 255 {
        return Some("Solaris/Cisco".to_string());
    }

    None
}

fn normalize_ttl(ttl: u8) -> u8 {
    if ttl <= 32 {
        32
    } else if ttl <= 64 {
        64
    } else if ttl <= 128 {
        128
    } else {
        255
    }
}

fn option_order_is_macos(options: &[TcpOption]) -> bool {
    let sig: Vec<u8> = options
        .iter()
        .filter_map(|o| match o {
            TcpOption::Mss(_) => Some(1),
            TcpOption::WindowScale(_) => Some(2),
            TcpOption::SackPermitted => Some(3),
            TcpOption::Timestamp { .. } => Some(4),
            TcpOption::Nop | TcpOption::EndOfList => None,
            _ => Some(99),
        })
        .collect();

    sig == [1, 2, 4, 3]
}
