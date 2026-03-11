use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use parking_lot::RwLock;

use crate::DecodedPacket;
use crate::decode::dns::DnsRdata;

struct DnsCacheEntry {
    hostname: String,
    inserted: SystemTime,
    ttl: Duration,
}

pub struct PassiveDnsCache {
    cache: RwLock<HashMap<IpAddr, DnsCacheEntry>>,
    max_entries: usize,
}

impl PassiveDnsCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            cache: RwLock::new(HashMap::new()),
            max_entries,
        }
    }

    pub fn process_dns_packet(&self, packet: &DecodedPacket) {
        let dns = match packet.dns {
            Some(ref d) if d.is_response && d.rcode == 0 => d,
            _ => return,
        };

        let mut cache = self.cache.write();

        for record in &dns.answers {
            let ip = match &record.rdata {
                DnsRdata::A(v4) => IpAddr::V4(*v4),
                DnsRdata::Aaaa(v6) => IpAddr::V6(*v6),
                _ => continue,
            };

            if cache.len() >= self.max_entries && !cache.contains_key(&ip) {
                self.evict_expired_locked(&mut cache);
                if cache.len() >= self.max_entries {
                    return;
                }
            }

            cache.insert(
                ip,
                DnsCacheEntry {
                    hostname: record.name.clone(),
                    inserted: SystemTime::now(),
                    ttl: Duration::from_secs(record.ttl.max(60) as u64),
                },
            );
        }
    }

    pub fn lookup(&self, ip: &IpAddr) -> Option<String> {
        let cache = self.cache.read();
        let entry = cache.get(ip)?;
        let age = SystemTime::now()
            .duration_since(entry.inserted)
            .unwrap_or_default();
        if age > entry.ttl {
            return None;
        }
        Some(entry.hostname.clone())
    }

    pub fn cleanup(&self) {
        let mut cache = self.cache.write();
        self.evict_expired_locked(&mut cache);
    }

    fn evict_expired_locked(&self, cache: &mut HashMap<IpAddr, DnsCacheEntry>) {
        let now = SystemTime::now();
        cache.retain(|_ip, entry| {
            let age = now.duration_since(entry.inserted).unwrap_or_default();
            age <= entry.ttl
        });
    }
}
