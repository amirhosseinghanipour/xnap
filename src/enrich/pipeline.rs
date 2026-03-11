use std::net::SocketAddr;

use tracing::{debug, warn};

use crate::config::EnrichmentConfig;
use crate::flow::{FlowEvent, FlowTable};
use crate::identity::ProcScanner;
use crate::{DecodedPacket, Flow, FlowKey, L4Protocol, L7Protocol};

use super::dns_cache::PassiveDnsCache;
use super::geoip::GeoIpResolver;
use super::os_fingerprint::fingerprint_os;
use super::tls_fingerprint::{compute_ja3, compute_ja3s};

pub struct EnrichmentPipeline {
    dns_cache: PassiveDnsCache,
    geoip: Option<GeoIpResolver>,
    proc_scanner: Option<ProcScanner>,
    enable_tls_fp: bool,
    enable_os_fp: bool,
    enable_http: bool,
    enable_passive_dns: bool,
}

impl EnrichmentPipeline {
    pub fn new(config: &EnrichmentConfig, enable_process_tracking: bool) -> anyhow::Result<Self> {
        let geoip = {
            let city_db = config.geoip_city_db.as_deref();
            let asn_db = config.geoip_asn_db.as_deref();
            if city_db.is_some() || asn_db.is_some() {
                match GeoIpResolver::new(city_db, asn_db) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        warn!(error = %e, "GeoIP databases not available, skipping geolocation");
                        None
                    }
                }
            } else {
                None
            }
        };

        let proc_scanner = if enable_process_tracking {
            Some(ProcScanner::new())
        } else {
            None
        };

        Ok(Self {
            dns_cache: PassiveDnsCache::new(100_000),
            geoip,
            proc_scanner,
            enable_tls_fp: config.tls_fingerprinting,
            enable_os_fp: config.os_fingerprinting,
            enable_http: config.http_extraction,
            enable_passive_dns: config.passive_dns,
        })
    }

    pub fn enrich_packet(&self, packet: &DecodedPacket, table: &FlowTable, events: &[FlowEvent]) {
        if self.enable_passive_dns {
            if let Some(ref dns) = packet.dns {
                if dns.is_response {
                    self.dns_cache.process_dns_packet(packet);
                }
            }
        }

        let canonical = match packet.flow_key {
            Some(k) => k.canonical(),
            None => return,
        };

        let mut flow_ref = match table.get_mut(&canonical) {
            Some(r) => r,
            None => return,
        };
        let flow = flow_ref.value_mut();

        self.apply_enrichment(packet, flow, &canonical, events);
    }

    fn apply_enrichment(
        &self,
        packet: &DecodedPacket,
        flow: &mut Flow,
        canonical: &FlowKey,
        events: &[FlowEvent],
    ) {
        if self.enable_passive_dns && flow.enrichment.dns_name.is_none() {
            flow.enrichment.dns_name = self
                .dns_cache
                .lookup(&flow.key.dst_ip)
                .or_else(|| self.dns_cache.lookup(&flow.key.src_ip));
        }

        if let Some(ref tls) = packet.tls {
            if tls.is_client_hello {
                if flow.enrichment.server_name_indication.is_none() {
                    flow.enrichment.server_name_indication = tls.sni.clone();
                }
                if self.enable_tls_fp && flow.enrichment.ja3_hash.is_none() {
                    if let Some((_, hash)) = compute_ja3(tls) {
                        flow.enrichment.ja3_hash = Some(hash);
                    }
                }
                if flow.enrichment.tls_version.is_none() {
                    let (major, minor) = tls.handshake_version;
                    flow.enrichment.tls_version = Some(format_tls_version(major, minor));
                }
            } else {
                if self.enable_tls_fp && flow.enrichment.ja3s_hash.is_none() {
                    if let Some((_, hash)) = compute_ja3s(tls) {
                        flow.enrichment.ja3s_hash = Some(hash);
                    }
                }
            }
            if flow.enrichment.detected_app.is_none() {
                flow.enrichment.detected_app = Some(L7Protocol::Tls);
            }
        }

        if self.enable_http {
            if let Some(ref http) = packet.http {
                if http.is_request {
                    if flow.enrichment.http_method.is_none() {
                        flow.enrichment.http_method = http.method.clone();
                    }
                    if flow.enrichment.http_uri.is_none() {
                        flow.enrichment.http_uri = http.uri.clone();
                    }
                    if flow.enrichment.http_host.is_none() {
                        flow.enrichment.http_host = http.host.clone();
                    }
                    if flow.enrichment.http_user_agent.is_none() {
                        flow.enrichment.http_user_agent = http.user_agent.clone();
                    }
                }
                if flow.enrichment.detected_app.is_none() {
                    flow.enrichment.detected_app = Some(L7Protocol::Http);
                }
            }
        }

        if packet.dns.is_some() && flow.enrichment.detected_app.is_none() {
            flow.enrichment.detected_app = Some(L7Protocol::Dns);
        }

        if self.enable_os_fp && flow.enrichment.os_fingerprint.is_none() {
            if let Some(ref tcp) = packet.tcp {
                if let Some(os) = fingerprint_os(tcp, packet.ipv4.as_ref()) {
                    flow.enrichment.os_fingerprint = Some(os);
                }
            }
        }

        if let Some(ref geoip) = self.geoip {
            if flow.enrichment.src_geo.is_none() {
                flow.enrichment.src_geo = geoip.lookup(flow.key.src_ip);
            }
            if flow.enrichment.dst_geo.is_none() {
                flow.enrichment.dst_geo = geoip.lookup(flow.key.dst_ip);
            }
        }

        if flow.process.is_none() {
            let is_new = events
                .iter()
                .any(|ev| matches!(ev, FlowEvent::New(k) if *k == *canonical));
            if is_new {
                if let Some(ref scanner) = self.proc_scanner {
                    let proto_str = match canonical.protocol {
                        L4Protocol::Tcp => "tcp",
                        L4Protocol::Udp => "udp",
                        _ => return,
                    };
                    let local = SocketAddr::new(canonical.src_ip, canonical.src_port);
                    let remote = SocketAddr::new(canonical.dst_ip, canonical.dst_port);

                    if let Some(info) = scanner.find_process_for_socket(local, remote, proto_str) {
                        debug!(pid = info.pid, comm = %info.comm, "attributed flow to process");
                        flow.process = Some(info);
                    }
                }
            }
        }
    }

    pub fn tick(&self) {
        self.dns_cache.cleanup();
    }
}

fn format_tls_version(major: u8, minor: u8) -> String {
    match (major, minor) {
        (3, 4) => "TLS 1.3".into(),
        (3, 3) => "TLS 1.2".into(),
        (3, 2) => "TLS 1.1".into(),
        (3, 1) => "TLS 1.0".into(),
        (3, 0) => "SSL 3.0".into(),
        _ => format!("TLS {major}.{minor}"),
    }
}
