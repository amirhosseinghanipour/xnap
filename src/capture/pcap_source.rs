use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;

use super::PacketSource;
use super::stats::AtomicCaptureStats;
use crate::{CaptureStats, RawPacket};

pub struct PcapSource {
    capture: pcap::Capture<pcap::Active>,
    stats: Arc<AtomicCaptureStats>,
    running: Arc<AtomicBool>,
    if_name: String,
}

impl PcapSource {
    pub fn new(
        interface: &str,
        snap_len: u32,
        promiscuous: bool,
        bpf_filter: Option<&str>,
        stats: Arc<AtomicCaptureStats>,
        running: Arc<AtomicBool>,
    ) -> anyhow::Result<Self> {
        let snap = if snap_len == 0 { 262_144 } else { snap_len };
        let mut cap = pcap::Capture::from_device(interface)?
            .promisc(promiscuous)
            .snaplen(snap as i32)
            .timeout(1000)
            .open()?;

        if let Some(filter) = bpf_filter {
            cap.filter(filter, true)?;
        }

        Ok(Self {
            capture: cap,
            stats,
            running,
            if_name: interface.to_string(),
        })
    }
}

impl PacketSource for PcapSource {
    fn next_packet(&mut self) -> anyhow::Result<Option<RawPacket>> {
        if !self.running.load(Ordering::Relaxed) {
            return Ok(None);
        }

        match self.capture.next_packet() {
            Ok(packet) => {
                let ts = UNIX_EPOCH
                    + Duration::new(
                        packet.header.ts.tv_sec as u64,
                        (packet.header.ts.tv_usec * 1000) as u32,
                    );
                let data = Bytes::copy_from_slice(packet.data);
                self.stats.inc_received(data.len() as u64);

                Ok(Some(RawPacket {
                    timestamp: ts,
                    if_index: 0,
                    if_name: Some(self.if_name.clone()),
                    orig_len: packet.header.len,
                    snap_len: packet.header.caplen,
                    hw_vlan: None,
                    data,
                    link_type: 1,
                }))
            }
            Err(pcap::Error::TimeoutExpired) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn stats(&self) -> CaptureStats {
        self.stats.snapshot()
    }

    fn break_loop(&self) {
        self.running.store(false, Ordering::Relaxed);
    }
}

pub struct PcapFileSource {
    capture: pcap::Capture<pcap::Offline>,
    stats: Arc<AtomicCaptureStats>,
}

impl PcapFileSource {
    pub fn new(path: &std::path::Path, stats: Arc<AtomicCaptureStats>) -> anyhow::Result<Self> {
        let cap = pcap::Capture::from_file(path)?;
        Ok(Self {
            capture: cap,
            stats,
        })
    }
}

impl PacketSource for PcapFileSource {
    fn next_packet(&mut self) -> anyhow::Result<Option<RawPacket>> {
        match self.capture.next_packet() {
            Ok(packet) => {
                let ts = UNIX_EPOCH
                    + Duration::new(
                        packet.header.ts.tv_sec as u64,
                        (packet.header.ts.tv_usec * 1000) as u32,
                    );
                let data = Bytes::copy_from_slice(packet.data);
                self.stats.inc_received(data.len() as u64);

                Ok(Some(RawPacket {
                    timestamp: ts,
                    if_index: 0,
                    if_name: None,
                    orig_len: packet.header.len,
                    snap_len: packet.header.caplen,
                    hw_vlan: None,
                    data,
                    link_type: 1,
                }))
            }
            Err(pcap::Error::NoMorePackets) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn stats(&self) -> CaptureStats {
        self.stats.snapshot()
    }

    fn break_loop(&self) {}
}
