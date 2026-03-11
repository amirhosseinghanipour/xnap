pub mod af_packet;
#[cfg(feature = "pcap-backend")]
pub mod pcap_source;
pub mod stats;

use crate::RawPacket;

pub trait PacketSource: Send {
    fn next_packet(&mut self) -> anyhow::Result<Option<RawPacket>>;
    fn stats(&self) -> crate::CaptureStats;
    fn break_loop(&self);
}
