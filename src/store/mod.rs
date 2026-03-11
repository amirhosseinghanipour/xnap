pub mod compression;
pub mod index;
pub mod integrity;
pub mod pcap_writer;
pub mod rotation;

use crate::RawPacket;

pub trait FinishableWrite: std::io::Write + Send {
    fn finish(&mut self) -> std::io::Result<()>;
}

pub trait PacketSink: Send {
    fn write_packet(&mut self, packet: &RawPacket) -> anyhow::Result<()>;
    fn flush(&mut self) -> anyhow::Result<()>;
    fn bytes_written(&self) -> u64;
    fn finalize(&mut self) -> anyhow::Result<()>;
}
