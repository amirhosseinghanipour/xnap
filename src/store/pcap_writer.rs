use std::collections::HashMap;
use std::io::{BufWriter, Write};
use std::time::UNIX_EPOCH;

use byteorder::{LittleEndian, WriteBytesExt};

use super::{FinishableWrite, PacketSink};
use crate::RawPacket;

const PCAP_MAGIC_NANO: u32 = 0xa1b2_3c4d;
const PCAP_VERSION_MAJOR: u16 = 2;
const PCAP_VERSION_MINOR: u16 = 4;
const DEFAULT_SNAPLEN: u32 = 262_144;

const PCAPNG_SHB_TYPE: u32 = 0x0A0D_0D0A;
const PCAPNG_IDB_TYPE: u32 = 0x0000_0001;
const PCAPNG_EPB_TYPE: u32 = 0x0000_0006;
const PCAPNG_BOM: u32 = 0x1A2B_3C4D;

pub struct PcapWriter<W: Write> {
    writer: BufWriter<W>,
    bytes_written: u64,
}

impl<W: Write> PcapWriter<W> {
    pub fn new(inner: W, snaplen: u32, link_type: u32) -> anyhow::Result<Self> {
        let snaplen = if snaplen == 0 {
            DEFAULT_SNAPLEN
        } else {
            snaplen
        };
        let mut writer = BufWriter::with_capacity(256 * 1024, inner);

        writer.write_u32::<LittleEndian>(PCAP_MAGIC_NANO)?;
        writer.write_u16::<LittleEndian>(PCAP_VERSION_MAJOR)?;
        writer.write_u16::<LittleEndian>(PCAP_VERSION_MINOR)?;
        writer.write_i32::<LittleEndian>(0)?;
        writer.write_u32::<LittleEndian>(0)?;
        writer.write_u32::<LittleEndian>(snaplen)?;
        writer.write_u32::<LittleEndian>(link_type)?;

        Ok(Self {
            writer,
            bytes_written: 24,
        })
    }
}

impl<W: FinishableWrite> PacketSink for PcapWriter<W> {
    fn write_packet(&mut self, packet: &RawPacket) -> anyhow::Result<()> {
        let dur = packet
            .timestamp
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let ts_sec = dur.as_secs() as u32;
        let ts_nsec = dur.subsec_nanos();
        let captured_len = packet.data.len() as u32;

        self.writer.write_u32::<LittleEndian>(ts_sec)?;
        self.writer.write_u32::<LittleEndian>(ts_nsec)?;
        self.writer.write_u32::<LittleEndian>(captured_len)?;
        self.writer.write_u32::<LittleEndian>(packet.orig_len)?;
        self.writer.write_all(&packet.data)?;

        self.bytes_written += 16 + captured_len as u64;
        Ok(())
    }

    fn flush(&mut self) -> anyhow::Result<()> {
        self.writer.flush()?;
        Ok(())
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn finalize(&mut self) -> anyhow::Result<()> {
        self.writer.flush()?;
        self.writer.get_mut().finish()?;
        Ok(())
    }
}

pub struct PcapngWriter<W: Write> {
    writer: BufWriter<W>,
    bytes_written: u64,
    snaplen: u32,
    interfaces: HashMap<u32, u32>,
    next_iface_id: u32,
}

impl<W: Write> PcapngWriter<W> {
    pub fn new(inner: W, snaplen: u32) -> anyhow::Result<Self> {
        let snaplen = if snaplen == 0 {
            DEFAULT_SNAPLEN
        } else {
            snaplen
        };
        let mut writer = BufWriter::with_capacity(256 * 1024, inner);

        let shb_len = write_shb(&mut writer)?;

        Ok(Self {
            bytes_written: shb_len,
            writer,
            snaplen,
            interfaces: HashMap::new(),
            next_iface_id: 0,
        })
    }

    fn ensure_interface(&mut self, packet: &RawPacket) -> anyhow::Result<u32> {
        if let Some(&id) = self.interfaces.get(&packet.if_index) {
            return Ok(id);
        }

        let id = self.next_iface_id;
        self.next_iface_id += 1;

        let idb_len = write_idb(
            &mut self.writer,
            packet.link_type as u16,
            self.snaplen,
            packet.if_name.as_deref(),
        )?;
        self.bytes_written += idb_len;
        self.interfaces.insert(packet.if_index, id);
        Ok(id)
    }
}

impl<W: FinishableWrite> PacketSink for PcapngWriter<W> {
    fn write_packet(&mut self, packet: &RawPacket) -> anyhow::Result<()> {
        let iface_id = self.ensure_interface(packet)?;
        let epb_len = write_epb(&mut self.writer, iface_id, packet)?;
        self.bytes_written += epb_len;
        Ok(())
    }

    fn flush(&mut self) -> anyhow::Result<()> {
        self.writer.flush()?;
        Ok(())
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn finalize(&mut self) -> anyhow::Result<()> {
        self.writer.flush()?;
        self.writer.get_mut().finish()?;
        Ok(())
    }
}

fn write_shb(w: &mut impl Write) -> anyhow::Result<u64> {
    let block_total_len: u32 = 28;

    w.write_u32::<LittleEndian>(PCAPNG_SHB_TYPE)?;
    w.write_u32::<LittleEndian>(block_total_len)?;
    w.write_u32::<LittleEndian>(PCAPNG_BOM)?;
    w.write_u16::<LittleEndian>(1)?;
    w.write_u16::<LittleEndian>(0)?;
    w.write_i64::<LittleEndian>(-1)?;
    w.write_u32::<LittleEndian>(block_total_len)?;

    Ok(block_total_len as u64)
}

fn write_idb(
    w: &mut impl Write,
    link_type: u16,
    snaplen: u32,
    if_name: Option<&str>,
) -> anyhow::Result<u64> {
    let mut options: Vec<u8> = Vec::with_capacity(64);

    options.write_u16::<LittleEndian>(9)?;
    options.write_u16::<LittleEndian>(1)?;
    options.push(9);
    options.extend_from_slice(&[0, 0, 0]);

    if let Some(name) = if_name {
        let name_bytes = name.as_bytes();
        options.write_u16::<LittleEndian>(2)?;
        options.write_u16::<LittleEndian>(name_bytes.len() as u16)?;
        options.extend_from_slice(name_bytes);
        let padding = (4 - (name_bytes.len() % 4)) % 4;
        options.extend_from_slice(&[0u8; 3][..padding]);
    }

    options.write_u16::<LittleEndian>(0)?;
    options.write_u16::<LittleEndian>(0)?;

    let body_len = 2 + 2 + 4 + options.len();
    let block_total_len = (4 + 4 + body_len + 4) as u32;

    w.write_u32::<LittleEndian>(PCAPNG_IDB_TYPE)?;
    w.write_u32::<LittleEndian>(block_total_len)?;
    w.write_u16::<LittleEndian>(link_type)?;
    w.write_u16::<LittleEndian>(0)?;
    w.write_u32::<LittleEndian>(snaplen)?;
    w.write_all(&options)?;
    w.write_u32::<LittleEndian>(block_total_len)?;

    Ok(block_total_len as u64)
}

fn write_epb(w: &mut impl Write, iface_id: u32, packet: &RawPacket) -> anyhow::Result<u64> {
    let dur = packet
        .timestamp
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ts_nanos = dur.as_nanos() as u64;
    let ts_high = (ts_nanos >> 32) as u32;
    let ts_low = (ts_nanos & 0xFFFF_FFFF) as u32;

    let captured_len = packet.data.len() as u32;
    let padding_len = (4 - (packet.data.len() % 4)) % 4;

    let body_len = 4 + 4 + 4 + 4 + 4 + packet.data.len() + padding_len;
    let block_total_len = (4 + 4 + body_len + 4) as u32;

    w.write_u32::<LittleEndian>(PCAPNG_EPB_TYPE)?;
    w.write_u32::<LittleEndian>(block_total_len)?;
    w.write_u32::<LittleEndian>(iface_id)?;
    w.write_u32::<LittleEndian>(ts_high)?;
    w.write_u32::<LittleEndian>(ts_low)?;
    w.write_u32::<LittleEndian>(captured_len)?;
    w.write_u32::<LittleEndian>(packet.orig_len)?;
    w.write_all(&packet.data)?;

    if padding_len > 0 {
        w.write_all(&[0u8; 3][..padding_len])?;
    }

    w.write_u32::<LittleEndian>(block_total_len)?;

    Ok(block_total_len as u64)
}
