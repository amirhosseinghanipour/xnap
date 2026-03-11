use std::ffi::CString;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context, bail};
use bytes::Bytes;

use super::PacketSource;
use super::stats::AtomicCaptureStats;
use crate::{CaptureStats, RawPacket};

#[repr(C)]
struct TpacketReq3 {
    tp_block_size: u32,
    tp_block_nr: u32,
    tp_frame_size: u32,
    tp_frame_nr: u32,
    tp_retire_blk_tov: u32,
    tp_sizeof_priv: u32,
    tp_feature_req_word: u32,
}

#[repr(C)]
struct TpacketBlockDesc {
    version: u32,
    offset_to_priv: u32,
    hdr: TpacketHdrV1,
}

#[repr(C)]
struct TpacketHdrV1 {
    block_status: u32,
    num_pkts: u32,
    offset_to_first_pkt: u32,
    blk_len: u32,
    seq_num: u64,
    ts_first_pkt: TpacketBdTs,
    ts_last_pkt: TpacketBdTs,
}

#[repr(C)]
struct TpacketBdTs {
    ts_sec: u32,
    ts_usec_or_nsec: u32,
}

#[repr(C)]
struct Tpacket3Hdr {
    tp_next_offset: u32,
    tp_sec: u32,
    tp_nsec: u32,
    tp_snaplen: u32,
    tp_len: u32,
    tp_status: u32,
    tp_mac: u16,
    tp_net: u16,
    tp_vlan_tci: u16,
    tp_vlan_tpid: u16,
}

const TPACKET_V3: i32 = 2;
const PACKET_RX_RING: i32 = 5;
const PACKET_VERSION: i32 = 10;
const PACKET_STATISTICS: i32 = 6;
const TP_STATUS_KERNEL: u32 = 0;
const TP_STATUS_USER: u32 = 1;
const TP_STATUS_BLK_TMO: u32 = 1 << 5;
const PACKET_ADD_MEMBERSHIP: i32 = 1;
const PACKET_MR_PROMISC: u16 = 1;
const SOL_PACKET: i32 = 263;

const LINKTYPE_ETHERNET: u32 = 1;

pub struct AfPacketSource {
    fd: i32,
    ring: *mut u8,
    ring_size: usize,
    block_size: usize,
    block_nr: usize,
    current_block: usize,
    current_frame_offset: usize,
    frames_remaining: usize,
    snap_len: u32,
    if_index: i32,
    if_name: String,
    stats: Arc<AtomicCaptureStats>,
    running: Arc<AtomicBool>,
}

unsafe impl Send for AfPacketSource {}

impl AfPacketSource {
    pub fn new(
        interface: &str,
        snap_len: u32,
        promiscuous: bool,
        ring_buffer_mb: usize,
    ) -> anyhow::Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW,
                (libc::ETH_P_ALL as u16).to_be() as i32,
            )
        };
        if fd < 0 {
            bail!(
                "failed to create AF_PACKET socket: {}",
                std::io::Error::last_os_error()
            );
        }

        let result = Self::setup(fd, interface, snap_len, promiscuous, ring_buffer_mb);
        if result.is_err() {
            unsafe {
                libc::close(fd);
            }
        }
        result
    }

    fn setup(
        fd: i32,
        interface: &str,
        snap_len: u32,
        promiscuous: bool,
        ring_buffer_mb: usize,
    ) -> anyhow::Result<Self> {
        let if_index = Self::get_if_index(fd, interface)?;

        let version: i32 = TPACKET_V3;
        setsockopt_val(fd, SOL_PACKET, PACKET_VERSION, &version)
            .context("setsockopt PACKET_VERSION")?;

        let block_nr: usize = 64;
        let total_bytes = ring_buffer_mb * 1024 * 1024;
        let block_size = total_bytes / block_nr;
        let frame_size: u32 = 65536;
        let frame_nr = (block_size / frame_size as usize) * block_nr;

        let req = TpacketReq3 {
            tp_block_size: block_size as u32,
            tp_block_nr: block_nr as u32,
            tp_frame_size: frame_size,
            tp_frame_nr: frame_nr as u32,
            tp_retire_blk_tov: 100,
            tp_sizeof_priv: 0,
            tp_feature_req_word: 0,
        };

        setsockopt_val(fd, SOL_PACKET, PACKET_RX_RING, &req)
            .context("setsockopt PACKET_RX_RING")?;

        let ring_size = block_size * block_nr;
        let ring = unsafe {
            libc::mmap(
                ptr::null_mut(),
                ring_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_LOCKED,
                fd,
                0,
            )
        };
        if ring == libc::MAP_FAILED {
            bail!(
                "mmap ring buffer failed: {}",
                std::io::Error::last_os_error()
            );
        }

        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        sll.sll_ifindex = if_index;

        let ret = unsafe {
            libc::bind(
                fd,
                &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            unsafe {
                libc::munmap(ring, ring_size);
            }
            bail!(
                "bind to interface failed: {}",
                std::io::Error::last_os_error()
            );
        }

        if promiscuous {
            #[repr(C)]
            struct PacketMreq {
                mr_ifindex: i32,
                mr_type: u16,
                mr_alen: u16,
                mr_address: [u8; 8],
            }

            let mreq = PacketMreq {
                mr_ifindex: if_index,
                mr_type: PACKET_MR_PROMISC,
                mr_alen: 0,
                mr_address: [0u8; 8],
            };

            setsockopt_val(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq)
                .context("setsockopt PACKET_ADD_MEMBERSHIP (promisc)")?;
        }

        Ok(Self {
            fd,
            ring: ring as *mut u8,
            ring_size,
            block_size,
            block_nr,
            current_block: 0,
            current_frame_offset: 0,
            frames_remaining: 0,
            snap_len,
            if_index,
            if_name: interface.to_owned(),
            stats: Arc::new(AtomicCaptureStats::new()),
            running: Arc::new(AtomicBool::new(true)),
        })
    }

    fn get_if_index(fd: i32, interface: &str) -> anyhow::Result<i32> {
        let c_name = CString::new(interface).context("interface name contains NUL")?;
        if c_name.as_bytes().len() >= libc::IFNAMSIZ {
            bail!("interface name too long (max {} bytes)", libc::IFNAMSIZ - 1);
        }

        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        unsafe {
            ptr::copy_nonoverlapping(
                c_name.as_ptr(),
                ifr.ifr_name.as_mut_ptr(),
                c_name.as_bytes_with_nul().len(),
            );
        }

        let ret = unsafe { libc::ioctl(fd, libc::SIOCGIFINDEX as libc::c_ulong, &mut ifr) };
        if ret < 0 {
            bail!(
                "ioctl SIOCGIFINDEX for '{}': {}",
                interface,
                std::io::Error::last_os_error()
            );
        }

        Ok(unsafe { ifr.ifr_ifru.ifru_ifindex })
    }

    pub fn stats_handle(&self) -> Arc<AtomicCaptureStats> {
        Arc::clone(&self.stats)
    }

    pub fn running_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.running)
    }

    fn kernel_stats(&self) -> Option<(u64, u64)> {
        #[repr(C)]
        struct TpacketStatsV3 {
            tp_packets: u32,
            tp_drops: u32,
            tp_freeze_q_cnt: u32,
        }

        let mut kstats: TpacketStatsV3 = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<TpacketStatsV3>() as libc::socklen_t;

        let ret = unsafe {
            libc::getsockopt(
                self.fd,
                SOL_PACKET,
                PACKET_STATISTICS,
                &mut kstats as *mut TpacketStatsV3 as *mut libc::c_void,
                &mut len,
            )
        };
        if ret < 0 {
            return None;
        }
        Some((kstats.tp_packets as u64, kstats.tp_drops as u64))
    }

    fn block_ptr(&self, block_idx: usize) -> *mut u8 {
        unsafe { self.ring.add(block_idx * self.block_size) }
    }

    fn poll_block(&self, timeout_ms: i32) -> anyhow::Result<()> {
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN | libc::POLLERR,
            revents: 0,
        };

        let ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                return Ok(());
            }
            bail!("poll failed: {err}");
        }
        Ok(())
    }

    fn release_current_block(&mut self) {
        let block_base = self.block_ptr(self.current_block);
        let bd = block_base as *mut TpacketBlockDesc;
        unsafe {
            std::ptr::write_volatile(&mut (*bd).hdr.block_status, TP_STATUS_KERNEL);
        }
        self.current_block = (self.current_block + 1) % self.block_nr;
        self.frames_remaining = 0;
        self.current_frame_offset = 0;
    }
}

impl PacketSource for AfPacketSource {
    fn next_packet(&mut self) -> anyhow::Result<Option<RawPacket>> {
        loop {
            if !self.running.load(Ordering::Relaxed) {
                return Ok(None);
            }

            if self.frames_remaining > 0 {
                let block_base = self.block_ptr(self.current_block);
                let frame_ptr = unsafe { block_base.add(self.current_frame_offset) };
                let hdr = unsafe { &*(frame_ptr as *const Tpacket3Hdr) };

                let mac_offset = hdr.tp_mac as usize;
                let snap = hdr.tp_snaplen.min(self.snap_len);
                let data =
                    unsafe { std::slice::from_raw_parts(frame_ptr.add(mac_offset), snap as usize) };

                let timestamp = UNIX_EPOCH + Duration::new(hdr.tp_sec as u64, hdr.tp_nsec);

                let hw_vlan = if hdr.tp_vlan_tci != 0 {
                    Some(hdr.tp_vlan_tci)
                } else {
                    None
                };

                let pkt = RawPacket {
                    timestamp,
                    if_index: self.if_index as u32,
                    if_name: Some(self.if_name.clone()),
                    orig_len: hdr.tp_len,
                    snap_len: snap,
                    hw_vlan,
                    data: Bytes::copy_from_slice(data),
                    link_type: LINKTYPE_ETHERNET,
                };

                self.stats.inc_received(snap as u64);

                self.frames_remaining -= 1;
                if self.frames_remaining > 0 {
                    if hdr.tp_next_offset != 0 {
                        self.current_frame_offset += hdr.tp_next_offset as usize;
                    } else {
                        self.frames_remaining = 0;
                    }
                } else {
                    self.release_current_block();
                }

                return Ok(Some(pkt));
            }

            let block_base = self.block_ptr(self.current_block);
            let bd = unsafe { &*(block_base as *const TpacketBlockDesc) };
            let status = unsafe { std::ptr::read_volatile(&bd.hdr.block_status) };

            if (status & TP_STATUS_USER) != 0 || (status & TP_STATUS_BLK_TMO) != 0 {
                let num_pkts = bd.hdr.num_pkts as usize;
                if num_pkts == 0 {
                    self.release_current_block();
                    continue;
                }

                self.frames_remaining = num_pkts;
                self.current_frame_offset = bd.hdr.offset_to_first_pkt as usize;
                continue;
            }

            self.poll_block(100)?;
        }
    }

    fn stats(&self) -> CaptureStats {
        let mut snap = self.stats.snapshot();
        if let Some((_, drops)) = self.kernel_stats() {
            snap.packets_dropped = drops;
        }
        snap
    }

    fn break_loop(&self) {
        self.running.store(false, Ordering::Relaxed);
    }
}

impl Drop for AfPacketSource {
    fn drop(&mut self) {
        if !self.ring.is_null() {
            unsafe {
                libc::munmap(self.ring as *mut libc::c_void, self.ring_size);
            }
        }
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

fn setsockopt_val<T>(fd: i32, level: i32, optname: i32, val: &T) -> anyhow::Result<()> {
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            val as *const T as *const libc::c_void,
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        bail!(
            "setsockopt({level}, {optname}) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}
