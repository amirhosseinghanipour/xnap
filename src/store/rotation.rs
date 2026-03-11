use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use chrono::Utc;
use tracing::{info, warn};

use super::PacketSink;
use super::compression::CompressedWriter;
use super::pcap_writer::{PcapWriter, PcapngWriter};
use crate::RawPacket;
use crate::config::{CompressionAlgo, StorageConfig};

const LINKTYPE_ETHERNET: u32 = 1;
const DEFAULT_SNAPLEN: u32 = 262_144;

pub struct RotationManager {
    config: StorageConfig,
    current_writer: Box<dyn PacketSink>,
    current_file_path: PathBuf,
    current_file_started: SystemTime,
    file_sequence: u64,
}

impl RotationManager {
    pub fn new(config: StorageConfig) -> anyhow::Result<Self> {
        fs::create_dir_all(&config.data_dir)?;

        let file_sequence = 1;
        let path = generate_filename(&config, file_sequence);
        let writer = create_writer(&config, &path)?;

        info!(path = %path.display(), "opened capture file");

        Ok(Self {
            config,
            current_writer: writer,
            current_file_path: path,
            current_file_started: SystemTime::now(),
            file_sequence,
        })
    }

    pub fn write_packet(&mut self, packet: &RawPacket) -> anyhow::Result<()> {
        if self.should_rotate() {
            self.rotate()?;
        }
        self.current_writer.write_packet(packet)
    }

    pub fn should_rotate(&self) -> bool {
        let max_bytes = self.config.max_file_size_mb * 1024 * 1024;
        self.current_writer.bytes_written() >= max_bytes
    }

    pub fn rotate(&mut self) -> anyhow::Result<()> {
        self.current_writer.finalize()?;
        info!(
            path = %self.current_file_path.display(),
            bytes = self.current_writer.bytes_written(),
            "closed capture file"
        );

        self.file_sequence += 1;
        let path = generate_filename(&self.config, self.file_sequence);
        let writer = create_writer(&self.config, &path)?;

        self.current_writer = writer;
        self.current_file_path = path.clone();
        self.current_file_started = SystemTime::now();

        info!(path = %path.display(), "opened capture file");
        Ok(())
    }

    pub fn cleanup_old_files(&self) -> anyhow::Result<()> {
        let mut entries = list_capture_files(&self.config.data_dir)?;

        if self.config.max_retention_hours > 0 {
            let cutoff = SystemTime::now()
                .checked_sub(Duration::from_secs(self.config.max_retention_hours * 3600))
                .unwrap_or(SystemTime::UNIX_EPOCH);

            entries.retain(|entry| {
                if entry.modified < cutoff && entry.path != self.current_file_path {
                    match fs::remove_file(&entry.path) {
                        Ok(()) => {
                            info!(path = %entry.path.display(), "removed expired capture file");
                            return false;
                        }
                        Err(e) => {
                            warn!(path = %entry.path.display(), error = %e,
                                  "failed to remove expired file");
                        }
                    }
                }
                true
            });
        }

        if self.config.max_total_gb > 0 {
            let max_bytes = self.config.max_total_gb * 1024 * 1024 * 1024;

            entries.sort_by(|a, b| b.modified.cmp(&a.modified));

            let mut cumulative = 0u64;
            for entry in &entries {
                cumulative += entry.size;
                if cumulative > max_bytes && entry.path != self.current_file_path {
                    match fs::remove_file(&entry.path) {
                        Ok(()) => {
                            info!(path = %entry.path.display(), "removed capture file (space limit)");
                        }
                        Err(e) => {
                            warn!(path = %entry.path.display(), error = %e,
                                  "failed to remove file for space");
                        }
                    }
                }
            }
        }

        Ok(())
    }

    pub fn current_path(&self) -> &Path {
        &self.current_file_path
    }

    pub fn current_bytes_written(&self) -> u64 {
        self.current_writer.bytes_written()
    }

    pub fn flush(&mut self) -> anyhow::Result<()> {
        self.current_writer.flush()
    }
}

impl Drop for RotationManager {
    fn drop(&mut self) {
        if let Err(e) = self.current_writer.finalize() {
            warn!(error = %e, "failed to finalize writer on drop");
        }
    }
}

fn generate_filename(config: &StorageConfig, seq: u64) -> PathBuf {
    let now = Utc::now();
    let ext = if config.pcapng { "pcapng" } else { "pcap" };
    let comp_ext = match config.compression {
        CompressionAlgo::None => "",
        CompressionAlgo::Lz4 => ".lz4",
        CompressionAlgo::Zstd => ".zst",
    };
    let filename = format!(
        "xnap_{}_{:06}.{ext}{comp_ext}",
        now.format("%Y%m%d_%H%M%S"),
        seq,
    );
    config.data_dir.join(filename)
}

fn create_writer(config: &StorageConfig, path: &Path) -> anyhow::Result<Box<dyn PacketSink>> {
    let file = File::create(path)?;
    let compressed = CompressedWriter::new(file, config.compression)?;

    if config.pcapng {
        let writer = PcapngWriter::new(compressed, DEFAULT_SNAPLEN)?;
        Ok(Box::new(writer))
    } else {
        let writer = PcapWriter::new(compressed, DEFAULT_SNAPLEN, LINKTYPE_ETHERNET)?;
        Ok(Box::new(writer))
    }
}

struct CaptureFileEntry {
    path: PathBuf,
    size: u64,
    modified: SystemTime,
}

fn list_capture_files(dir: &Path) -> anyhow::Result<Vec<CaptureFileEntry>> {
    let mut entries = Vec::new();
    if !dir.exists() {
        return Ok(entries);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };
        if !name.starts_with("xnap_") {
            continue;
        }
        let meta = entry.metadata()?;
        entries.push(CaptureFileEntry {
            path,
            size: meta.len(),
            modified: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
        });
    }
    Ok(entries)
}
