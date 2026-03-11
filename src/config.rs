use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub capture: CaptureConfig,
    pub storage: StorageConfig,
    pub enrichment: EnrichmentConfig,
    pub policy: PolicyConfig,
    pub identity: IdentityConfig,
    pub api: ApiConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            capture: CaptureConfig::default(),
            storage: StorageConfig::default(),
            enrichment: EnrichmentConfig::default(),
            policy: PolicyConfig::default(),
            identity: IdentityConfig::default(),
            api: ApiConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureConfig {
    pub interfaces: Vec<String>,
    pub snap_len: u32,
    pub promiscuous: bool,
    pub bpf_filter: Option<String>,
    pub backend: CaptureBackend,
    pub threads: usize,
    pub ring_buffer_mb: usize,
    pub hw_timestamps: bool,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            interfaces: vec![],
            snap_len: 0,
            promiscuous: true,
            bpf_filter: None,
            backend: CaptureBackend::AfPacket,
            threads: 0,
            ring_buffer_mb: 64,
            hw_timestamps: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureBackend {
    AfPacket,
    Pcap,
    #[cfg(feature = "dpdk")]
    Dpdk,
    #[cfg(feature = "xdp")]
    Xdp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    pub data_dir: PathBuf,
    pub max_file_size_mb: u64,
    pub max_total_gb: u64,
    pub max_retention_hours: u64,
    pub compression: CompressionAlgo,
    pub pcapng: bool,
    pub indexing: bool,
    pub index_db_path: PathBuf,
    pub integrity_checksums: bool,
    pub sign_blocks: bool,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("/var/lib/xnap/pcap"),
            max_file_size_mb: 1024,
            max_total_gb: 0,
            max_retention_hours: 0,
            compression: CompressionAlgo::Lz4,
            pcapng: true,
            indexing: true,
            index_db_path: PathBuf::from("/var/lib/xnap/index"),
            integrity_checksums: true,
            sign_blocks: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompressionAlgo {
    None,
    Lz4,
    Zstd,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichmentConfig {
    pub geoip_city_db: Option<PathBuf>,
    pub geoip_asn_db: Option<PathBuf>,
    pub passive_dns: bool,
    pub tls_fingerprinting: bool,
    pub os_fingerprinting: bool,
    pub http_extraction: bool,
}

impl Default for EnrichmentConfig {
    fn default() -> Self {
        Self {
            geoip_city_db: None,
            geoip_asn_db: None,
            passive_dns: true,
            tls_fingerprinting: true,
            os_fingerprinting: true,
            http_extraction: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub rules_path: Option<PathBuf>,
    pub baseline_learning: bool,
    pub baseline_hours: u64,
    pub beacon_detection: bool,
    pub dns_tunnel_detection: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            rules_path: None,
            baseline_learning: false,
            baseline_hours: 24,
            beacon_detection: true,
            dns_tunnel_detection: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityConfig {
    pub process_tracking: bool,
    pub container_tracking: bool,
    pub kubernetes: bool,
    pub container_socket: Option<PathBuf>,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            process_tracking: true,
            container_tracking: true,
            kubernetes: false,
            container_socket: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
    pub listen_addr: String,
    pub tls: bool,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:9443".to_string(),
            tls: false,
            tls_cert: None,
            tls_key: None,
        }
    }
}

impl Config {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let config: Config = toml::from_str(&content)?;
        Ok(config)
    }

    pub fn save(&self, path: &std::path::Path) -> anyhow::Result<()> {
        let content = toml::to_string_pretty(self)?;
        std::fs::write(path, content)?;
        Ok(())
    }
}
