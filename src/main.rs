use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use tracing::{error, info, warn};

use xnap::capture::PacketSource;
use xnap::capture::stats::{AtomicCaptureStats, StatsReporter};
use xnap::config::{CaptureBackend, Config};
use xnap::decode::decode_packet;
use xnap::enrich::EnrichmentPipeline;
use xnap::flow::FlowTracker;
use xnap::policy::baseline::NetworkBaseline;
use xnap::policy::checker::PolicyChecker;
use xnap::policy::dsl::PolicySet;
use xnap::query::engine::QueryEngine;
use xnap::query::filter::FlowFilter;
use xnap::store::index::scan_indices;
use xnap::store::rotation::RotationManager;
use xnap::*;

#[derive(Parser)]
#[command(name = "xnap", about = "eXtreme Network Analysis & Packet-capture")]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    #[arg(short, long, default_value = "/etc/xnap/config.toml")]
    config: String,

    #[arg(short, long, default_value = "info")]
    log_level: String,
}

#[derive(Subcommand)]
enum Commands {
    Capture {
        #[arg(short, long)]
        interface: Vec<String>,

        #[arg(short, long)]
        snap_len: Option<u32>,

        #[arg(short, long)]
        filter: Option<String>,

        #[arg(short, long)]
        promiscuous: Option<bool>,

        #[arg(short, long)]
        output_dir: Option<String>,

        #[arg(long)]
        max_file_mb: Option<u64>,
    },
    Read {
        #[arg(required = true)]
        files: Vec<String>,

        #[arg(short, long, default_value = "table")]
        output: String,
    },
    Query {
        #[arg(short, long, default_value = "/var/lib/xnap/pcap")]
        data_dir: String,

        #[arg(long)]
        files: Vec<String>,

        #[arg(long)]
        src_ip: Option<String>,

        #[arg(long)]
        dst_ip: Option<String>,

        #[arg(long)]
        src_port: Option<u16>,

        #[arg(long)]
        dst_port: Option<u16>,

        #[arg(long)]
        protocol: Option<String>,

        #[arg(long)]
        dns: Option<String>,

        #[arg(long)]
        sni: Option<String>,

        #[arg(long)]
        from: Option<String>,

        #[arg(long)]
        to: Option<String>,

        #[arg(short, long, default_value = "100")]
        limit: usize,

        #[arg(short, long, default_value = "table")]
        output: String,
    },
    Stats {
        #[arg(short, long, default_value = "/var/lib/xnap/pcap")]
        data_dir: String,
    },
    InitConfig {
        #[arg(short, long, default_value = "xnap.toml")]
        output: String,
    },
    PolicyCheck {
        #[arg(short = 'r', long)]
        rules: String,

        #[arg(short, long, default_value = "/var/lib/xnap/pcap")]
        data_dir: String,

        #[arg(long)]
        files: Vec<String>,
    },
}

fn setup_tracing(level: &str) {
    use tracing_subscriber::EnvFilter;

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .init();
}

fn load_config_or_default(path: &str) -> Config {
    let p = Path::new(path);
    if p.exists() {
        match Config::load(p) {
            Ok(cfg) => {
                info!(path = %path, "loaded config");
                return cfg;
            }
            Err(e) => {
                warn!(path = %path, error = %e, "failed to load config, using defaults");
            }
        }
    }
    Config::default()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    setup_tracing(&cli.log_level);

    let config = load_config_or_default(&cli.config);

    match cli.command {
        Commands::Capture {
            interface,
            snap_len,
            filter,
            promiscuous,
            output_dir,
            max_file_mb,
        } => {
            cmd_capture(
                config,
                interface,
                snap_len,
                filter,
                promiscuous,
                output_dir,
                max_file_mb,
            )
            .await
        }
        Commands::Read { files, output } => cmd_read(&config, files, output).await,
        Commands::Query {
            data_dir,
            files,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            dns,
            sni,
            from,
            to,
            limit,
            output,
        } => {
            cmd_query(
                &config, data_dir, files, src_ip, dst_ip, src_port, dst_port, protocol, dns, sni,
                from, to, limit, output,
            )
            .await
        }
        Commands::Stats { data_dir } => cmd_stats(data_dir).await,
        Commands::InitConfig { output } => cmd_init_config(output).await,
        Commands::PolicyCheck {
            rules,
            data_dir,
            files,
        } => cmd_policy_check(&config, rules, data_dir, files).await,
    }
}

#[cfg(feature = "pcap-backend")]
fn load_flows_from_pcap_files(
    pcap_paths: &[PathBuf],
    config: &Config,
) -> anyhow::Result<Vec<Flow>> {
    let tracker = FlowTracker::new(2_000_000);
    let enrichment = EnrichmentPipeline::new(&config.enrichment, false)?;
    let stats_handle = Arc::new(AtomicCaptureStats::new());

    for path in pcap_paths {
        info!(path = %path.display(), "replaying pcap");
        let mut source =
            xnap::capture::pcap_source::PcapFileSource::new(path, Arc::clone(&stats_handle))?;

        loop {
            match source.next_packet()? {
                Some(raw) => {
                    let ts = raw.timestamp;
                    let orig_len = raw.orig_len;
                    if let Ok(decoded) = decode_packet(raw.data, ts, orig_len) {
                        let events = tracker.process_packet(&decoded);
                        enrichment.enrich_packet(&decoded, tracker.table(), &events);
                    }
                }
                None => break,
            }
        }
    }

    Ok(tracker.table().snapshot())
}

#[cfg(not(feature = "pcap-backend"))]
fn load_flows_from_pcap_files(
    _pcap_paths: &[PathBuf],
    _config: &Config,
) -> anyhow::Result<Vec<Flow>> {
    bail!("reading PCAP files requires the pcap-backend feature")
}

fn discover_pcap_files(dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    if !dir.exists() {
        return Ok(files);
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_owned(),
            None => continue,
        };
        if name.starts_with("xnap_")
            || name.ends_with(".pcap")
            || name.ends_with(".pcapng")
            || name.ends_with(".pcap.lz4")
            || name.ends_with(".pcapng.lz4")
            || name.ends_with(".pcap.zst")
            || name.ends_with(".pcapng.zst")
        {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn resolve_pcap_paths(data_dir: &str, explicit_files: &[String]) -> anyhow::Result<Vec<PathBuf>> {
    let mut paths: Vec<PathBuf> = explicit_files.iter().map(PathBuf::from).collect();

    let dir = Path::new(data_dir);
    if dir.exists() {
        let discovered = discover_pcap_files(dir)?;
        for p in discovered {
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
    }

    if paths.is_empty() {
        bail!("no PCAP files found in '{data_dir}' and none specified via --files");
    }

    paths.retain(|p| {
        let name = p.to_string_lossy();
        name.ends_with(".pcap") || name.ends_with(".pcapng")
    });

    if paths.is_empty() {
        bail!(
            "found capture files but none are plain PCAP/PCAPNG (compressed files not yet supported for offline reading)"
        );
    }

    Ok(paths)
}

async fn cmd_capture(
    config: Config,
    cli_interfaces: Vec<String>,
    cli_snap_len: Option<u32>,
    cli_bpf_filter: Option<String>,
    cli_promiscuous: Option<bool>,
    cli_output_dir: Option<String>,
    cli_max_file_mb: Option<u64>,
) -> anyhow::Result<()> {
    let interfaces = if cli_interfaces.is_empty() {
        config.capture.interfaces.clone()
    } else {
        cli_interfaces
    };
    if interfaces.is_empty() {
        bail!("no interfaces specified (use --interface or set capture.interfaces in config)");
    }

    let snap_len = cli_snap_len.unwrap_or(config.capture.snap_len);
    let promiscuous = cli_promiscuous.unwrap_or(config.capture.promiscuous);
    let bpf_filter = cli_bpf_filter.or(config.capture.bpf_filter.clone());
    let ring_buffer_mb = config.capture.ring_buffer_mb;
    let backend = config.capture.backend;

    let mut storage_config = config.storage.clone();
    if let Some(ref dir) = cli_output_dir {
        storage_config.data_dir = PathBuf::from(dir);
    }
    if let Some(mb) = cli_max_file_mb {
        storage_config.max_file_size_mb = mb;
    }

    let mut rotation = RotationManager::new(storage_config)?;
    let tracker = Arc::new(FlowTracker::new(1_000_000));

    let enrichment = EnrichmentPipeline::new(&config.enrichment, config.identity.process_tracking)?;
    info!(
        passive_dns = config.enrichment.passive_dns,
        tls_fp = config.enrichment.tls_fingerprinting,
        os_fp = config.enrichment.os_fingerprinting,
        http = config.enrichment.http_extraction,
        process_tracking = config.identity.process_tracking,
        geoip =
            config.enrichment.geoip_city_db.is_some() || config.enrichment.geoip_asn_db.is_some(),
        "enrichment pipeline ready"
    );

    let mut baseline = if config.policy.baseline_learning {
        info!(
            baseline_hours = config.policy.baseline_hours,
            "baseline learning enabled"
        );
        Some(NetworkBaseline::new())
    } else {
        None
    };
    let baseline_start = Instant::now();
    let baseline_duration = Duration::from_secs(config.policy.baseline_hours * 3600);

    let running = Arc::new(AtomicBool::new(true));
    {
        let r = running.clone();
        ctrlc::set_handler(move || {
            info!("received Ctrl-C, shutting down...");
            r.store(false, Ordering::SeqCst);
        })
        .context("failed to set Ctrl-C handler")?;
    }

    let stats_handle = Arc::new(AtomicCaptureStats::new());
    let reporter = StatsReporter::new(Arc::clone(&stats_handle), Duration::from_secs(10));
    let reporter_running = running.clone();
    let stats_thread = std::thread::spawn(move || {
        reporter.run(reporter_running);
    });

    let (pkt_tx, pkt_rx) = crossbeam::channel::bounded::<RawPacket>(4096);

    let mut capture_threads = Vec::new();
    for iface in &interfaces {
        let iface = iface.clone();
        let tx = pkt_tx.clone();
        let r = running.clone();
        let s = Arc::clone(&stats_handle);
        let filter_clone = bpf_filter.clone();

        info!(interface = %iface, snap_len, promiscuous, ?backend, "starting capture thread");

        let iface_for_ctx = iface.clone();
        let handle = std::thread::Builder::new()
            .name(format!("cap-{iface}"))
            .spawn(move || {
                let result = capture_thread(
                    &iface,
                    snap_len,
                    promiscuous,
                    filter_clone.as_deref(),
                    ring_buffer_mb,
                    backend,
                    tx,
                    r,
                    s,
                );
                if let Err(e) = result {
                    error!(interface = %iface, error = %e, "capture thread failed");
                }
            })
            .with_context(|| format!("failed to spawn capture thread for {iface_for_ctx}"))?;
        capture_threads.push(handle);
    }
    drop(pkt_tx);

    let mut last_tick = Instant::now();
    let tick_interval = Duration::from_secs(5);
    let mut pkt_count: u64 = 0;

    while running.load(Ordering::Relaxed) {
        match pkt_rx.recv_timeout(Duration::from_millis(100)) {
            Ok(raw) => {
                let ts = raw.timestamp;
                let orig_len = raw.orig_len;

                rotation.write_packet(&raw)?;

                match decode_packet(raw.data, ts, orig_len) {
                    Ok(decoded) => {
                        let events = tracker.process_packet(&decoded);
                        enrichment.enrich_packet(&decoded, tracker.table(), &events);

                        if let Some(ref mut bl) = baseline {
                            if baseline_start.elapsed() < baseline_duration {
                                for ev in &events {
                                    if let flow::FlowEvent::New(key) = ev {
                                        if let Some(f) = tracker.table().get(key) {
                                            bl.learn(&f);
                                        }
                                    }
                                }
                            } else {
                                if bl.is_learning() {
                                    info!(
                                        "baseline learning period complete, switching to detection"
                                    );
                                    bl.stop_learning();
                                }
                                for ev in &events {
                                    if let flow::FlowEvent::New(key) = ev {
                                        if let Some(f) = tracker.table().get(key) {
                                            let anomalies = bl.check(&f);
                                            for a in &anomalies {
                                                warn!(
                                                    anomaly = ?a.anomaly_type,
                                                    flow = %a.flow_key,
                                                    "{}",
                                                    a.description,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "packet decode failed");
                    }
                }

                pkt_count += 1;
            }
            Err(crossbeam::channel::RecvTimeoutError::Timeout) => {}
            Err(crossbeam::channel::RecvTimeoutError::Disconnected) => break,
        }

        if last_tick.elapsed() >= tick_interval {
            tracker.tick();
            enrichment.tick();
            rotation.cleanup_old_files()?;
            last_tick = Instant::now();
        }
    }

    info!("shutting down capture...");
    running.store(false, Ordering::SeqCst);
    rotation.flush()?;

    for handle in capture_threads {
        let _ = handle.join();
    }

    let active_flows = tracker.table().active_count();
    info!(
        packets = pkt_count,
        active_flows,
        interfaces = ?interfaces,
        "capture finished"
    );

    let _ = stats_thread.join();
    Ok(())
}

fn capture_thread(
    iface: &str,
    snap_len: u32,
    promiscuous: bool,
    bpf_filter: Option<&str>,
    ring_buffer_mb: usize,
    backend: CaptureBackend,
    tx: crossbeam::channel::Sender<RawPacket>,
    running: Arc<AtomicBool>,
    stats: Arc<AtomicCaptureStats>,
) -> anyhow::Result<()> {
    let mut source: Box<dyn PacketSource> = match backend {
        CaptureBackend::Pcap => {
            #[cfg(feature = "pcap-backend")]
            {
                Box::new(xnap::capture::pcap_source::PcapSource::new(
                    iface,
                    snap_len,
                    promiscuous,
                    bpf_filter,
                    stats,
                    running.clone(),
                )?)
            }
            #[cfg(not(feature = "pcap-backend"))]
            {
                let _ = (bpf_filter, stats);
                bail!("pcap backend requested but pcap-backend feature not enabled");
            }
        }
        CaptureBackend::AfPacket => {
            let _ = bpf_filter;
            let _ = stats;
            Box::new(xnap::capture::af_packet::AfPacketSource::new(
                iface,
                snap_len,
                promiscuous,
                ring_buffer_mb,
            )?)
        }
    };

    while running.load(Ordering::Relaxed) {
        match source.next_packet() {
            Ok(Some(pkt)) => if tx.try_send(pkt).is_err() {},
            Ok(None) => {
                if !running.load(Ordering::Relaxed) {
                    break;
                }
            }
            Err(e) => {
                error!(interface = %iface, error = %e, "capture error");
                break;
            }
        }
    }

    Ok(())
}

#[cfg(feature = "pcap-backend")]
async fn cmd_read(
    config: &Config,
    files: Vec<String>,
    output_format: String,
) -> anyhow::Result<()> {
    let paths: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
    let flows = load_flows_from_pcap_files(&paths, config)?;

    let engine = QueryEngine::new();
    let summary = engine.summary(&flows);

    match output_format.as_str() {
        "json" => {
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        _ => {
            println!("=== Flow Summary ===");
            println!("Total flows:   {}", summary.total_flows);
            println!("Total packets: {}", summary.total_packets);
            println!("Total bytes:   {}", summary.total_bytes);
            println!("\nProtocols:");
            for (proto, count) in &summary.protocols {
                println!("  {proto}: {count}");
            }
            println!("\nTop sources:");
            for (ip, bytes) in &summary.top_sources {
                println!("  {ip}: {bytes} bytes");
            }
            println!("\nTop destinations:");
            for (ip, bytes) in &summary.top_destinations {
                println!("  {ip}: {bytes} bytes");
            }
            println!("\nTop ports:");
            for (port, bytes) in &summary.top_ports {
                println!("  {port}: {bytes} bytes");
            }

            let enriched = flows
                .iter()
                .filter(|f| {
                    f.enrichment.dns_name.is_some()
                        || f.enrichment.server_name_indication.is_some()
                        || f.enrichment.http_host.is_some()
                        || f.enrichment.os_fingerprint.is_some()
                })
                .count();
            println!("\nEnriched flows: {enriched}/{}", flows.len());
        }
    }

    Ok(())
}

#[cfg(not(feature = "pcap-backend"))]
async fn cmd_read(
    _config: &Config,
    _files: Vec<String>,
    _output_format: String,
) -> anyhow::Result<()> {
    bail!("the `read` command requires the pcap-backend feature")
}

async fn cmd_query(
    config: &Config,
    data_dir: String,
    explicit_files: Vec<String>,
    src_ip: Option<String>,
    dst_ip: Option<String>,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    protocol: Option<String>,
    dns: Option<String>,
    sni: Option<String>,
    from: Option<String>,
    to: Option<String>,
    limit: usize,
    output_format: String,
) -> anyhow::Result<()> {
    let pcap_paths = resolve_pcap_paths(&data_dir, &explicit_files)?;
    info!(files = pcap_paths.len(), "loading flows from PCAP files");

    let flows = load_flows_from_pcap_files(&pcap_paths, config)?;
    info!(total_flows = flows.len(), "flow reconstruction complete");

    let filter = FlowFilter {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        dns_name: dns,
        sni,
        time_start: from,
        time_end: to,
        ..Default::default()
    };

    let engine = QueryEngine::new();
    let result = engine.query(&flows, &filter, limit, 0);

    match output_format.as_str() {
        "json" => {
            let payload = serde_json::json!({
                "total_matched": result.total_matched,
                "query_time_ms": result.query_time_ms,
                "flows": result.flows.iter().map(|f| {
                    serde_json::json!({
                        "key": f.key.to_string(),
                        "state": format!("{:?}", f.state),
                        "packets_fwd": f.stats.packets_fwd,
                        "packets_rev": f.stats.packets_rev,
                        "bytes_fwd": f.stats.bytes_fwd,
                        "bytes_rev": f.stats.bytes_rev,
                        "dns": f.enrichment.dns_name,
                        "sni": f.enrichment.server_name_indication,
                        "tls_version": f.enrichment.tls_version,
                        "ja3": f.enrichment.ja3_hash,
                        "ja3s": f.enrichment.ja3s_hash,
                        "http_host": f.enrichment.http_host,
                        "http_method": f.enrichment.http_method,
                        "http_uri": f.enrichment.http_uri,
                        "http_user_agent": f.enrichment.http_user_agent,
                        "os_fingerprint": f.enrichment.os_fingerprint,
                        "detected_app": f.enrichment.detected_app.map(|a| format!("{a:?}")),
                        "process": f.process.as_ref().map(|p| format!("{}({})", p.comm, p.pid)),
                    })
                }).collect::<Vec<_>>(),
            });
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        _ => {
            println!(
                "Matched {} flows in {}ms (from {} total)",
                result.total_matched,
                result.query_time_ms,
                flows.len()
            );
            println!(
                "{:<45} {:>6} {:>6} {:>10} {:>10} {:<8} {}",
                "FLOW", "PKTS>", "PKTS<", "BYTES>", "BYTES<", "STATE", "INFO"
            );
            println!("{}", "-".repeat(120));
            for flow in &result.flows {
                let info = flow_info_string(flow);
                println!(
                    "{:<45} {:>6} {:>6} {:>10} {:>10} {:<8?} {}",
                    flow.key.to_string(),
                    flow.stats.packets_fwd,
                    flow.stats.packets_rev,
                    flow.stats.bytes_fwd,
                    flow.stats.bytes_rev,
                    flow.state,
                    info,
                );
            }
        }
    }

    Ok(())
}

fn flow_info_string(flow: &Flow) -> String {
    let mut parts = Vec::new();
    if let Some(ref sni) = flow.enrichment.server_name_indication {
        parts.push(format!("sni={sni}"));
    } else if let Some(ref dns) = flow.enrichment.dns_name {
        parts.push(format!("dns={dns}"));
    }
    if let Some(ref host) = flow.enrichment.http_host {
        parts.push(format!("host={host}"));
    }
    if let Some(ref method) = flow.enrichment.http_method {
        if let Some(ref uri) = flow.enrichment.http_uri {
            parts.push(format!("{method} {uri}"));
        }
    }
    if let Some(ref ver) = flow.enrichment.tls_version {
        parts.push(ver.clone());
    }
    if let Some(ref os) = flow.enrichment.os_fingerprint {
        parts.push(format!("os={os}"));
    }
    if let Some(ref p) = flow.process {
        parts.push(format!("pid={}:{}", p.pid, p.comm));
    }
    parts.join(" | ")
}

async fn cmd_stats(data_dir: String) -> anyhow::Result<()> {
    let dir = Path::new(&data_dir);
    let indices = scan_indices(dir)?;

    if indices.is_empty() {
        println!("No index files found in {data_dir}");
        return Ok(());
    }

    let mut total_packets: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_flows: u64 = 0;

    for idx in &indices {
        total_packets += idx.packet_count;
        total_bytes += idx.byte_count;
        total_flows += idx.flow_keys_seen;
    }

    println!("=== Capture Statistics ===");
    println!("Data directory: {data_dir}");
    println!("Index files:    {}", indices.len());
    println!("Total packets:  {total_packets}");
    println!("Total bytes:    {total_bytes}");
    println!("Total flows:    {total_flows}");

    if let (Some(first), Some(last)) = (indices.first(), indices.last()) {
        println!("Time range:     {} -- {}", first.time_start, last.time_end);
    }

    println!("\nPer-file breakdown:");
    for idx in &indices {
        println!(
            "  {} | pkts={} bytes={} flows={} | {} -- {}",
            idx.file_path,
            idx.packet_count,
            idx.byte_count,
            idx.flow_keys_seen,
            idx.time_start,
            idx.time_end,
        );
    }

    Ok(())
}

async fn cmd_init_config(output: String) -> anyhow::Result<()> {
    let config = Config::default();
    let path = Path::new(&output);
    config.save(path)?;
    println!("Default config written to {output}");
    Ok(())
}

async fn cmd_policy_check(
    config: &Config,
    rules_path: String,
    data_dir: String,
    explicit_files: Vec<String>,
) -> anyhow::Result<()> {
    let policies = PolicySet::load(Path::new(&rules_path))
        .with_context(|| format!("failed to load policy rules from {rules_path}"))?;

    info!(
        name = %policies.name,
        rules = policies.rules.len(),
        "loaded policy set"
    );

    let pcap_paths = resolve_pcap_paths(&data_dir, &explicit_files)?;
    info!(files = pcap_paths.len(), "loading flows from PCAP files");

    let flows = load_flows_from_pcap_files(&pcap_paths, config)?;
    info!(total_flows = flows.len(), "flow reconstruction complete");

    let checker = PolicyChecker::new(policies);
    let violations = checker.check_flows(&flows);

    let beacon_anomalies = if config.policy.beacon_detection {
        NetworkBaseline::detect_beacon_pattern(&flows)
    } else {
        Vec::new()
    };

    let tunnel_anomalies = if config.policy.dns_tunnel_detection {
        let dns_names: Vec<String> = flows
            .iter()
            .filter_map(|f| f.enrichment.dns_name.clone())
            .collect();
        NetworkBaseline::detect_dns_tunneling(&dns_names)
    } else {
        Vec::new()
    };

    println!("=== Policy Check Results ===");
    println!("Data directory:    {data_dir}");
    println!("Flows analyzed:    {}", flows.len());
    println!("Rule violations:   {}", violations.len());
    println!("Beacon detections: {}", beacon_anomalies.len());
    println!("DNS tunnel alerts: {}", tunnel_anomalies.len());

    if !violations.is_empty() {
        println!("\n--- Rule Violations ---");
        for v in &violations {
            println!(
                "  [{:?}] {} -- {} (flow: {})",
                v.severity, v.rule_id, v.details, v.flow_key,
            );
        }
    }

    if !beacon_anomalies.is_empty() {
        println!("\n--- Beacon Patterns ---");
        for a in &beacon_anomalies {
            println!("  {}", a.description);
        }
    }

    if !tunnel_anomalies.is_empty() {
        println!("\n--- DNS Tunneling Indicators ---");
        for a in &tunnel_anomalies {
            println!("  {}", a.description);
        }
    }

    Ok(())
}
