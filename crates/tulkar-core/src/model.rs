use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub timestamp_ms: u64,
    pub interval_ms: u64,
    pub elevated: bool,
    pub system: SystemInfo,
    pub cpu: CpuInfo,
    pub memory: MemoryInfo,
    pub volumes: Vec<VolumeInfo>,
    pub physical_disks: Vec<PhysicalDiskInfo>,
    pub gpu: GpuInfo,
    pub processes: Vec<ProcessInfo>,
    pub network: NetworkInfo,
    pub trace: TraceInfo,
    pub diagnosis: Diagnosis,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemInfo {
    pub host_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub uptime_secs: u64,
    pub boot_time_unix: u64,
    pub process_count: u32,
    pub thread_count: u32,
    pub handle_count: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct CpuInfo {
    pub brand: String,
    pub physical_cores: usize,
    pub logical_cores: usize,
    pub usage_percent: f32,
    pub per_core: Vec<CoreInfo>,
    pub user_percent: Option<f64>,
    pub kernel_percent: Option<f64>,
    pub dpc_percent: Option<f64>,
    pub interrupt_percent: Option<f64>,
    /// Current performance as a percentage of nominal frequency; below 100 indicates throttling.
    pub performance_percent: Option<f64>,
    pub queue_length: Option<f64>,
    pub context_switches_per_sec: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoreInfo {
    pub name: String,
    pub usage_percent: f32,
    pub frequency_mhz: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryInfo {
    pub total: u64,
    pub used: u64,
    pub available: u64,
    pub commit_total: u64,
    pub commit_limit: u64,
    pub commit_peak: u64,
    pub system_cache: u64,
    pub kernel_paged: u64,
    pub kernel_nonpaged: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub standby: Option<u64>,
    pub modified: Option<u64>,
    pub free_zero: Option<u64>,
    pub pagefile_usage_percent: Option<f64>,
    pub page_faults_per_sec: Option<f64>,
    /// Pages read back from disk per second (hard faults); a high value means memory is insufficient.
    pub hard_faults_per_sec: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VolumeInfo {
    pub mount_point: String,
    pub name: String,
    pub file_system: String,
    pub kind: String,
    pub removable: bool,
    pub total: u64,
    pub available: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PhysicalDiskInfo {
    pub name: String,
    pub active_percent: f64,
    pub queue_length: f64,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
    pub read_latency_ms: f64,
    pub write_latency_ms: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct GpuInfo {
    pub usage_percent: f64,
    pub engines: Vec<GpuEngine>,
    pub dedicated_memory_used: u64,
    pub shared_memory_used: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GpuEngine {
    pub kind: String,
    pub usage_percent: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub exe: Option<String>,
    pub cmd: Vec<String>,
    pub user: Option<String>,
    pub session_id: Option<u32>,
    pub status: String,
    pub start_time_unix: u64,
    pub run_time_secs: u64,
    /// Normalized across all cores (same scale as Task Manager, 0-100).
    pub cpu_percent: f32,
    pub cpu_time_ms: u64,
    pub working_set: u64,
    pub private_bytes: u64,
    pub threads: Option<u32>,
    pub handles: Option<u32>,
    pub gdi_objects: Option<u32>,
    pub user_objects: Option<u32>,
    pub priority: Option<String>,
    pub disk_read_bytes_per_sec: f64,
    pub disk_write_bytes_per_sec: f64,
    pub disk_read_total: u64,
    pub disk_write_total: u64,
    pub gpu_percent: f64,
    pub gpu_dedicated_memory: u64,
    pub window_title: Option<String>,
    pub not_responding: bool,
    pub connection_count: u32,
    pub net_rx_bytes_per_sec: f64,
    pub net_tx_bytes_per_sec: f64,
    pub net_rx_total: u64,
    pub net_tx_total: u64,
    pub file_read_bytes_per_sec: f64,
    pub file_write_bytes_per_sec: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct NetworkInfo {
    pub interfaces: Vec<InterfaceInfo>,
    pub connections: Vec<ConnectionInfo>,
    pub tcp_retransmits_per_sec: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub mac: String,
    pub addresses: Vec<String>,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub rx_total: u64,
    pub tx_total: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionInfo {
    pub protocol: &'static str,
    pub pid: u32,
    pub process_name: Option<String>,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: Option<String>,
    pub remote_host: Option<String>,
    pub remote_port: Option<u16>,
    pub state: &'static str,
}

/// Data collected via ETW; without administrator rights `active` is false and the lists stay empty.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TraceInfo {
    /// Per-process network and file tracing is active (requires administrator).
    pub active: bool,
    /// DNS tracing is active; can work without administrator rights too.
    pub dns_active: bool,
    pub error: Option<String>,
    pub events_per_sec: f64,
    pub flows: Vec<FlowInfo>,
    pub files: Vec<FileActivity>,
    pub dns: Vec<DnsQuery>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowInfo {
    pub pid: u32,
    pub process_name: Option<String>,
    pub protocol: &'static str,
    pub remote_addr: String,
    pub remote_host: Option<String>,
    pub remote_port: u16,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub rx_total: u64,
    pub tx_total: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileActivity {
    pub pid: u32,
    pub process_name: Option<String>,
    pub path: String,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsQuery {
    pub timestamp_ms: u64,
    pub pid: u32,
    pub process_name: Option<String>,
    pub name: String,
    pub query_type: u32,
    pub status: u32,
    pub results: String,
}

/// One-sentence diagnosis derived from the snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct Diagnosis {
    /// "ok", "warn" or "crit"
    pub level: &'static str,
    pub kind: &'static str,
    pub text: String,
    /// The process held responsible, if any.
    pub pid: Option<u32>,
}

impl Default for Diagnosis {
    fn default() -> Self {
        Self {
            level: "ok",
            kind: "ok",
            text: "System is healthy, no bottleneck".into(),
            pid: None,
        }
    }
}

/// A network or process behavior considered suspicious.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Stable key used to recognize repeats of the same finding.
    pub key: String,
    /// "high", "medium" or "low"
    pub severity: &'static str,
    pub title: String,
    pub detail: String,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub exe: Option<String>,
    pub remote_addr: Option<String>,
    pub remote_host: Option<String>,
    pub remote_port: Option<u16>,
}
