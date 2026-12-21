pub mod diagnose;
mod etw;
pub mod firewall;
mod fwlog;
pub mod history;
pub mod model;
mod net;
mod pdh;
pub mod security;
mod win;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sysinfo::{
    Disks, Networks, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind, Users,
};

pub use model::*;

struct Counters {
    cpu_user: pdh::Counter,
    cpu_kernel: pdh::Counter,
    cpu_dpc: pdh::Counter,
    cpu_interrupt: pdh::Counter,
    cpu_performance: pdh::Counter,
    queue_length: pdh::Counter,
    context_switches: pdh::Counter,
    page_faults: pdh::Counter,
    hard_faults: pdh::Counter,
    standby_normal: pdh::Counter,
    standby_reserve: pdh::Counter,
    standby_core: pdh::Counter,
    modified: pdh::Counter,
    free_zero: pdh::Counter,
    pagefile_usage: pdh::Counter,
    disk_idle: pdh::Counter,
    disk_queue: pdh::Counter,
    disk_read_bytes: pdh::Counter,
    disk_write_bytes: pdh::Counter,
    disk_read_latency: pdh::Counter,
    disk_write_latency: pdh::Counter,
    gpu_engine: pdh::Counter,
    gpu_process_memory: pdh::Counter,
    gpu_adapter_dedicated: pdh::Counter,
    gpu_adapter_shared: pdh::Counter,
    tcp4_retransmits: pdh::Counter,
    tcp6_retransmits: pdh::Counter,
}

pub struct Collector {
    sys: System,
    disks: Disks,
    networks: Networks,
    users: Users,
    query: pdh::Query,
    counters: Counters,
    last_sample: Instant,
    elevated: bool,
    etw: Result<etw::Monitor, String>,
    flow_totals: HashMap<etw::FlowKey, (etw::Bytes, Instant)>,
    pid_net_totals: HashMap<u32, etw::Bytes>,
    dns_log: VecDeque<DnsQuery>,
    device_map: Vec<(String, String)>,
}

const FLOW_IDLE: Duration = Duration::from_secs(120);
const MAX_FLOWS: usize = 80;
const MAX_FILES: usize = 40;
const MAX_DNS_LOG: usize = 200;

#[derive(Default)]
struct TraceDrain {
    flows: HashMap<etw::FlowKey, etw::Bytes>,
    files: HashMap<(u32, String), etw::Bytes>,
    dns: Vec<etw::DnsEvent>,
    hosts: HashMap<IpAddr, String>,
    events: u64,
    pid_net: HashMap<u32, etw::Bytes>,
    pid_file: HashMap<u32, etw::Bytes>,
}

impl Default for Collector {
    fn default() -> Self {
        Self::new()
    }
}

fn process_refresh_kind() -> ProcessRefreshKind {
    ProcessRefreshKind::nothing()
        .with_cpu()
        .with_memory()
        .with_disk_usage()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet)
        .with_user(UpdateKind::OnlyIfNotSet)
}

fn pid_from_instance(instance: &str) -> Option<u32> {
    let rest = instance.strip_prefix("pid_")?;
    rest.split('_').next()?.parse().ok()
}

impl Collector {
    pub fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_all();
        sys.refresh_memory();
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, process_refresh_kind());

        let query = pdh::Query::new();
        let counters = Counters {
            cpu_user: query.add(r"\Processor Information(_Total)\% User Time"),
            cpu_kernel: query.add(r"\Processor Information(_Total)\% Privileged Time"),
            cpu_dpc: query.add(r"\Processor Information(_Total)\% DPC Time"),
            cpu_interrupt: query.add(r"\Processor Information(_Total)\% Interrupt Time"),
            cpu_performance: query.add(r"\Processor Information(_Total)\% Processor Performance"),
            queue_length: query.add(r"\System\Processor Queue Length"),
            context_switches: query.add(r"\System\Context Switches/sec"),
            page_faults: query.add(r"\Memory\Page Faults/sec"),
            hard_faults: query.add(r"\Memory\Pages Input/sec"),
            standby_normal: query.add(r"\Memory\Standby Cache Normal Priority Bytes"),
            standby_reserve: query.add(r"\Memory\Standby Cache Reserve Bytes"),
            standby_core: query.add(r"\Memory\Standby Cache Core Bytes"),
            modified: query.add(r"\Memory\Modified Page List Bytes"),
            free_zero: query.add(r"\Memory\Free & Zero Page List Bytes"),
            pagefile_usage: query.add(r"\Paging File(_Total)\% Usage"),
            disk_idle: query.add(r"\PhysicalDisk(*)\% Idle Time"),
            disk_queue: query.add(r"\PhysicalDisk(*)\Current Disk Queue Length"),
            disk_read_bytes: query.add(r"\PhysicalDisk(*)\Disk Read Bytes/sec"),
            disk_write_bytes: query.add(r"\PhysicalDisk(*)\Disk Write Bytes/sec"),
            disk_read_latency: query.add(r"\PhysicalDisk(*)\Avg. Disk sec/Read"),
            disk_write_latency: query.add(r"\PhysicalDisk(*)\Avg. Disk sec/Write"),
            gpu_engine: query.add(r"\GPU Engine(*)\Utilization Percentage"),
            gpu_process_memory: query.add(r"\GPU Process Memory(*)\Dedicated Usage"),
            gpu_adapter_dedicated: query.add(r"\GPU Adapter Memory(*)\Dedicated Usage"),
            gpu_adapter_shared: query.add(r"\GPU Adapter Memory(*)\Shared Usage"),
            tcp4_retransmits: query.add(r"\TCPv4\Segments Retransmitted/sec"),
            tcp6_retransmits: query.add(r"\TCPv6\Segments Retransmitted/sec"),
        };
        query.collect();

        Self {
            sys,
            disks: Disks::new_with_refreshed_list(),
            networks: Networks::new_with_refreshed_list(),
            users: Users::new_with_refreshed_list(),
            query,
            counters,
            last_sample: Instant::now(),
            elevated: win::is_elevated(),
            etw: etw::Monitor::start(),
            flow_totals: HashMap::new(),
            pid_net_totals: HashMap::new(),
            dns_log: VecDeque::new(),
            device_map: win::device_map(),
        }
    }

    /// Computes rates from the time elapsed since the previous call; call at least ~500 ms apart.
    pub fn sample(&mut self) -> Snapshot {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_sample);
        self.last_sample = now;
        let secs = elapsed.as_secs_f64().max(0.001);

        self.sys.refresh_cpu_all();
        self.sys.refresh_memory();
        self.sys
            .refresh_processes_specifics(ProcessesToUpdate::All, true, process_refresh_kind());
        self.disks.refresh(true);
        self.networks.refresh(true);
        self.query.collect();

        let perf = win::performance_info();
        let (gpu, gpu_by_pid, gpu_mem_by_pid) = self.gpu();
        let mut connections = net::connections();
        let drain = self.drain_trace(&connections);
        for (pid, bytes) in &drain.pid_net {
            let total = self.pid_net_totals.entry(*pid).or_default();
            total.rx += bytes.rx;
            total.tx += bytes.tx;
        }
        let processes =
            self.processes(secs, &gpu_by_pid, &gpu_mem_by_pid, &connections, &drain);
        self.pid_net_totals
            .retain(|pid, _| processes.binary_search_by_key(pid, |p| p.pid).is_ok());

        let names: HashMap<u32, &str> =
            processes.iter().map(|p| (p.pid, p.name.as_str())).collect();
        for connection in &mut connections {
            connection.process_name = names.get(&connection.pid).map(|n| n.to_string());
            connection.remote_host = connection
                .remote_addr
                .as_deref()
                .and_then(|a| a.parse::<IpAddr>().ok())
                .and_then(|ip| drain.hosts.get(&ip).cloned());
        }
        let trace = self.trace_info(drain, secs, now, &names);

        let mut snapshot = Snapshot {
            diagnosis: Diagnosis::default(),
            findings: Vec::new(),
            timestamp_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            interval_ms: elapsed.as_millis() as u64,
            elevated: self.elevated,
            system: SystemInfo {
                host_name: System::host_name().unwrap_or_default(),
                os_version: System::long_os_version().unwrap_or_default(),
                kernel_version: System::kernel_version().unwrap_or_default(),
                uptime_secs: System::uptime(),
                boot_time_unix: System::boot_time(),
                process_count: perf.map(|p| p.ProcessCount).unwrap_or(0),
                thread_count: perf.map(|p| p.ThreadCount).unwrap_or(0),
                handle_count: perf.map(|p| p.HandleCount).unwrap_or(0),
            },
            cpu: self.cpu(),
            memory: self.memory(perf.as_ref()),
            volumes: self.volumes(),
            physical_disks: self.physical_disks(),
            gpu,
            network: NetworkInfo {
                interfaces: self.interfaces(secs),
                connections,
                tcp_retransmits_per_sec: match (
                    self.query.value(self.counters.tcp4_retransmits),
                    self.query.value(self.counters.tcp6_retransmits),
                ) {
                    (None, None) => None,
                    (a, b) => Some(a.unwrap_or(0.0) + b.unwrap_or(0.0)),
                },
            },
            trace,
            processes,
        };
        snapshot.diagnosis = diagnose::diagnose(&snapshot);
        snapshot.findings = security::analyze(&snapshot);
        snapshot
    }

    fn cpu(&self) -> CpuInfo {
        let cpus = self.sys.cpus();
        let c = &self.counters;
        CpuInfo {
            brand: cpus
                .first()
                .map(|c| c.brand().trim().to_string())
                .unwrap_or_default(),
            physical_cores: System::physical_core_count().unwrap_or(0),
            logical_cores: cpus.len(),
            usage_percent: self.sys.global_cpu_usage(),
            per_core: cpus
                .iter()
                .map(|c| CoreInfo {
                    name: c.name().to_string(),
                    usage_percent: c.cpu_usage(),
                    frequency_mhz: c.frequency(),
                })
                .collect(),
            user_percent: self.query.value(c.cpu_user),
            kernel_percent: self.query.value(c.cpu_kernel),
            dpc_percent: self.query.value(c.cpu_dpc),
            interrupt_percent: self.query.value(c.cpu_interrupt),
            performance_percent: self.query.value(c.cpu_performance),
            queue_length: self.query.value(c.queue_length),
            context_switches_per_sec: self.query.value(c.context_switches),
        }
    }

    fn memory(
        &self,
        perf: Option<&windows::Win32::System::ProcessStatus::PERFORMANCE_INFORMATION>,
    ) -> MemoryInfo {
        let c = &self.counters;
        let page = perf.map(|p| p.PageSize as u64).unwrap_or(4096);
        let pages = |f: fn(&windows::Win32::System::ProcessStatus::PERFORMANCE_INFORMATION) -> usize| {
            perf.map(|p| f(p) as u64 * page).unwrap_or(0)
        };
        let standby = [c.standby_normal, c.standby_reserve, c.standby_core]
            .into_iter()
            .map(|counter| self.query.value(counter))
            .collect::<Option<Vec<f64>>>()
            .map(|v| v.iter().sum::<f64>() as u64);
        MemoryInfo {
            total: self.sys.total_memory(),
            used: self.sys.used_memory(),
            available: self.sys.available_memory(),
            commit_total: pages(|p| p.CommitTotal),
            commit_limit: pages(|p| p.CommitLimit),
            commit_peak: pages(|p| p.CommitPeak),
            system_cache: pages(|p| p.SystemCache),
            kernel_paged: pages(|p| p.KernelPaged),
            kernel_nonpaged: pages(|p| p.KernelNonpaged),
            swap_total: self.sys.total_swap(),
            swap_used: self.sys.used_swap(),
            standby,
            modified: self.query.value(c.modified).map(|v| v as u64),
            free_zero: self.query.value(c.free_zero).map(|v| v as u64),
            pagefile_usage_percent: self.query.value(c.pagefile_usage),
            page_faults_per_sec: self.query.value(c.page_faults),
            hard_faults_per_sec: self.query.value(c.hard_faults),
        }
    }

    fn volumes(&self) -> Vec<VolumeInfo> {
        self.disks
            .list()
            .iter()
            .map(|d| VolumeInfo {
                mount_point: d.mount_point().to_string_lossy().into_owned(),
                name: d.name().to_string_lossy().into_owned(),
                file_system: d.file_system().to_string_lossy().into_owned(),
                kind: d.kind().to_string(),
                removable: d.is_removable(),
                total: d.total_space(),
                available: d.available_space(),
            })
            .collect()
    }

    fn physical_disks(&self) -> Vec<PhysicalDiskInfo> {
        let c = &self.counters;
        let mut disks: BTreeMap<String, PhysicalDiskInfo> = BTreeMap::new();
        let mut fill = |counter: pdh::Counter, apply: fn(&mut PhysicalDiskInfo, f64)| {
            for (name, value) in self.query.array(counter) {
                if name == "_Total" {
                    continue;
                }
                let entry = disks.entry(name.clone()).or_insert_with(|| PhysicalDiskInfo {
                    name,
                    active_percent: 0.0,
                    queue_length: 0.0,
                    read_bytes_per_sec: 0.0,
                    write_bytes_per_sec: 0.0,
                    read_latency_ms: 0.0,
                    write_latency_ms: 0.0,
                });
                apply(entry, value);
            }
        };
        fill(c.disk_idle, |d, v| {
            d.active_percent = (100.0 - v).clamp(0.0, 100.0)
        });
        fill(c.disk_queue, |d, v| d.queue_length = v);
        fill(c.disk_read_bytes, |d, v| d.read_bytes_per_sec = v);
        fill(c.disk_write_bytes, |d, v| d.write_bytes_per_sec = v);
        fill(c.disk_read_latency, |d, v| d.read_latency_ms = v * 1000.0);
        fill(c.disk_write_latency, |d, v| d.write_latency_ms = v * 1000.0);
        disks.into_values().collect()
    }

    fn gpu(&self) -> (GpuInfo, HashMap<u32, f64>, HashMap<u32, u64>) {
        let c = &self.counters;
        let mut by_engine: BTreeMap<String, f64> = BTreeMap::new();
        let mut by_pid_engine: HashMap<(u32, String), f64> = HashMap::new();
        for (instance, value) in self.query.array(c.gpu_engine) {
            let kind = instance
                .rsplit_once("engtype_")
                .map(|(_, k)| k.to_string())
                .unwrap_or_else(|| "unknown".into());
            *by_engine.entry(kind.clone()).or_default() += value;
            if let Some(pid) = pid_from_instance(&instance) {
                *by_pid_engine.entry((pid, kind)).or_default() += value;
            }
        }
        let mut by_pid: HashMap<u32, f64> = HashMap::new();
        for ((pid, _), value) in by_pid_engine {
            let entry = by_pid.entry(pid).or_default();
            *entry = entry.max(value.min(100.0));
        }
        let mut memory_by_pid: HashMap<u32, u64> = HashMap::new();
        for (instance, value) in self.query.array(c.gpu_process_memory) {
            if let Some(pid) = pid_from_instance(&instance) {
                *memory_by_pid.entry(pid).or_default() += value as u64;
            }
        }
        let sum = |counter| -> u64 {
            self.query
                .array(counter)
                .iter()
                .map(|(_, v)| *v as u64)
                .sum()
        };
        let engines: Vec<GpuEngine> = by_engine
            .into_iter()
            .map(|(kind, usage)| GpuEngine {
                kind,
                usage_percent: usage.min(100.0),
            })
            .collect();
        let info = GpuInfo {
            usage_percent: engines.iter().map(|e| e.usage_percent).fold(0.0, f64::max),
            engines,
            dedicated_memory_used: sum(c.gpu_adapter_dedicated),
            shared_memory_used: sum(c.gpu_adapter_shared),
        };
        (info, by_pid, memory_by_pid)
    }

    fn interfaces(&self, secs: f64) -> Vec<InterfaceInfo> {
        let mut list: Vec<InterfaceInfo> = self
            .networks
            .list()
            .iter()
            .map(|(name, data)| InterfaceInfo {
                name: name.clone(),
                mac: data.mac_address().to_string(),
                addresses: data
                    .ip_networks()
                    .iter()
                    .map(|n| format!("{}/{}", n.addr, n.prefix))
                    .collect(),
                rx_bytes_per_sec: data.received() as f64 / secs,
                tx_bytes_per_sec: data.transmitted() as f64 / secs,
                rx_total: data.total_received(),
                tx_total: data.total_transmitted(),
                rx_errors: data.total_errors_on_received(),
                tx_errors: data.total_errors_on_transmitted(),
            })
            .collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }

    fn processes(
        &self,
        secs: f64,
        gpu_by_pid: &HashMap<u32, f64>,
        gpu_mem_by_pid: &HashMap<u32, u64>,
        connections: &[ConnectionInfo],
        drain: &TraceDrain,
    ) -> Vec<ProcessInfo> {
        let toolhelp = win::toolhelp_processes();
        let mut windows = win::window_states();
        let cores = self.sys.cpus().len().max(1) as f32;
        let mut connection_counts: HashMap<u32, u32> = HashMap::new();
        for connection in connections {
            *connection_counts.entry(connection.pid).or_default() += 1;
        }
        let all = self.sys.processes();

        let mut out: Vec<ProcessInfo> = all
            .iter()
            .map(|(pid, p)| {
                let pid = pid.as_u32();
                let handle = win::handle_info(pid);
                let disk = p.disk_usage();
                let window = windows.remove(&pid).unwrap_or_default();
                // Windows reuses PIDs: if the parent started after the child, the relationship is bogus.
                let parent_pid = p.parent().and_then(|parent| {
                    let parent_proc = all.get(&parent)?;
                    (parent_proc.start_time() <= p.start_time() && parent.as_u32() != pid)
                        .then_some(parent.as_u32())
                });
                ProcessInfo {
                    pid,
                    parent_pid,
                    name: p.name().to_string_lossy().into_owned(),
                    exe: p.exe().map(|e| e.to_string_lossy().into_owned()),
                    cmd: p
                        .cmd()
                        .iter()
                        .map(|a| a.to_string_lossy().into_owned())
                        .collect(),
                    user: p
                        .user_id()
                        .and_then(|uid| self.users.get_user_by_id(uid))
                        .map(|u| u.name().to_string()),
                    session_id: p.session_id().map(|s| s.as_u32()),
                    status: p.status().to_string(),
                    start_time_unix: p.start_time(),
                    run_time_secs: p.run_time(),
                    cpu_percent: p.cpu_usage() / cores,
                    cpu_time_ms: p.accumulated_cpu_time(),
                    working_set: p.memory(),
                    private_bytes: p.virtual_memory(),
                    threads: toolhelp.get(&pid).map(|t| t.threads),
                    handles: handle.handles,
                    gdi_objects: handle.gdi_objects,
                    user_objects: handle.user_objects,
                    priority: handle.priority,
                    disk_read_bytes_per_sec: disk.read_bytes as f64 / secs,
                    disk_write_bytes_per_sec: disk.written_bytes as f64 / secs,
                    disk_read_total: disk.total_read_bytes,
                    disk_write_total: disk.total_written_bytes,
                    gpu_percent: gpu_by_pid.get(&pid).copied().unwrap_or(0.0),
                    gpu_dedicated_memory: gpu_mem_by_pid.get(&pid).copied().unwrap_or(0),
                    window_title: window.title,
                    not_responding: window.not_responding,
                    connection_count: connection_counts.get(&pid).copied().unwrap_or(0),
                    net_rx_bytes_per_sec: drain.pid_net.get(&pid).map_or(0.0, |b| b.rx as f64 / secs),
                    net_tx_bytes_per_sec: drain.pid_net.get(&pid).map_or(0.0, |b| b.tx as f64 / secs),
                    net_rx_total: self.pid_net_totals.get(&pid).map_or(0, |b| b.rx),
                    net_tx_total: self.pid_net_totals.get(&pid).map_or(0, |b| b.tx),
                    file_read_bytes_per_sec: drain.pid_file.get(&pid).map_or(0.0, |b| b.rx as f64 / secs),
                    file_write_bytes_per_sec: drain.pid_file.get(&pid).map_or(0.0, |b| b.tx as f64 / secs),
                }
            })
            .collect();
        out.sort_by_key(|p| p.pid);
        out
    }

    fn dos_path(&self, path: &str) -> String {
        for (device, drive) in &self.device_map {
            if let Some(rest) = path.strip_prefix(device.as_str())
                && rest.starts_with('\\')
            {
                return format!("{drive}{rest}");
            }
        }
        path.to_string()
    }

    fn drain_trace(&self, connections: &[ConnectionInfo]) -> TraceDrain {
        let mut drain = TraceDrain::default();
        let Ok(monitor) = &self.etw else {
            return drain;
        };
        let mut raw_files = HashMap::new();
        {
            let mut state = monitor.state();
            drain.flows = std::mem::take(&mut state.flows);
            drain.events = std::mem::take(&mut state.events);
            drain.dns = state.dns.drain(..).collect();
            for ((pid, key), bytes) in std::mem::take(&mut state.files) {
                let name = state.names.get(&key).cloned().unwrap_or_default();
                let entry: &mut etw::Bytes = raw_files.entry((pid, name)).or_default();
                entry.rx += bytes.rx;
                entry.tx += bytes.tx;
            }
            let wanted = connections
                .iter()
                .filter_map(|c| c.remote_addr.as_deref()?.parse::<IpAddr>().ok())
                .chain(drain.flows.keys().map(|k| k.remote))
                .chain(self.flow_totals.keys().map(|k| k.remote));
            for ip in wanted {
                if let Some(host) = state.hosts.get(&ip) {
                    drain.hosts.insert(ip, host.clone());
                }
            }
        }
        for (key, bytes) in &drain.flows {
            let entry = drain.pid_net.entry(key.pid).or_default();
            entry.rx += bytes.rx;
            entry.tx += bytes.tx;
        }
        for ((pid, name), bytes) in raw_files {
            let entry = drain.pid_file.entry(pid).or_default();
            entry.rx += bytes.rx;
            entry.tx += bytes.tx;
            drain.files.insert((pid, self.dos_path(&name)), bytes);
        }
        drain
    }

    fn trace_info(
        &mut self,
        drain: TraceDrain,
        secs: f64,
        now: Instant,
        names: &HashMap<u32, &str>,
    ) -> TraceInfo {
        let name_of = |pid: u32| names.get(&pid).map(|n| n.to_string());

        for (key, bytes) in &drain.flows {
            let entry = self
                .flow_totals
                .entry(*key)
                .or_insert((etw::Bytes::default(), now));
            entry.0.rx += bytes.rx;
            entry.0.tx += bytes.tx;
            entry.1 = now;
        }
        self.flow_totals
            .retain(|_, (_, seen)| now.duration_since(*seen) < FLOW_IDLE);

        let mut flows: Vec<FlowInfo> = self
            .flow_totals
            .iter()
            .map(|(key, (total, _))| {
                let current = drain.flows.get(key).copied().unwrap_or_default();
                FlowInfo {
                    pid: key.pid,
                    process_name: name_of(key.pid),
                    protocol: if key.udp { "udp" } else { "tcp" },
                    remote_addr: key.remote.to_string(),
                    remote_host: drain.hosts.get(&key.remote).cloned(),
                    remote_port: key.remote_port,
                    rx_bytes_per_sec: current.rx as f64 / secs,
                    tx_bytes_per_sec: current.tx as f64 / secs,
                    rx_total: total.rx,
                    tx_total: total.tx,
                }
            })
            .collect();
        flows.sort_by(|a, b| {
            (b.rx_bytes_per_sec + b.tx_bytes_per_sec)
                .total_cmp(&(a.rx_bytes_per_sec + a.tx_bytes_per_sec))
                .then((b.rx_total + b.tx_total).cmp(&(a.rx_total + a.tx_total)))
        });
        flows.truncate(MAX_FLOWS);

        let mut files: Vec<FileActivity> = drain
            .files
            .into_iter()
            .map(|((pid, path), bytes)| FileActivity {
                pid,
                process_name: name_of(pid),
                path,
                read_bytes_per_sec: bytes.rx as f64 / secs,
                write_bytes_per_sec: bytes.tx as f64 / secs,
            })
            .collect();
        files.sort_by(|a, b| {
            (b.read_bytes_per_sec + b.write_bytes_per_sec)
                .total_cmp(&(a.read_bytes_per_sec + a.write_bytes_per_sec))
        });
        files.truncate(MAX_FILES);

        for event in drain.dns {
            if self.dns_log.len() >= MAX_DNS_LOG {
                self.dns_log.pop_front();
            }
            self.dns_log.push_back(DnsQuery {
                timestamp_ms: event.timestamp_ms,
                pid: event.pid,
                process_name: name_of(event.pid),
                name: event.name,
                query_type: event.query_type,
                status: event.status,
                results: event.results,
            });
        }

        TraceInfo {
            active: self.etw.as_ref().is_ok_and(|m| m.kernel),
            dns_active: self.etw.is_ok(),
            error: self.etw.as_ref().err().cloned(),
            events_per_sec: drain.events as f64 / secs,
            flows,
            files,
            dns: self.dns_log.iter().rev().cloned().collect(),
        }
    }
}
