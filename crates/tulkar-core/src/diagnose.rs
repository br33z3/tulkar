use crate::model::{Diagnosis, PhysicalDiskInfo, ProcessInfo, Snapshot};

pub(crate) fn pct(value: f64) -> String {
    format!("{:.1}", value)
}

pub(crate) fn bytes(value: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = value.max(0.0);
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if unit < 2 {
        format!("{:.0} {}", v, UNITS[unit])
    } else {
        format!("{} {}", pct(v), UNITS[unit])
    }
}

/// Real file I/O when kernel tracing is active, otherwise the generic I/O counter.
pub fn disk_rate(process: &ProcessInfo, trace_active: bool) -> f64 {
    if trace_active {
        process.file_read_bytes_per_sec + process.file_write_bytes_per_sec
    } else {
        process.disk_read_bytes_per_sec + process.disk_write_bytes_per_sec
    }
}

pub fn busiest_disk(snapshot: &Snapshot) -> Option<&PhysicalDiskInfo> {
    snapshot
        .physical_disks
        .iter()
        .max_by(|a, b| a.active_percent.total_cmp(&b.active_percent))
}

fn top_by(snapshot: &Snapshot, value: impl Fn(&ProcessInfo) -> f64) -> Option<&ProcessInfo> {
    snapshot
        .processes
        .iter()
        .max_by(|a, b| value(a).total_cmp(&value(b)))
}

fn finding(
    level: &'static str,
    kind: &'static str,
    text: String,
    process: Option<&ProcessInfo>,
) -> Diagnosis {
    Diagnosis {
        level,
        kind,
        text,
        pid: process.map(|p| p.pid),
    }
}

pub fn diagnose(s: &Snapshot) -> Diagnosis {
    let trace = s.trace.active;
    let mem = &s.memory;
    let cpu = &s.cpu;
    let disk = busiest_disk(s);
    let top_cpu = top_by(s, |p| p.cpu_percent as f64);
    let top_mem = top_by(s, |p| p.private_bytes as f64);
    let top_disk = top_by(s, |p| disk_rate(p, trace));
    let name = |p: Option<&ProcessInfo>| p.map_or("unknown process", |p| p.name.as_str()).to_string();

    let hung: Vec<&ProcessInfo> = s.processes.iter().filter(|p| p.not_responding).collect();
    if let Some(first) = hung.first() {
        let names: Vec<&str> = hung.iter().map(|p| p.name.as_str()).collect();
        return finding(
            "crit",
            "hung",
            format!("{} not responding", names.join(", ")),
            Some(first),
        );
    }

    if mem.commit_limit > 0 {
        let ratio = mem.commit_total as f64 / mem.commit_limit as f64;
        if ratio > 0.9 {
            return finding(
                "crit",
                "commit",
                format!(
                    "Commit limit is nearly reached ({}%); largest consumer is {}",
                    pct(ratio * 100.0),
                    name(top_mem)
                ),
                top_mem,
            );
        }
    }

    let available_ratio = mem.available as f64 / mem.total.max(1) as f64;
    // Hard faults alone are not a signal: they also spike while a large file is being read.
    let paging = mem.hard_faults_per_sec.unwrap_or(0.0) > 1000.0 && available_ratio < 0.25;
    if available_ratio < 0.1 || paging {
        return finding(
            "crit",
            "memory",
            format!(
                "Memory is running out; {} holds {}, the system is paging to disk",
                name(top_mem),
                bytes(top_mem.map_or(0.0, |p| p.private_bytes as f64))
            ),
            top_mem,
        );
    }

    if cpu.usage_percent > 85.0 {
        return finding(
            "crit",
            "cpu",
            format!(
                "CPU is at {}%; {} alone is using {}%",
                pct(cpu.usage_percent as f64),
                name(top_cpu),
                pct(top_cpu.map_or(0.0, |p| p.cpu_percent as f64))
            ),
            top_cpu,
        );
    }

    if let Some(disk) = disk
        && disk.active_percent > 85.0
    {
        return finding(
            "crit",
            "disk",
            format!(
                "Disk {} is {}% busy; {} is reading and writing {}/s",
                disk.name,
                pct(disk.active_percent),
                name(top_disk),
                bytes(top_disk.map_or(0.0, |p| disk_rate(p, trace)))
            ),
            top_disk,
        );
    }

    if cpu.dpc_percent.unwrap_or(0.0) + cpu.interrupt_percent.unwrap_or(0.0) > 10.0 {
        return finding(
            "warn",
            "driver",
            "Driver-related load is high (DPC and interrupt time above 10%)".into(),
            None,
        );
    }

    let performance = cpu.performance_percent.unwrap_or(100.0);
    if performance < 60.0 && cpu.usage_percent > 50.0 {
        return finding(
            "warn",
            "throttle",
            format!("CPU is being throttled: running at {}% of nominal speed", pct(performance)),
            None,
        );
    }

    if s.gpu.usage_percent > 90.0 {
        let top_gpu = top_by(s, |p| p.gpu_percent);
        return finding(
            "warn",
            "gpu",
            format!(
                "GPU is at {}%; top consumer is {}",
                pct(s.gpu.usage_percent),
                name(top_gpu)
            ),
            top_gpu,
        );
    }

    if cpu.usage_percent > 60.0 {
        return finding(
            "warn",
            "cpu",
            format!(
                "CPU load is rising ({}%); led by {}",
                pct(cpu.usage_percent as f64),
                name(top_cpu)
            ),
            top_cpu,
        );
    }

    if let Some(disk) = disk
        && disk.active_percent > 50.0
    {
        return finding(
            "warn",
            "disk",
            format!(
                "Disk {} is busy; {} is reading and writing {}/s",
                disk.name,
                name(top_disk),
                bytes(top_disk.map_or(0.0, |p| disk_rate(p, trace)))
            ),
            top_disk,
        );
    }

    Diagnosis::default()
}
