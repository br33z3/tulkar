use std::time::Duration;

use tulkar_core::Collector;

fn mb(bytes: u64) -> f64 {
    bytes as f64 / 1_048_576.0
}

fn main() {
    let json = std::env::args().any(|a| a == "--json");
    let mut collector = Collector::new();
    std::thread::sleep(Duration::from_millis(1000));
    let started = std::time::Instant::now();
    let snap = collector.sample();
    let took = started.elapsed();

    if std::env::args().any(|a| a == "--firewall") {
        match tulkar_core::firewall::state() {
            Ok(state) => println!("{}", serde_json::to_string(&state).unwrap()),
            Err(error) => eprintln!("failed to read firewall: {error}"),
        }
        return;
    }

    if std::env::args().any(|a| a == "--history") {
        history_report(&mut collector);
        return;
    }

    if std::env::args().any(|a| a == "--trace") {
        trace_report(&mut collector);
        return;
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&snap).unwrap());
        return;
    }

    println!(
        "{} | {} | administrator: {} | sampling time: {} ms",
        snap.system.host_name,
        snap.system.os_version,
        snap.elevated,
        took.as_millis()
    );
    println!(
        "process {} / thread {} / handle {}",
        snap.system.process_count, snap.system.thread_count, snap.system.handle_count
    );

    let c = &snap.cpu;
    println!(
        "\nCPU  {} ({}C/{}T)\n  total {:.1}% | user {:?} kernel {:?} dpc {:?} irq {:?}\n  performance {:?}% | queue {:?} | ctx/s {:?}",
        c.brand,
        c.physical_cores,
        c.logical_cores,
        c.usage_percent,
        c.user_percent.map(|v| v.round()),
        c.kernel_percent.map(|v| v.round()),
        c.dpc_percent.map(|v| (v * 100.0).round() / 100.0),
        c.interrupt_percent.map(|v| (v * 100.0).round() / 100.0),
        c.performance_percent.map(|v| v.round()),
        c.queue_length,
        c.context_switches_per_sec.map(|v| v.round()),
    );

    let m = &snap.memory;
    println!(
        "\nRAM  {:.0}/{:.0} MB in use | commit {:.0}/{:.0} MB\n  standby {:?} MB | modified {:?} MB | free {:?} MB\n  paged pool {:.0} MB | nonpaged {:.0} MB | pagefile {:?}% | hard faults/s {:?}",
        mb(m.used),
        mb(m.total),
        mb(m.commit_total),
        mb(m.commit_limit),
        m.standby.map(|v| mb(v).round()),
        m.modified.map(|v| mb(v).round()),
        m.free_zero.map(|v| mb(v).round()),
        mb(m.kernel_paged),
        mb(m.kernel_nonpaged),
        m.pagefile_usage_percent.map(|v| v.round()),
        m.hard_faults_per_sec.map(|v| v.round()),
    );

    println!("\nDISK");
    for d in &snap.physical_disks {
        println!(
            "  [{}] active {:.1}% | queue {:.0} | read {:.2} MB/s ({:.2} ms) | write {:.2} MB/s ({:.2} ms)",
            d.name,
            d.active_percent,
            d.queue_length,
            d.read_bytes_per_sec / 1_048_576.0,
            d.read_latency_ms,
            d.write_bytes_per_sec / 1_048_576.0,
            d.write_latency_ms
        );
    }
    for v in &snap.volumes {
        println!(
            "  {} {} {} | {:.0}/{:.0} GB free",
            v.mount_point,
            v.file_system,
            v.kind,
            mb(v.available) / 1024.0,
            mb(v.total) / 1024.0
        );
    }

    let g = &snap.gpu;
    println!(
        "\nGPU  {:.1}% | VRAM {:.0} MB | shared {:.0} MB | engines: {}",
        g.usage_percent,
        mb(g.dedicated_memory_used),
        mb(g.shared_memory_used),
        g.engines
            .iter()
            .filter(|e| e.usage_percent > 0.05)
            .map(|e| format!("{} {:.1}%", e.kind, e.usage_percent))
            .collect::<Vec<_>>()
            .join(", ")
    );

    let mut by_cpu: Vec<_> = snap.processes.iter().collect();
    by_cpu.sort_by(|a, b| b.cpu_percent.total_cmp(&a.cpu_percent));
    println!("\nTOP CPU");
    for p in by_cpu.iter().take(8) {
        println!(
            "  {:>6} {:<28} cpu {:>5.1}% | ws {:>7.0} MB | priv {:>7.0} MB | thr {:?} hnd {:?} gdi {:?} | {:?}",
            p.pid,
            p.name,
            p.cpu_percent,
            mb(p.working_set),
            mb(p.private_bytes),
            p.threads,
            p.handles,
            p.gdi_objects,
            p.priority
        );
    }

    let mut by_mem: Vec<_> = snap.processes.iter().collect();
    by_mem.sort_by_key(|p| std::cmp::Reverse(p.private_bytes));
    println!("\nTOP MEMORY");
    for p in by_mem.iter().take(8) {
        println!(
            "  {:>6} {:<28} priv {:>7.0} MB | ws {:>7.0} MB | parent {:?} | user {:?}",
            p.pid,
            p.name,
            mb(p.private_bytes),
            mb(p.working_set),
            p.parent_pid,
            p.user
        );
    }

    let mut by_io: Vec<_> = snap.processes.iter().collect();
    by_io.sort_by(|a, b| {
        (b.disk_read_bytes_per_sec + b.disk_write_bytes_per_sec)
            .total_cmp(&(a.disk_read_bytes_per_sec + a.disk_write_bytes_per_sec))
    });
    println!("\nTOP DISK I/O");
    for p in by_io.iter().take(5) {
        println!(
            "  {:>6} {:<28} read {:>8.1} KB/s | write {:>8.1} KB/s",
            p.pid,
            p.name,
            p.disk_read_bytes_per_sec / 1024.0,
            p.disk_write_bytes_per_sec / 1024.0
        );
    }

    let with_parent = snap.processes.iter().filter(|p| p.parent_pid.is_some()).count();
    let no_handle = snap.processes.iter().filter(|p| p.handles.is_none()).count();
    let hung: Vec<_> = snap
        .processes
        .iter()
        .filter(|p| p.not_responding)
        .map(|p| p.name.as_str())
        .collect();
    println!(
        "\nPROCESS  total {} | parent known {} | handle unreadable {} | with window {} | not responding {:?}",
        snap.processes.len(),
        with_parent,
        no_handle,
        snap.processes.iter().filter(|p| p.window_title.is_some()).count(),
        hung
    );

    println!("\nNETWORK INTERFACES");
    for i in snap
        .network
        .interfaces
        .iter()
        .filter(|i| i.rx_total + i.tx_total > 0)
    {
        println!(
            "  {:<32} download {:>8.1} KB/s | upload {:>8.1} KB/s | {:?}",
            i.name,
            i.rx_bytes_per_sec / 1024.0,
            i.tx_bytes_per_sec / 1024.0,
            i.addresses
        );
    }

    let conns = &snap.network.connections;
    let established: Vec<_> = conns.iter().filter(|c| c.state == "established").collect();
    println!(
        "\nCONNECTIONS  total {} | established {} | listening {} | udp {} | retransmits/s {:?}",
        conns.len(),
        established.len(),
        conns.iter().filter(|c| c.state == "listen").count(),
        conns.iter().filter(|c| c.protocol.starts_with("udp")).count(),
        snap.network.tcp_retransmits_per_sec
    );
    for c in established
        .iter()
        .filter(|c| {
            c.remote_addr
                .as_deref()
                .is_some_and(|a| a != "127.0.0.1" && a != "::1")
        })
        .take(12)
    {
        println!(
            "  {:<5} {:>6} {:<24} {}:{} -> {}:{}",
            c.protocol,
            c.pid,
            c.process_name.as_deref().unwrap_or("?"),
            c.local_addr,
            c.local_port,
            c.remote_addr.as_deref().unwrap_or("-"),
            c.remote_port.unwrap_or(0)
        );
    }
}

fn trace_report(collector: &mut Collector) {
    let mut out = String::new();
    macro_rules! outln {
        ($dst:expr, $($arg:tt)*) => {{
            use std::fmt::Write;
            let _ = writeln!($dst, $($arg)*);
        }};
    }
    let mut last = collector.sample();
    outln!(out, 
        "ETW kernel: {} | dns: {} | administrator: {} | error: {:?}",
        last.trace.active, last.trace.dns_active, last.elevated, last.trace.error
    );
    if !last.trace.dns_active {
        finish(&out);
        return;
    }
    let mut peak_events = 0.0f64;
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(1000));
        last = collector.sample();
        peak_events = peak_events.max(last.trace.events_per_sec);
    }
    let t = &last.trace;
    outln!(out, "events/s (last) {:.0} | peak {:.0}", t.events_per_sec, peak_events);

    outln!(out, "\nFLOWS ({})", t.flows.len());
    for f in t.flows.iter().take(15) {
        outln!(out, 
            "  {:<4} {:>6} {:<22} {}:{} [{}] rx {:.1} KB/s tx {:.1} KB/s | total rx {} tx {}",
            f.protocol,
            f.pid,
            f.process_name.as_deref().unwrap_or("?"),
            f.remote_addr,
            f.remote_port,
            f.remote_host.as_deref().unwrap_or("-"),
            f.rx_bytes_per_sec / 1024.0,
            f.tx_bytes_per_sec / 1024.0,
            f.rx_total,
            f.tx_total
        );
    }

    let mut by_net: Vec<_> = last.processes.iter().filter(|p| p.net_rx_total + p.net_tx_total > 0).collect();
    by_net.sort_by_key(|p| std::cmp::Reverse(p.net_rx_total + p.net_tx_total));
    outln!(out, "\nNETWORK PER PROCESS ({} processes)", by_net.len());
    for p in by_net.iter().take(10) {
        outln!(out, "  {:>6} {:<26} rx {:>10} tx {:>10}", p.pid, p.name, p.net_rx_total, p.net_tx_total);
    }

    outln!(out, "\nFILES ({})", t.files.len());
    for f in t.files.iter().take(15) {
        outln!(out, 
            "  {:>6} {:<22} read {:>8.1} KB/s write {:>8.1} KB/s  {}",
            f.pid,
            f.process_name.as_deref().unwrap_or("?"),
            f.read_bytes_per_sec / 1024.0,
            f.write_bytes_per_sec / 1024.0,
            f.path
        );
    }

    outln!(out, "\nDNS ({})", t.dns.len());
    for d in t.dns.iter().take(15) {
        outln!(out, 
            "  {:>6} {:<22} type {:<3} status {:<5} {} -> {}",
            d.pid,
            d.process_name.as_deref().unwrap_or("?"),
            d.query_type,
            d.status,
            d.name,
            d.results
        );
    }
    finish(&out);
}

fn finish(out: &str) {
    print!("{out}");
    let mut args = std::env::args().skip_while(|a| a != "--out");
    if let (Some(_), Some(path)) = (args.next(), args.next()) {
        let _ = std::fs::write(path, out);
    }
}

/// Generates synthetic CPU load to show that diagnosis, incident capture and saving to disk work end to end.
fn history_report(collector: &mut Collector) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tulkar_core::history::History;

    let dir = std::env::temp_dir().join(format!("tulkar-history-test-{}", std::process::id()));
    let mut history = History::new(Some(dir.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let threads = std::thread::available_parallelism().map_or(8, |n| n.get());

    let mut sample = |label: &str, history: &mut History| {
        std::thread::sleep(Duration::from_millis(1000));
        let snap = collector.sample();
        history.record(&snap);
        println!(
            "{label:<8} cpu {:>5.1}% | {} | {}",
            snap.cpu.usage_percent, snap.diagnosis.level, snap.diagnosis.text
        );
    };

    for _ in 0..2 {
        sample("idle", &mut history);
    }
    let workers: Vec<_> = (0..threads)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut x = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                }
                x
            })
        })
        .collect();
    for _ in 0..5 {
        sample("load", &mut history);
    }
    stop.store(true, Ordering::Relaxed);
    for worker in workers {
        let _ = worker.join();
    }
    for _ in 0..7 {
        sample("after", &mut history);
    }

    let view = history.view(5);
    println!("\nsamples: {} | incidents: {}", view.series.t.len(), view.incidents.len());
    for i in &view.incidents {
        println!(
            "  [{}] {} s | ongoing: {} | peak cpu {:.0}% | {}",
            i.level,
            (i.end_ms - i.start_ms) / 1000,
            i.ongoing,
            i.peak_cpu,
            i.text
        );
        for e in &i.top.cpu {
            println!("      {:>6} {:<24} {:.1}%", e.pid, e.name, e.value);
        }
    }
    let middle = view.series.t[view.series.t.len() / 2];
    println!("midpoint query: {:?}", history.point_at(middle).map(|p| (p.cpu, p.level)));

    let reloaded = History::new(Some(dir.clone())).view(5);
    println!("incidents reloaded from disk: {}", reloaded.incidents.len());
    let _ = std::fs::remove_dir_all(dir);
}
