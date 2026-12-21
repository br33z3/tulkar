use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use crate::diagnose::bytes;
use crate::model::{ConnectionInfo, Finding, ProcessInfo, Snapshot};

/// Ports commonly used by malware and remote access tools.
const RISKY_PORTS: [u16; 11] = [
    1337, 4444, 5555, 6666, 6667, 6697, 9001, 9030, 12345, 31337, 54321,
];
/// Windows tools for which making external connections is considered unusual.
const PROXY_TOOLS: [&str; 6] = [
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "wscript.exe",
    "cscript.exe",
    "certutil.exe",
];
const OFFICE: [&str; 4] = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"];
const SHELLS: [&str; 6] = [
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
];
const UPLOAD_THRESHOLD: u64 = 100 * 1024 * 1024;

pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1])))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public(&IpAddr::V4(mapped));
            }
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80)
        }
    }
}

fn external(connection: &ConnectionInfo) -> bool {
    connection.state == "established"
        && connection
            .remote_addr
            .as_deref()
            .and_then(|a| a.parse::<IpAddr>().ok())
            .is_some_and(|ip| is_public(&ip))
}

fn temp_path(exe: &str) -> bool {
    let lower = exe.to_lowercase();
    ["\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\downloads\\"]
        .iter()
        .any(|part| lower.contains(part))
}

fn finding(
    severity: &'static str,
    key: String,
    title: String,
    detail: String,
    process: Option<&ProcessInfo>,
    connection: Option<&ConnectionInfo>,
) -> Finding {
    Finding {
        key,
        severity,
        title,
        detail,
        pid: process.map(|p| p.pid),
        process_name: process.map(|p| p.name.clone()),
        exe: process.and_then(|p| p.exe.clone()),
        remote_addr: connection.and_then(|c| c.remote_addr.clone()),
        remote_host: connection.and_then(|c| c.remote_host.clone()),
        remote_port: connection.and_then(|c| c.remote_port),
    }
}

/// These are not verdicts, just signs worth a look.
pub fn analyze(s: &Snapshot) -> Vec<Finding> {
    let processes: HashMap<u32, &ProcessInfo> = s.processes.iter().map(|p| (p.pid, p)).collect();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push = |f: Finding| {
        if seen.insert(f.key.clone()) {
            out.push(f);
        }
    };

    for c in s.network.connections.iter().filter(|c| external(c)) {
        let process = processes.get(&c.pid).copied();
        let name = process.map_or("unknown process", |p| p.name.as_str());
        let lower = name.to_lowercase();
        let remote = c.remote_addr.as_deref().unwrap_or("");
        let port = c.remote_port.unwrap_or(0);
        let target = c.remote_host.as_deref().unwrap_or(remote);

        if RISKY_PORTS.contains(&port) {
            push(finding(
                "high",
                format!("port:{}:{remote}:{port}", c.pid),
                format!("{name} is connected to risky port {port}"),
                format!("There is an open connection to {target}:{port}. This port is commonly used by remote access tools."),
                process,
                Some(c),
            ));
        }
        if let Some(exe) = process.and_then(|p| p.exe.as_deref())
            && temp_path(exe)
        {
            push(finding(
                "high",
                format!("temp:{}:{remote}", c.pid),
                format!("{name} runs from a temporary folder and connects to the internet"),
                format!("{exe} is connected to {target}:{port}."),
                process,
                Some(c),
            ));
        }
        if PROXY_TOOLS.contains(&lower.as_str()) {
            push(finding(
                "high",
                format!("tool:{}:{remote}", c.pid),
                format!("{name} is connecting to the internet"),
                format!("This Windows tool does not normally make external connections; it is connected to {target}:{port}."),
                process,
                Some(c),
            ));
        }
    }

    for p in &s.processes {
        let lower = p.name.to_lowercase();
        if SHELLS.contains(&lower.as_str())
            && let Some(parent) = p.parent_pid.and_then(|pid| processes.get(&pid))
            && OFFICE.contains(&parent.name.to_lowercase().as_str())
        {
            push(finding(
                "high",
                format!("office:{}", p.pid),
                format!("{} started a command shell", parent.name),
                format!("{} → {}. This behavior is typical of macros running from a document.", parent.name, p.name),
                Some(p),
                None,
            ));
        }
        if s.trace.active
            && p.net_tx_total > UPLOAD_THRESHOLD
            && p.net_tx_total > p.net_rx_total.saturating_mul(4)
        {
            push(finding(
                "medium",
                format!("upload:{}", p.pid),
                format!("{} is sending far more data than it receives", p.name),
                format!(
                    "{} sent, {} received.",
                    bytes(p.net_tx_total as f64),
                    bytes(p.net_rx_total as f64)
                ),
                Some(p),
                None,
            ));
        }
    }

    for c in &s.network.connections {
        if c.state != "listen" || !matches!(c.local_addr.as_str(), "0.0.0.0" | "::") {
            continue;
        }
        let Some(process) = processes.get(&c.pid).copied() else {
            continue;
        };
        if let Some(exe) = process.exe.as_deref()
            && temp_path(exe)
        {
            push(finding(
                "medium",
                format!("listen:{}:{}", c.pid, c.local_port),
                format!("{} is listening on port {} on all network interfaces", process.name, c.local_port),
                format!("{exe} runs from a temporary folder and accepts connections from the network."),
                Some(process),
                None,
            ));
        }
    }

    out.sort_by_key(|f| match f.severity {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    });
    out
}
