use std::net::{Ipv4Addr, Ipv6Addr};

use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};

use crate::model::ConnectionInfo;

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

fn fetch_table(call: impl Fn(Option<*mut core::ffi::c_void>, &mut u32) -> u32) -> Option<Vec<u32>> {
    let mut size = 0u32;
    let mut status = call(None, &mut size);
    for _ in 0..4 {
        if status != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            break;
        }
        let mut buffer = vec![0u32; (size as usize).div_ceil(4) + 64];
        size = (buffer.len() * 4) as u32;
        status = call(Some(buffer.as_mut_ptr() as *mut _), &mut size);
        if status == 0 {
            return Some(buffer);
        }
    }
    None
}

fn rows<T: Copy>(buffer: &[u32]) -> Vec<T> {
    let count = buffer.first().copied().unwrap_or(0) as usize;
    let available = (buffer.len() * 4).saturating_sub(4) / size_of::<T>();
    let base = unsafe { (buffer.as_ptr() as *const u8).add(4) } as *const T;
    (0..count.min(available))
        .map(|i| unsafe { base.add(i).read_unaligned() })
        .collect()
}

fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

fn tcp_state(state: u32) -> &'static str {
    match state {
        1 => "closed",
        2 => "listen",
        3 => "syn_sent",
        4 => "syn_received",
        5 => "established",
        6 => "fin_wait_1",
        7 => "fin_wait_2",
        8 => "close_wait",
        9 => "closing",
        10 => "last_ack",
        11 => "time_wait",
        12 => "delete_tcb",
        _ => "unknown",
    }
}

pub fn connections() -> Vec<ConnectionInfo> {
    let mut out = Vec::new();

    if let Some(buffer) = fetch_table(|ptr, size| unsafe {
        GetExtendedTcpTable(ptr, size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
    }) {
        for row in rows::<MIB_TCPROW_OWNER_PID>(&buffer) {
            let listening = row.dwState == 2;
            out.push(ConnectionInfo {
                protocol: "tcp",
                pid: row.dwOwningPid,
                process_name: None,
                remote_host: None,
                local_addr: Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
                local_port: port(row.dwLocalPort),
                remote_addr: (!listening)
                    .then(|| Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()).to_string()),
                remote_port: (!listening).then(|| port(row.dwRemotePort)),
                state: tcp_state(row.dwState),
            });
        }
    }

    if let Some(buffer) = fetch_table(|ptr, size| unsafe {
        GetExtendedTcpTable(ptr, size, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)
    }) {
        for row in rows::<MIB_TCP6ROW_OWNER_PID>(&buffer) {
            let listening = row.dwState == 2;
            out.push(ConnectionInfo {
                protocol: "tcp6",
                pid: row.dwOwningPid,
                process_name: None,
                remote_host: None,
                local_addr: Ipv6Addr::from(row.ucLocalAddr).to_string(),
                local_port: port(row.dwLocalPort),
                remote_addr: (!listening).then(|| Ipv6Addr::from(row.ucRemoteAddr).to_string()),
                remote_port: (!listening).then(|| port(row.dwRemotePort)),
                state: tcp_state(row.dwState),
            });
        }
    }

    if let Some(buffer) = fetch_table(|ptr, size| unsafe {
        GetExtendedUdpTable(ptr, size, false, AF_INET, UDP_TABLE_OWNER_PID, 0)
    }) {
        for row in rows::<MIB_UDPROW_OWNER_PID>(&buffer) {
            out.push(ConnectionInfo {
                protocol: "udp",
                pid: row.dwOwningPid,
                process_name: None,
                remote_host: None,
                local_addr: Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
                local_port: port(row.dwLocalPort),
                remote_addr: None,
                remote_port: None,
                state: "bound",
            });
        }
    }

    if let Some(buffer) = fetch_table(|ptr, size| unsafe {
        GetExtendedUdpTable(ptr, size, false, AF_INET6, UDP_TABLE_OWNER_PID, 0)
    }) {
        for row in rows::<MIB_UDP6ROW_OWNER_PID>(&buffer) {
            out.push(ConnectionInfo {
                protocol: "udp6",
                pid: row.dwOwningPid,
                process_name: None,
                remote_host: None,
                local_addr: Ipv6Addr::from(row.ucLocalAddr).to_string(),
                local_port: port(row.dwLocalPort),
                remote_addr: None,
                remote_port: None,
                state: "bound",
            });
        }
    }

    out
}
