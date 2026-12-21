use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use ferrisetw::EventRecord;
use ferrisetw::parser::{Parser, Pointer};
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{UserTrace, stop_trace_by_name};

const SESSION_NAME: &str = "TulkarTrace";
const KERNEL_NETWORK: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";
const KERNEL_FILE: &str = "edd08927-9cc4-4e65-b970-c2560fb5c289";
const DNS_CLIENT: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";

const FILE_KEYWORDS: u64 = 0x10 | 0x80 | 0x100 | 0x200;
const NETWORK_KEYWORDS: u64 = 0x10 | 0x20;
const MAX_NAMES: usize = 60_000;
const MAX_HOSTS: usize = 8_000;
const MAX_DNS: usize = 400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub pid: u32,
    pub udp: bool,
    pub remote: IpAddr,
    pub remote_port: u16,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Bytes {
    pub rx: u64,
    pub tx: u64,
}

#[derive(Debug, Clone)]
pub struct DnsEvent {
    pub timestamp_ms: u64,
    pub pid: u32,
    pub name: String,
    pub query_type: u32,
    pub status: u32,
    pub results: String,
}

#[derive(Default)]
pub struct State {
    pub flows: HashMap<FlowKey, Bytes>,
    /// (pid, file key) -> (read, written)
    pub files: HashMap<(u32, u64), Bytes>,
    pub names: HashMap<u64, String>,
    pub dns: VecDeque<DnsEvent>,
    pub hosts: HashMap<IpAddr, String>,
    pub events: u64,
}

pub struct Monitor {
    state: Arc<Mutex<State>>,
    /// Whether the network and file providers are enabled too (requires administrator).
    pub kernel: bool,
    _trace: UserTrace,
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn address(parser: &Parser, field: &str) -> Option<IpAddr> {
    if let Ok(ip) = parser.try_parse::<IpAddr>(field) {
        return Some(ip);
    }
    if let Ok(raw) = parser.try_parse::<u32>(field) {
        return Some(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())));
    }
    let raw: Vec<u8> = parser.try_parse(field).ok()?;
    let bytes: [u8; 16] = raw.try_into().ok()?;
    Some(IpAddr::V6(Ipv6Addr::from(bytes)))
}

fn pointer(parser: &Parser, field: &str) -> u64 {
    parser
        .try_parse::<Pointer>(field)
        .map(|p| *p as u64)
        .unwrap_or(0)
}

fn on_network(state: &Mutex<State>, record: &EventRecord, locator: &SchemaLocator) {
    let (udp, sent) = match record.event_id() {
        10 | 26 => (false, true),
        11 | 27 => (false, false),
        42 | 58 => (true, true),
        43 | 59 => (true, false),
        _ => return,
    };
    let Ok(schema) = locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    // In TCP events daddr is always the remote end; for a received UDP packet we are the
    // destination and the remote end is in saddr.
    let (addr_field, port_field) = if udp && !sent {
        ("saddr", "sport")
    } else {
        ("daddr", "dport")
    };
    let (Ok(pid), Ok(size), Ok(port)) = (
        parser.try_parse::<u32>("PID"),
        parser.try_parse::<u32>("size"),
        parser.try_parse::<u16>(port_field),
    ) else {
        return;
    };
    let Some(remote) = address(&parser, addr_field) else {
        return;
    };
    let key = FlowKey {
        pid,
        udp,
        remote,
        remote_port: u16::from_be(port),
    };
    let mut state = lock(state);
    state.events += 1;
    let entry = state.flows.entry(key).or_default();
    if sent {
        entry.tx += size as u64;
    } else {
        entry.rx += size as u64;
    }
}

fn on_file(state: &Mutex<State>, record: &EventRecord, locator: &SchemaLocator) {
    let id = record.event_id();
    if !matches!(id, 10 | 11 | 12 | 15 | 16) {
        return;
    }
    let Ok(schema) = locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    match id {
        10 | 12 => {
            let key = pointer(&parser, if id == 10 { "FileKey" } else { "FileObject" });
            let Ok(name) = parser.try_parse::<String>("FileName") else {
                return;
            };
            if key == 0 || name.is_empty() {
                return;
            }
            let mut state = lock(state);
            state.events += 1;
            if state.names.len() >= MAX_NAMES {
                state.names.clear();
            }
            state.names.insert(key, name);
        }
        11 => {
            let key = pointer(&parser, "FileKey");
            lock(state).names.remove(&key);
        }
        _ => {
            let Ok(size) = parser.try_parse::<u32>("IOSize") else {
                return;
            };
            let file_key = pointer(&parser, "FileKey");
            let object = pointer(&parser, "FileObject");
            let mut state = lock(state);
            state.events += 1;
            let key = if file_key != 0 && state.names.contains_key(&file_key) {
                file_key
            } else if state.names.contains_key(&object) {
                object
            } else if file_key != 0 {
                file_key
            } else {
                object
            };
            let entry = state.files.entry((record.process_id(), key)).or_default();
            if id == 15 {
                entry.rx += size as u64;
            } else {
                entry.tx += size as u64;
            }
        }
    }
}

fn result_addresses(results: &str) -> impl Iterator<Item = IpAddr> + '_ {
    results.split(';').filter_map(|part| {
        let part = part.trim();
        let part = part.strip_prefix("::ffff:").unwrap_or(part);
        part.parse::<IpAddr>().ok()
    })
}

fn on_dns(state: &Mutex<State>, record: &EventRecord, locator: &SchemaLocator) {
    if record.event_id() != 3008 {
        return;
    }
    let Ok(schema) = locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let Ok(name) = parser.try_parse::<String>("QueryName") else {
        return;
    };
    if name.is_empty() {
        return;
    }
    let results: String = parser.try_parse("QueryResults").unwrap_or_default();
    let status: u32 = parser.try_parse("QueryStatus").unwrap_or(0);
    // 87 is a duplicate internal record from the cache attempt of the same query; the real result arrives in a separate event.
    if status == 87 && results.is_empty() {
        return;
    }
    let event = DnsEvent {
        timestamp_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        pid: record.process_id(),
        name: name.clone(),
        query_type: parser.try_parse("QueryType").unwrap_or(0),
        status,
        results: results.clone(),
    };
    let mut state = lock(state);
    state.events += 1;
    if state.hosts.len() >= MAX_HOSTS {
        state.hosts.clear();
    }
    for ip in result_addresses(&results) {
        state.hosts.insert(ip, name.clone());
    }
    if state.dns.len() >= MAX_DNS {
        state.dns.pop_front();
    }
    state.dns.push_back(event);
}

impl Monitor {
    /// Full tracing requires administrator rights. Without them only DNS tracing is attempted;
    /// if that fails too, the text of the first error is returned.
    pub fn start() -> Result<Self, String> {
        match Self::start_with(true) {
            Ok(monitor) => Ok(monitor),
            Err(error) => Self::start_with(false).map_err(|_| error),
        }
    }

    fn start_with(kernel: bool) -> Result<Self, String> {
        let state = Arc::new(Mutex::new(State::default()));
        // A session left over from a previous run would block a new one with the same name.
        let _ = stop_trace_by_name(SESSION_NAME);

        let dns = {
            let state = state.clone();
            Provider::by_guid(DNS_CLIENT)
                .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                    on_dns(&state, record, locator)
                })
                .build()
        };
        let mut builder = UserTrace::new().named(SESSION_NAME.to_string()).enable(dns);

        if kernel {
            let network_state = state.clone();
            let file_state = state.clone();
            builder = builder
                .enable(
                    Provider::by_guid(KERNEL_NETWORK)
                        .any(NETWORK_KEYWORDS)
                        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                            on_network(&network_state, record, locator)
                        })
                        .build(),
                )
                .enable(
                    Provider::by_guid(KERNEL_FILE)
                        .any(FILE_KEYWORDS)
                        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                            on_file(&file_state, record, locator)
                        })
                        .build(),
                );
        }

        let trace = builder.start_and_process().map_err(|e| format!("{e:?}"))?;
        Ok(Self {
            state,
            kernel,
            _trace: trace,
        })
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }
}
