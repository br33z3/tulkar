# Tulkar

A real-time system monitor for Windows that tells you **why your PC is slow**: which process is eating the CPU, memory, disk or network, where its traffic is going, and what it was doing a few minutes ago when you weren't looking.

Built with Rust and [Tauri](https://tauri.app). Everything runs locally; Tulkar makes no network requests of its own.

![Overview](docs/screenshots/overview.png)

> Screenshots show synthetic demo data.

## Download

Get the latest standalone executable from the [Releases page](https://github.com/br33z3/tulkar/releases/latest). There is no installer: put `tulkar-*.exe` anywhere and run it.

The executable is not code-signed, so Windows SmartScreen warns about an unknown publisher the first time ("More info", then "Run anyway"). Each release lists its SHA-256 so you can check the download, or you can [build from source](#build-and-run).

## Features

### Live overview
- One-sentence diagnosis at the top ("CPU 96% busy; `rustc.exe` alone uses 93%").
- CPU, memory, disk and GPU cards with 60-second history.
- Per-core usage bars and a memory breakdown (in use, modified, standby cache, free).
- Top consumers by CPU, memory, disk or network.

### Processes
- Sortable, searchable table with an optional tree view.
- Per-process CPU, private memory, disk I/O, network rate, GPU, threads and handles.
- **Relationship graph** for the selected process: parent chain, child processes, the remote addresses it talks to and the files it is touching.
- Detail panel with command line, priority, I/O totals, handle counts and a live CPU/memory chart.
- "Open location" reveals the executable in File Explorer.

![Processes](docs/screenshots/processes.png)

### Network
- **Traffic**: per-process flows with download/upload rate and totals, with remote IPs mapped to the domain names the process resolved.
- **Connections**: every TCP/UDP socket with owning process, local and remote endpoint, and state.
- **DNS**: which process looked up which name, and the answer.

![Network](docs/screenshots/network.png)

### Disk and files
- Per-disk active time, queue length, throughput and latency.
- Per-process file activity down to the individual file path.

### Timeline
- The last hour at one-second resolution. Click any point to see who was using the most CPU, memory, disk and network at that moment.
- **Incident capture**: when a bottleneck lasts more than a couple of seconds it is recorded with its peak values and the responsible processes, and saved to disk.

![Timeline](docs/screenshots/timeline.png)

### Firewall
- A visual of Windows Firewall's default behaviour for outbound (egress) and inbound (ingress) traffic.
- Block a remote address or an application in one click; unblock it the same way.
- Per-process "Block outbound" / "Block inbound" toggles.
- Browse all Windows Firewall rules, sorted by when they were added, and disable, enable or delete them.
- **Suspicious activity** hints: connections to commonly abused ports, programs running from temp folders that reach the internet, Windows tools that normally never go online, Office spawning a shell, and processes uploading far more than they download.

![Firewall](docs/screenshots/firewall.png)

### Runs in the background
- Closing the window hides Tulkar to the system tray; recording continues.
- Windows notifications for critical bottlenecks and high-severity findings.
- Optional start with Windows (as administrator, hidden in the tray).

## Requirements

- Windows 10 or 11 (64-bit)
- [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/) (preinstalled on Windows 11)
- To build: [Rust](https://rustup.rs) 1.85 or newer with the MSVC toolchain

## Build and run

```powershell
git clone https://github.com/br33z3/tulkar.git
cd tulkar
cargo build --release -p tulkar-app
.\target\release\tulkar.exe
```

No Node.js or Tauri CLI is needed; the frontend is plain HTML, CSS and JavaScript embedded at compile time.

The release build asks for administrator rights on start (see below). A debug build (`cargo build -p tulkar-app`) runs without elevation, with reduced data.

## Why administrator?

| Works without elevation | Needs administrator |
|---|---|
| CPU, memory, disk, GPU totals | Per-process network traffic |
| Process list, tree and most details | Per-process file activity |
| Open connections and listening ports | Details of system processes |
| DNS queries per process | Adding, changing or removing firewall rules |
| Reading firewall rules | Installing the autostart task |

Without elevation Tulkar still runs and shows "Limited access" in the title bar.

## How it works

| Data | Source |
|---|---|
| CPU, memory, processes | [`sysinfo`](https://crates.io/crates/sysinfo), Toolhelp, `GetPerformanceInfo` |
| Disk latency, DPC/interrupt time, GPU, page faults | Performance counters (PDH) |
| Connections | `GetExtendedTcpTable` / `GetExtendedUdpTable` |
| Per-process traffic, file I/O, DNS | ETW (`Microsoft-Windows-Kernel-Network`, `Kernel-File`, `DNS-Client`) via [`ferrisetw`](https://crates.io/crates/ferrisetw) |
| Firewall rules | Windows Firewall COM API (`INetFwPolicy2`) |
| Rule "added" dates | Windows Firewall event log |

The workspace has three crates:

- `tulkar-core`: all data collection, diagnosis, history and firewall logic. No UI dependencies.
- `tulkar-app`: the Tauri desktop app.
- `tulkar-probe`: a small CLI that prints one snapshot, useful for checking what the collectors see.

```powershell
cargo run --release -p tulkar-probe            # summary
cargo run --release -p tulkar-probe -- --json  # full snapshot as JSON
```

## Good to know

- **Firewall changes are real.** Rules are written to Windows Firewall. Blocks added by Tulkar are named `Tulkar: ...` and can be removed from the app. Deleting a built-in Windows rule cannot be undone from Tulkar; prefer "Disable".
- **Application blocks are per executable path**, not per process: blocking `chrome.exe` affects every Chrome process.
- **Rule "added" dates only go back as far as the Windows Firewall event log** (1 MB by default, usually a week or two). Older rules show "older".
- **Files opened before Tulkar started have no name** in file activity until they are reopened.
- **Only incidents are persisted** (`%LOCALAPPDATA%\Tulkar\incidents.jsonl`). The one-second history lives in memory and is lost on exit.
- **Suspicious activity entries are hints, not verdicts.** They flag things worth a look.
- Temperatures, fan speeds and voltages are not collected; they need a kernel driver.

### Incomplete process list?

If Tulkar or the probe sees only a handful of processes, the executable is probably running at Low integrity. Windows applies a folder's integrity label to programs started from it, so building inside a folder that carries a Low mandatory label (some sandboxing tools add one) produces a restricted binary. Build or copy the executable somewhere else, for example by setting `CARGO_TARGET_DIR`.

## Privacy

Tulkar reads a lot about your machine, and all of it stays there. It sends nothing anywhere, loads no remote resources, and has no telemetry or update check.

## License

[MIT](LICENSE)
