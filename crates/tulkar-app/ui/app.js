const TAURI = window.__TAURI__;
const HISTORY = 60;
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const state = {
  snap: null,
  view: "overview",
  topMode: "mem",
  sortKey: "cpu_percent",
  sortDir: -1,
  procQuery: "",
  tree: false,
  selectedPid: null,
  netQuery: "",
  netTab: "flows",
  fileQuery: "",
  hideLocal: true,
  listenOnly: false,
  history: { cpu: [], mem: [], disk: [], gpu: [], rx: [], tx: [] },
};

const number = new Intl.NumberFormat("en-US", { maximumFractionDigits: 1 });
const integer = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

function bytes(value) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = Number(value) || 0;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${i < 2 ? integer.format(v) : number.format(v)} ${units[i]}`;
}

const rate = (value) => `${bytes(value)}/s`;
const pct = (value) => number.format(value ?? 0);
const plural = (n, one, many = `${one}s`) => `${integer.format(n)} ${n === 1 ? one : many}`;
// With kernel tracing active, the real file I/O value is used; otherwise the generic counter that also counts pipes and devices.
const diskRate = (p) => (state.snap?.trace.active ? p.file_read_bytes_per_sec + p.file_write_bytes_per_sec : p.disk_read_bytes_per_sec + p.disk_write_bytes_per_sec);
const netRate = (p) => p.net_rx_bytes_per_sec + p.net_tx_bytes_per_sec;

function duration(seconds) {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d) return `${d} d ${h} h`;
  if (h) return `${h} h ${m} min`;
  return `${m} min`;
}

function push(series, value) {
  series.push(value);
  if (series.length > HISTORY) series.shift();
}

function sparkPath(series, max) {
  const step = 200 / (HISTORY - 1);
  const offset = HISTORY - series.length;
  const points = series.map((v, i) => {
    const x = (offset + i) * step;
    const y = 42 - (Math.min(v, max) / max) * 40;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  return { points, startX: (offset * step).toFixed(1) };
}

function spark(svg, layers) {
  svg.innerHTML = layers
    .filter((layer) => layer.series.length > 1)
    .map((layer) => {
      const { points, startX } = sparkPath(layer.series, layer.max);
      const line = `M${points.join(" L")}`;
      const fill = layer.fill ? `<path d="${line} L200,44 L${startX},44 Z" fill="${layer.color}" fill-opacity="0.22"/>` : "";
      return `${fill}<path d="${line}" fill="none" stroke="${layer.color}" stroke-width="2" vector-effect="non-scaling-stroke" stroke-linejoin="round"/>`;
    })
    .join("");
}

function level(value, warn, crit) {
  return value >= crit ? "crit" : value >= warn ? "warn" : "";
}

function busiestDisk(snap) {
  return snap.physical_disks.reduce((a, b) => (b.active_percent > (a?.active_percent ?? -1) ? b : a), null);
}

function setCard(id, value, meta, sub, cls, layers) {
  const card = $(id);
  card.className = `glass card ${cls}`;
  $(".val", card).textContent = integer.format(value);
  $(".meta", card).textContent = meta;
  $(".sub", card).textContent = sub;
  spark($(".spark", card), layers);
}

function renderOverview(snap) {
  const h = state.history;
  renderOverviewExtras(snap);
  $("#diag").className = `glass diag ${snap.diagnosis.level === "ok" ? "" : snap.diagnosis.level}`;
  $("#diag-text").textContent = snap.diagnosis.text;

  const cpu = snap.cpu;
  setCard(
    "#card-cpu",
    cpu.usage_percent,
    `${cpu.logical_cores} cores`,
    `Kernel ${pct(cpu.kernel_percent)}% · Queue ${integer.format(cpu.queue_length ?? 0)} · Speed ${integer.format(cpu.performance_percent ?? 100)}%`,
    level(cpu.usage_percent, 70, 90),
    [{ series: h.cpu, max: 100, color: "#b9a8ff", fill: true }],
  );

  const mem = snap.memory;
  const memPct = (mem.used / mem.total) * 100;
  setCard(
    "#card-mem",
    memPct,
    bytes(mem.total),
    `${bytes(mem.used)} · Commit ${integer.format((mem.commit_total / mem.commit_limit) * 100)}% · Hard faults ${integer.format(mem.hard_faults_per_sec ?? 0)}/s`,
    level(memPct, 80, 92),
    [{ series: h.mem, max: 100, color: "#7df0e2", fill: true }],
  );

  const disk = busiestDisk(snap);
  setCard(
    "#card-disk",
    disk?.active_percent ?? 0,
    disk ? disk.name : "",
    disk ? `Read ${rate(disk.read_bytes_per_sec)} · Write ${rate(disk.write_bytes_per_sec)} · ${number.format(Math.max(disk.read_latency_ms, disk.write_latency_ms))} ms` : "",
    level(disk?.active_percent ?? 0, 60, 85),
    [{ series: h.disk, max: 100, color: "#ffd98a", fill: true }],
  );

  const gpu = snap.gpu;
  const engine = gpu.engines.reduce((a, b) => (b.usage_percent > (a?.usage_percent ?? -1) ? b : a), null);
  setCard(
    "#card-gpu",
    gpu.usage_percent,
    engine && engine.usage_percent > 0.5 ? engine.kind : "",
    `VRAM ${bytes(gpu.dedicated_memory_used)} · Shared ${bytes(gpu.shared_memory_used)}`,
    level(gpu.usage_percent, 80, 95),
    [{ series: h.gpu, max: 100, color: "#ffb3d1", fill: true }],
  );

  const modes = {
    cpu: { value: (p) => p.cpu_percent, text: (p) => `${pct(p.cpu_percent)}%`, scale: () => 100, color: "var(--violet)" },
    mem: { value: (p) => p.private_bytes, text: (p) => bytes(p.private_bytes), scale: (rows) => rows[0]?.private_bytes || 1, color: "var(--teal)" },
    disk: { value: diskRate, text: (p) => rate(diskRate(p)), scale: (rows) => diskRate(rows[0] ?? {}) || 1, color: "var(--amber)" },
    net: { value: netRate, text: (p) => (snap.trace.active ? rate(netRate(p)) : "–"), scale: (rows) => netRate(rows[0] ?? {}) || 1, color: "var(--pink)" },
  };
  const mode = modes[state.topMode];
  const rows = [...snap.processes].sort((a, b) => mode.value(b) - mode.value(a)).slice(0, 9);
  const scale = mode.scale(rows);
  $("#top-list").innerHTML = rows
    .map(
      (p) =>
        `<button class="toprow" data-pid="${p.pid}"><span class="name">${esc(p.name)}</span><span class="pid">${p.pid}</span><span class="bar"><i style="width:${Math.min(100, (mode.value(p) / scale) * 100).toFixed(1)}%;background:${mode.color}"></i></span><span class="value">${mode.text(p)}</span></button>`,
    )
    .join("");

  const net = snap.network;
  const rx = h.rx.at(-1) ?? 0;
  const tx = h.tx.at(-1) ?? 0;
  $("#net-rx").textContent = `↓ ${rate(rx)}`;
  $("#net-tx").textContent = `↑ ${rate(tx)}`;
  const peak = Math.max(1024, ...h.rx, ...h.tx);
  spark($("#net-spark"), [
    { series: h.rx, max: peak, color: "#7df0e2", fill: true },
    { series: h.tx, max: peak, color: "#ffb3d1" },
  ]);
  const remote = net.connections.filter((c) => c.state === "established" && !isLocal(c.remote_addr));
  $("#net-count").textContent = `${plural(remote.length, "external connection")}`;
  const byProcess = new Map();
  for (const c of remote) {
    const key = c.process_name ?? `PID ${c.pid}`;
    byProcess.set(key, (byProcess.get(key) ?? 0) + 1);
  }
  $("#net-list").innerHTML = [...byProcess]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 9)
    .map(([name, count]) => `<div><span>${esc(name)}</span><span>${plural(count, "connection")}</span></div>`)
    .join("");
}

function isLocal(addr) {
  return !addr || addr === "0.0.0.0" || addr === "::" || addr === "::1" || addr.startsWith("127.");
}

const sortValue = (p, key) => (key === "disk" ? diskRate(p) : key === "net" ? netRate(p) : p[key]);

function compare(a, b) {
  const x = sortValue(a, state.sortKey);
  const y = sortValue(b, state.sortKey);
  if (typeof x === "string" || typeof y === "string") return String(x ?? "").localeCompare(String(y ?? ""), "en") * state.sortDir;
  return ((x ?? -1) - (y ?? -1)) * state.sortDir;
}

function orderedProcesses(snap) {
  const query = state.procQuery.toLowerCase();
  if (query || !state.tree) {
    return snap.processes
      .filter((p) => !query || p.name.toLowerCase().includes(query) || String(p.pid).includes(query) || p.cmd.join(" ").toLowerCase().includes(query))
      .sort(compare)
      .map((p) => [p, 0]);
  }
  const children = new Map();
  const roots = [];
  for (const p of snap.processes) {
    if (p.parent_pid == null) roots.push(p);
    else children.set(p.parent_pid, [...(children.get(p.parent_pid) ?? []), p]);
  }
  const out = [];
  const walk = (list, depth) => {
    for (const p of list.sort(compare)) {
      out.push([p, depth]);
      walk(children.get(p.pid) ?? [], depth + 1);
    }
  };
  walk(roots, 0);
  return out;
}

function renderProcesses(snap) {
  const rows = orderedProcesses(snap);
  $("#proc-count").textContent = `${rows.length} / ${snap.processes.length} processes`;
  $$("#proc-table th[data-key]").forEach((th) => {
    th.classList.toggle("sorted", th.dataset.key === state.sortKey);
    th.classList.toggle("asc", th.dataset.key === state.sortKey && state.sortDir === 1);
  });
  $("#proc-table tbody").innerHTML = rows
    .map(([p, depth]) => {
      const classes = [p.pid === state.selectedPid ? "selected" : "", p.not_responding ? "hung" : ""].join(" ");
      const io = diskRate(p);
      const net = netRate(p);
      return `<tr data-pid="${p.pid}" class="${classes}"><td style="padding-left:${10 + depth * 18}px" title="${esc(p.window_title ?? p.name)}">${esc(p.name)}</td><td class="num dim">${p.pid}</td><td class="num ${p.cpu_percent > 10 ? "hot" : ""}">${pct(p.cpu_percent)}</td><td class="num">${bytes(p.private_bytes)}</td><td class="num ${io ? "" : "dim"}">${io ? rate(io) : "–"}</td><td class="num ${net ? "" : "dim"}">${net ? rate(net) : "–"}</td><td class="num ${p.gpu_percent > 0.05 ? "" : "dim"}">${p.gpu_percent > 0.05 ? pct(p.gpu_percent) : "–"}</td><td class="num">${p.threads ?? "–"}</td><td class="num">${p.handles ?? "–"}</td><td class="dim">${esc(p.user ?? "–")}</td></tr>`;
    })
    .join("");
  renderDetail(snap);
  renderGraph(snap);
}

function renderDetail(snap) {
  const panel = $("#proc-detail");
  // Re-rendering the panel while a button awaits confirmation would lose the confirmation state.
  if (panel.querySelector("[data-armed]")) return;
  const p = snap.processes.find((x) => x.pid === state.selectedPid);
  panel.hidden = !p;
  if (!p) return;
  const parent = snap.processes.find((x) => x.pid === p.parent_pid);
  const conns = snap.network.connections.filter((c) => c.pid === p.pid && c.remote_addr && !isLocal(c.remote_addr));
  const files = snap.trace.files.filter((f) => f.pid === p.pid);
  const row = (label, value) => `<dt>${label}</dt><dd>${value}</dd>`;
  panel.innerHTML = `
    <div class="panel-head"><h2>${esc(p.name)}</h2><button class="closebtn" id="detail-close">Close</button></div>
    ${miniCharts()}
    <dl>
      ${row("PID", p.pid)}
      ${row("Parent process", parent ? `${esc(parent.name)} (${parent.pid})` : "–")}
      ${row("User", esc(p.user ?? "–"))}
      ${row("Running for", duration(p.run_time_secs))}
      ${row("Priority", esc(p.priority ?? "–"))}
      ${row("CPU", `${pct(p.cpu_percent)}% · total ${duration(p.cpu_time_ms / 1000)}`)}
      ${row("Private memory", bytes(p.private_bytes))}
      ${row("Working set", bytes(p.working_set))}
      ${row("I/O", `read ${rate(p.disk_read_bytes_per_sec)} · write ${rate(p.disk_write_bytes_per_sec)}`)}
      ${snap.trace.active ? row("File I/O", `read ${rate(p.file_read_bytes_per_sec)} · write ${rate(p.file_write_bytes_per_sec)}`) : ""}
      ${snap.trace.active ? row("Network", `↓ ${rate(p.net_rx_bytes_per_sec)} · ↑ ${rate(p.net_tx_bytes_per_sec)}`) : ""}
      ${snap.trace.active ? row("Network total", `${bytes(p.net_rx_total)} received · ${bytes(p.net_tx_total)} sent`) : ""}
      ${row("I/O total", `${bytes(p.disk_read_total)} read · ${bytes(p.disk_write_total)} written`)}
      ${row("GPU", `${pct(p.gpu_percent)}% · ${bytes(p.gpu_dedicated_memory)} VRAM`)}
      ${row("Threads / Handles", `${p.threads ?? "–"} / ${p.handles ?? "–"}`)}
      ${row("GDI / USER", `${p.gdi_objects ?? "–"} / ${p.user_objects ?? "–"}`)}
      ${row("Window", esc(p.window_title ?? "–"))}
      ${row("File", `<code>${esc(p.exe ?? "–")}</code>${p.exe ? `<div class="btnrow"><button class="btn small" data-reveal="${esc(p.exe)}">Open location</button></div>` : ""}`)}
      ${p.exe ? row("Firewall", `<div class="btnrow" style="margin-top:0">${blockButtons(p.exe)}</div>`) : ""}
      ${row("Command line", `<code>${esc(p.cmd.join(" ") || "–")}</code>`)}
      ${row("External connections", conns.length ? conns.slice(0, 12).map((c) => `<code>${esc(c.remote_host ?? c.remote_addr)}:${c.remote_port}</code>`).join("<br>") : "–")}
      ${files.length ? row("Open files", files.slice(0, 8).map((f) => `<code>${esc(f.path || "unnamed file")}</code>`).join("<br>")) : ""}
    </dl>`;
}

const ADMIN_NOTE = "This data needs kernel tracing; run Tulkar as administrator.";
const DNS_TYPES = { 1: "A", 5: "CNAME", 12: "PTR", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS" };

function endpoint(host, addr, port) {
  return host ? `${esc(host)} <span class="dim">${esc(addr)}:${port}</span>` : `${esc(addr)}:${port}`;
}

function setTable(table, emptyEl, head, rows, emptyText) {
  $("thead", table).innerHTML = head;
  $("tbody", table).innerHTML = rows.join("");
  emptyEl.hidden = rows.length > 0;
  emptyEl.textContent = emptyText;
}

function renderNetwork(snap) {
  const active = snap.network.interfaces.filter((i) => i.rx_total + i.tx_total > 0);
  $("#iface-cards").innerHTML = active
    .map(
      (i) =>
        `<article class="glass card"><div class="card-head"><span>${esc(i.name)}</span></div><div class="chips"><span class="chip down">↓ ${rate(i.rx_bytes_per_sec)}</span><span class="chip up">↑ ${rate(i.tx_bytes_per_sec)}</span></div><div class="sub">${esc(i.addresses.filter((a) => !a.startsWith("fe80")).join(" · ") || i.mac)}</div><div class="sub">Total ${bytes(i.rx_total)} received · ${bytes(i.tx_total)} sent</div></article>`,
    )
    .join("");

  const tab = state.netTab;
  const query = state.netQuery.toLowerCase();
  const matches = (text) => !query || text.toLowerCase().includes(query);
  const table = $("#net-table");
  const empty = $("#net-empty");
  $$(".conn-only").forEach((el) => (el.hidden = tab !== "conns"));
  $$(".addr-only").forEach((el) => (el.hidden = tab === "dns"));
  let total = 0;
  let rows = [];

  if (tab === "flows") {
    const flows = snap.trace.flows.filter((f) => !(state.hideLocal && isLocal(f.remote_addr)) && matches(`${f.process_name ?? ""} ${f.pid} ${f.remote_host ?? ""} ${f.remote_addr}:${f.remote_port} ${f.protocol}`));
    total = snap.trace.flows.length;
    rows = flows.map(
      (f) =>
        `<tr data-pid="${f.pid}"><td>${esc(f.process_name ?? "–")}</td><td class="num dim">${f.pid}</td><td>${f.protocol}</td><td>${endpoint(f.remote_host, f.remote_addr, f.remote_port)}</td><td>${isLocal(f.remote_addr) ? "" : `<button class="btn small" data-block="${esc(f.remote_addr)}">Block</button>`}</td><td class="num ${f.rx_bytes_per_sec ? "" : "dim"}">${rate(f.rx_bytes_per_sec)}</td><td class="num ${f.tx_bytes_per_sec ? "" : "dim"}">${rate(f.tx_bytes_per_sec)}</td><td class="num">${bytes(f.rx_total)}</td><td class="num">${bytes(f.tx_total)}</td></tr>`,
    );
    setTable(
      table,
      empty,
      `<tr><th style="width:17%">Process</th><th class="num" style="width:7%">PID</th><th style="width:6%">Type</th><th>Remote endpoint</th><th style="width:84px"><span class="sr">Actions</span></th><th class="num" style="width:10%">↓ Rate</th><th class="num" style="width:10%">↑ Rate</th><th class="num" style="width:10%">↓ Total</th><th class="num" style="width:10%">↑ Total</th></tr>`,
      rows,
      snap.trace.active ? "No traffic seen in the last two minutes." : ADMIN_NOTE,
    );
  } else if (tab === "conns") {
    const conns = snap.network.connections.filter((c) => {
      const listening = c.state === "listen" || c.state === "bound";
      if (state.listenOnly ? !listening : state.hideLocal && isLocal(c.remote_addr)) return false;
      return matches(`${c.process_name ?? ""} ${c.pid} ${c.protocol} ${c.local_addr}:${c.local_port} ${c.remote_host ?? ""} ${c.remote_addr ?? ""}:${c.remote_port ?? ""} ${c.state}`);
    });
    conns.sort((x, y) => (x.process_name ?? "~").localeCompare(y.process_name ?? "~", "en") || x.local_port - y.local_port);
    total = snap.network.connections.length;
    rows = conns.map(
      (c) =>
        `<tr data-pid="${c.pid}"><td>${esc(c.process_name ?? "–")}</td><td class="num dim">${c.pid}</td><td>${c.protocol}</td><td>${esc(c.local_addr)}:${c.local_port}</td><td>${c.remote_addr ? endpoint(c.remote_host, c.remote_addr, c.remote_port) : "–"}</td><td class="dim">${c.state}</td></tr>`,
    );
    setTable(
      table,
      empty,
      `<tr><th style="width:18%">Process</th><th class="num" style="width:8%">PID</th><th style="width:8%">Protocol</th><th style="width:22%">Local</th><th>Remote</th><th style="width:11%">State</th></tr>`,
      rows,
      "No matching connections.",
    );
  } else {
    const dns = snap.trace.dns.filter((d) => matches(`${d.process_name ?? ""} ${d.pid} ${d.name} ${d.results}`));
    total = snap.trace.dns.length;
    rows = dns.map((d) => {
      const answers = d.results.split(";").map((x) => x.trim().replace(/^::ffff:/, "").replace(/^type:\s*\d+\s*/, "")).filter(Boolean);
      const result = d.status === 0 ? esc(answers.slice(0, 3).join(", ")) + (answers.length > 3 ? ` +${answers.length - 3}` : "") : d.status === 9003 ? "not found" : `error ${d.status}`;
      return `<tr data-pid="${d.pid}"><td class="dim">${new Date(d.timestamp_ms).toLocaleTimeString("en-US")}</td><td>${esc(d.process_name ?? "–")}</td><td class="num dim">${d.pid}</td><td>${DNS_TYPES[d.query_type] ?? d.query_type}</td><td class="path">${esc(d.name)}</td><td class="${d.status ? "hot" : "dim"}">${result}</td></tr>`;
    });
    setTable(
      table,
      empty,
      `<tr><th style="width:9%">Time</th><th style="width:16%">Process</th><th class="num" style="width:7%">PID</th><th style="width:7%">Type</th><th style="width:30%">Domain</th><th>Result</th></tr>`,
      rows,
      snap.trace.dns_active ? "No DNS queries seen yet." : "DNS tracing could not be started.",
    );
  }
  $("#conn-count").textContent = `${rows.length} / ${total} entries`;
}

function renderDisk(snap) {
  $("#disk-cards").innerHTML = snap.physical_disks
    .map((d) => {
      const volumes = snap.volumes.filter((v) => d.name.includes(v.mount_point.slice(0, 2)));
      const space = volumes.map((v) => `${esc(v.mount_point)} ${bytes(v.available)} free / ${bytes(v.total)}`).join(" · ");
      return `<article class="glass card ${level(d.active_percent, 60, 85)}"><div class="card-head"><span>Disk ${esc(d.name)}</span><span class="meta">queue ${integer.format(d.queue_length)}</span></div><div class="big"><span class="val">${integer.format(d.active_percent)}</span><span class="unit"> %</span></div><div class="sub">Read ${rate(d.read_bytes_per_sec)} · ${number.format(d.read_latency_ms)} ms</div><div class="sub">Write ${rate(d.write_bytes_per_sec)} · ${number.format(d.write_latency_ms)} ms</div><div class="sub">${space}</div></article>`;
    })
    .join("");
  const query = state.fileQuery.toLowerCase();
  const files = snap.trace.files.filter((f) => !query || `${f.process_name ?? ""} ${f.pid} ${f.path}`.toLowerCase().includes(query));
  $("#file-count").textContent = snap.trace.active ? `${files.length} / ${snap.trace.files.length} files` : "";
  const rows = files.map(
    (f) =>
      `<tr data-pid="${f.pid}"><td>${esc(f.process_name ?? "–")}</td><td class="num dim">${f.pid}</td><td class="num ${f.read_bytes_per_sec ? "" : "dim"}">${rate(f.read_bytes_per_sec)}</td><td class="num ${f.write_bytes_per_sec ? "" : "dim"}">${rate(f.write_bytes_per_sec)}</td><td class="path" title="${esc(f.path)}">${esc(f.path || "unnamed file")}</td><td>${f.path ? `<button class="btn small" data-reveal="${esc(f.path)}">Open location</button>` : ""}</td></tr>`,
  );
  $("#file-table tbody").innerHTML = rows.join("");
  const empty = $("#file-empty");
  empty.hidden = rows.length > 0;
  empty.textContent = snap.trace.active ? "No file activity right now." : ADMIN_NOTE;
}

const timeline = { minutes: 15, data: null, detail: null, incident: null, shown: new Set(["cpu", "mem", "disk", "gpu"]), loading: false };
const METRICS = { cpu: "#b9a8ff", mem: "#7df0e2", disk: "#ffd98a", gpu: "#ffb3d1" };
const clock = (ms) => new Date(ms).toLocaleTimeString("en-US");

function invoke(command, args) {
  if (TAURI) return TAURI.core.invoke(command, args);
  if (MOCKS[command]) return MOCKS[command](args);
  // Browser preview: builds an approximate response from the short history the UI has accumulated.
  const h = state.history;
  const now = Date.now();
  const t = h.cpu.map((_, i) => now - (h.cpu.length - 1 - i) * 1000);
  const pick = (fn) => [...state.snap.processes].sort((x, y) => fn(y) - fn(x)).slice(0, 5).map((p) => ({ pid: p.pid, name: p.name, value: fn(p) }));
  const top = { cpu: pick((p) => p.cpu_percent), mem: pick((p) => p.private_bytes), disk: pick(diskRate), net: pick(netRate) };
  if (command === "get_history")
    return Promise.resolve({
      series: { t, cpu: h.cpu, mem: h.mem, disk: h.disk, gpu: h.gpu },
      incidents: t.length > 12 ? [{ start_ms: t[4], end_ms: t[10], level: "crit", kind: "disk", text: "Disk 0 C: 97% busy; example.exe reading and writing 42 MB/s", peak_cpu: 31, peak_mem: 38, peak_disk: 97, top, ongoing: false }] : [],
      persisted: false,
    });
  const i = Math.max(0, t.findIndex((x) => x >= args.timestampMs));
  return Promise.resolve({ timestamp_ms: t[i], cpu: h.cpu[i], mem: h.mem[i], disk: h.disk[i], gpu: h.gpu[i], net_rx: h.rx[i], net_tx: h.tx[i], level: "ok", text: state.snap.diagnosis.text, top });
}

async function loadHistory() {
  if (timeline.loading) return;
  timeline.loading = true;
  try {
    timeline.data = await invoke("get_history", { minutes: timeline.minutes });
  } finally {
    timeline.loading = false;
  }
  if (state.view === "timeline") renderTimeline();
}

async function selectMoment(timestampMs) {
  timeline.incident = null;
  timeline.detail = await invoke("get_history_point", { timestampMs });
  renderTimeline();
}

function topBlock(title, entries, format) {
  const rows = entries.length ? entries.map((e) => `<div><span>${esc(e.name)} <span class="dim">${e.pid}</span></span><span>${format(e.value)}</span></div>`).join("") : `<div><span class="dim">no data</span><span></span></div>`;
  return `<div><h3>${title}</h3>${rows}</div>`;
}

function topsHtml(top) {
  return `<div class="tops">${topBlock("CPU", top.cpu, (v) => `${pct(v)}%`)}${topBlock("Memory", top.mem, bytes)}${topBlock("Disk", top.disk, rate)}${topBlock("Network", top.net, rate)}</div>`;
}

function renderTimeline() {
  const data = timeline.data;
  if (!data) return;
  const { t, ...series } = data.series;
  const end = t.at(-1) ?? Date.now();
  const start = end - timeline.minutes * 60000;
  const x = (ms) => ((ms - start) / (end - start)) * 1000;
  const y = (v) => 250 - (Math.min(100, Math.max(0, v)) / 100) * 240;

  const grid = [25, 50, 75].map((v) => `<line x1="0" x2="1000" y1="${y(v)}" y2="${y(v)}" stroke="rgba(255,255,255,0.09)" vector-effect="non-scaling-stroke"/>`).join("");
  const bands = data.incidents
    .filter((i) => i.end_ms >= start)
    .map((i) => {
      const from = Math.max(0, x(i.start_ms));
      return `<rect x="${from.toFixed(1)}" y="0" width="${Math.max(3, x(i.end_ms) - from).toFixed(1)}" height="260" fill="${i.level === "crit" ? "#ff8f8f" : "#ffd98a"}" fill-opacity="0.2"/>`;
    })
    .join("");
  const lines = Object.entries(METRICS)
    .filter(([key]) => timeline.shown.has(key) && t.length > 1)
    .map(([key, color]) => `<path d="M${t.map((ms, i) => `${x(ms).toFixed(1)},${y(series[key][i]).toFixed(1)}`).join(" L")}" fill="none" stroke="${color}" stroke-width="1.8" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>`)
    .join("");
  const marked = timeline.incident?.start_ms ?? timeline.detail?.timestamp_ms;
  const cursor = marked && marked >= start ? `<line x1="${x(marked).toFixed(1)}" x2="${x(marked).toFixed(1)}" y1="0" y2="260" stroke="#fff" stroke-width="1.5" vector-effect="non-scaling-stroke"/>` : "";
  $("#tl-chart").innerHTML = grid + bands + lines + cursor;
  $("#tl-axis").innerHTML = [0, 0.25, 0.5, 0.75, 1].map((f) => `<span>${clock(start + (end - start) * f)}</span>`).join("");
  $("#tl-note").textContent = t.length ? `${duration(Math.max(60, (end - t[0]) / 1000))} of history` : "Waiting for samples";

  const detail = $("#tl-detail");
  const incident = timeline.incident;
  const point = timeline.detail;
  if (incident) {
    detail.innerHTML = `<div class="panel-head"><h2>${esc(incident.text)}</h2><span class="meta">${clock(incident.start_ms)} – ${incident.ongoing ? "ongoing" : clock(incident.end_ms)}</span></div><div class="chips"><span class="chip down">CPU peak ${pct(incident.peak_cpu)}%</span><span class="chip down">Memory peak ${pct(incident.peak_mem)}%</span><span class="chip down">Disk peak ${pct(incident.peak_disk)}%</span></div>${topsHtml(incident.top)}`;
  } else if (point) {
    detail.innerHTML = `<div class="panel-head"><h2>${esc(point.text)}</h2><span class="meta">${clock(point.timestamp_ms)}</span></div><div class="chips"><span class="chip down">CPU ${pct(point.cpu)}%</span><span class="chip down">Memory ${pct(point.mem)}%</span><span class="chip down">Disk ${pct(point.disk)}%</span><span class="chip down">GPU ${pct(point.gpu)}%</span><span class="chip up">↓ ${rate(point.net_rx)} · ↑ ${rate(point.net_tx)}</span></div>${topsHtml(point.top)}`;
  } else {
    detail.innerHTML = `<p class="empty">Click a point on the chart or an incident on the right to see what was using the most resources at that moment.</p>`;
  }

  $("#tl-count").textContent = data.incidents.length ? `${plural(data.incidents.length, "incident")}` : "";
  $("#tl-incidents").innerHTML = data.incidents.length
    ? data.incidents
        .map((i, index) => {
          const day = new Date(i.start_ms).toLocaleDateString("en-US", { day: "numeric", month: "short" });
          const length = i.ongoing ? "ongoing" : duration(Math.max(60, (i.end_ms - i.start_ms) / 1000)).replace(/^1 min$/, `${Math.max(1, Math.round((i.end_ms - i.start_ms) / 1000))} s`);
          return `<button class="incident ${i.level} ${incident && incident.start_ms === i.start_ms ? "selected" : ""}" data-index="${index}"><span class="dot"></span><span class="when">${day} ${clock(i.start_ms)} · ${length}</span><span class="what">${esc(i.text)}</span></button>`;
        })
        .join("")
    : `<p class="empty">No incidents captured yet. A bottleneck that lasts at least two seconds shows up here.</p>`;
}

const RENDERERS = { overview: renderOverview, processes: renderProcesses, network: renderNetwork, disk: renderDisk, timeline: renderTimeline, firewall: renderFirewall, settings: renderSettings };
let pointerDown = false;
addEventListener("pointerdown", () => (pointerDown = true), true);
addEventListener("pointerup", () => (pointerDown = false), true);
addEventListener("pointercancel", () => (pointerDown = false), true);

function render() {
  if (state.snap) RENDERERS[state.view](state.snap);
  if (state.view === "timeline") loadHistory();
}

function onSnapshot(snap) {
  state.snap = snap;
  trackProcess(snap);
  $("#fw-badge").hidden = !snap.findings.some((f) => f.severity === "high");
  const h = state.history;
  push(h.cpu, snap.cpu.usage_percent);
  push(h.mem, (snap.memory.used / snap.memory.total) * 100);
  push(h.disk, busiestDisk(snap)?.active_percent ?? 0);
  push(h.gpu, snap.gpu.usage_percent);
  // Virtual and filter drivers recount the same traffic, so only the single busiest interface is used.
  const main = snap.network.interfaces.reduce((a, b) => (b.rx_total + b.tx_total > (a ? a.rx_total + a.tx_total : -1) ? b : a), null);
  push(h.rx, main?.rx_bytes_per_sec ?? 0);
  push(h.tx, main?.tx_bytes_per_sec ?? 0);

  $("#host").textContent = `${snap.system.host_name} · ${snap.system.os_version} · up ${duration(snap.system.uptime_secs)}`;
  const mode = $("#mode");
  mode.textContent = snap.elevated ? "Administrator" : "Limited access";
  mode.className = `pill ${snap.elevated ? "" : "warn"}`;
  mode.title = snap.elevated ? "" : "Some details of system processes cannot be read";
  // Re-rendering the DOM mid-click would lose the click; it refreshes on the next sample.
  if (!pointerDown) render();
}

function setView(view) {
  state.view = view;
  $$(".view").forEach((el) => (el.hidden = el.id !== `view-${view}`));
  $$(".rail button").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  if (view === "firewall") loadFirewall();
  if (view === "settings") loadSettings();
  render();
}

function selectProcess(pid) {
  state.selectedPid = pid;
  setView("processes");
}

$$(".rail button").forEach((b) => b.addEventListener("click", () => setView(b.dataset.view)));

$("#top-mode").addEventListener("click", (e) => {
  const button = e.target.closest("button");
  if (!button) return;
  state.topMode = button.dataset.mode;
  $$("#top-mode button").forEach((b) => b.classList.toggle("active", b === button));
  render();
});

$("#top-list").addEventListener("click", (e) => {
  const row = e.target.closest(".toprow");
  if (row) selectProcess(Number(row.dataset.pid));
});

$("#proc-table thead").addEventListener("click", (e) => {
  const th = e.target.closest("th[data-key]");
  if (!th) return;
  if (state.sortKey === th.dataset.key) state.sortDir *= -1;
  else {
    state.sortKey = th.dataset.key;
    state.sortDir = th.dataset.key === "name" || th.dataset.key === "user" ? 1 : -1;
  }
  render();
});

$("#proc-table tbody").addEventListener("click", (e) => {
  const tr = e.target.closest("tr");
  if (!tr) return;
  const pid = Number(tr.dataset.pid);
  state.selectedPid = state.selectedPid === pid ? null : pid;
  render();
});

$("#proc-detail").addEventListener("click", (e) => {
  if (e.target.id !== "detail-close") return;
  state.selectedPid = null;
  render();
});

const bind = (id, event, apply) => $(id).addEventListener(event, (e) => (apply(e.target), render()));
bind("#proc-search", "input", (el) => (state.procQuery = el.value.trim()));
bind("#proc-tree", "change", (el) => (state.tree = el.checked));
bind("#net-search", "input", (el) => (state.netQuery = el.value.trim()));
bind("#file-search", "input", (el) => (state.fileQuery = el.value.trim()));

$("#net-tabs").addEventListener("click", (e) => {
  const button = e.target.closest("button");
  if (!button) return;
  state.netTab = button.dataset.tab;
  $$("#net-tabs button").forEach((b) => b.classList.toggle("active", b === button));
  render();
});

$("#tl-range").addEventListener("click", (e) => {
  const button = e.target.closest("button");
  if (!button) return;
  timeline.minutes = Number(button.dataset.minutes);
  $$("#tl-range button").forEach((b) => b.classList.toggle("active", b === button));
  loadHistory();
});

$("#tl-legend").addEventListener("click", (e) => {
  const button = e.target.closest("button");
  if (!button) return;
  const metric = button.dataset.metric;
  if (timeline.shown.has(metric)) timeline.shown.delete(metric);
  else timeline.shown.add(metric);
  button.classList.toggle("active", timeline.shown.has(metric));
  renderTimeline();
});

$("#tl-chart").addEventListener("click", (e) => {
  const t = timeline.data?.series.t;
  if (!t?.length) return;
  const box = e.currentTarget.getBoundingClientRect();
  const end = t.at(-1);
  selectMoment(Math.round(end - timeline.minutes * 60000 * (1 - (e.clientX - box.left) / box.width)));
});

$("#tl-incidents").addEventListener("click", (e) => {
  const button = e.target.closest(".incident");
  if (!button) return;
  timeline.incident = timeline.data.incidents[Number(button.dataset.index)];
  timeline.detail = null;
  renderTimeline();
});

for (const id of ["#net-table", "#file-table"]) {
  $(id).addEventListener("dblclick", (e) => {
    const tr = e.target.closest("tr[data-pid]");
    if (tr) selectProcess(Number(tr.dataset.pid));
  });
}
bind("#net-local", "change", (el) => (state.hideLocal = el.checked));
bind("#net-listen", "change", (el) => (state.listenOnly = el.checked));

if (TAURI) {
  const appWindow = TAURI.window.getCurrentWindow();
  $("#win-min").addEventListener("click", () => appWindow.minimize());
  $("#win-max").addEventListener("click", () => appWindow.toggleMaximize());
  $("#win-close").addEventListener("click", () => appWindow.close());
  TAURI.event.listen("snapshot", (event) => onSnapshot(event.payload));
} else {
  // Browser preview: replays mock.json if it sits next to the page.
  fetch("mock.json")
    .then((r) => r.json())
    .then((snap) => {
      onSnapshot(snap);
      setInterval(() => onSnapshot(snap), 1000);
    })
    .catch(() => ($("#diag-text").textContent = "Opened outside the app, no data source"));
}

initViews();
