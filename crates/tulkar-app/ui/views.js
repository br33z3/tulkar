// Process graph, extra overview charts, firewall and settings views.
// Uses the helpers from app.js (esc, bytes, rate, invoke, state...) at call time.

const procTrack = { pid: null, cpu: [], mem: [] };
const fw = { sort: "date", sortDir: -1, data: null, error: null, filter: "all", query: "", enabledOnly: true, findingsKey: null, ownedKey: null, loading: false };
const settings = { autostart: false, loaded: false };
let toastTimer = null;

function toast(text, isError = false) {
  const el = $("#toast");
  el.textContent = text;
  el.className = `toast ${isError ? "error" : ""}`;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.hidden = true), isError ? 7000 : 3500);
}

// The first click puts the button into its "Are you sure?" state, the second click runs the action.
function armed(button, action) {
  if (button.dataset.armed) {
    delete button.dataset.armed;
    action();
    return;
  }
  const label = button.textContent;
  button.dataset.armed = "1";
  button.textContent = "Are you sure?";
  button.classList.add("danger");
  setTimeout(() => {
    if (!button.isConnected || !button.dataset.armed) return;
    delete button.dataset.armed;
    button.textContent = label;
    button.classList.remove("danger");
  }, 3500);
}

const trunc = (text, max) => (text.length > max ? `${text.slice(0, max - 1)}…` : text);

function trackProcess(snap) {
  if (procTrack.pid !== state.selectedPid) {
    procTrack.pid = state.selectedPid;
    procTrack.cpu = [];
    procTrack.mem = [];
  }
  const p = snap.processes.find((x) => x.pid === procTrack.pid);
  if (!p) return;
  push(procTrack.cpu, p.cpu_percent);
  push(procTrack.mem, p.private_bytes);
}

function miniCharts() {
  const cpuMax = Math.max(5, ...procTrack.cpu);
  const memMax = Math.max(1, ...procTrack.mem) * 1.1;
  const draw = (series, max, color) => {
    if (series.length < 2) return "";
    const { points, startX } = sparkPath(series, max);
    const line = `M${points.join(" L")}`;
    return `<path d="${line} L200,44 L${startX},44 Z" fill="${color}" fill-opacity="0.22"/><path d="${line}" fill="none" stroke="${color}" stroke-width="2" vector-effect="non-scaling-stroke"/>`;
  };
  return `<div class="minis"><div>CPU, last ${procTrack.cpu.length} s<svg viewBox="0 0 200 44" preserveAspectRatio="none" aria-hidden="true">${draw(procTrack.cpu, cpuMax, "#b9a8ff")}</svg></div><div>Memory, last ${procTrack.mem.length} s<svg viewBox="0 0 200 44" preserveAspectRatio="none" aria-hidden="true">${draw(procTrack.mem, memMax, "#7df0e2")}</svg></div></div>`;
}

function graphNode(x, y, w, h, cls, label, value, attrs) {
  const text = value
    ? `<text x="${x + 12}" y="${y + h / 2 + 4.5}">${esc(label)}</text><text class="gv" x="${x + w - 12}" y="${y + h / 2 + 4.5}" text-anchor="end">${esc(value)}</text>`
    : `<text x="${x + w / 2}" y="${y + h / 2 + 4.5}" text-anchor="middle">${esc(label)}</text>`;
  return `<g class="gnode ${cls}" ${attrs} tabindex="0" role="button"><title>${esc(label)}</title><rect x="${x}" y="${y}" width="${w}" height="${h}" rx="11"/>${text}</g>`;
}

// Name of Tulkar's application block rule; must match the naming used in the core.
const appRuleName = (exe, dir) => `Tulkar: ${exe} ${dir === "out" ? "outbound" : "inbound"}`;

function isAppBlocked(exe, dir) {
  const name = appRuleName(exe, dir);
  return fw.data?.rules.some((r) => r.name === name) ?? false;
}

// Toggle buttons for an application's outbound and inbound traffic.
function blockButtons(exe) {
  if (!exe) return "";
  return ["out", "in"]
    .map((dir) => {
      const blocked = isAppBlocked(exe, dir);
      const label = dir === "out" ? (blocked ? "Outbound blocked · unblock" : "Block outbound") : blocked ? "Inbound blocked · unblock" : "Block inbound";
      return `<button class="btn small ${blocked ? "danger" : ""}" data-fw-dir="${dir}" data-fw-exe="${esc(exe)}" aria-pressed="${blocked}" title="${dir === "out" ? "Outbound" : "Inbound"} traffic of every process running from this file">${label}</button>`;
    })
    .join("");
}

function toggleAppBlock(button) {
  const exe = button.dataset.fwExe;
  const dir = button.dataset.fwDir;
  const name = exe.split("\\").pop();
  const way = dir === "out" ? "outbound" : "inbound";
  if (isAppBlocked(exe, dir)) {
    firewallAction("remove_rule", { name: appRuleName(exe, dir) }, `${name}: ${way} traffic unblocked`);
    return;
  }
  const block = () => firewallAction("block_application", { path: exe, direction: dir }, `${name}: ${way} traffic blocked`);
  // Blocking Windows' own components can break networking; those need a second click.
  if (/^[a-z]:\\windows\\/i.test(exe)) armed(button, block);
  else block();
}

function renderGraph(snap) {
  const panel = $("#proc-graph");
  const p = snap.processes.find((x) => x.pid === state.selectedPid);
  panel.hidden = !p;
  if (!p) return;

  const byPid = new Map(snap.processes.map((x) => [x.pid, x]));
  const kids = new Map();
  for (const x of snap.processes) if (x.parent_pid != null) kids.set(x.parent_pid, [...(kids.get(x.parent_pid) ?? []), x]);
  const countBelow = (pid, seen = new Set()) => (kids.get(pid) ?? []).reduce((n, c) => (seen.has(c.pid) ? n : (seen.add(c.pid), n + 1 + countBelow(c.pid, seen))), 0);

  const ancestors = [];
  const seen = new Set([p.pid]);
  for (let cur = p; cur.parent_pid != null && byPid.has(cur.parent_pid) && !seen.has(cur.parent_pid); ) {
    cur = byPid.get(cur.parent_pid);
    seen.add(cur.pid);
    ancestors.unshift(cur);
  }
  const children = (kids.get(p.pid) ?? []).sort((a, b) => b.private_bytes - a.private_bytes);

  const ends = new Map();
  for (const c of snap.network.connections) {
    if (c.pid !== p.pid || !c.remote_addr || isLocal(c.remote_addr)) continue;
    const e = ends.get(c.remote_addr) ?? { addr: c.remote_addr, host: c.remote_host, count: 0, rate: 0 };
    e.count += 1;
    ends.set(c.remote_addr, e);
  }
  for (const f of snap.trace.flows) {
    if (f.pid !== p.pid || isLocal(f.remote_addr)) continue;
    const e = ends.get(f.remote_addr) ?? { addr: f.remote_addr, host: f.remote_host, count: 0, rate: 0 };
    e.rate += f.rx_bytes_per_sec + f.tx_bytes_per_sec;
    e.host ??= f.remote_host;
    ends.set(f.remote_addr, e);
  }
  const endpoints = [...ends.values()].sort((a, b) => b.rate - a.rate || b.count - a.count);
  const files = snap.trace.files.filter((f) => f.pid === p.pid && f.path);

  const rows = [];
  for (const c of children.slice(0, 4)) {
    const below = countBelow(c.pid);
    rows.push({ cls: "proc", color: "#b9a8ff", label: trunc(c.name, 24) + (below ? ` (+${below})` : ""), value: bytes(c.private_bytes), attrs: `data-pid="${c.pid}"`, live: c.cpu_percent > 1 });
  }
  if (children.length > 4) rows.push({ cls: "proc", color: "#b9a8ff", label: `+${children.length - 4} more child processes`, value: "", attrs: `data-tree="1"`, live: false });
  for (const e of endpoints.slice(0, 4)) rows.push({ cls: "net", color: "#7df0e2", label: trunc(e.host ?? e.addr, 30), value: e.rate ? rate(e.rate) : `${plural(e.count, "connection")}`, attrs: `data-addr="${esc(e.addr)}"`, live: e.rate > 0 });
  if (endpoints.length > 4) rows.push({ cls: "net", color: "#7df0e2", label: `+${endpoints.length - 4} more addresses`, value: "", attrs: `data-net="1"`, live: false });
  for (const f of files.slice(0, 3)) {
    const io = f.read_bytes_per_sec + f.write_bytes_per_sec;
    rows.push({ cls: "file", color: "#ffd98a", label: trunc(f.path.split("\\").pop(), 30), value: rate(io), attrs: `data-path="${esc(f.path)}"`, live: io > 0 });
  }

  const midY = 170;
  let svg = "";
  const shown = ancestors.slice(-2);
  shown.forEach((a, i) => {
    const x = shown.length === 2 ? 20 + i * 155 : 175;
    svg += `<path class="glink" stroke="#b9a8ff" d="M${x + 135},${midY} L${x + 155},${midY}"/>`;
    svg += graphNode(x, midY - 19, 135, 38, "proc", trunc(a.name, 15), "", `data-pid="${a.pid}"`);
  });
  if (ancestors.length > 2) svg += `<text class="gnote" x="20" y="${midY - 30}">+${ancestors.length - 2} parent processes</text>`;
  if (!ancestors.length) svg += `<text class="gnote" x="175" y="${midY + 4}">no parent process</text>`;

  const rowH = 27;
  const top = midY - (rows.length * rowH) / 2;
  rows.forEach((r, i) => {
    const y = top + i * rowH;
    svg += `<path class="glink ${r.live ? "live" : ""}" stroke="${r.color}" d="M500,${midY} C570,${midY} 560,${y + 11} 630,${y + 11}"/>`;
    svg += graphNode(630, y, 350, 22, r.cls, r.label, r.value, r.attrs);
  });
  if (!rows.length) svg += `<text class="gnote" x="630" y="${midY + 4}">No child processes, external connections or file activity</text>`;

  svg += `<g class="gnode proc self"><rect x="330" y="${midY - 34}" width="170" height="68" rx="16"/><text x="415" y="${midY - 5}" text-anchor="middle">${esc(trunc(p.name, 17))}</text><text class="gv" x="415" y="${midY + 16}" text-anchor="middle">PID ${p.pid} · ${pct(p.cpu_percent)}% ·${bytes(p.private_bytes)}</text></g>`;
  $("#graph-svg").innerHTML = svg;
  $("#graph-title").textContent = `${p.name} relationship graph`;
  const actions = $("#graph-actions");
  const html = blockButtons(p.exe);
  if (actions.dataset.html !== html && !actions.querySelector("[data-armed]")) {
    actions.dataset.html = html;
    actions.innerHTML = html;
  }
}

function renderOverviewExtras(snap) {
  const cores = snap.cpu.per_core;
  $("#cores").innerHTML = cores
    .map((c, i) => `<span class="${c.usage_percent >= 90 ? "max" : c.usage_percent >= 60 ? "hot" : ""}" title="Core ${i}: ${pct(c.usage_percent)}% ·${integer.format(c.frequency_mhz)} MHz"><i style="height:${Math.max(3, c.usage_percent).toFixed(0)}%"></i></span>`)
    .join("");
  const busiest = cores.reduce((a, c) => Math.max(a, c.usage_percent), 0);
  $("#cores-meta").textContent = `busiest ${pct(busiest)}% · ${cores.filter((c) => c.usage_percent >= 60).length} cores above 60%`;

  const m = snap.memory;
  const modified = m.modified ?? 0;
  const standby = m.standby ?? 0;
  const free = m.free_zero ?? Math.max(0, m.available - standby);
  const inUse = Math.max(0, m.total - standby - free - modified);
  const parts = [
    ["In use", inUse, "var(--violet)"],
    ["Modified", modified, "var(--amber)"],
    ["Cache (standby)", standby, "var(--teal)"],
    ["Free", free, "rgba(255,255,255,0.28)"],
  ];
  $("#mem-stack").innerHTML = parts.map(([label, value, color]) => `<i title="${label}: ${bytes(value)}" style="width:${((value / m.total) * 100).toFixed(2)}%;background:${color}"></i>`).join("");
  $("#mem-legend").innerHTML = parts.map(([label, value, color]) => `<span><i style="background:${color}"></i>${label}<b>${bytes(value)}</b></span>`).join("");
  $("#mem-meta").textContent = `commit ${bytes(m.commit_total)} / ${bytes(m.commit_limit)}`;
}

// ---- Firewall ----

async function loadFirewall() {
  if (fw.loading) return;
  fw.loading = true;
  try {
    fw.data = await invoke("get_firewall");
    fw.error = null;
  } catch (e) {
    fw.error = String(e);
  } finally {
    fw.loading = false;
  }
  fw.ownedKey = null;
  renderRules();
  if (state.snap) render();
}

async function firewallAction(command, args, done) {
  try {
    await invoke(command, args);
    toast(done);
    await loadFirewall();
  } catch (e) {
    toast(String(e), true);
  }
}

function blockTarget(target) {
  const value = target.trim();
  if (!value) return;
  const isAddress = /^[0-9a-f:.]+$/i.test(value) && !value.includes("\\");
  if (isAddress) firewallAction("block_address", { address: value }, `${value} blocked`);
  else firewallAction("block_application", { path: value }, `${value.split("\\").pop()} blocked`);
}

function prefillBlock(target) {
  setView("firewall");
  const input = $("#fw-target");
  input.value = target;
  input.focus();
  toast("Press Block to confirm");
}

function wallScene(snap) {
  const data = fw.data;
  const rules = data?.rules ?? [];
  const profile = data?.profiles.find((x) => x.active) ?? data?.profiles[0];
  const names = { domain: "Domain", private: "Private network", public: "Public network" };
  const count = (dir, action) => rules.filter((r) => r.enabled && r.direction === dir && r.action === action).length;
  const owned = rules.filter((r) => r.owned).length;
  const on = profile?.enabled ?? true;
  const outAllow = (profile?.default_outbound ?? "allow") === "allow";
  const inAllow = (profile?.default_inbound ?? "block") === "allow";

  let bricks = "";
  for (let row = 0; row < 13; row += 1) {
    const y = 18 + row * 19;
    const gate = row === 3 || row === 9;
    for (let col = 0; col < 3; col += 1) {
      const x = 455 + col * 30 + (row % 2 ? 15 : 0) - 8;
      if (gate && col === 1) continue;
      bricks += `<rect class="brick" x="${x}" y="${y}" width="27" height="15" rx="3"/>`;
    }
  }
  const cross = (x, y) => `<path d="M${x - 6},${y - 6} L${x + 6},${y + 6} M${x + 6},${y - 6} L${x - 6},${y + 6}" stroke="#ff8f8f" stroke-width="2.4" stroke-linecap="round"/>`;
  // A lane passing through the gate shows the default behavior; a lane stopping at the wall shows rule exceptions.
  const lane = (y, gateY, toRight, passes, label, detail) => {
    const from = toRight ? 190 : 842;
    const wallNear = toRight ? 446 : 548;
    const to = toRight ? 842 : 190;
    const anim = toRight ? "right" : "left";
    const path = passes
      ? `<path class="lane pass ${anim}" d="M${from},${y} L${wallNear},${gateY} L${toRight ? 548 : 446},${gateY} L${to},${y}"/>`
      : `<path class="lane stop ${anim}" d="M${from},${y} L${wallNear},${y}"/>${cross(wallNear + (toRight ? 4 : -4), y)}`;
    const tx = toRight ? 200 : 832;
    return `${path}<text x="${tx}" y="${y - 12}" text-anchor="${toRight ? "start" : "end"}">${label}</text><text class="small" x="${tx}" y="${y + 20}" text-anchor="${toRight ? "start" : "end"}">${detail}</text>`;
  };

  const meridians = `<circle class="node" cx="905" cy="140" r="56"/><path d="M849,140 H961 M905,84 C875,110 875,170 905,196 M905,84 C935,110 935,170 905,196 M858,112 H952 M858,168 H952" fill="none" stroke="rgba(255,255,255,0.3)"/>`;
  return `
    <rect class="node" x="26" y="92" width="150" height="96" rx="18"/>
    <text x="101" y="134" text-anchor="middle">This computer</text>
    <text class="small" x="101" y="156" text-anchor="middle">${esc(trunc(snap.system.host_name, 18))}</text>
    ${meridians}
    <text x="905" y="145" text-anchor="middle">Internet</text>
    <g class="${on ? "" : "off"}">${bricks}</g>
    <text x="500" y="274" text-anchor="middle">${profile ? `${names[profile.name]} profile · firewall ${on ? "on" : "OFF"}` : "Reading firewall state"}</text>
    ${lane(74, 75, true, outAllow, `Outbound (egress) · default ${outAllow ? "allowed" : "blocked"}`, `${plural(count("out", "block"), "block rule")} · ${plural(count("out", "allow"), "allow rule")}`)}
    ${lane(196, 189, false, inAllow, `Inbound (ingress) · default ${inAllow ? "allowed" : "blocked"}`, `${plural(count("in", "allow"), "allow rule")} · ${plural(count("in", "block"), "block rule")}`)}
    <text class="small" x="500" y="12" text-anchor="middle">Tulkar: ${plural(owned, "block rule")}</text>`;
}

function renderFirewall(snap) {
  $("#fw-scene").innerHTML = wallScene(snap);

  const findings = snap.findings;
  const key = findings.map((f) => f.key).join("|");
  if (key !== fw.findingsKey) {
    fw.findingsKey = key;
    $("#fw-find-count").textContent = findings.length ? `${plural(findings.length, "finding")}` : "";
    $("#fw-findings").innerHTML = findings.length
      ? findings
          .map((f, i) => {
            const buttons = [
              f.remote_addr ? `<button class="btn small" data-act="addr" data-i="${i}">Block ${esc(f.remote_addr)}</button>` : "",
              f.exe ? `<button class="btn small" data-act="app" data-i="${i}">Block application</button>` : "",
              f.pid != null ? `<button class="btn small" data-act="proc" data-i="${i}">Go to process</button>` : "",
              f.exe ? `<button class="btn small" data-act="reveal" data-i="${i}">Open file location</button>` : "",
            ].join("");
            return `<div class="finding ${f.severity}"><span class="dot"></span><span class="what">${esc(f.title)}</span><span class="why">${esc(f.detail)}</span><div class="btnrow">${buttons}</div></div>`;
          })
          .join("")
      : `<p class="empty">No suspicious activity seen. Risky ports, programs running from temp folders and unusual Windows tools are being watched.</p>`;
  }

  const owned = fw.data?.rules.filter((r) => r.owned) ?? [];
  const ownedKey = owned.map((r) => r.name).join("|") + (fw.error ?? "");
  if (ownedKey !== fw.ownedKey) {
    fw.ownedKey = ownedKey;
    $("#fw-owned-count").textContent = owned.length ? `${plural(owned.length, "rule")}` : "";
    $("#fw-owned").innerHTML = fw.error
      ? `<p class="empty">${esc(fw.error)}</p>`
      : owned.length
        ? owned.map((r) => `<div class="finding"><span class="dot" style="background:var(--red)"></span><span class="what">${esc(r.title.replace("Tulkar: ", ""))}</span><span class="why">${r.direction === "out" ? "Outbound" : "Inbound"} traffic blocked${r.remote_addresses && r.remote_addresses !== "*" ? ` · ${esc(r.remote_addresses)}` : ""}</span><div class="btnrow"><button class="btn small" data-remove="${esc(r.name)}">Remove</button></div></div>`).join("")
        : `<p class="empty">No blocks added by Tulkar yet.</p>`;
  }
  $("#fw-form-hint").textContent = snap.elevated ? "IP address or full path of an .exe file. One block rule is added for each direction." : "Adding and removing rules needs administrator rights; you are running with limited access.";
}

function renderRules() {
  const rules = fw.data?.rules ?? [];
  const query = fw.query.toLowerCase();
  const shown = rules.filter((r) => {
    if (fw.enabledOnly && !r.enabled) return false;
    if (fw.filter === "block" ? r.action !== "block" : fw.filter !== "all" && r.direction !== fw.filter) return false;
    return !query || `${r.title} ${r.application} ${r.group} ${r.remote_addresses} ${r.local_ports} ${r.remote_ports}`.toLowerCase().includes(query);
  });
  // Rules with an unknown date stay at the end in both sort directions.
  shown.sort((a, b) => {
    if (fw.sort === "date") {
      if ((a.created_ms == null) !== (b.created_ms == null)) return a.created_ms == null ? 1 : -1;
      if (a.created_ms !== b.created_ms) return ((a.created_ms ?? 0) - (b.created_ms ?? 0)) * fw.sortDir;
      return a.title.localeCompare(b.title, "en");
    }
    return a.title.localeCompare(b.title, "en") * fw.sortDir;
  });
  $$("#fw-table th[data-fwsort]").forEach((th) => {
    th.classList.toggle("sorted", th.dataset.fwsort === fw.sort);
    th.classList.toggle("asc", th.dataset.fwsort === fw.sort && fw.sortDir === 1);
  });
  const since = fw.data?.log_since_ms;
  const sinceText = since ? new Date(since).toLocaleDateString("en-US", { day: "numeric", month: "long" }) : null;
  const dated = (ms) => new Date(ms).toLocaleString("en-US", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hour12: false });
  const limit = 400;
  $("#fw-count").textContent = `${Math.min(shown.length, limit)} / ${rules.length} rules${shown.length > limit ? " (showing first 400)" : ""}`;
  fw.shown = shown.slice(0, limit);
  $("#fw-table tbody").innerHTML = fw.shown
    .map((r, i) => {
      const ports = [r.protocol, r.direction === "in" ? r.local_ports : r.remote_ports].filter((x) => x && x !== "*").join(" ");
      const when = r.created_ms ? `<td title="${new Date(r.created_ms).toLocaleString("en-US")}">${dated(r.created_ms)}</td>` : `<td class="dim" title="${sinceText ? `Added before ${sinceText}; the Windows log does not go back further` : "No record of when this was added"}">${sinceText ? "older" : "–"}</td>`;
      return `<tr><td title="${esc(r.description || r.title)}">${esc(r.title)}</td>${when}<td>${r.direction === "in" ? "inbound" : "outbound"}</td><td><span class="tag ${r.action === "block" ? "block" : ""}">${r.action === "block" ? "block" : "allow"}</span></td><td><span class="tag ${r.enabled ? "" : "off"}">${r.enabled ? "enabled" : "disabled"}</span></td><td class="path dim" title="${esc(r.application)}">${esc(r.application || "all applications")}</td><td class="dim">${esc(ports)}</td><td class="dim" title="${esc(r.remote_addresses)}">${esc(r.remote_addresses === "*" ? "anywhere" : r.remote_addresses)}</td><td><div class="btnrow" style="margin:0;flex-wrap:nowrap"><button class="btn small" data-rule="toggle" data-i="${i}">${r.enabled ? "Disable" : "Enable"}</button><button class="btn small" data-rule="delete" data-i="${i}">Delete</button></div></td></tr>`;
    })
    .join("");
  const empty = $("#fw-empty");
  empty.hidden = shown.length > 0;
  empty.textContent = fw.error ?? (fw.data ? "No matching rules." : "Reading rules…");
}

// ---- Settings ----

async function loadSettings() {
  try {
    settings.autostart = await invoke("get_autostart");
  } catch {
    settings.autostart = false;
  }
  settings.loaded = true;
  $("#set-autostart").checked = settings.autostart;
}

function renderSettings(snap) {
  $("#set-facts").innerHTML = [
    ["Access", snap.elevated ? "Administrator" : "Limited (some data and settings unavailable)"],
    ["Kernel tracing", snap.trace.active ? "On (network, files, DNS)" : snap.trace.dns_active ? "DNS only" : "Off"],
    ["Incident log", "%LOCALAPPDATA%\\Tulkar\\incidents.jsonl"],
    ["Watching", `${snap.processes.length} processes · ${snap.network.connections.length} connections · ${integer.format(snap.trace.events_per_sec)} events/s`],
  ]
    .map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`)
    .join("");
}

function revealPath(path) {
  invoke("reveal_path", { path }).catch((e) => toast(String(e), true));
}

// Makes a panel resizable by dragging; the size persists, and a double-click restores the default.
function makeResizable(el, key, axis = "y", min = 110) {
  const prop = axis === "y" ? "height" : "width";
  const storageKey = `tulkar.size.${key}`;
  const read = () => {
    try {
      return Number(localStorage.getItem(storageKey)) || null;
    } catch {
      return null;
    }
  };
  const write = (value) => {
    try {
      if (value) localStorage.setItem(storageKey, String(Math.round(value)));
      else localStorage.removeItem(storageKey);
    } catch {}
  };
  const apply = (size) => {
    el.style.flex = size ? "none" : "";
    el.style[prop] = size ? `${Math.round(size)}px` : "";
  };
  const limit = (size) => {
    const room = axis === "y" ? el.parentElement.clientHeight : el.parentElement.clientWidth;
    return Math.max(min, Math.min(size, Math.max(min, room - 140)));
  };
  apply(read());

  const handle = document.createElement("div");
  handle.className = `resizer ${axis}`;
  handle.tabIndex = 0;
  handle.setAttribute("role", "separator");
  handle.setAttribute("aria-orientation", axis === "y" ? "horizontal" : "vertical");
  handle.setAttribute("aria-label", "Resize panel");
  handle.title = "Drag to resize, double-click to reset";
  // The x-axis separator goes to the left of the panel: dragging left widens the panel.
  if (axis === "y") el.after(handle);
  else el.before(handle);
  const sign = axis === "y" ? 1 : -1;
  const current = () => el.getBoundingClientRect()[prop];

  handle.addEventListener("pointerdown", (e) => {
    e.preventDefault();
    try {
      handle.setPointerCapture(e.pointerId);
    } catch {}
    handle.classList.add("dragging");
    const origin = axis === "y" ? e.clientY : e.clientX;
    const start = current();
    const move = (m) => apply(limit(start + sign * ((axis === "y" ? m.clientY : m.clientX) - origin)));
    const stop = () => {
      handle.classList.remove("dragging");
      handle.removeEventListener("pointermove", move);
      write(current());
      render();
    };
    handle.addEventListener("pointermove", move);
    handle.addEventListener("pointerup", stop, { once: true });
    handle.addEventListener("pointercancel", stop, { once: true });
  });
  handle.addEventListener("dblclick", () => {
    apply(null);
    write(null);
  });
  handle.addEventListener("keydown", (e) => {
    const grow = axis === "y" ? "ArrowDown" : "ArrowLeft";
    const shrink = axis === "y" ? "ArrowUp" : "ArrowRight";
    if (e.key !== grow && e.key !== shrink) return;
    e.preventDefault();
    const size = limit(current() + (e.key === grow ? 24 : -24));
    apply(size);
    write(size);
  });
}

function initViews() {
  makeResizable($(".wallpanel"), "fw-scene");
  makeResizable($("#fw-mid"), "fw-mid");
  makeResizable($("#proc-graph"), "proc-graph", "y", 150);
  makeResizable($(".chartpanel"), "tl-chart", "y", 150);
  makeResizable($("#iface-cards"), "net-cards", "y", 70);
  makeResizable($("#disk-cards"), "disk-cards", "y", 70);
  makeResizable($("#proc-detail"), "proc-detail", "x", 240);
  loadFirewall();

  const graph = $("#graph-svg");
  const onGraph = (e) => {
    const node = e.target.closest(".gnode");
    if (!node) return;
    if (node.dataset.pid) selectProcess(Number(node.dataset.pid));
    else if (node.dataset.addr) prefillBlock(node.dataset.addr);
    else if (node.dataset.path) revealPath(node.dataset.path);
    else if (node.dataset.net) setView("network");
    else if (node.dataset.tree) {
      state.tree = true;
      $("#proc-tree").checked = true;
      render();
    }
  };
  graph.addEventListener("click", onGraph);
  graph.addEventListener("keydown", (e) => (e.key === "Enter" || e.key === " ") && onGraph(e));

  $("#fw-findings").addEventListener("click", (e) => {
    const button = e.target.closest("button[data-act]");
    if (!button) return;
    const f = state.snap.findings[Number(button.dataset.i)];
    if (!f) return;
    const act = button.dataset.act;
    if (act === "proc") selectProcess(f.pid);
    else if (act === "reveal") revealPath(f.exe);
    else if (act === "addr") armed(button, () => firewallAction("block_address", { address: f.remote_addr }, `${f.remote_addr} blocked`));
    else armed(button, () => firewallAction("block_application", { path: f.exe }, `${f.process_name} blocked`));
  });
  $("#fw-owned").addEventListener("click", (e) => {
    const button = e.target.closest("button[data-remove]");
    if (button) armed(button, () => firewallAction("remove_rule", { name: button.dataset.remove }, "Rule removed"));
  });
  $("#fw-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = $("#fw-target");
    blockTarget(input.value);
    input.value = "";
  });
  $("#fw-filter").addEventListener("click", (e) => {
    const button = e.target.closest("button");
    if (!button) return;
    fw.filter = button.dataset.filter;
    $$("#fw-filter button").forEach((b) => b.classList.toggle("active", b === button));
    renderRules();
  });
  $("#fw-table thead").addEventListener("click", (e) => {
    const th = e.target.closest("th[data-fwsort]");
    if (!th) return;
    if (fw.sort === th.dataset.fwsort) fw.sortDir *= -1;
    else {
      fw.sort = th.dataset.fwsort;
      fw.sortDir = fw.sort === "date" ? -1 : 1;
    }
    renderRules();
  });
  $("#fw-table").addEventListener("click", (e) => {
    const button = e.target.closest("button[data-rule]");
    if (!button) return;
    const rule = fw.shown?.[Number(button.dataset.i)];
    if (!rule) return;
    if (button.dataset.rule === "toggle") {
      firewallAction("set_rule_enabled", { id: rule.id, enabled: !rule.enabled }, `${rule.title}: ${rule.enabled ? "disabled" : "enabled"}`);
    } else {
      armed(button, () => firewallAction("delete_rule", { id: rule.id }, `${rule.title} deleted`));
    }
  });
  $("#fw-search").addEventListener("input", (e) => ((fw.query = e.target.value.trim()), renderRules()));
  $("#fw-enabled").addEventListener("change", (e) => ((fw.enabledOnly = e.target.checked), renderRules()));

  $("#set-autostart").addEventListener("change", async (e) => {
    const wanted = e.target.checked;
    try {
      settings.autostart = await invoke("set_autostart", { enabled: wanted });
      toast(settings.autostart ? "Autostart installed" : "Autostart removed");
    } catch (error) {
      toast(String(error), true);
    }
    e.target.checked = settings.autostart;
  });

  document.addEventListener("click", (e) => {
    const reveal = e.target.closest("[data-reveal]");
    if (reveal) {
      e.stopPropagation();
      revealPath(reveal.dataset.reveal);
      return;
    }
    const toggle = e.target.closest("[data-fw-dir]");
    if (toggle) {
      e.stopPropagation();
      toggleAppBlock(toggle);
      return;
    }
    const block = e.target.closest("[data-block]");
    if (block) {
      e.stopPropagation();
      prefillBlock(block.dataset.block);
    }
  }, true);
}

// Mock responses for the browser preview.
const MOCKS = {
  get_firewall: () => fetch("firewall.json").then((r) => r.json()),
  block_address: () => Promise.reject("The firewall cannot be changed in the preview."),
  block_application: () => Promise.reject("The firewall cannot be changed in the preview."),
  remove_rule: () => Promise.reject("The firewall cannot be changed in the preview."),
  set_rule_enabled: () => Promise.reject("The firewall cannot be changed in the preview."),
  delete_rule: () => Promise.reject("The firewall cannot be changed in the preview."),
  reveal_path: () => Promise.reject("File locations cannot be opened in the preview."),
  get_autostart: () => Promise.resolve(false),
  set_autostart: () => Promise.reject("Settings cannot be changed in the preview."),
};
