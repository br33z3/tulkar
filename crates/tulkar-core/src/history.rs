use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::diagnose::{busiest_disk, disk_rate};
use crate::model::{ProcessInfo, Snapshot};

/// Number of per-second samples kept in memory (1 hour).
const CAPACITY: usize = 3600;
const MAX_INCIDENTS: usize = 200;
const TOP_COUNT: usize = 5;
/// How many consecutive samples a condition must appear in before it counts as an incident.
const OPEN_AFTER: u32 = 2;
/// The incident closes once the condition is absent for this many samples.
const CLOSE_AFTER: u32 = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopEntry {
    pub pid: u32,
    pub name: String,
    pub value: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TopLists {
    pub cpu: Vec<TopEntry>,
    pub mem: Vec<TopEntry>,
    pub disk: Vec<TopEntry>,
    pub net: Vec<TopEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Point {
    pub timestamp_ms: u64,
    pub cpu: f32,
    pub mem: f32,
    pub disk: f32,
    pub gpu: f32,
    pub net_rx: f64,
    pub net_tx: f64,
    pub level: String,
    pub text: String,
    pub top: TopLists,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub start_ms: u64,
    pub end_ms: u64,
    pub level: String,
    pub kind: String,
    pub text: String,
    pub peak_cpu: f32,
    pub peak_mem: f32,
    pub peak_disk: f32,
    pub top: TopLists,
    #[serde(default)]
    pub ongoing: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct Series {
    pub t: Vec<u64>,
    pub cpu: Vec<f32>,
    pub mem: Vec<f32>,
    pub disk: Vec<f32>,
    pub gpu: Vec<f32>,
}

#[derive(Debug, Serialize)]
pub struct HistoryView {
    pub series: Series,
    /// Newest incident first.
    pub incidents: Vec<Incident>,
    pub persisted: bool,
}

pub struct History {
    points: VecDeque<Point>,
    incidents: VecDeque<Incident>,
    open: Option<Incident>,
    pending: Option<(String, u32)>,
    quiet: u32,
    alert: Option<Incident>,
    file: Option<PathBuf>,
}

fn top(
    processes: &[ProcessInfo],
    value: impl Fn(&ProcessInfo) -> f64,
) -> Vec<TopEntry> {
    let mut entries: Vec<TopEntry> = processes
        .iter()
        .map(|p| TopEntry {
            pid: p.pid,
            name: p.name.clone(),
            value: value(p),
        })
        .filter(|e| e.value > 0.0)
        .collect();
    entries.sort_by(|a, b| b.value.total_cmp(&a.value));
    entries.truncate(TOP_COUNT);
    entries
}

fn point(snapshot: &Snapshot) -> Point {
    let trace = snapshot.trace.active;
    let interface = snapshot
        .network
        .interfaces
        .iter()
        .max_by_key(|i| i.rx_total + i.tx_total);
    Point {
        timestamp_ms: snapshot.timestamp_ms,
        cpu: snapshot.cpu.usage_percent,
        mem: (snapshot.memory.used as f64 / snapshot.memory.total.max(1) as f64 * 100.0) as f32,
        disk: busiest_disk(snapshot).map_or(0.0, |d| d.active_percent) as f32,
        gpu: snapshot.gpu.usage_percent as f32,
        net_rx: interface.map_or(0.0, |i| i.rx_bytes_per_sec),
        net_tx: interface.map_or(0.0, |i| i.tx_bytes_per_sec),
        level: snapshot.diagnosis.level.to_string(),
        text: snapshot.diagnosis.text.clone(),
        top: TopLists {
            cpu: top(&snapshot.processes, |p| p.cpu_percent as f64),
            mem: top(&snapshot.processes, |p| p.private_bytes as f64),
            disk: top(&snapshot.processes, |p| disk_rate(p, trace)),
            net: top(&snapshot.processes, |p| {
                p.net_rx_bytes_per_sec + p.net_tx_bytes_per_sec
            }),
        },
    }
}

impl History {
    /// If `dir` is given, incidents are stored there in `incidents.jsonl` and reloaded on startup.
    pub fn new(dir: Option<PathBuf>) -> Self {
        let file = dir.and_then(|dir| {
            fs::create_dir_all(&dir).ok()?;
            Some(dir.join("incidents.jsonl"))
        });
        let mut incidents: VecDeque<Incident> = file
            .as_ref()
            .and_then(|path| fs::read_to_string(path).ok())
            .map(|text| {
                text.lines()
                    .filter_map(|line| serde_json::from_str::<Incident>(line).ok())
                    .collect()
            })
            .unwrap_or_default();
        while incidents.len() > MAX_INCIDENTS {
            incidents.pop_front();
        }
        Self {
            points: VecDeque::with_capacity(CAPACITY),
            incidents,
            open: None,
            pending: None,
            quiet: 0,
            alert: None,
            file,
        }
    }

    /// Records the sample. If a critical incident started with it (or the ongoing incident
    /// escalated to critical), returns that incident so a notification can be shown.
    pub fn record(&mut self, snapshot: &Snapshot) -> Option<Incident> {
        let current = point(snapshot);
        self.track_incident(snapshot, &current);
        if self.points.len() >= CAPACITY {
            self.points.pop_front();
        }
        self.points.push_back(current);
        self.alert.take()
    }

    /// Closes the ongoing incident and writes it to disk; called when the app exits.
    pub fn flush(&mut self) {
        self.close();
    }

    fn track_incident(&mut self, snapshot: &Snapshot, current: &Point) {
        let diagnosis = &snapshot.diagnosis;
        let troubled = diagnosis.level != "ok";

        if let Some(open) = &mut self.open {
            if troubled && open.kind == diagnosis.kind {
                self.quiet = 0;
                open.end_ms = current.timestamp_ms;
                let escalated = diagnosis.level == "crit" && open.level != "crit";
                if escalated {
                    open.level = "crit".into();
                    open.text = current.text.clone();
                }
                let load = current.cpu + current.mem + current.disk;
                // Text and list are taken only from the busiest moment at the incident's own level;
                // otherwise a critical incident would carry the text of a later, milder warning.
                if current.level == open.level
                    && load > open.peak_cpu + open.peak_mem + open.peak_disk
                {
                    open.text = current.text.clone();
                    open.top = current.top.clone();
                }
                open.peak_cpu = open.peak_cpu.max(current.cpu);
                open.peak_mem = open.peak_mem.max(current.mem);
                open.peak_disk = open.peak_disk.max(current.disk);
                if escalated {
                    self.alert = Some(open.clone());
                }
                self.pending = None;
                return;
            }
            self.quiet += 1;
            if self.quiet >= CLOSE_AFTER {
                self.close();
            }
        }

        if !troubled {
            self.pending = None;
            return;
        }
        let count = match &mut self.pending {
            Some((kind, count)) if kind.as_str() == diagnosis.kind => {
                *count += 1;
                *count
            }
            _ => {
                self.pending = Some((diagnosis.kind.to_string(), 1));
                1
            }
        };
        if count >= OPEN_AFTER {
            self.close();
            self.pending = None;
            self.quiet = 0;
            self.open = Some(Incident {
                start_ms: current
                    .timestamp_ms
                    .saturating_sub(snapshot.interval_ms * (OPEN_AFTER as u64 - 1)),
                end_ms: current.timestamp_ms,
                level: current.level.clone(),
                kind: diagnosis.kind.to_string(),
                text: current.text.clone(),
                peak_cpu: current.cpu,
                peak_mem: current.mem,
                peak_disk: current.disk,
                top: current.top.clone(),
                ongoing: true,
            });
            if current.level == "crit" {
                self.alert = self.open.clone();
            }
        }
    }

    fn close(&mut self) {
        let Some(incident) = self.open.take() else {
            return;
        };
        self.quiet = 0;
        let mut incident = incident;
        incident.ongoing = false;
        if let Some(path) = &self.file
            && let Ok(line) = serde_json::to_string(&incident)
            && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
        {
            let _ = writeln!(file, "{line}");
        }
        if self.incidents.len() >= MAX_INCIDENTS {
            self.incidents.pop_front();
        }
        self.incidents.push_back(incident);
    }

    pub fn view(&self, minutes: u32) -> HistoryView {
        let take = (minutes as usize * 60).min(self.points.len());
        let mut series = Series::default();
        for p in self.points.iter().skip(self.points.len() - take) {
            series.t.push(p.timestamp_ms);
            series.cpu.push(p.cpu);
            series.mem.push(p.mem);
            series.disk.push(p.disk);
            series.gpu.push(p.gpu);
        }
        let mut incidents: Vec<Incident> = self.incidents.iter().rev().cloned().collect();
        if let Some(open) = &self.open {
            let mut open = open.clone();
            open.ongoing = true;
            incidents.insert(0, open);
        }
        HistoryView {
            series,
            incidents,
            persisted: self.file.is_some(),
        }
    }

    /// Returns the sample closest to the given time.
    pub fn point_at(&self, timestamp_ms: u64) -> Option<Point> {
        let index = self
            .points
            .partition_point(|p| p.timestamp_ms < timestamp_ms);
        let after = self.points.get(index);
        let before = index.checked_sub(1).and_then(|i| self.points.get(i));
        match (before, after) {
            (Some(b), Some(a)) => {
                if timestamp_ms - b.timestamp_ms <= a.timestamp_ms - timestamp_ms {
                    Some(b.clone())
                } else {
                    Some(a.clone())
                }
            }
            (Some(p), None) | (None, Some(p)) => Some(p.clone()),
            (None, None) => None,
        }
    }
}
