//! Debounced `notify 8.2` watcher dispatching `<5ms` incremental `DeltaOverlay` patches.

use crate::GraphEngine;
use crate::security::normalize_rel_path;
use notify::{Event, RecursiveMode, Watcher};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const DEBOUNCE_WINDOW: Duration = Duration::from_millis(15);

enum WatcherMsg {
    Paths(Vec<String>),
    Stop,
}

/// Active background filesystem watcher attached to a `GraphEngine`.
pub struct GraphWatcher {
    _watcher: notify::RecommendedWatcher,
    tx: mpsc::Sender<WatcherMsg>,
    worker: Option<JoinHandle<()>>,
}

impl GraphWatcher {
    /// Start watching `engine.workspace_root()`, coalescing bursts over a 15ms window.
    pub fn start(engine: Arc<GraphEngine>) -> Result<Self, notify::Error> {
        let root = engine.workspace_root().to_path_buf();
        let (tx, rx) = mpsc::channel::<WatcherMsg>();
        let event_tx = tx.clone();
        let event_root = root.clone();

        let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
            if let Ok(event) = res {
                let mut rels = Vec::new();
                for path in event.paths {
                    if let Some(rel) = to_contained_rel(&event_root, &path) {
                        rels.push(rel);
                    }
                }
                if !rels.is_empty() {
                    let _ = event_tx.send(WatcherMsg::Paths(rels));
                }
            }
        })?;
        watcher.watch(&root, RecursiveMode::Recursive)?;

        let worker = std::thread::Builder::new()
            .name("aegis-graph-watcher".to_owned())
            .spawn(move || {
                run_debounce_loop(&engine, &rx);
            })
            .expect("spawn graph watcher thread");

        Ok(Self {
            _watcher: watcher,
            tx,
            worker: Some(worker),
        })
    }

    /// Stop the watcher thread cleanly.
    pub fn stop(&mut self) {
        let _ = self.tx.send(WatcherMsg::Stop);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for GraphWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_debounce_loop(engine: &GraphEngine, rx: &mpsc::Receiver<WatcherMsg>) {
    let mut pending: BTreeSet<String> = BTreeSet::new();
    let mut last_event: Option<Instant> = None;

    loop {
        let timeout = if pending.is_empty() {
            Duration::from_millis(200)
        } else {
            DEBOUNCE_WINDOW
        };
        match rx.recv_timeout(timeout) {
            Ok(WatcherMsg::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                if !pending.is_empty() {
                    let batch: Vec<String> = pending.iter().cloned().collect();
                    let refs: Vec<&str> = batch.iter().map(String::as_str).collect();
                    let _ = engine.apply_dirty_paths(&refs);
                }
                break;
            }
            Ok(WatcherMsg::Paths(paths)) => {
                for p in paths {
                    pending.insert(p);
                }
                last_event = Some(Instant::now());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if !pending.is_empty()
                    && last_event.is_some_and(|t| t.elapsed() >= DEBOUNCE_WINDOW)
                {
                    let batch: Vec<String> = pending.iter().cloned().collect();
                    pending.clear();
                    last_event = None;
                    let refs: Vec<&str> = batch.iter().map(String::as_str).collect();
                    let _ = engine.apply_dirty_paths(&refs);
                }
            }
        }
    }
}

fn to_contained_rel(root: &Path, path: &Path) -> Option<String> {
    let abs: PathBuf = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    let rel = abs.strip_prefix(root).ok()?;
    let rel_posix = rel.to_string_lossy().replace('\\', "/");
    if rel_posix.is_empty()
        || rel_posix.starts_with(".git/")
        || rel_posix.starts_with(".aegis/")
        || rel_posix.contains("/target/")
        || rel_posix.starts_with("target/")
        || rel_posix.contains("/node_modules/")
        || rel_posix.starts_with("node_modules/")
    {
        return None;
    }
    normalize_rel_path(&rel_posix).ok()
}
