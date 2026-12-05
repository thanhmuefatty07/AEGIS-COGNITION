#![no_main]

use aegis_nerve::mvcc::{AgentFileDelta, MvccStore, WorktreeMvccOverlay};
use arrow::array::{Int32Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::ipc::reader::StreamReader;
use arrow::record_batch::RecordBatch;
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::sync::Arc;

fn build_batch(seed: u8) -> RecordBatch {
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int32, false),
        Field::new("tag", DataType::Utf8, false),
    ]));
    let ids = Int32Array::from(vec![i32::from(seed), i32::from(seed).wrapping_add(1)]);
    let tag_val = format!("v{seed}");
    let tags = StringArray::from(vec![tag_val.as_str(), "tx"]);
    RecordBatch::try_new(schema, vec![Arc::new(ids), Arc::new(tags)])
        .expect("static schema batch must construct")
}

fuzz_target!(|payload: &[u8]| {
    // 1. Fuzz Arrow IPC stream decoding directly (must never panic on arbitrary bytes).
    if let Ok(reader) = StreamReader::try_new(Cursor::new(payload), None) {
        for batch in reader.take(8) {
            let _ = batch;
        }
    }

    // 2. Stateful MVCC snapshot pinning & pruning safety invariants.
    let store = Arc::new(MvccStore::new());
    let overlay = WorktreeMvccOverlay::new(Arc::clone(&store));
    let mut active_pins = Vec::new();
    let mut latest_ver = 0u64;

    for (step, chunk) in payload.chunks(4).take(64).enumerate() {
        let op = chunk[0] % 7;
        let arg1 = chunk.get(1).copied().unwrap_or(0);
        let arg2 = chunk.get(2).copied().unwrap_or(0);
        let arg3 = chunk.get(3).copied().unwrap_or(0);

        match op {
            0 => {
                latest_ver = store.append_version(build_batch(arg1));
                assert!(store.read_snapshot(latest_ver).is_some());
            }
            1 => {
                if let Some(pin) = store.read_pinned_latest() {
                    if active_pins.len() < 8 {
                        active_pins.push(pin);
                    }
                }
            }
            2 => {
                let target = u64::from(arg1 % 16).saturating_add(1);
                if let Some(pin) = store.read_pinned_snapshot(target) {
                    if active_pins.len() < 8 {
                        active_pins.push(pin);
                    }
                }
            }
            3 => {
                if !active_pins.is_empty() {
                    let idx = usize::from(arg1) % active_pins.len();
                    active_pins.swap_remove(idx);
                }
            }
            4 => {
                let prune_before = latest_ver.saturating_add(u64::from(arg1 % 4));
                let min_pin_before = store.min_pinned_version();
                let _ = store.prune_unpinned_before(prune_before);
                if let Some(min_pin) = min_pin_before {
                    // Safety invariant: pinned snapshots must NEVER be reclaimed while held.
                    assert!(
                        store.read_snapshot(min_pin).is_some(),
                        "pinned MVCC version {min_pin} was evicted"
                    );
                }
            }
            5 => {
                let agent = format!("agent-{}", arg1 % 4);
                let _ = overlay.fork_branch(&agent);
                let path = if arg2 % 5 == 0 {
                    String::new()
                } else {
                    format!("src/mod_{}.rs", arg2 % 4)
                };
                let delta = AgentFileDelta {
                    relative_path: path,
                    content_blake3: [arg3; 32],
                };
                let _ = overlay.stage_delta(&agent, &[delta], build_batch(step as u8));
            }
            _ => {
                let agent = format!("agent-{}", arg1 % 4);
                if let Ok(committed_ver) = overlay.commit_branch(&agent) {
                    latest_ver = latest_ver.max(committed_ver);
                    assert!(store.read_snapshot(committed_ver).is_some());
                }
            }
        }
    }

    drop(active_pins);
    assert!(store.min_pinned_version().is_none());
    let _ = store.prune_unpinned_before(latest_ver.saturating_add(1));
});
