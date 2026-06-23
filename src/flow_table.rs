//! In-memory flow table used by the mock OpenFlow switch.

use parking_lot::RwLock;
use serde::Serialize;
use std::sync::Arc;

use crate::oxm::OxmField;
use crate::proto::{Action, FlowMod, FlowModCommand, FlowStatsEntry, Instruction, Match};

#[derive(Debug, Clone, Serialize)]
pub struct FlowEntry {
    pub table_id: u8,
    pub priority: u16,
    pub idle_timeout: u16,
    pub hard_timeout: u16,
    pub cookie: u64,
    pub match_fields: Vec<OxmField>,
    pub instructions: Vec<Instruction>,
    pub actions_summary: Vec<Action>,
    pub packet_count: u64,
    pub byte_count: u64,
    /// Seconds since creation, materialised on snapshot.
    pub installed_at_unix: u64,
}

impl FlowEntry {
    fn new(fm: &FlowMod) -> Self {
        let actions_summary = fm
            .instructions
            .iter()
            .flat_map(|i| match i {
                Instruction::ApplyActions(a) => a.clone(),
            })
            .collect();
        Self {
            table_id: fm.table_id,
            priority: fm.priority,
            idle_timeout: fm.idle_timeout,
            hard_timeout: fm.hard_timeout,
            cookie: fm.cookie,
            match_fields: fm.match_.fields.clone(),
            instructions: fm.instructions.clone(),
            actions_summary,
            packet_count: 0,
            byte_count: 0,
            installed_at_unix: now_unix(),
        }
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Default)]
struct FlowTableInner {
    entries: Vec<FlowEntry>,
}

#[derive(Clone)]
pub struct FlowTable {
    inner: Arc<RwLock<FlowTableInner>>,
}

impl FlowTable {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(FlowTableInner {
                entries: Vec::new(),
            })),
        }
    }

    /// Apply a FlowMod (Add / Modify / Delete).
    pub fn apply(&self, fm: &FlowMod) {
        let mut g = self.inner.write();
        match fm.command {
            FlowModCommand::Add => {
                // OpenFlow semantics: if an identical (priority, match) entry exists, replace it.
                g.entries.retain(|e| {
                    !(e.priority == fm.priority && match_equal(&e.match_fields, &fm.match_.fields))
                });
                g.entries.push(FlowEntry::new(fm));
            }
            FlowModCommand::Modify => {
                for e in &mut g.entries {
                    if match_overlaps(&e.match_fields, &fm.match_.fields) {
                        e.instructions = fm.instructions.clone();
                        e.actions_summary = fm
                            .instructions
                            .iter()
                            .flat_map(|i| match i {
                                Instruction::ApplyActions(a) => a.clone(),
                            })
                            .collect();
                    }
                }
            }
            FlowModCommand::ModifyStrict => {
                for e in &mut g.entries {
                    if e.priority == fm.priority
                        && match_equal(&e.match_fields, &fm.match_.fields)
                    {
                        e.instructions = fm.instructions.clone();
                        e.actions_summary = fm
                            .instructions
                            .iter()
                            .flat_map(|i| match i {
                                Instruction::ApplyActions(a) => a.clone(),
                            })
                            .collect();
                    }
                }
            }
            FlowModCommand::Delete => {
                g.entries
                    .retain(|e| !match_overlaps(&e.match_fields, &fm.match_.fields));
            }
            FlowModCommand::DeleteStrict => {
                g.entries.retain(|e| {
                    !(e.priority == fm.priority && match_equal(&e.match_fields, &fm.match_.fields))
                });
            }
        }
    }

    pub fn snapshot(&self) -> Vec<FlowEntry> {
        self.inner.read().entries.clone()
    }

    pub fn len(&self) -> usize {
        self.inner.read().entries.len()
    }

    /// Snapshot for a MultipartReply::Flow.
    pub fn to_flow_stats(&self) -> Vec<FlowStatsEntry> {
        let g = self.inner.read();
        let now = now_unix();
        g.entries
            .iter()
            .map(|e| {
                let duration = now.saturating_sub(e.installed_at_unix) as u32;
                FlowStatsEntry {
                    table_id: e.table_id,
                    duration_sec: duration,
                    duration_nsec: 0,
                    priority: e.priority,
                    idle_timeout: e.idle_timeout,
                    hard_timeout: e.hard_timeout,
                    flags: 0,
                    cookie: e.cookie,
                    packet_count: e.packet_count,
                    byte_count: e.byte_count,
                    match_: Match {
                        fields: e.match_fields.clone(),
                    },
                    instructions: e.instructions.clone(),
                }
            })
            .collect()
    }

    /// Bump per-entry packet/byte counters by 1 (called whenever the mock
    /// switch emits a synthetic PacketIn to make stats look alive).
    pub fn touch_counters(&self) {
        let mut g = self.inner.write();
        for e in &mut g.entries {
            e.packet_count += 1;
            e.byte_count += 64;
        }
    }
}

fn match_equal(a: &[OxmField], b: &[OxmField]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().all(|x| b.contains(x))
}

/// `Delete` semantics: an entry is "matched" by a FlowMod if every field in the
/// FlowMod's match also appears in the entry's match.  (Empty FlowMod match
/// → wildcard, matches all entries.)
fn match_overlaps(entry: &[OxmField], fm: &[OxmField]) -> bool {
    fm.iter().all(|f| entry.contains(f))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{Action, Instruction};

    fn make_add(prio: u16, ipv4_dst: u32) -> FlowMod {
        FlowMod {
            cookie: 0,
            cookie_mask: 0,
            table_id: 0,
            command: FlowModCommand::Add,
            idle_timeout: 0,
            hard_timeout: 0,
            priority: prio,
            buffer_id: 0,
            out_port: 0,
            out_group: 0,
            flags: 0,
            importance: 0,
            match_: Match {
                fields: vec![OxmField::EthType(0x0800), OxmField::Ipv4Dst(ipv4_dst)],
            },
            instructions: vec![Instruction::ApplyActions(vec![Action::Output {
                port: 2,
                max_len: 0xffff,
            }])],
        }
    }

    #[test]
    fn add_and_delete() {
        let table = FlowTable::new();
        table.apply(&make_add(100, 0x0a00_0001));
        table.apply(&make_add(50, 0x0a00_0002));
        assert_eq!(table.len(), 2);

        let mut del = make_add(0, 0x0a00_0001);
        del.command = FlowModCommand::Delete;
        table.apply(&del);
        assert_eq!(table.len(), 1);
        assert_eq!(table.snapshot()[0].priority, 50);
    }

    #[test]
    fn duplicate_add_replaces() {
        let table = FlowTable::new();
        table.apply(&make_add(100, 0x0a00_0001));
        table.apply(&make_add(100, 0x0a00_0001));
        assert_eq!(table.len(), 1);
    }
}
