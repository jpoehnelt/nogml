//! Encapsulated RFC 3501 Section 5.2 selected-mailbox sequence-number snapshot.
//!
//! Within an IMAP `SELECTED` session, message sequence numbers (`1..=EXISTS`) MUST remain
//! stable across `FETCH`, `STORE`, `SEARCH`, `SORT`, `THREAD`, and `COPY` commands even when
//! other sessions append or expunge messages concurrently. Sequence numbers may only shift
//! when the server emits untagged `EXPUNGE` / `VANISHED` or `EXISTS` notifications at
//! explicit synchronization boundaries (`EXPUNGE`, `MOVE`, `NOOP`, `CHECK`, `IDLE`).
//!
//! [`MailboxSnapshot`] keeps its backing UID list and entry map private so command handlers
//! cannot accidentally index a fresh `MailStore::imap_list_messages()` Vec by sequence number.

use std::collections::{HashMap, HashSet};

use crate::{
    error::AppResult,
    imap::{
        parser::{parse_sequence_set, seq_set_contains},
        session::format_imap_flags,
    },
    storage::ImapMessageEntry,
};

/// Result of applying a set of expunged UIDs to a [`MailboxSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpungeDelta {
    /// RFC 3501 adjusted 1-based `* <seq> EXPUNGE` sequence numbers in emission order.
    pub expunged_seqs: Vec<u32>,
    /// Removed UIDs in ascending order (for RFC 7162 `* VANISHED <uid_set>`).
    pub vanished_uids: Vec<u32>,
}

/// Diff produced when reconciling a [`MailboxSnapshot`] against a fresh store listing at an
/// explicit synchronization boundary (`EXPUNGE`, `MOVE`, `NOOP`, `CHECK`, `IDLE`).
#[derive(Debug, Clone, Default)]
pub struct SnapshotReconcileDiff {
    /// Adjusted 1-based `* <seq> EXPUNGE` sequence numbers (non-QRESYNC sessions).
    pub expunged_seqs: Vec<u32>,
    /// Removed UIDs in ascending order (QRESYNC `* VANISHED` sessions).
    pub vanished_uids: Vec<u32>,
    /// New mailbox `EXISTS` count if messages arrived since the previous snapshot.
    pub new_exists: Option<usize>,
    /// Surviving entries whose IMAP flags changed since the previous snapshot (carrying their
    /// updated post-reconcile 1-based sequence numbers).
    pub flag_updates: Vec<ImapMessageEntry>,
}

/// Frozen RFC 3501 Section 5.2 sequence-number <-> UID mapping for a selected IMAP mailbox.
///
/// The backing UID storage is strictly private; all sequence-number and UID resolution goes
/// through explicit lookup methods so callers cannot confuse live store rows with session
/// sequence numbers.
#[derive(Debug, Clone, Default)]
pub struct MailboxSnapshot {
    /// Strictly ascending IMAP UIDs; 1-based sequence number is `index + 1`.
    uids: Vec<u32>,
    /// Cached per-UID metadata keyed by UID, kept in lockstep with `uids`.
    entries: HashMap<u32, ImapMessageEntry>,
}

impl MailboxSnapshot {
    /// Construct a snapshot from a store listing (normalizing order by ascending UID and
    /// assigning 1-based sequence numbers `1..=len`).
    pub fn from_entries(mut raw_entries: Vec<ImapMessageEntry>) -> Self {
        raw_entries.sort_by_key(|e| e.uid);
        let mut uids = Vec::with_capacity(raw_entries.len());
        let mut entries = HashMap::with_capacity(raw_entries.len());
        for mut entry in raw_entries {
            if entries.contains_key(&entry.uid) {
                continue;
            }
            let seq = (uids.len() + 1) as u32;
            entry.seq = seq;
            uids.push(entry.uid);
            entries.insert(entry.uid, entry);
        }
        Self { uids, entries }
    }

    /// Construct a lightweight UID-only snapshot (useful for sequence/UID mapping unit tests).
    pub fn from_uids(mut raw_uids: Vec<u32>) -> Self {
        raw_uids.sort_unstable();
        raw_uids.dedup();
        let mut entries = HashMap::with_capacity(raw_uids.len());
        for (idx, &uid) in raw_uids.iter().enumerate() {
            entries.insert(
                uid,
                ImapMessageEntry {
                    seq: (idx + 1) as u32,
                    uid,
                    message_id: format!("uid-{uid}"),
                    thread_id: String::new(),
                    internal_date_ms: 0,
                    size_estimate: 0,
                    history_id: 1,
                    label_ids: Vec::new(),
                    is_answered: false,
                    is_deleted: false,
                },
            );
        }
        Self {
            uids: raw_uids,
            entries,
        }
    }

    /// Number of messages in the frozen snapshot (`EXISTS`).
    pub fn len(&self) -> usize {
        self.uids.len()
    }

    /// Returns `true` when the snapshot contains no messages.
    pub fn is_empty(&self) -> bool {
        self.uids.is_empty()
    }

    /// Highest 1-based sequence number in the snapshot (`0` when empty).
    pub fn max_seq(&self) -> u32 {
        self.uids.len() as u32
    }

    /// Highest UID in the snapshot (`0` when empty).
    pub fn max_uid(&self) -> u32 {
        self.uids.last().copied().unwrap_or(0)
    }

    /// Read-only slice of frozen UIDs in ascending sequence order (`index + 1 == seq`).
    pub fn uids(&self) -> &[u32] {
        &self.uids
    }

    /// Look up the 1-based sequence number for `uid`, if present in this snapshot.
    pub fn seq_for_uid(&self, uid: u32) -> Option<u32> {
        self.uids
            .binary_search(&uid)
            .ok()
            .map(|idx| (idx + 1) as u32)
    }

    /// Look up the UID for a 1-based sequence number `seq`, if in range.
    pub fn uid_for_seq(&self, seq: u32) -> Option<u32> {
        if seq == 0 {
            return None;
        }
        self.uids.get((seq - 1) as usize).copied()
    }

    /// Look up cached entry metadata by UID.
    pub fn entry_for_uid(&self, uid: u32) -> Option<&ImapMessageEntry> {
        self.entries.get(&uid)
    }

    /// Look up cached entry metadata by 1-based sequence number.
    pub fn entry_for_seq(&self, seq: u32) -> Option<&ImapMessageEntry> {
        self.uid_for_seq(seq).and_then(|uid| self.entries.get(&uid))
    }

    /// Iterate all snapshot entries in ascending sequence order `(seq, entry)`.
    pub fn iter_entries(&self) -> impl Iterator<Item = (u32, &ImapMessageEntry)> {
        self.uids
            .iter()
            .enumerate()
            .filter_map(|(idx, uid)| self.entries.get(uid).map(|entry| ((idx + 1) as u32, entry)))
    }

    /// Parse an RFC 3501 message sequence set against this snapshot and return matching
    /// `(seq, uid)` pairs in ascending sequence order.
    pub fn resolve_seq_set(&self, spec: &str) -> AppResult<Vec<(u32, u32)>> {
        let ranges = parse_sequence_set(spec, self.max_seq())?;
        Ok(self
            .uids
            .iter()
            .enumerate()
            .filter_map(|(idx, &uid)| {
                let seq = (idx + 1) as u32;
                seq_set_contains(&ranges, seq).then_some((seq, uid))
            })
            .collect())
    }

    /// Parse an RFC 3501 UID sequence set against this snapshot and return matching
    /// `(seq, uid)` pairs in ascending sequence order.
    pub fn resolve_uid_set(&self, spec: &str) -> AppResult<Vec<(u32, u32)>> {
        let ranges = parse_sequence_set(spec, self.max_uid())?;
        Ok(self
            .uids
            .iter()
            .enumerate()
            .filter_map(|(idx, &uid)| {
                let seq = (idx + 1) as u32;
                seq_set_contains(&ranges, uid).then_some((seq, uid))
            })
            .collect())
    }

    /// Resolve either a sequence-number set (`is_uid == false`) or UID set (`is_uid == true`)
    /// strictly against this frozen snapshot, returning `(seq, uid)` pairs in ascending order.
    pub fn resolve_set(&self, spec: &str, is_uid: bool) -> AppResult<Vec<(u32, u32)>> {
        if is_uid {
            self.resolve_uid_set(spec)
        } else {
            self.resolve_seq_set(spec)
        }
    }

    /// Parse a UID range set for `UID EXPUNGE`, supporting explicit UIDs even if the snapshot
    /// was empty while still expanding `*` against `self.max_uid()`.
    pub fn parse_uid_expunge_ranges(&self, spec: &str) -> AppResult<Vec<(u32, u32)>> {
        let max_uid = self.max_uid();
        let parse_max = if spec.contains('*') {
            max_uid
        } else {
            max_uid.max(1)
        };
        parse_sequence_set(spec, parse_max)
    }

    /// Join a snapshot `(seq, uid)` pair against fresh live store metadata keyed by `message_id`,
    /// preserving the snapshot's frozen `seq` and `uid`. Returns `None` if the message was
    /// concurrently deleted (so callers skip it without shifting sequence numbers).
    pub fn resolve_live_entry(
        &self,
        seq: u32,
        uid: u32,
        live_by_id: &HashMap<String, ImapMessageEntry>,
    ) -> Option<ImapMessageEntry> {
        let snap = self.entries.get(&uid)?;
        let live = live_by_id.get(&snap.message_id)?;
        let mut effective = live.clone();
        effective.seq = seq;
        effective.uid = uid;
        Some(effective)
    }

    /// Update cached flags/labels/modseq for an existing snapshot UID without altering
    /// sequence numbers or membership.
    pub fn update_entry_state(
        &mut self,
        uid: u32,
        label_ids: Vec<String>,
        history_id: u64,
        is_answered: bool,
        is_deleted: bool,
    ) -> Option<&ImapMessageEntry> {
        let entry = self.entries.get_mut(&uid)?;
        entry.label_ids = label_ids;
        entry.history_id = history_id.max(1);
        entry.is_answered = is_answered;
        entry.is_deleted = is_deleted;
        Some(entry)
    }

    /// Remove `expunged_uids` from the snapshot and return the RFC 3501 adjusted `* <seq> EXPUNGE`
    /// sequence numbers plus the removed UIDs in ascending order.
    pub fn apply_expunges(&mut self, expunged_uids: &[u32]) -> ExpungeDelta {
        if expunged_uids.is_empty() || self.uids.is_empty() {
            return ExpungeDelta::default();
        }
        let remove_set: HashSet<u32> = expunged_uids.iter().copied().collect();
        let mut pre_seqs = Vec::new();
        let mut vanished_uids = Vec::new();
        let mut kept_uids = Vec::with_capacity(self.uids.len());

        for (idx, &uid) in self.uids.iter().enumerate() {
            if remove_set.contains(&uid) {
                pre_seqs.push((idx + 1) as u32);
                vanished_uids.push(uid);
                self.entries.remove(&uid);
            } else {
                kept_uids.push(uid);
            }
        }

        if vanished_uids.is_empty() {
            return ExpungeDelta::default();
        }

        self.uids = kept_uids;
        for (idx, &uid) in self.uids.iter().enumerate() {
            if let Some(entry) = self.entries.get_mut(&uid) {
                entry.seq = (idx + 1) as u32;
            }
        }

        let expunged_seqs = pre_seqs
            .into_iter()
            .enumerate()
            .map(|(removed_so_far, pre_seq)| pre_seq.saturating_sub(removed_so_far as u32).max(1))
            .collect();

        ExpungeDelta {
            expunged_seqs,
            vanished_uids,
        }
    }

    /// Append newly arrived UIDs to the snapshot, returning the new `EXISTS` count if any UID
    /// was added (or `None` if all supplied UIDs were already present).
    pub fn append_new_uids(&mut self, new_uids: &[u32]) -> Option<usize> {
        let mut added = false;
        let existing: HashSet<u32> = self.uids.iter().copied().collect();
        let mut to_add: Vec<u32> = new_uids
            .iter()
            .copied()
            .filter(|uid| !existing.contains(uid))
            .collect();
        to_add.sort_unstable();
        to_add.dedup();

        for uid in to_add {
            self.uids.push(uid);
            let seq = self.uids.len() as u32;
            self.entries.insert(
                uid,
                ImapMessageEntry {
                    seq,
                    uid,
                    message_id: format!("uid-{uid}"),
                    thread_id: String::new(),
                    internal_date_ms: 0,
                    size_estimate: 0,
                    history_id: 1,
                    label_ids: Vec::new(),
                    is_answered: false,
                    is_deleted: false,
                },
            );
            added = true;
        }

        if added {
            self.uids.sort_unstable();
            for (idx, &uid) in self.uids.iter().enumerate() {
                if let Some(entry) = self.entries.get_mut(&uid) {
                    entry.seq = (idx + 1) as u32;
                }
            }
            Some(self.uids.len())
        } else {
            None
        }
    }

    /// Append newly arrived full entries to the snapshot, returning the new `EXISTS` count if any
    /// entry was added.
    pub fn append_new_entries(&mut self, new_entries: Vec<ImapMessageEntry>) -> Option<usize> {
        let mut added = false;
        for entry in new_entries {
            if self.entries.contains_key(&entry.uid) {
                continue;
            }
            self.uids.push(entry.uid);
            self.entries.insert(entry.uid, entry);
            added = true;
        }

        if added {
            self.uids.sort_unstable();
            for (idx, &uid) in self.uids.iter().enumerate() {
                if let Some(entry) = self.entries.get_mut(&uid) {
                    entry.seq = (idx + 1) as u32;
                }
            }
            Some(self.uids.len())
        } else {
            None
        }
    }

    /// Reconcile this snapshot against a fresh store listing at an explicit sync boundary
    /// (`EXPUNGE`, `MOVE`, `NOOP`, `CHECK`, `IDLE`).
    ///
    /// Computes expunges/vanished UIDs in strict RFC 3501 order, appends new arrivals (emitting
    /// `new_exists` when the post-expunge count grows), and reports surviving entries whose
    /// IMAP flags changed.
    pub fn reconcile(&mut self, live_entries: Vec<ImapMessageEntry>) -> SnapshotReconcileDiff {
        let live_by_id: HashMap<&str, &ImapMessageEntry> = live_entries
            .iter()
            .map(|e| (e.message_id.as_str(), e))
            .collect();

        // 1. Identify and apply expunges (entries present in snapshot but absent from live store).
        let vanished_candidates: Vec<u32> = self
            .uids
            .iter()
            .copied()
            .filter(|uid| {
                self.entries
                    .get(uid)
                    .is_none_or(|old| !live_by_id.contains_key(old.message_id.as_str()))
            })
            .collect();
        let expunge = self.apply_expunges(&vanished_candidates);

        // 2. Refresh surviving entries and collect flag updates.
        let mut flag_updates = Vec::new();
        let mut live_by_uid: HashMap<u32, ImapMessageEntry> =
            live_entries.into_iter().map(|e| (e.uid, e)).collect();

        for (idx, &uid) in self.uids.iter().enumerate() {
            let seq = (idx + 1) as u32;
            if let Some(mut live_entry) = live_by_uid.remove(&uid) {
                live_entry.seq = seq;
                if let Some(old_entry) = self.entries.get(&uid)
                    && format_imap_flags(old_entry) != format_imap_flags(&live_entry)
                {
                    flag_updates.push(live_entry.clone());
                }
                self.entries.insert(uid, live_entry);
            }
        }

        // 3. Append any newly arrived entries (remaining entries in `live_by_uid`).
        let arrivals: Vec<ImapMessageEntry> = live_by_uid.into_values().collect();
        let new_exists = self.append_new_entries(arrivals);

        // Re-sync flag_updates seq numbers in case any out-of-order UID was inserted before them.
        if new_exists.is_some() {
            for upd in &mut flag_updates {
                if let Some(seq) = self.seq_for_uid(upd.uid) {
                    upd.seq = seq;
                }
            }
        }

        SnapshotReconcileDiff {
            expunged_seqs: expunge.expunged_seqs,
            vanished_uids: expunge.vanished_uids,
            new_exists,
            flag_updates,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{LABEL_STARRED, LABEL_UNREAD};

    fn make_entry(uid: u32, id: &str, labels: &[&str]) -> ImapMessageEntry {
        ImapMessageEntry {
            seq: 0,
            uid,
            message_id: id.to_string(),
            thread_id: format!("t-{id}"),
            internal_date_ms: 1_700_000_000_000 + i64::from(uid),
            size_estimate: 128,
            history_id: 10,
            label_ids: labels.iter().map(|s| (*s).to_string()).collect(),
            is_answered: false,
            is_deleted: false,
        }
    }

    #[test]
    fn lookup_and_set_resolution_follow_frozen_snapshot() {
        let snap = MailboxSnapshot::from_uids(vec![10, 20, 30, 40]);
        assert_eq!(snap.len(), 4);
        assert!(!snap.is_empty());
        assert_eq!(snap.uids(), &[10, 20, 30, 40]);
        assert_eq!(snap.uid_for_seq(0), None);
        assert_eq!(snap.uid_for_seq(1), Some(10));
        assert_eq!(snap.uid_for_seq(4), Some(40));
        assert_eq!(snap.uid_for_seq(5), None);
        assert_eq!(snap.seq_for_uid(10), Some(1));
        assert_eq!(snap.seq_for_uid(30), Some(3));
        assert_eq!(snap.seq_for_uid(25), None);

        assert_eq!(
            snap.resolve_seq_set("2:*").unwrap(),
            vec![(2, 20), (3, 30), (4, 40)]
        );
        assert_eq!(
            snap.resolve_uid_set("15:35,40").unwrap(),
            vec![(2, 20), (3, 30), (4, 40)]
        );
    }

    #[test]
    fn apply_expunges_adjusts_sequence_numbers_in_rfc3501_order() {
        let mut snap = MailboxSnapshot::from_uids(vec![10, 20, 30, 40, 50]);
        let delta = snap.apply_expunges(&[20, 40]);
        // Seq 2 removed first -> "* 2 EXPUNGE", then former seq 4 becomes seq 3 -> "* 3 EXPUNGE".
        assert_eq!(delta.expunged_seqs, vec![2, 3]);
        assert_eq!(delta.vanished_uids, vec![20, 40]);
        assert_eq!(snap.uids(), &[10, 30, 50]);
        assert_eq!(snap.seq_for_uid(10), Some(1));
        assert_eq!(snap.seq_for_uid(30), Some(2));
        assert_eq!(snap.seq_for_uid(50), Some(3));
        assert_eq!(snap.seq_for_uid(20), None);
    }

    #[test]
    fn append_new_uids_grows_exists_without_shifting_existing_sequences() {
        let mut snap = MailboxSnapshot::from_uids(vec![10, 20]);
        assert_eq!(snap.append_new_uids(&[20]), None);
        assert_eq!(snap.append_new_uids(&[30, 40]), Some(4));
        assert_eq!(snap.uids(), &[10, 20, 30, 40]);
        assert_eq!(snap.seq_for_uid(10), Some(1));
        assert_eq!(snap.seq_for_uid(20), Some(2));
        assert_eq!(snap.seq_for_uid(30), Some(3));
        assert_eq!(snap.seq_for_uid(40), Some(4));
    }

    #[test]
    fn reconcile_reports_expunges_arrivals_and_flag_updates() {
        let mut snap = MailboxSnapshot::from_entries(vec![
            make_entry(10, "m1", &[LABEL_UNREAD]),
            make_entry(20, "m2", &[LABEL_UNREAD]),
            make_entry(30, "m3", &[LABEL_UNREAD]),
        ]);

        // m1 expunged, m2 starred + read, m3 unchanged, m4 arrived.
        let live = vec![
            make_entry(20, "m2", &[LABEL_STARRED]),
            make_entry(30, "m3", &[LABEL_UNREAD]),
            make_entry(40, "m4", &[LABEL_UNREAD]),
        ];
        let diff = snap.reconcile(live);
        assert_eq!(diff.expunged_seqs, vec![1]);
        assert_eq!(diff.vanished_uids, vec![10]);
        assert_eq!(diff.new_exists, Some(3));
        assert_eq!(diff.flag_updates.len(), 1);
        assert_eq!(diff.flag_updates[0].uid, 20);
        assert_eq!(diff.flag_updates[0].seq, 1);

        assert_eq!(snap.uids(), &[20, 30, 40]);
        assert_eq!(snap.seq_for_uid(20), Some(1));
        assert_eq!(snap.seq_for_uid(40), Some(3));
    }

    #[test]
    fn resolve_live_entry_preserves_frozen_seq_across_concurrent_deletion_and_arrival() {
        let snap = MailboxSnapshot::from_entries(vec![
            make_entry(10, "m1", &[LABEL_UNREAD]),
            make_entry(20, "m2", &[LABEL_UNREAD]),
        ]);
        // Concurrent session deletes m1 and appends m3 before this session runs NOOP.
        let mut live_by_id = HashMap::new();
        let mut m2_live = make_entry(20, "m2", &[LABEL_STARRED]);
        m2_live.seq = 1; // Live DB would call m2 seq 1, NOT seq 2!
        live_by_id.insert("m2".to_string(), m2_live);
        let mut m3_live = make_entry(30, "m3", &[LABEL_UNREAD]);
        m3_live.seq = 2; // Live DB calls m3 seq 2, NOT visible in frozen snapshot!
        live_by_id.insert("m3".to_string(), m3_live);

        // Snapshot still resolves seq 2 -> UID 20 (m2), NOT m3!
        let targets = snap.resolve_seq_set("2").unwrap();
        assert_eq!(targets, vec![(2, 20)]);
        let effective = snap.resolve_live_entry(2, 20, &live_by_id).unwrap();
        assert_eq!(effective.message_id, "m2");
        assert_eq!(effective.seq, 2);
        assert_eq!(effective.uid, 20);
        assert!(effective.label_ids.contains(&LABEL_STARRED.to_string()));

        // Snapshot seq 1 (m1) was concurrently deleted -> skipped without shifting seq 2.
        assert!(snap.resolve_live_entry(1, 10, &live_by_id).is_none());
    }
}
