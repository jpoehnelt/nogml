//! SQLite-backed `MailStore` implementation (WAL mode + FTS5 + per-mailbox IMAP UIDs).
//!
//! Owned by the `storage` worker.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{
    Connection, OptionalExtension, Transaction, TransactionBehavior, params,
    types::Value as SqlValue,
};
use uuid::Uuid;

use crate::{
    error::{AppError, AppResult},
    models::{
        AttachmentMeta, AutoForwarding, Delegate, EmailAddress, ForwardingAddress, GmailFilter,
        ImapSettings, LABEL_DRAFT, LABEL_IMPORTANT, LABEL_INBOX, LABEL_SENT, LABEL_SPAM,
        LABEL_STARRED, LABEL_TRASH, LABEL_UNREAD, LabelColor, LanguageSettings, PopSettings,
        Profile, SYSTEM_LABEL_IDS, SendAs, ThreadAnnotation, ThreadAnnotationPatch, ThreadSummary,
        UnsubscribeInfo, VacationSettings, WaitingOn, apply_thread_annotation_patch,
        default_extracted_object, is_system_label, truncate_to_millis,
    },
    storage::{
        AiMessagePage, AiSearchQuery, AiThreadPage, AiThreadQuery, ApprovalStatus, AuditLogEntry,
        AuditLogQuery, ContactDirection, ContactInteraction, ContactPatch, ContactQuery,
        ContactRecord, DeliverabilityCounts, DeliverabilityEvent, DeliverabilityEventKind,
        DnsRecord, DomainDeliverabilityState, DomainProviderKind, DomainRecord, DomainStatus,
        DomainUpdate, DraftListPage, HISTORY_SOURCE_LOCAL, HISTORY_SOURCE_SYNC, HistoryEventKind,
        HistoryListPage, HistoryListQuery, IdempotencyRecord, ImapExpungedEntry, ImapFlagAction,
        ImapFlagSet, ImapMailboxInfo, ImapMessageEntry, ImapStoreFlagsOutcome, InboxRule,
        InboxRuleActions, InboxRulePatch, MAX_SQL_LIMIT, MailStore, MessageListPage,
        MessageListQuery, NewAuditLogEntry, NewDeliverabilityEvent, NewDomainInput, NewInboxRule,
        NewLabelInput, NewMessageInput, NewPendingApprovalInput, NewScheduledSend,
        NewSuppressionInput, PendingApproval, ScheduledSend, ScheduledSendStatus, SnoozedThread,
        StoredAttachment, StoredDraft, StoredHistoryEntry, StoredLabel, StoredMessage,
        StoredThreadDetail, SuppressionEntry, SuppressionQuery, SuppressionReason,
        SuppressionSource, SyncState, ThreadListPage, TriagePatch, TriageResult, UpdateLabelInput,
        UpsertOutcome, UpsertOutcomeKind, UserSettings, WatchSubscription, apply_domain_update,
        apply_inbox_rule_patch, clamp_sql_limit, compute_contact_is_vip, compute_xgm_label_delta,
        format_history_page_token, normalize_and_validate_domain, normalize_contact_email,
        normalize_deliverability_domain, normalize_domain_lookup_key, normalize_inbox_rule_actions,
        normalize_optional_text, parse_history_page_token, parse_simple_email_address,
        validate_and_normalize_contact_email, validate_and_normalize_suppression_email,
        validate_deliverability_domain,
    },
};

const ALL_MAIL_MAILBOX: &str = "[Gmail]/All Mail";
const SENT_MAILBOX: &str = "[Gmail]/Sent Mail";
const DRAFTS_MAILBOX: &str = "[Gmail]/Drafts";
const TRASH_MAILBOX: &str = "[Gmail]/Trash";
const SPAM_MAILBOX: &str = "[Gmail]/Spam";
const STARRED_MAILBOX: &str = "[Gmail]/Starred";
const IMPORTANT_MAILBOX: &str = "[Gmail]/Important";

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    mailbox_id TEXT NOT NULL,
    key TEXT NOT NULL,
    int_val INTEGER,
    text_val TEXT,
    PRIMARY KEY (mailbox_id, key)
);

CREATE TABLE IF NOT EXISTS labels (
    mailbox_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    label_type TEXT NOT NULL,
    message_list_visibility TEXT,
    label_list_visibility TEXT,
    color_text TEXT,
    color_background TEXT,
    uid_validity INTEGER NOT NULL,
    uid_next INTEGER NOT NULL DEFAULT 1,
    upstream_label_id TEXT,
    PRIMARY KEY (mailbox_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_labels_mailbox_name_nocase ON labels (mailbox_id, name COLLATE NOCASE);
CREATE UNIQUE INDEX IF NOT EXISTS idx_labels_mailbox_upstream
    ON labels (mailbox_id, upstream_label_id) WHERE upstream_label_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS imap_meta (
    mailbox_id TEXT NOT NULL,
    mailbox_name TEXT NOT NULL,
    uid_validity INTEGER NOT NULL,
    uid_next INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (mailbox_id, mailbox_name)
);

CREATE TABLE IF NOT EXISTS imap_expunged_uids (
    mailbox_id TEXT NOT NULL,
    mailbox_key TEXT NOT NULL,
    imap_uid INTEGER NOT NULL,
    modseq INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, mailbox_key, imap_uid)
);
CREATE INDEX IF NOT EXISTS idx_imap_expunged_mailbox_modseq
    ON imap_expunged_uids (mailbox_id, mailbox_key, modseq);

CREATE TABLE IF NOT EXISTS messages (
    mailbox_id TEXT NOT NULL,
    id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    raw_rfc2822 BLOB NOT NULL,
    snippet TEXT NOT NULL,
    history_id INTEGER NOT NULL,
    internal_date_ms INTEGER NOT NULL,
    size_estimate INTEGER NOT NULL,
    subject TEXT NOT NULL,
    from_addr TEXT NOT NULL,
    to_addrs_json TEXT NOT NULL,
    cc_addrs_json TEXT NOT NULL,
    bcc_addrs_json TEXT NOT NULL,
    text_body TEXT NOT NULL,
    html_body TEXT,
    has_attachments INTEGER NOT NULL DEFAULT 0,
    rfc822_message_id TEXT,
    rfc822_message_id_norm TEXT,
    in_reply_to TEXT,
    references_header TEXT,
    resend_id TEXT,
    delivery_status TEXT,
    upstream_gmail_id TEXT,
    upstream_thread_id TEXT,
    source TEXT NOT NULL DEFAULT 'local',
    all_mail_uid INTEGER NOT NULL,
    is_answered INTEGER NOT NULL DEFAULT 0,
    is_deleted INTEGER NOT NULL DEFAULT 0,
    unsubscribe_json TEXT,
    PRIMARY KEY (mailbox_id, id)
);
CREATE INDEX IF NOT EXISTS idx_messages_mailbox_thread_id
    ON messages (mailbox_id, thread_id, internal_date_ms, id);
CREATE INDEX IF NOT EXISTS idx_messages_mailbox_date_id
    ON messages (mailbox_id, internal_date_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_messages_mailbox_rfc822_norm
    ON messages (mailbox_id, rfc822_message_id_norm);
CREATE INDEX IF NOT EXISTS idx_messages_mailbox_resend_id
    ON messages (mailbox_id, resend_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_mailbox_upstream_gmail
    ON messages (mailbox_id, upstream_gmail_id) WHERE upstream_gmail_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_messages_mailbox_upstream_thread
    ON messages (mailbox_id, upstream_thread_id);
CREATE INDEX IF NOT EXISTS idx_messages_mailbox_all_mail_uid
    ON messages (mailbox_id, all_mail_uid);

CREATE TABLE IF NOT EXISTS message_labels (
    mailbox_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    label_id TEXT NOT NULL,
    imap_uid INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, message_id, label_id),
    FOREIGN KEY (mailbox_id, message_id) REFERENCES messages(mailbox_id, id) ON DELETE CASCADE,
    FOREIGN KEY (mailbox_id, label_id) REFERENCES labels(mailbox_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_message_labels_mailbox_label_uid
    ON message_labels (mailbox_id, label_id, imap_uid);

CREATE TABLE IF NOT EXISTS attachments (
    mailbox_id TEXT NOT NULL,
    id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    part_id TEXT NOT NULL,
    filename TEXT,
    content_type TEXT NOT NULL,
    content_id TEXT,
    size_bytes INTEGER NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (mailbox_id, id),
    FOREIGN KEY (mailbox_id, message_id) REFERENCES messages(mailbox_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_attachments_mailbox_message_id
    ON attachments (mailbox_id, message_id, part_id, id);

CREATE TABLE IF NOT EXISTS drafts (
    mailbox_id TEXT NOT NULL,
    id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, id),
    UNIQUE (mailbox_id, message_id),
    FOREIGN KEY (mailbox_id, message_id) REFERENCES messages(mailbox_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_drafts_mailbox_updated
    ON drafts (mailbox_id, updated_at_ms DESC, id DESC);

CREATE TABLE IF NOT EXISTS history_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mailbox_id TEXT NOT NULL,
    history_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    message_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    label_ids_json TEXT NOT NULL,
    context_labels_json TEXT NOT NULL DEFAULT '[]',
    upstream_gmail_id TEXT,
    source TEXT NOT NULL DEFAULT 'local'
);
CREATE INDEX IF NOT EXISTS idx_history_events_mailbox_hid
    ON history_events (mailbox_id, history_id, id);

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    mailbox_id UNINDEXED,
    message_id UNINDEXED,
    subject,
    from_addr,
    to_addrs,
    cc_addrs,
    text_body,
    snippet,
    tokenize = 'porter unicode61'
);

CREATE TABLE IF NOT EXISTS sync_state (
    mailbox_id TEXT NOT NULL,
    account_key TEXT NOT NULL,
    provider TEXT NOT NULL,
    last_history_id TEXT,
    imap_mailbox TEXT,
    imap_uid_validity INTEGER,
    imap_last_uid INTEGER,
    imap_highest_modseq INTEGER,
    imap_folder_states_json TEXT NOT NULL DEFAULT '{}',
    last_sync_at_ms INTEGER,
    last_full_sync_at_ms INTEGER,
    status TEXT NOT NULL,
    last_error TEXT,
    messages_synced INTEGER NOT NULL DEFAULT 0,
    last_pushed_history_id INTEGER,
    messages_pushed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (mailbox_id, account_key)
);

CREATE TABLE IF NOT EXISTS watch_state (
    mailbox_id TEXT PRIMARY KEY,
    topic_name TEXT NOT NULL,
    label_ids_json TEXT NOT NULL,
    label_filter_behavior TEXT NOT NULL,
    history_id INTEGER NOT NULL,
    expiration_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    mailbox_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    PRIMARY KEY (mailbox_id, key)
);

CREATE TABLE IF NOT EXISTS pending_approvals (
    mailbox_id TEXT NOT NULL,
    id TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT NOT NULL,
    requester_json TEXT,
    outbound_message_json TEXT NOT NULL,
    reply_to_message_id TEXT,
    thread_id TEXT,
    draft_id TEXT,
    sent_message_id TEXT,
    provider_message_id TEXT,
    decided_by TEXT,
    decision_note TEXT,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    decided_at_ms INTEGER,
    PRIMARY KEY (mailbox_id, id)
);
CREATE INDEX IF NOT EXISTS idx_pending_approvals_mailbox_status_created
    ON pending_approvals (mailbox_id, status, created_at_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_pending_approvals_mailbox_created
    ON pending_approvals (mailbox_id, created_at_ms DESC, id DESC);

CREATE TABLE IF NOT EXISTS contacts (
    mailbox_id TEXT NOT NULL,
    email TEXT NOT NULL,
    display_name TEXT,
    domain TEXT NOT NULL,
    sent_count INTEGER NOT NULL DEFAULT 0,
    received_count INTEGER NOT NULL DEFAULT 0,
    replied_by_me_count INTEGER NOT NULL DEFAULT 0,
    first_seen_at_ms INTEGER NOT NULL,
    last_seen_at_ms INTEGER NOT NULL,
    last_replied_at_ms INTEGER,
    is_vip INTEGER NOT NULL DEFAULT 0,
    vip_override INTEGER,
    notes TEXT,
    PRIMARY KEY (mailbox_id, email)
);
CREATE INDEX IF NOT EXISTS idx_contacts_mailbox_vip_activity
    ON contacts (mailbox_id, is_vip DESC, replied_by_me_count DESC, last_seen_at_ms DESC, email ASC);
CREATE INDEX IF NOT EXISTS idx_contacts_mailbox_domain
    ON contacts (mailbox_id, domain);

CREATE TABLE IF NOT EXISTS thread_annotations (
    mailbox_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    summary TEXT,
    needs_reply INTEGER,
    waiting_on TEXT,
    priority TEXT,
    due_at_ms INTEGER,
    extracted_json TEXT NOT NULL DEFAULT '{}',
    updated_by TEXT,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, thread_id)
);
CREATE INDEX IF NOT EXISTS idx_thread_annotations_mailbox_triage
    ON thread_annotations (mailbox_id, needs_reply, waiting_on);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    mailbox_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    key TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, scope, key)
);
CREATE INDEX IF NOT EXISTS idx_idempotency_keys_expires
    ON idempotency_keys (mailbox_id, expires_at_ms);

CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL,
    mailbox_id TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    scopes_json TEXT NOT NULL,
    channel TEXT NOT NULL,
    action TEXT NOT NULL,
    target_ids_json TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail TEXT,
    UNIQUE (mailbox_id, id)
);
CREATE INDEX IF NOT EXISTS idx_audit_log_mailbox_ts_seq
    ON audit_log (mailbox_id, timestamp_ms DESC, seq DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_mailbox_lower_action_ts
    ON audit_log (mailbox_id, LOWER(action), timestamp_ms DESC, seq DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_mailbox_lower_actor_ts
    ON audit_log (mailbox_id, LOWER(actor), timestamp_ms DESC, seq DESC);

CREATE TABLE IF NOT EXISTS snoozed_threads (
    mailbox_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    snooze_until_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, thread_id)
);
CREATE INDEX IF NOT EXISTS idx_snoozed_threads_due
    ON snoozed_threads (snooze_until_ms, mailbox_id, thread_id);
CREATE INDEX IF NOT EXISTS idx_snoozed_threads_mailbox_due
    ON snoozed_threads (mailbox_id, snooze_until_ms, thread_id);

CREATE TABLE IF NOT EXISTS scheduled_sends (
    mailbox_id TEXT NOT NULL,
    id TEXT NOT NULL,
    status TEXT NOT NULL,
    send_at_ms INTEGER NOT NULL,
    outbound_message_json TEXT NOT NULL,
    reply_to_message_id TEXT,
    thread_id TEXT,
    sent_message_id TEXT,
    provider_message_id TEXT,
    last_error TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, id)
);
CREATE INDEX IF NOT EXISTS idx_scheduled_sends_mailbox_status_send_at
    ON scheduled_sends (mailbox_id, status, send_at_ms, id);
CREATE INDEX IF NOT EXISTS idx_scheduled_sends_due_status
    ON scheduled_sends (status, send_at_ms, mailbox_id, id);

CREATE TABLE IF NOT EXISTS inbox_rules (
    mailbox_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    match_query TEXT NOT NULL,
    vip_only INTEGER NOT NULL DEFAULT 0,
    actions_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, id)
);
CREATE INDEX IF NOT EXISTS idx_inbox_rules_mailbox_created
    ON inbox_rules (mailbox_id, created_at_ms ASC, id ASC);

CREATE TABLE IF NOT EXISTS domains (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL UNIQUE,
    mailbox_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    provider_domain_id TEXT,
    status TEXT NOT NULL,
    dns_records_json TEXT NOT NULL,
    dkim_verified INTEGER NOT NULL DEFAULT 0,
    spf_verified INTEGER NOT NULL DEFAULT 0,
    dmarc_verified INTEGER NOT NULL DEFAULT 0,
    mx_verified INTEGER NOT NULL DEFAULT 0,
    catch_all_mailbox TEXT,
    created_at_ms INTEGER NOT NULL,
    verified_at_ms INTEGER,
    last_checked_at_ms INTEGER,
    last_error TEXT
);
CREATE INDEX IF NOT EXISTS idx_domains_mailbox_created
    ON domains (mailbox_id, created_at_ms ASC, domain ASC);
CREATE INDEX IF NOT EXISTS idx_domains_status
    ON domains (status, domain);

CREATE TABLE IF NOT EXISTS suppression_list (
    email TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    source TEXT NOT NULL,
    detail TEXT,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_suppression_list_created
    ON suppression_list (created_at_ms DESC, email ASC);
CREATE INDEX IF NOT EXISTS idx_suppression_list_reason_created
    ON suppression_list (reason, created_at_ms DESC, email ASC);
CREATE INDEX IF NOT EXISTS idx_suppression_list_expires
    ON suppression_list (expires_at_ms);

CREATE TABLE IF NOT EXISTS deliverability_events (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    mailbox_id TEXT,
    kind TEXT NOT NULL,
    recipient TEXT,
    provider TEXT,
    detail TEXT,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deliverability_events_domain_ts
    ON deliverability_events (domain, created_at_ms DESC, kind);
CREATE INDEX IF NOT EXISTS idx_deliverability_events_ts
    ON deliverability_events (created_at_ms DESC);

CREATE TABLE IF NOT EXISTS deliverability_domain_state (
    domain TEXT PRIMARY KEY,
    manually_paused INTEGER NOT NULL DEFAULT 0,
    pause_reason TEXT,
    resumed_at_ms INTEGER,
    updated_at_ms INTEGER NOT NULL
);
"#;

/// SQLite-backed implementation of [`MailStore`], partitioned by `mailbox_id`.
#[derive(Clone)]
pub struct SqliteStore {
    pool: Pool<SqliteConnectionManager>,
    mailbox_id: String,
    seeded_mailboxes: Arc<Mutex<HashSet<String>>>,
}

impl SqliteStore {
    /// Inspect an existing SQLite database file at `path` and return all distinct `mailbox_id`
    /// values stored across `meta`, `settings`, and `inbox_rules` (sorted and deduplicated).
    /// Returns an empty list if the file does not exist or uses a legacy v1 schema without a
    /// `mailbox_id` column.
    pub fn list_mailbox_ids(path: &Path) -> AppResult<Vec<String>> {
        if !path.exists() {
            return Ok(Vec::new());
        }
        let conn = Connection::open(path).map_err(sql_err)?;
        let mut ids = std::collections::BTreeSet::new();
        for table in ["meta", "settings", "inbox_rules"] {
            if !table_exists(&conn, table)? || !column_exists_conn(&conn, table, "mailbox_id")? {
                continue;
            }
            let sql = format!("SELECT DISTINCT mailbox_id FROM {table}");
            let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(sql_err)?;
            for r in rows {
                let norm = crate::config::normalize_mailbox_id(&r.map_err(sql_err)?);
                if !norm.is_empty() {
                    ids.insert(norm);
                }
            }
        }
        Ok(ids.into_iter().collect())
    }

    /// Open (or create) a SQLite database at `path`, run migrations, and seed system labels.
    pub fn open(path: &Path, default_email: &str) -> AppResult<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| AppError::Storage(format!("Failed to create DB directory: {e}")))?;
        }

        let manager = SqliteConnectionManager::file(path).with_init(|conn| {
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA foreign_keys = ON;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA busy_timeout = 5000;",
            )
        });
        let pool = Pool::builder()
            .max_size(16)
            .build(manager)
            .map_err(|e| AppError::Storage(format!("Failed to build SQLite pool: {e}")))?;

        let mailbox_id = crate::config::normalize_mailbox_id(default_email);
        let store = Self {
            pool,
            mailbox_id,
            seeded_mailboxes: Arc::new(Mutex::new(HashSet::new())),
        };
        store.initialize()?;
        Ok(store)
    }

    /// Open an in-memory SQLite database (useful for SQLite-specific unit tests).
    pub fn open_in_memory(default_email: &str) -> AppResult<Self> {
        let manager = SqliteConnectionManager::memory().with_init(|conn| {
            conn.execute_batch(
                "PRAGMA foreign_keys = ON;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA busy_timeout = 5000;",
            )
        });
        // Single connection ensures all operations share the same `:memory:` database.
        let pool = Pool::builder().max_size(1).build(manager).map_err(|e| {
            AppError::Storage(format!("Failed to build in-memory SQLite pool: {e}"))
        })?;

        let mailbox_id = crate::config::normalize_mailbox_id(default_email);
        let store = Self {
            pool,
            mailbox_id,
            seeded_mailboxes: Arc::new(Mutex::new(HashSet::new())),
        };
        store.initialize()?;
        Ok(store)
    }

    fn initialize(&self) -> AppResult<()> {
        let mut conn = self
            .pool
            .get()
            .map_err(|e| AppError::Storage(format!("SQLite pool error: {e}")))?;

        if needs_v1_multi_mailbox_migration(&conn)? {
            migrate_v1_to_multi_mailbox(&mut conn, &self.mailbox_id)?;
        }

        // Upgrade legacy non-unique case-insensitive label index if present.
        let label_idx_sql: Option<String> = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_labels_mailbox_name_nocase'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        if let Some(sql) = label_idx_sql
            && !sql.to_ascii_uppercase().contains("UNIQUE")
        {
            conn.execute("DROP INDEX IF EXISTS idx_labels_mailbox_name_nocase", [])
                .map_err(sql_err)?;
        }

        // Drop superseded non-functional audit indexes in favor of LOWER(action)/LOWER(actor).
        conn.execute_batch(
            "DROP INDEX IF EXISTS idx_audit_log_mailbox_action_ts;
             DROP INDEX IF EXISTS idx_audit_log_mailbox_actor_ts;",
        )
        .map_err(sql_err)?;

        conn.execute_batch(SCHEMA_SQL).map_err(sql_err)?;
        ensure_column_exists(&conn, "messages", "unsubscribe_json", "TEXT")?;
        ensure_column_exists(
            &conn,
            "history_events",
            "source",
            "TEXT NOT NULL DEFAULT 'local'",
        )?;
        ensure_column_exists(&conn, "sync_state", "imap_highest_modseq", "INTEGER")?;
        ensure_column_exists(
            &conn,
            "sync_state",
            "imap_folder_states_json",
            "TEXT NOT NULL DEFAULT '{}'",
        )?;
        ensure_mailbox_seeded(&mut conn, &self.mailbox_id)?;
        if let Ok(mut seeded) = self.seeded_mailboxes.lock() {
            seeded.insert(self.mailbox_id.clone());
        }
        Ok(())
    }

    async fn run_blocking<F, T>(&self, f: F) -> AppResult<T>
    where
        F: FnOnce(&mut Connection, &str) -> AppResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let pool = self.pool.clone();
        let mailbox_id = self.mailbox_id.clone();
        let seeded_mailboxes = self.seeded_mailboxes.clone();
        let needs_seed = !seeded_mailboxes
            .lock()
            .map(|s| s.contains(&mailbox_id))
            .unwrap_or(false);
        tokio::task::spawn_blocking(move || {
            let mut conn = pool
                .get()
                .map_err(|e| AppError::Storage(format!("SQLite pool error: {e}")))?;
            if needs_seed {
                ensure_mailbox_seeded(&mut conn, &mailbox_id)?;
                if let Ok(mut seeded) = seeded_mailboxes.lock() {
                    seeded.insert(mailbox_id.clone());
                }
            }
            f(&mut conn, &mailbox_id)
        })
        .await
        .map_err(|e| AppError::Storage(format!("SQLite blocking task failed: {e}")))?
    }
}

fn table_exists(conn: &Connection, table: &str) -> AppResult<bool> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
            params![table],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql_err)?;
    Ok(exists.is_some())
}

fn column_exists_conn(conn: &Connection, table: &str, column: &str) -> AppResult<bool> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(sql_err)?;
    let exists = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(sql_err)?
        .filter_map(Result::ok)
        .any(|name| name == column);
    Ok(exists)
}

const MULTI_MAILBOX_TABLES: &[&str] = &[
    "meta",
    "labels",
    "imap_meta",
    "imap_expunged_uids",
    "messages",
    "message_labels",
    "attachments",
    "drafts",
    "history_events",
    "sync_state",
    "watch_state",
    "settings",
    "pending_approvals",
];

fn needs_v1_multi_mailbox_migration(conn: &Connection) -> AppResult<bool> {
    for &tbl in MULTI_MAILBOX_TABLES {
        if table_exists(conn, tbl)? && !column_exists_conn(conn, tbl, "mailbox_id")? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn migrate_v1_to_multi_mailbox(conn: &mut Connection, default_mailbox: &str) -> AppResult<()> {
    conn.execute_batch("PRAGMA foreign_keys = OFF;")
        .map_err(sql_err)?;

    let result = (|| -> AppResult<()> {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;

        // Backfill optional legacy columns on v1 tables before renaming/copying.
        if table_exists(&tx, "history_events")?
            && !column_exists_conn(&tx, "history_events", "mailbox_id")?
        {
            ensure_column_exists(
                &tx,
                "history_events",
                "context_labels_json",
                "TEXT NOT NULL DEFAULT '[]'",
            )?;
            ensure_column_exists(&tx, "history_events", "upstream_gmail_id", "TEXT")?;
        }
        if table_exists(&tx, "sync_state")? && !column_exists_conn(&tx, "sync_state", "mailbox_id")?
        {
            ensure_column_exists(&tx, "sync_state", "last_pushed_history_id", "INTEGER")?;
            ensure_column_exists(
                &tx,
                "sync_state",
                "messages_pushed",
                "INTEGER NOT NULL DEFAULT 0",
            )?;
        }

        let mut renamed = Vec::new();
        for &tbl in MULTI_MAILBOX_TABLES {
            if table_exists(&tx, tbl)? && !column_exists_conn(&tx, tbl, "mailbox_id")? {
                tx.execute(&format!("ALTER TABLE {tbl} RENAME TO {tbl}__v1_legacy"), [])
                    .map_err(sql_err)?;
                renamed.push(tbl);
            }
        }
        tx.execute("DROP TABLE IF EXISTS messages_fts", [])
            .map_err(sql_err)?;

        tx.execute_batch(SCHEMA_SQL).map_err(sql_err)?;

        if renamed.contains(&"meta") {
            tx.execute(
                "INSERT INTO meta (mailbox_id, key, int_val, text_val)
                 SELECT ?1, key, int_val, text_val FROM meta__v1_legacy",
                params![default_mailbox],
            )
            .map_err(sql_err)?;
        }
        if renamed.contains(&"labels") {
            tx.execute(
                "INSERT INTO labels (
                    mailbox_id, id, name, label_type, message_list_visibility, label_list_visibility,
                    color_text, color_background, uid_validity, uid_next, upstream_label_id
                 )
                 SELECT ?1, id, name, label_type, message_list_visibility, label_list_visibility,
                        color_text, color_background, uid_validity, uid_next, upstream_label_id
                 FROM labels__v1_legacy",
                params![default_mailbox],
            )
            .map_err(sql_err)?;
        }
        if renamed.contains(&"imap_meta") {
            tx.execute(
                "INSERT INTO imap_meta (mailbox_id, mailbox_name, uid_validity, uid_next)
                 SELECT ?1, mailbox_name, uid_validity, uid_next FROM imap_meta__v1_legacy",
                params![default_mailbox],
            )
            .map_err(sql_err)?;
        }
        if renamed.contains(&"imap_expunged_uids") {
            tx.execute(
                "INSERT INTO imap_expunged_uids (mailbox_id, mailbox_key, imap_uid, modseq)
                 SELECT ?1, mailbox_key, imap_uid, modseq FROM imap_expunged_uids__v1_legacy",
                params![default_mailbox],
            )
            .map_err(sql_err)?;
        }
        if renamed.contains(&"messages") {
            tx.execute(
                "INSERT INTO messages (
                    mailbox_id, id, thread_id, raw_rfc2822, snippet, history_id, internal_date_ms,
                    size_estimate, subject, from_addr, to_addrs_json, cc_addrs_json, bcc_addrs_json,
                    text_body, html_body, has_attachments, rfc822_message_id, rfc822_message_id_norm,
                    in_reply_to, references_header, resend_id, delivery_status, upstream_gmail_id,
                    upstream_thread_id, source, all_mail_uid, is_answered, is_deleted
                 )
                 SELECT ?1, id, thread_id, raw_rfc2822, snippet, history_id, internal_date_ms,
                        size_estimate, subject, from_addr, to_addrs_json, cc_addrs_json, bcc_addrs_json,
                        text_body, html_body, has_attachments, rfc822_message_id, rfc822_message_id_norm,
                        in_reply_to, references_header, resend_id, delivery_status, upstream_gmail_id,
                        upstream_thread_id, source, all_mail_uid, is_answered, is_deleted
                 FROM messages__v1_legacy",
                params![default_mailbox],
            )
            .map_err(sql_err)?;

            // Rebuild FTS5 index with mailbox_id.
            let mut stmt = tx
                .prepare(
                    "SELECT id, subject, from_addr, to_addrs_json, cc_addrs_json, text_body, snippet
                     FROM messages WHERE mailbox_id = ?1",
                )
                .map_err(sql_err)?;
            let rows: Vec<(String, String, String, String, String, String, String)> = stmt
                .query_map(params![default_mailbox], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                })
                .map_err(sql_err)?
                .collect::<Result<_, _>>()
                .map_err(sql_err)?;
            drop(stmt);

            for (mid, subject, from_addr, to_json, cc_json, text_body, snippet) in rows {
                let to_joined = serde_json::from_str::<Vec<String>>(&to_json)
                    .unwrap_or_default()
                    .join(" ");
                let cc_joined = serde_json::from_str::<Vec<String>>(&cc_json)
                    .unwrap_or_default()
                    .join(" ");
                tx.execute(
                    "INSERT INTO messages_fts (mailbox_id, message_id, subject, from_addr, to_addrs, cc_addrs, text_body, snippet)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        default_mailbox,
                        mid,
                        subject,
                        from_addr,
                        to_joined,
                        cc_joined,
                        text_body,
                        snippet,
                    ],
                )
                .map_err(sql_err)?;
            }
        }
        if renamed.contains(&"message_labels") {
            tx.execute(
                "INSERT INTO message_labels (mailbox_id, message_id, label_id, imap_uid)
                 SELECT ?1, message_id, label_id, imap_uid FROM message_labels__v1_legacy",
                params![default_mailbox],
            )
            .map_err(sql_err)?;
        }
        if renamed.contains(&"attachments") {
            tx.execute(
                "INSERT INTO attachments (
                    mailbox_id, id, message_id, part_id, filename, content_type, content_id, size_bytes, data
                 )
                 SELECT ?1, id, message_id, part_id, filename, content_type, content_id, size_bytes, data
                 FROM attachments__v1_legacy",
                params![default_mailbox],
            )
            .map_err(sql_err)?;
        }
        if renamed.contains(&"drafts") {
            tx.execute(
                "INSERT INTO drafts (mailbox_id, id, message_id, updated_at_ms)
                 SELECT ?1, id, message_id, updated_at_ms FROM drafts__v1_legacy",
                params![default_mailbox],
            )
            .map_err(sql_err)?;
        }
        if renamed.contains(&"history_events") {
            tx.execute(
                "INSERT INTO history_events (
                    id, mailbox_id, history_id, kind, message_id, thread_id,
                    label_ids_json, context_labels_json, upstream_gmail_id
                 )
                 SELECT id, ?1, history_id, kind, message_id, thread_id,
                        label_ids_json, context_labels_json, upstream_gmail_id
                 FROM history_events__v1_legacy",
                params![default_mailbox],
            )
            .map_err(sql_err)?;
        }
        if renamed.contains(&"sync_state") {
            tx.execute(
                "INSERT INTO sync_state (
                    mailbox_id, account_key, provider, last_history_id, imap_mailbox, imap_uid_validity,
                    imap_last_uid, last_sync_at_ms, last_full_sync_at_ms, status, last_error,
                    messages_synced, last_pushed_history_id, messages_pushed
                 )
                 SELECT ?1, account_key, provider, last_history_id, imap_mailbox, imap_uid_validity,
                        imap_last_uid, last_sync_at_ms, last_full_sync_at_ms, status, last_error,
                        messages_synced, last_pushed_history_id, messages_pushed
                 FROM sync_state__v1_legacy",
                params![default_mailbox],
            )
            .map_err(sql_err)?;
        }
        if renamed.contains(&"watch_state") {
            tx.execute(
                "INSERT INTO watch_state (
                    mailbox_id, topic_name, label_ids_json, label_filter_behavior, history_id, expiration_ms
                 )
                 SELECT ?1, topic_name, label_ids_json, label_filter_behavior, history_id, expiration_ms
                 FROM watch_state__v1_legacy",
                params![default_mailbox],
            )
            .map_err(sql_err)?;
        }
        if renamed.contains(&"settings") {
            tx.execute(
                "INSERT INTO settings (mailbox_id, key, value_json)
                 SELECT ?1, key, value_json FROM settings__v1_legacy",
                params![default_mailbox],
            )
            .map_err(sql_err)?;
        }
        if renamed.contains(&"pending_approvals") {
            tx.execute(
                "INSERT INTO pending_approvals (
                    mailbox_id, id, status, reason, requester_json, outbound_message_json,
                    reply_to_message_id, thread_id, draft_id, sent_message_id, provider_message_id,
                    decided_by, decision_note, created_at_ms, expires_at_ms, decided_at_ms
                 )
                 SELECT ?1, id, status, reason, requester_json, outbound_message_json,
                        reply_to_message_id, thread_id, draft_id, sent_message_id, provider_message_id,
                        decided_by, decision_note, created_at_ms, expires_at_ms, decided_at_ms
                 FROM pending_approvals__v1_legacy",
                params![default_mailbox],
            )
            .map_err(sql_err)?;
        }

        for tbl in renamed {
            tx.execute(&format!("DROP TABLE IF EXISTS {tbl}__v1_legacy"), [])
                .map_err(sql_err)?;
        }

        tx.commit().map_err(sql_err)?;
        Ok(())
    })();

    let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
    result
}

fn ensure_mailbox_seeded(conn: &mut Connection, mailbox_id: &str) -> AppResult<()> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sql_err)?;

    tx.execute(
        "INSERT OR IGNORE INTO meta (mailbox_id, key, int_val) VALUES (?1, 'history_id', 1)",
        params![mailbox_id],
    )
    .map_err(sql_err)?;
    tx.execute(
        "INSERT OR IGNORE INTO meta (mailbox_id, key, int_val) VALUES (?1, 'next_uid_validity', 1)",
        params![mailbox_id],
    )
    .map_err(sql_err)?;

    // Seed [Gmail]/All Mail IMAP metadata
    let all_mail_exists: Option<i64> = tx
        .query_row(
            "SELECT uid_validity FROM imap_meta WHERE mailbox_id = ?1 AND mailbox_name = ?2",
            params![mailbox_id, ALL_MAIL_MAILBOX],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql_err)?;
    if all_mail_exists.is_none() {
        let uv = alloc_uid_validity(&tx, mailbox_id)?;
        tx.execute(
            "INSERT INTO imap_meta (mailbox_id, mailbox_name, uid_validity, uid_next) VALUES (?1, ?2, ?3, 1)",
            params![mailbox_id, ALL_MAIL_MAILBOX, uv as i64],
        )
        .map_err(sql_err)?;
    }

    // Seed system labels
    for &label_id in SYSTEM_LABEL_IDS {
        let exists: Option<String> = tx
            .query_row(
                "SELECT id FROM labels WHERE mailbox_id = ?1 AND id = ?2",
                params![mailbox_id, label_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        if exists.is_none() {
            let uv = alloc_uid_validity(&tx, mailbox_id)?;
            let (msg_vis, lbl_vis) = if label_id == LABEL_TRASH || label_id == LABEL_SPAM {
                ("hide", "labelHide")
            } else {
                ("show", "labelShow")
            };
            tx.execute(
                "INSERT INTO labels
                 (mailbox_id, id, name, label_type, message_list_visibility, label_list_visibility, uid_validity, uid_next)
                 VALUES (?1, ?2, ?3, 'system', ?4, ?5, ?6, 1)",
                params![mailbox_id, label_id, label_id, msg_vis, lbl_vis, uv as i64],
            )
            .map_err(sql_err)?;
        }
    }

    // Seed default user settings (primary sendAs, vacation, autoForwarding, imap, pop)
    let defaults = UserSettings::default_for_email(mailbox_id);
    seed_setting_if_missing(&tx, mailbox_id, "send_as", &defaults.send_as)?;
    seed_setting_if_missing(&tx, mailbox_id, "vacation", &defaults.vacation)?;
    seed_setting_if_missing(
        &tx,
        mailbox_id,
        "auto_forwarding",
        &defaults.auto_forwarding,
    )?;
    seed_setting_if_missing(&tx, mailbox_id, "imap", &defaults.imap)?;
    seed_setting_if_missing(&tx, mailbox_id, "pop", &defaults.pop)?;
    seed_setting_if_missing(&tx, mailbox_id, "filters", &defaults.filters)?;
    seed_setting_if_missing(
        &tx,
        mailbox_id,
        "forwarding_addresses",
        &defaults.forwarding_addresses,
    )?;
    seed_setting_if_missing(&tx, mailbox_id, "delegates", &defaults.delegates)?;
    seed_setting_if_missing(&tx, mailbox_id, "language", &defaults.language)?;

    tx.commit().map_err(sql_err)?;
    Ok(())
}

// ============================================================================
// Helper Functions
// ============================================================================

fn sql_err(err: rusqlite::Error) -> AppError {
    AppError::Storage(err.to_string())
}

fn escape_like_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('%');
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out.push('%');
    out
}

fn new_hex_id() -> String {
    Uuid::new_v4().simple().to_string()[..16].to_string()
}

fn normalize_rfc_message_id(raw: &str) -> Option<String> {
    let inner = raw
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_ascii_lowercase();
    if inner.is_empty() {
        None
    } else {
        Some(format!("<{inner}>"))
    }
}

fn seed_setting_if_missing<T: serde::Serialize>(
    tx: &Transaction<'_>,
    mailbox_id: &str,
    key: &str,
    value: &T,
) -> AppResult<()> {
    let json = serde_json::to_string(value)
        .map_err(|e| AppError::Storage(format!("Failed to serialize setting {key}: {e}")))?;
    tx.execute(
        "INSERT OR IGNORE INTO settings (mailbox_id, key, value_json) VALUES (?1, ?2, ?3)",
        params![mailbox_id, key, json],
    )
    .map_err(sql_err)?;
    Ok(())
}

fn alloc_uid_validity(tx: &Transaction<'_>, mailbox_id: &str) -> AppResult<u32> {
    let current: i64 = tx
        .query_row(
            "SELECT int_val FROM meta WHERE mailbox_id = ?1 AND key = 'next_uid_validity'",
            params![mailbox_id],
            |row| row.get(0),
        )
        .map_err(sql_err)?;
    tx.execute(
        "UPDATE meta SET int_val = ?1 WHERE mailbox_id = ?2 AND key = 'next_uid_validity'",
        params![current + 1, mailbox_id],
    )
    .map_err(sql_err)?;
    Ok(current.max(1) as u32)
}

fn bump_history_id(tx: &Transaction<'_>, mailbox_id: &str) -> AppResult<u64> {
    tx.execute(
        "UPDATE meta SET int_val = int_val + 1 WHERE mailbox_id = ?1 AND key = 'history_id'",
        params![mailbox_id],
    )
    .map_err(sql_err)?;
    let hid: i64 = tx
        .query_row(
            "SELECT int_val FROM meta WHERE mailbox_id = ?1 AND key = 'history_id'",
            params![mailbox_id],
            |row| row.get(0),
        )
        .map_err(sql_err)?;
    Ok(hid.max(1) as u64)
}

fn read_current_history_id(conn: &Connection, mailbox_id: &str) -> AppResult<u64> {
    let hid: i64 = conn
        .query_row(
            "SELECT int_val FROM meta WHERE mailbox_id = ?1 AND key = 'history_id'",
            params![mailbox_id],
            |row| row.get(0),
        )
        .map_err(sql_err)?;
    Ok(hid.max(1) as u64)
}

fn history_kind_to_str(kind: HistoryEventKind) -> &'static str {
    match kind {
        HistoryEventKind::MessageAdded => "messageAdded",
        HistoryEventKind::MessageDeleted => "messageDeleted",
        HistoryEventKind::LabelAdded => "labelAdded",
        HistoryEventKind::LabelRemoved => "labelRemoved",
    }
}

fn str_to_history_kind(s: &str) -> AppResult<HistoryEventKind> {
    match s {
        "messageAdded" => Ok(HistoryEventKind::MessageAdded),
        "messageDeleted" => Ok(HistoryEventKind::MessageDeleted),
        "labelAdded" => Ok(HistoryEventKind::LabelAdded),
        "labelRemoved" => Ok(HistoryEventKind::LabelRemoved),
        other => Err(AppError::Storage(format!(
            "Unknown history event kind: {other}"
        ))),
    }
}

fn build_sqlite_list_history_sql(has_cursor: bool, kind_count: usize, sql_limit: bool) -> String {
    let mut sql = String::from(
        "SELECT id, history_id, kind, message_id, thread_id, label_ids_json, context_labels_json, upstream_gmail_id, source
         FROM history_events
         WHERE mailbox_id = ?1",
    );
    let mut next_param = 2usize;
    if has_cursor {
        sql.push_str(&format!(
            " AND (history_id, id) > (?{next_param}, ?{})",
            next_param + 1
        ));
        next_param += 2;
    } else {
        sql.push_str(&format!(" AND history_id > ?{next_param}"));
        next_param += 1;
    }
    if kind_count > 0 {
        sql.push_str(" AND kind IN (");
        for i in 0..kind_count {
            if i > 0 {
                sql.push_str(", ");
            }
            sql.push_str(&format!("?{}", next_param + i));
        }
        sql.push(')');
        next_param += kind_count;
    }
    sql.push_str(" ORDER BY history_id ASC, id ASC");
    if sql_limit {
        sql.push_str(&format!(" LIMIT ?{next_param}"));
    }
    sql
}

fn ensure_column_exists(
    conn: &Connection,
    table: &str,
    column: &str,
    definition: &str,
) -> AppResult<()> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(sql_err)?;
    let exists = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(sql_err)?
        .filter_map(Result::ok)
        .any(|name| name == column);
    drop(stmt);
    if !exists {
        conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
            [],
        )
        .map_err(sql_err)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn record_history_event(
    tx: &Transaction<'_>,
    mailbox_id: &str,
    history_id: u64,
    kind: HistoryEventKind,
    message_id: &str,
    thread_id: &str,
    label_ids: &[String],
    context_labels: &[String],
    upstream_gmail_id: Option<&str>,
    source: &str,
) -> AppResult<()> {
    let labels_json = serde_json::to_string(label_ids)
        .map_err(|e| AppError::Storage(format!("JSON encode error: {e}")))?;
    let ctx_json = serde_json::to_string(context_labels)
        .map_err(|e| AppError::Storage(format!("JSON encode error: {e}")))?;
    tx.execute(
        "INSERT INTO history_events (mailbox_id, history_id, kind, message_id, thread_id, label_ids_json, context_labels_json, upstream_gmail_id, source)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            mailbox_id,
            history_id as i64,
            history_kind_to_str(kind),
            message_id,
            thread_id,
            labels_json,
            ctx_json,
            upstream_gmail_id,
            source,
        ],
    )
    .map_err(sql_err)?;
    Ok(())
}

fn alloc_all_mail_uid(tx: &Transaction<'_>, mailbox_id: &str) -> AppResult<u32> {
    let uid: i64 = tx
        .query_row(
            "SELECT uid_next FROM imap_meta WHERE mailbox_id = ?1 AND mailbox_name = ?2",
            params![mailbox_id, ALL_MAIL_MAILBOX],
            |row| row.get(0),
        )
        .map_err(sql_err)?;
    tx.execute(
        "UPDATE imap_meta SET uid_next = ?1 WHERE mailbox_id = ?2 AND mailbox_name = ?3",
        params![uid + 1, mailbox_id, ALL_MAIL_MAILBOX],
    )
    .map_err(sql_err)?;
    Ok(uid.max(1) as u32)
}

fn alloc_label_uid(tx: &Transaction<'_>, mailbox_id: &str, label_id: &str) -> AppResult<u32> {
    let uid: i64 = tx
        .query_row(
            "SELECT uid_next FROM labels WHERE mailbox_id = ?1 AND id = ?2",
            params![mailbox_id, label_id],
            |row| row.get(0),
        )
        .map_err(sql_err)?;
    tx.execute(
        "UPDATE labels SET uid_next = ?1 WHERE mailbox_id = ?2 AND id = ?3",
        params![uid + 1, mailbox_id, label_id],
    )
    .map_err(sql_err)?;
    Ok(uid.max(1) as u32)
}

fn ensure_label_exists_tx(
    tx: &Transaction<'_>,
    mailbox_id: &str,
    raw_label: &str,
) -> AppResult<String> {
    let trimmed = raw_label.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("Label ID cannot be empty".into()));
    }
    if let Some(id) = tx
        .query_row(
            "SELECT id FROM labels WHERE mailbox_id = ?1 AND id = ?2",
            params![mailbox_id, trimmed],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(sql_err)?
    {
        return Ok(id);
    }
    if let Some(id) = tx
        .query_row(
            "SELECT id FROM labels WHERE mailbox_id = ?1 AND name = ?2 COLLATE NOCASE",
            params![mailbox_id, trimmed],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(sql_err)?
    {
        return Ok(id);
    }
    if let Some(id) = tx
        .query_row(
            "SELECT id FROM labels WHERE mailbox_id = ?1 AND upstream_label_id = ?2",
            params![mailbox_id, trimmed],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(sql_err)?
    {
        return Ok(id);
    }

    let uv = alloc_uid_validity(tx, mailbox_id)?;
    tx.execute(
        "INSERT INTO labels (mailbox_id, id, name, label_type, message_list_visibility, label_list_visibility, uid_validity, uid_next)
         VALUES (?1, ?2, ?3, 'user', 'show', 'labelShow', ?4, 1)",
        params![mailbox_id, trimmed, trimmed, uv as i64],
    )
    .map_err(sql_err)?;
    Ok(trimmed.to_string())
}

fn resolve_existing_label_id(
    conn: &Connection,
    mailbox_id: &str,
    raw_label: &str,
) -> AppResult<Option<String>> {
    let trimmed = raw_label.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Some(id) = conn
        .query_row(
            "SELECT id FROM labels WHERE mailbox_id = ?1 AND id = ?2",
            params![mailbox_id, trimmed],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(sql_err)?
    {
        return Ok(Some(id));
    }
    conn.query_row(
        "SELECT id FROM labels WHERE mailbox_id = ?1 AND name = ?2 COLLATE NOCASE",
        params![mailbox_id, trimmed],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(sql_err)
}

fn load_message_labels(
    conn: &Connection,
    mailbox_id: &str,
    message_id: &str,
) -> AppResult<Vec<String>> {
    let mut stmt = conn
        .prepare(
            "SELECT label_id FROM message_labels WHERE mailbox_id = ?1 AND message_id = ?2 ORDER BY label_id ASC",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(params![mailbox_id, message_id], |row| {
            row.get::<_, String>(0)
        })
        .map_err(sql_err)?;
    let mut labels = Vec::new();
    for r in rows {
        labels.push(r.map_err(sql_err)?);
    }
    Ok(labels)
}

fn load_labels_for_messages(
    conn: &Connection,
    mailbox_id: &str,
    message_ids: &[String],
) -> AppResult<HashMap<String, Vec<String>>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    if message_ids.is_empty() {
        return Ok(map);
    }
    // Batch in chunks of 500 to stay well below SQLite's bind parameter limit.
    for chunk in message_ids.chunks(500) {
        let placeholders = (0..chunk.len())
            .map(|i| format!("?{}", i + 2))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT message_id, label_id FROM message_labels WHERE mailbox_id = ?1 AND message_id IN ({placeholders}) ORDER BY label_id ASC"
        );
        let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
        let mut params_vec: Vec<SqlValue> = Vec::with_capacity(chunk.len() + 1);
        params_vec.push(SqlValue::Text(mailbox_id.to_string()));
        params_vec.extend(chunk.iter().map(|id| SqlValue::Text(id.clone())));
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params_vec.iter()), |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(sql_err)?;
        for row in rows {
            let (mid, lid) = row.map_err(sql_err)?;
            map.entry(mid).or_default().push(lid);
        }
    }
    Ok(map)
}

/// Lightweight column projection for message/thread/draft list queries that omits large
/// `raw_rfc2822` and `html_body` BLOB/TEXT payloads.
const MESSAGE_SUMMARY_COLUMNS: &str = "\
    m.id, m.thread_id, m.snippet, m.history_id, m.internal_date_ms, m.size_estimate, \
    m.subject, m.from_addr, m.to_addrs_json, m.cc_addrs_json, m.bcc_addrs_json, \
    m.text_body, m.has_attachments, m.rfc822_message_id, m.in_reply_to, \
    m.references_header, m.resend_id, m.delivery_status, m.upstream_gmail_id, \
    m.upstream_thread_id, m.source, m.all_mail_uid, m.is_answered, m.is_deleted, \
    m.unsubscribe_json";

/// Ultra-lightweight metadata projection for thread-level briefing/triage inspection that
/// omits `raw_rfc2822`, `html_body`, and `text_body` payloads.
const MESSAGE_METADATA_COLUMNS: &str = "\
    m.id, m.thread_id, m.snippet, m.history_id, m.internal_date_ms, m.size_estimate, \
    m.subject, m.from_addr, m.to_addrs_json, m.cc_addrs_json, m.bcc_addrs_json, \
    m.has_attachments, m.rfc822_message_id, m.in_reply_to, \
    m.references_header, m.resend_id, m.delivery_status, m.upstream_gmail_id, \
    m.upstream_thread_id, m.source, m.all_mail_uid, m.is_answered, m.is_deleted, \
    m.unsubscribe_json";

/// Column projection for `search_messages_ai` (omits `raw_rfc2822` BLOB while retaining
/// `html_body` for `GET /v1/messages?include_html=true` and `unsubscribe_json`).
const MESSAGE_SEARCH_COLUMNS: &str = "\
    m.id, m.thread_id, m.snippet, m.history_id, m.internal_date_ms, m.size_estimate, \
    m.subject, m.from_addr, m.to_addrs_json, m.cc_addrs_json, m.bcc_addrs_json, \
    m.text_body, m.html_body, m.has_attachments, m.rfc822_message_id, m.in_reply_to, \
    m.references_header, m.resend_id, m.delivery_status, m.upstream_gmail_id, \
    m.upstream_thread_id, m.source, m.all_mail_uid, m.is_answered, m.is_deleted, \
    m.unsubscribe_json";

fn decode_unsubscribe_json(raw: Option<String>) -> Option<UnsubscribeInfo> {
    raw.and_then(|s| serde_json::from_str::<UnsubscribeInfo>(&s).ok())
}

fn message_from_row_opts(
    row: &rusqlite::Row<'_>,
    include_raw: bool,
    include_html: bool,
    include_text: bool,
) -> rusqlite::Result<StoredMessage> {
    let to_json: String = row.get("to_addrs_json")?;
    let cc_json: String = row.get("cc_addrs_json")?;
    let bcc_json: String = row.get("bcc_addrs_json")?;
    let to_addrs: Vec<String> = serde_json::from_str(&to_json).unwrap_or_default();
    let cc_addrs: Vec<String> = serde_json::from_str(&cc_json).unwrap_or_default();
    let bcc_addrs: Vec<String> = serde_json::from_str(&bcc_json).unwrap_or_default();
    let unsubscribe_json: Option<String> = row.get("unsubscribe_json")?;

    Ok(StoredMessage {
        id: row.get("id")?,
        thread_id: row.get("thread_id")?,
        label_ids: Vec::new(),
        raw_rfc2822: if include_raw {
            row.get("raw_rfc2822")?
        } else {
            Vec::new()
        },
        snippet: row.get("snippet")?,
        history_id: row.get::<_, i64>("history_id")?.max(0) as u64,
        internal_date_ms: row.get("internal_date_ms")?,
        size_estimate: row.get("size_estimate")?,
        subject: row.get("subject")?,
        from_addr: row.get("from_addr")?,
        to_addrs,
        cc_addrs,
        bcc_addrs,
        text_body: if include_text {
            row.get("text_body")?
        } else {
            String::new()
        },
        html_body: if include_html {
            row.get("html_body")?
        } else {
            None
        },
        has_attachments: row.get::<_, i64>("has_attachments")? != 0,
        rfc822_message_id: row.get("rfc822_message_id")?,
        in_reply_to: row.get("in_reply_to")?,
        references_header: row.get("references_header")?,
        resend_id: row.get("resend_id")?,
        delivery_status: row.get("delivery_status")?,
        upstream_gmail_id: row.get("upstream_gmail_id")?,
        upstream_thread_id: row.get("upstream_thread_id")?,
        source: row.get("source")?,
        all_mail_uid: row.get::<_, i64>("all_mail_uid")?.max(0) as u32,
        is_answered: row.get::<_, i64>("is_answered")? != 0,
        is_deleted: row.get::<_, i64>("is_deleted")? != 0,
        unsubscribe: decode_unsubscribe_json(unsubscribe_json),
    })
}

fn message_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage> {
    message_from_row_opts(row, true, true, true)
}

fn message_summary_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage> {
    message_from_row_opts(row, false, false, true)
}

fn message_metadata_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage> {
    message_from_row_opts(row, false, false, false)
}

fn message_search_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage> {
    message_from_row_opts(row, false, true, true)
}

/// Batch-load attachment filenames (no `data` BLOBs) for `message_ids`.
fn load_attachment_filenames_for_messages(
    conn: &Connection,
    mailbox_id: &str,
    message_ids: &[String],
) -> AppResult<HashMap<String, Vec<String>>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    if message_ids.is_empty() {
        return Ok(map);
    }
    for chunk in message_ids.chunks(500) {
        let mut bind: Vec<SqlValue> = Vec::with_capacity(chunk.len() + 1);
        bind.push(SqlValue::Text(mailbox_id.to_string()));
        let mut placeholders = Vec::with_capacity(chunk.len());
        for mid in chunk {
            bind.push(SqlValue::Text(mid.clone()));
            placeholders.push(format!("?{}", bind.len()));
        }
        let sql = format!(
            "SELECT message_id, filename FROM attachments \
             WHERE mailbox_id = ?1 AND filename IS NOT NULL AND message_id IN ({})",
            placeholders.join(", ")
        );
        let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(bind.iter()), |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(sql_err)?;
        for r in rows {
            let (mid, fname) = r.map_err(sql_err)?;
            map.entry(mid).or_default().push(fname);
        }
    }
    Ok(map)
}

fn load_message_by_id(
    conn: &Connection,
    mailbox_id: &str,
    id: &str,
) -> AppResult<Option<StoredMessage>> {
    let mut msg = match conn
        .query_row(
            "SELECT * FROM messages WHERE mailbox_id = ?1 AND id = ?2",
            params![mailbox_id, id],
            message_from_row,
        )
        .optional()
        .map_err(sql_err)?
    {
        Some(m) => m,
        None => return Ok(None),
    };
    msg.label_ids = load_message_labels(conn, mailbox_id, &msg.id)?;
    Ok(Some(msg))
}

fn resolve_thread_id_tx(
    tx: &Transaction<'_>,
    mailbox_id: &str,
    input: &NewMessageInput,
    msg_id: &str,
) -> AppResult<String> {
    if let Some(ref tid) = input.thread_id
        && !tid.trim().is_empty()
    {
        return Ok(tid.trim().to_string());
    }
    if let Some(ref utid) = input.upstream_thread_id
        && !utid.trim().is_empty()
        && let Some(existing) = tx
            .query_row(
                "SELECT thread_id FROM messages WHERE mailbox_id = ?1 AND upstream_thread_id = ?2 LIMIT 1",
                params![mailbox_id, utid.trim()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(sql_err)?
    {
        return Ok(existing);
    }
    if let Some(ref irt) = input.in_reply_to
        && let Some(norm) = normalize_rfc_message_id(irt)
        && let Some(existing) = tx
            .query_row(
                "SELECT thread_id FROM messages WHERE mailbox_id = ?1 AND rfc822_message_id_norm = ?2 LIMIT 1",
                params![mailbox_id, norm],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(sql_err)?
    {
        return Ok(existing);
    }
    if let Some(ref refs) = input.references_header {
        for token in refs.split_whitespace().rev() {
            if let Some(norm) = normalize_rfc_message_id(token)
                && let Some(existing) = tx
                    .query_row(
                        "SELECT thread_id FROM messages WHERE mailbox_id = ?1 AND rfc822_message_id_norm = ?2 LIMIT 1",
                        params![mailbox_id, norm],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()
                    .map_err(sql_err)?
            {
                return Ok(existing);
            }
        }
    }
    Ok(msg_id.to_string())
}

fn insert_message_tx(
    tx: &Transaction<'_>,
    mailbox_id: &str,
    input: NewMessageInput,
) -> AppResult<StoredMessage> {
    insert_message_tx_with_source(tx, mailbox_id, input, HISTORY_SOURCE_LOCAL)
}

fn insert_message_tx_with_source(
    tx: &Transaction<'_>,
    mailbox_id: &str,
    input: NewMessageInput,
    history_source: &str,
) -> AppResult<StoredMessage> {
    let msg_id = input
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(new_hex_id);
    let thread_id = resolve_thread_id_tx(tx, mailbox_id, &input, &msg_id)?;

    // Resolve / ensure labels (deduplicated & sorted)
    let mut label_set = HashSet::new();
    let mut resolved_labels = Vec::new();
    for raw_label in &input.label_ids {
        let lid = ensure_label_exists_tx(tx, mailbox_id, raw_label)?;
        if label_set.insert(lid.clone()) {
            resolved_labels.push(lid);
        }
    }
    resolved_labels.sort();

    let history_id = bump_history_id(tx, mailbox_id)?;
    let all_mail_uid = alloc_all_mail_uid(tx, mailbox_id)?;
    let size_estimate = input.raw_rfc2822.len().min(i32::MAX as usize) as i32;
    let has_attachments = !input.attachments.is_empty();
    let rfc_norm = input
        .rfc822_message_id
        .as_deref()
        .and_then(normalize_rfc_message_id);
    let source = if input.source.trim().is_empty() {
        "local".to_string()
    } else {
        input.source.clone()
    };

    let to_json = serde_json::to_string(&input.to_addrs)
        .map_err(|e| AppError::Storage(format!("JSON encode error: {e}")))?;
    let cc_json = serde_json::to_string(&input.cc_addrs)
        .map_err(|e| AppError::Storage(format!("JSON encode error: {e}")))?;
    let bcc_json = serde_json::to_string(&input.bcc_addrs)
        .map_err(|e| AppError::Storage(format!("JSON encode error: {e}")))?;
    let unsubscribe = crate::mime::parse_unsubscribe_from_raw(&input.raw_rfc2822);
    let unsubscribe_json = unsubscribe
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| AppError::Storage(format!("JSON encode error: {e}")))?;

    tx.execute(
        "INSERT INTO messages (
            mailbox_id, id, thread_id, raw_rfc2822, snippet, history_id, internal_date_ms, size_estimate,
            subject, from_addr, to_addrs_json, cc_addrs_json, bcc_addrs_json,
            text_body, html_body, has_attachments,
            rfc822_message_id, rfc822_message_id_norm, in_reply_to, references_header,
            resend_id, delivery_status, upstream_gmail_id, upstream_thread_id,
            source, all_mail_uid, is_answered, is_deleted, unsubscribe_json
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
            ?9, ?10, ?11, ?12, ?13,
            ?14, ?15, ?16,
            ?17, ?18, ?19, ?20,
            ?21, NULL, ?22, ?23,
            ?24, ?25, ?26, ?27, ?28
        )",
        params![
            mailbox_id,
            &msg_id,
            &thread_id,
            &input.raw_rfc2822,
            &input.snippet,
            history_id as i64,
            input.internal_date_ms,
            size_estimate,
            &input.subject,
            &input.from_addr,
            &to_json,
            &cc_json,
            &bcc_json,
            &input.text_body,
            &input.html_body,
            if has_attachments { 1_i64 } else { 0_i64 },
            &input.rfc822_message_id,
            &rfc_norm,
            &input.in_reply_to,
            &input.references_header,
            &input.resend_id,
            &input.upstream_gmail_id,
            &input.upstream_thread_id,
            &source,
            all_mail_uid as i64,
            if input.is_answered { 1_i64 } else { 0_i64 },
            if input.is_deleted { 1_i64 } else { 0_i64 },
            &unsubscribe_json,
        ],
    )
    .map_err(sql_err)?;

    for lid in &resolved_labels {
        let imap_uid = alloc_label_uid(tx, mailbox_id, lid)?;
        tx.execute(
            "INSERT INTO message_labels (mailbox_id, message_id, label_id, imap_uid) VALUES (?1, ?2, ?3, ?4)",
            params![mailbox_id, &msg_id, lid, imap_uid as i64],
        )
        .map_err(sql_err)?;
    }

    for att in &input.attachments {
        let att_id = format!("att_{}", new_hex_id());
        tx.execute(
            "INSERT INTO attachments (mailbox_id, id, message_id, part_id, filename, content_type, content_id, size_bytes, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                mailbox_id,
                att_id,
                &msg_id,
                &att.part_id,
                &att.filename,
                &att.content_type,
                &att.content_id,
                att.data.len() as i64,
                &att.data,
            ],
        )
        .map_err(sql_err)?;
    }

    // Index in FTS5 transactionally
    let to_joined = input.to_addrs.join(" ");
    let cc_joined = input.cc_addrs.join(" ");
    tx.execute(
        "INSERT INTO messages_fts (mailbox_id, message_id, subject, from_addr, to_addrs, cc_addrs, text_body, snippet)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            mailbox_id,
            &msg_id,
            &input.subject,
            &input.from_addr,
            &to_joined,
            &cc_joined,
            &input.text_body,
            &input.snippet,
        ],
    )
    .map_err(sql_err)?;

    record_history_event(
        tx,
        mailbox_id,
        history_id,
        HistoryEventKind::MessageAdded,
        &msg_id,
        &thread_id,
        &resolved_labels,
        &resolved_labels,
        input.upstream_gmail_id.as_deref(),
        history_source,
    )?;

    Ok(StoredMessage {
        id: msg_id,
        thread_id,
        label_ids: resolved_labels,
        raw_rfc2822: input.raw_rfc2822,
        snippet: input.snippet,
        history_id,
        internal_date_ms: input.internal_date_ms,
        size_estimate,
        subject: input.subject,
        from_addr: input.from_addr,
        to_addrs: input.to_addrs,
        cc_addrs: input.cc_addrs,
        bcc_addrs: input.bcc_addrs,
        text_body: input.text_body,
        html_body: input.html_body,
        has_attachments,
        rfc822_message_id: input.rfc822_message_id,
        in_reply_to: input.in_reply_to,
        references_header: input.references_header,
        resend_id: input.resend_id,
        delivery_status: None,
        upstream_gmail_id: input.upstream_gmail_id,
        upstream_thread_id: input.upstream_thread_id,
        source,
        all_mail_uid,
        is_answered: input.is_answered,
        is_deleted: input.is_deleted,
        unsubscribe,
    })
}

fn record_expunged_uid_tx(
    tx: &Transaction<'_>,
    mailbox_id: &str,
    mailbox_key: &str,
    imap_uid: u32,
    modseq: u64,
) -> AppResult<()> {
    tx.execute(
        "INSERT OR REPLACE INTO imap_expunged_uids (mailbox_id, mailbox_key, imap_uid, modseq) VALUES (?1, ?2, ?3, ?4)",
        params![mailbox_id, mailbox_key, imap_uid as i64, modseq as i64],
    )
    .map_err(sql_err)?;
    Ok(())
}

fn clear_expunged_uid_tx(
    tx: &Transaction<'_>,
    mailbox_id: &str,
    mailbox_key: &str,
    imap_uid: u32,
) -> AppResult<()> {
    tx.execute(
        "DELETE FROM imap_expunged_uids WHERE mailbox_id = ?1 AND mailbox_key = ?2 AND imap_uid = ?3",
        params![mailbox_id, mailbox_key, imap_uid as i64],
    )
    .map_err(sql_err)?;
    Ok(())
}

fn modify_message_labels_resolved_tx(
    tx: &Transaction<'_>,
    mailbox_id: &str,
    message_id: &str,
    resolved_add: &[String],
    resolved_remove: &[String],
) -> AppResult<StoredMessage> {
    modify_message_labels_resolved_tx_with_source(
        tx,
        mailbox_id,
        message_id,
        resolved_add,
        resolved_remove,
        HISTORY_SOURCE_LOCAL,
    )
}

fn modify_message_labels_resolved_tx_with_source(
    tx: &Transaction<'_>,
    mailbox_id: &str,
    message_id: &str,
    resolved_add: &[String],
    resolved_remove: &[String],
    history_source: &str,
) -> AppResult<StoredMessage> {
    let mut msg = load_message_by_id(tx, mailbox_id, message_id)?
        .ok_or_else(|| AppError::NotFound(format!("Message not found: {message_id}")))?;

    let current_set: HashSet<String> = msg.label_ids.iter().cloned().collect();
    let remove_set: HashSet<&String> = resolved_remove.iter().collect();

    let mut actually_added = Vec::new();
    let mut add_seen = HashSet::new();
    for lid in resolved_add {
        if !remove_set.contains(lid) && !current_set.contains(lid) && add_seen.insert(lid.clone()) {
            actually_added.push(lid.clone());
        }
    }

    let mut actually_removed = Vec::new();
    let mut rem_seen = HashSet::new();
    for lid in resolved_remove {
        if current_set.contains(lid) && rem_seen.insert(lid.clone()) {
            actually_removed.push(lid.clone());
        }
    }

    if !actually_added.is_empty() || !actually_removed.is_empty() {
        let new_hid = bump_history_id(tx, mailbox_id)?;
        tx.execute(
            "UPDATE messages SET history_id = ?1 WHERE mailbox_id = ?2 AND id = ?3",
            params![new_hid as i64, mailbox_id, message_id],
        )
        .map_err(sql_err)?;

        for lid in &actually_added {
            let imap_uid = alloc_label_uid(tx, mailbox_id, lid)?;
            tx.execute(
                "INSERT OR IGNORE INTO message_labels (mailbox_id, message_id, label_id, imap_uid) VALUES (?1, ?2, ?3, ?4)",
                params![mailbox_id, message_id, lid, imap_uid as i64],
            )
            .map_err(sql_err)?;
            clear_expunged_uid_tx(tx, mailbox_id, lid, imap_uid)?;
        }

        for lid in &actually_removed {
            let removed_uid: Option<i64> = tx
                .query_row(
                    "SELECT imap_uid FROM message_labels WHERE mailbox_id = ?1 AND message_id = ?2 AND label_id = ?3",
                    params![mailbox_id, message_id, lid],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_err)?;
            tx.execute(
                "DELETE FROM message_labels WHERE mailbox_id = ?1 AND message_id = ?2 AND label_id = ?3",
                params![mailbox_id, message_id, lid],
            )
            .map_err(sql_err)?;
            if let Some(uid) = removed_uid {
                record_expunged_uid_tx(tx, mailbox_id, lid, uid.max(1) as u32, new_hid)?;
            }
        }

        let was_in_all_mail =
            !current_set.contains(LABEL_TRASH) && !current_set.contains(LABEL_SPAM);
        let mut new_set = current_set.clone();
        for lid in &actually_added {
            new_set.insert(lid.clone());
        }
        for lid in &actually_removed {
            new_set.remove(lid);
        }
        let is_in_all_mail = !new_set.contains(LABEL_TRASH) && !new_set.contains(LABEL_SPAM);
        if was_in_all_mail && !is_in_all_mail {
            record_expunged_uid_tx(tx, mailbox_id, ALL_MAIL_MAILBOX, msg.all_mail_uid, new_hid)?;
        } else if !was_in_all_mail && is_in_all_mail {
            clear_expunged_uid_tx(tx, mailbox_id, ALL_MAIL_MAILBOX, msg.all_mail_uid)?;
        }

        let mut context_set = current_set.clone();
        for lid in &actually_added {
            context_set.insert(lid.clone());
        }
        let mut context_labels: Vec<String> = context_set.into_iter().collect();
        context_labels.sort();

        if !actually_added.is_empty() {
            record_history_event(
                tx,
                mailbox_id,
                new_hid,
                HistoryEventKind::LabelAdded,
                message_id,
                &msg.thread_id,
                &actually_added,
                &context_labels,
                msg.upstream_gmail_id.as_deref(),
                history_source,
            )?;
        }
        if !actually_removed.is_empty() {
            record_history_event(
                tx,
                mailbox_id,
                new_hid,
                HistoryEventKind::LabelRemoved,
                message_id,
                &msg.thread_id,
                &actually_removed,
                &context_labels,
                msg.upstream_gmail_id.as_deref(),
                history_source,
            )?;
        }

        msg.history_id = new_hid;
        msg.label_ids = load_message_labels(tx, mailbox_id, message_id)?;
    }

    Ok(msg)
}

fn delete_message_tx(
    tx: &Transaction<'_>,
    mailbox_id: &str,
    id: &str,
) -> AppResult<Option<StoredMessage>> {
    delete_message_tx_with_source(tx, mailbox_id, id, HISTORY_SOURCE_LOCAL)
}

fn delete_message_tx_with_source(
    tx: &Transaction<'_>,
    mailbox_id: &str,
    id: &str,
    history_source: &str,
) -> AppResult<Option<StoredMessage>> {
    let Some(msg) = load_message_by_id(tx, mailbox_id, id)? else {
        return Ok(None);
    };
    let label_uids: Vec<(String, u32)> = {
        let mut stmt = tx
            .prepare(
                "SELECT label_id, imap_uid FROM message_labels WHERE mailbox_id = ?1 AND message_id = ?2",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map(params![mailbox_id, id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?.max(1) as u32,
                ))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(sql_err)?);
        }
        out
    };
    let hid = bump_history_id(tx, mailbox_id)?;
    for (lid, uid) in label_uids {
        record_expunged_uid_tx(tx, mailbox_id, &lid, uid, hid)?;
    }
    if !msg
        .label_ids
        .iter()
        .any(|l| l == LABEL_TRASH || l == LABEL_SPAM)
    {
        record_expunged_uid_tx(tx, mailbox_id, ALL_MAIL_MAILBOX, msg.all_mail_uid, hid)?;
    }
    tx.execute(
        "DELETE FROM messages_fts WHERE mailbox_id = ?1 AND message_id = ?2",
        params![mailbox_id, id],
    )
    .map_err(sql_err)?;
    tx.execute(
        "DELETE FROM messages WHERE mailbox_id = ?1 AND id = ?2",
        params![mailbox_id, id],
    )
    .map_err(sql_err)?;
    record_history_event(
        tx,
        mailbox_id,
        hid,
        HistoryEventKind::MessageDeleted,
        &msg.id,
        &msg.thread_id,
        &msg.label_ids,
        &msg.label_ids,
        msg.upstream_gmail_id.as_deref(),
        history_source,
    )?;
    Ok(Some(msg))
}

fn load_label_with_counts(
    conn: &Connection,
    mailbox_id: &str,
    id: &str,
) -> AppResult<Option<StoredLabel>> {
    let row = conn
        .query_row(
            "SELECT
                l.id, l.name, l.label_type, l.message_list_visibility, l.label_list_visibility,
                l.color_text, l.color_background, l.uid_validity, l.uid_next, l.upstream_label_id,
                (SELECT COUNT(*) FROM message_labels ml
                 WHERE ml.mailbox_id = l.mailbox_id AND ml.label_id = l.id) AS messages_total,
                (SELECT COUNT(*) FROM message_labels ml
                 INNER JOIN message_labels mu
                    ON mu.mailbox_id = ml.mailbox_id AND mu.message_id = ml.message_id AND mu.label_id = ?3
                 WHERE ml.mailbox_id = l.mailbox_id AND ml.label_id = l.id) AS messages_unread,
                (SELECT COUNT(DISTINCT m.thread_id) FROM message_labels ml
                 INNER JOIN messages m
                    ON m.mailbox_id = ml.mailbox_id AND m.id = ml.message_id
                 WHERE ml.mailbox_id = l.mailbox_id AND ml.label_id = l.id) AS threads_total,
                (SELECT COUNT(DISTINCT m.thread_id) FROM message_labels ml
                 INNER JOIN messages m
                    ON m.mailbox_id = ml.mailbox_id AND m.id = ml.message_id
                 INNER JOIN message_labels mu
                    ON mu.mailbox_id = ml.mailbox_id AND mu.message_id = ml.message_id AND mu.label_id = ?3
                 WHERE ml.mailbox_id = l.mailbox_id AND ml.label_id = l.id) AS threads_unread
             FROM labels l
             WHERE l.mailbox_id = ?1 AND l.id = ?2",
            params![mailbox_id, id, LABEL_UNREAD],
            label_from_row,
        )
        .optional()
        .map_err(sql_err)?;
    Ok(row)
}

fn label_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredLabel> {
    let color_text: Option<String> = row.get("color_text")?;
    let color_bg: Option<String> = row.get("color_background")?;
    let color = match (color_text, color_bg) {
        (Some(text_color), Some(background_color)) => Some(LabelColor {
            text_color,
            background_color,
        }),
        _ => None,
    };
    Ok(StoredLabel {
        id: row.get("id")?,
        name: row.get("name")?,
        label_type: row.get("label_type")?,
        message_list_visibility: row.get("message_list_visibility")?,
        label_list_visibility: row.get("label_list_visibility")?,
        color,
        messages_total: row.get("messages_total")?,
        messages_unread: row.get("messages_unread")?,
        threads_total: row.get("threads_total")?,
        threads_unread: row.get("threads_unread")?,
        uid_validity: row.get::<_, i64>("uid_validity")?.max(1) as u32,
        uid_next: row.get::<_, i64>("uid_next")?.max(1) as u32,
        upstream_label_id: row.get("upstream_label_id")?,
    })
}

fn load_thread_detail_conn(
    conn: &Connection,
    mailbox_id: &str,
    thread_id: &str,
) -> AppResult<Option<StoredThreadDetail>> {
    let mut stmt = conn
        .prepare(
            "SELECT * FROM messages WHERE mailbox_id = ?1 AND thread_id = ?2 ORDER BY internal_date_ms ASC, id ASC",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(params![mailbox_id, thread_id], message_from_row)
        .map_err(sql_err)?;
    let mut messages = Vec::new();
    for r in rows {
        messages.push(r.map_err(sql_err)?);
    }
    if messages.is_empty() {
        return Ok(None);
    }
    let ids: Vec<String> = messages.iter().map(|m| m.id.clone()).collect();
    let mut label_map = load_labels_for_messages(conn, mailbox_id, &ids)?;
    for m in &mut messages {
        m.label_ids = label_map.remove(&m.id).unwrap_or_default();
    }
    let snippet = messages
        .last()
        .map(|m| m.snippet.clone())
        .unwrap_or_default();
    let history_id = messages.iter().map(|m| m.history_id).max().unwrap_or(1);
    Ok(Some(StoredThreadDetail {
        id: thread_id.to_string(),
        snippet,
        history_id,
        messages,
    }))
}

fn parse_offset_token(token: Option<&str>) -> AppResult<usize> {
    match token {
        None => Ok(0),
        Some(s) if s.trim().is_empty() => Ok(0),
        Some(s) => s
            .trim()
            .parse::<usize>()
            .map_err(|_| AppError::BadRequest(format!("Invalid pageToken: {s}"))),
    }
}

fn encode_keyset_cursor(ts_ms: i64, id: &str) -> String {
    format!("{ts_ms}:{id}")
}

fn decode_keyset_cursor(cursor: &str) -> AppResult<(i64, String)> {
    let (ts_part, id_part) = cursor
        .split_once(':')
        .ok_or_else(|| AppError::BadRequest(format!("Invalid cursor: {cursor}")))?;
    let ts_ms = ts_part
        .parse::<i64>()
        .map_err(|_| AppError::BadRequest(format!("Invalid cursor timestamp: {cursor}")))?;
    if id_part.is_empty() {
        return Err(AppError::BadRequest(format!("Invalid cursor id: {cursor}")));
    }
    Ok((ts_ms, id_part.to_string()))
}

/// Build a safe FTS5 MATCH expression from arbitrary user text.
/// Returns `None` if the query has no alphanumeric terms (caller falls back to LIKE).
fn build_fts5_query(raw: &str) -> Option<String> {
    let mut tokens = Vec::new();
    let mut chars = raw.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        if ch == '"' {
            chars.next();
            let mut phrase = String::new();
            for c in chars.by_ref() {
                if c == '"' {
                    break;
                }
                phrase.push(c);
            }
            let trimmed = phrase.trim();
            if trimmed.chars().any(|c| c.is_alphanumeric()) {
                tokens.push(format!("\"{}\"", trimmed.replace('"', "\"\"")));
            }
        } else {
            let mut word = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() || c == '"' {
                    break;
                }
                word.push(c);
                chars.next();
            }
            if word.chars().any(|c| c.is_alphanumeric()) {
                tokens.push(format!("\"{}\"", word.replace('"', "\"\"")));
            }
        }
    }
    if tokens.is_empty() {
        None
    } else {
        Some(tokens.join(" "))
    }
}

fn build_thread_summary(
    thread_id: &str,
    messages: &[StoredMessage],
    annotation: Option<ThreadAnnotation>,
) -> ThreadSummary {
    let subject = messages
        .first()
        .map(|m| m.subject.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            messages
                .iter()
                .rev()
                .find(|m| !m.subject.is_empty())
                .map(|m| m.subject.clone())
        })
        .unwrap_or_default();

    let mut seen_emails = HashSet::new();
    let mut participants: Vec<EmailAddress> = Vec::new();
    for msg in messages {
        if !msg.from_addr.trim().is_empty() {
            let parsed = parse_simple_email_address(&msg.from_addr);
            let key = parsed.email.to_ascii_lowercase();
            if !key.is_empty() && seen_emails.insert(key) {
                participants.push(parsed);
            }
        }
    }

    let snippet = messages
        .last()
        .map(|m| m.snippet.clone())
        .unwrap_or_default();

    let mut label_set = HashSet::new();
    let mut has_attachments = false;
    let mut max_ts = i64::MIN;
    for msg in messages {
        for l in &msg.label_ids {
            label_set.insert(l.clone());
        }
        if msg.has_attachments {
            has_attachments = true;
        }
        if msg.internal_date_ms > max_ts {
            max_ts = msg.internal_date_ms;
        }
    }
    let mut labels: Vec<String> = label_set.into_iter().collect();
    labels.sort();
    let unread = labels.iter().any(|l| l == LABEL_UNREAD);
    let last_message_at = DateTime::from_timestamp_millis(max_ts).unwrap_or_else(Utc::now);

    ThreadSummary {
        id: thread_id.to_string(),
        subject,
        participants,
        sender_contact: None,
        snippet,
        labels,
        unread,
        has_attachments,
        message_count: messages.len(),
        last_message_at,
        annotation,
    }
}

fn thread_annotation_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ThreadAnnotation> {
    let needs_reply: Option<i64> = row.get(2)?;
    let waiting_on: Option<String> = row.get(3)?;
    let due_at_ms: Option<i64> = row.get(5)?;
    let extracted_json: String = row.get(6)?;
    let updated_at_ms: i64 = row.get(8)?;

    Ok(ThreadAnnotation {
        thread_id: row.get(0)?,
        summary: row.get(1)?,
        needs_reply: needs_reply.map(|v| v != 0),
        waiting_on: waiting_on.as_deref().and_then(WaitingOn::parse_str),
        priority: row.get(4)?,
        due_at: due_at_ms.and_then(DateTime::from_timestamp_millis),
        extracted: serde_json::from_str(&extracted_json)
            .unwrap_or_else(|_| default_extracted_object()),
        updated_by: row.get(7)?,
        updated_at: DateTime::from_timestamp_millis(updated_at_ms).unwrap_or_else(Utc::now),
    })
}

fn load_thread_annotation_conn(
    conn: &Connection,
    mb: &str,
    thread_id: &str,
) -> AppResult<Option<ThreadAnnotation>> {
    conn.query_row(
        "SELECT thread_id, summary, needs_reply, waiting_on, priority, due_at_ms,
                extracted_json, updated_by, updated_at_ms
         FROM thread_annotations
         WHERE mailbox_id = ?1 AND thread_id = ?2",
        params![mb, thread_id],
        thread_annotation_from_row,
    )
    .optional()
    .map_err(sql_err)
}

fn upsert_thread_annotation_conn(
    conn: &Connection,
    mb: &str,
    annotation: &ThreadAnnotation,
) -> AppResult<()> {
    let extracted_json = serde_json::to_string(&annotation.extracted)
        .map_err(|e| AppError::Storage(format!("JSON encode error: {e}")))?;
    conn.execute(
        "INSERT INTO thread_annotations (
            mailbox_id, thread_id, summary, needs_reply, waiting_on, priority,
            due_at_ms, extracted_json, updated_by, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(mailbox_id, thread_id) DO UPDATE SET
            summary = excluded.summary,
            needs_reply = excluded.needs_reply,
            waiting_on = excluded.waiting_on,
            priority = excluded.priority,
            due_at_ms = excluded.due_at_ms,
            extracted_json = excluded.extracted_json,
            updated_by = excluded.updated_by,
            updated_at_ms = excluded.updated_at_ms",
        params![
            mb,
            &annotation.thread_id,
            &annotation.summary,
            annotation.needs_reply.map(i64::from),
            annotation.waiting_on.map(|w| w.as_str()),
            &annotation.priority,
            annotation.due_at.map(|dt| dt.timestamp_millis()),
            extracted_json,
            &annotation.updated_by,
            annotation.updated_at.timestamp_millis(),
        ],
    )
    .map_err(sql_err)?;
    Ok(())
}

fn load_thread_annotations_for_ids(
    conn: &Connection,
    mb: &str,
    thread_ids: &[String],
) -> AppResult<HashMap<String, ThreadAnnotation>> {
    let mut map = HashMap::new();
    if thread_ids.is_empty() {
        return Ok(map);
    }
    let mut seen = HashSet::new();
    let unique: Vec<&String> = thread_ids
        .iter()
        .filter(|tid| !tid.is_empty() && seen.insert(tid.as_str()))
        .collect();
    for chunk in unique.chunks(500) {
        let mut bind: Vec<SqlValue> = Vec::with_capacity(chunk.len() + 1);
        bind.push(SqlValue::Text(mb.to_string()));
        let mut placeholders = Vec::with_capacity(chunk.len());
        for tid in chunk {
            bind.push(SqlValue::Text((*tid).clone()));
            placeholders.push(format!("?{}", bind.len()));
        }
        let sql = format!(
            "SELECT thread_id, summary, needs_reply, waiting_on, priority, due_at_ms,
                    extracted_json, updated_by, updated_at_ms
             FROM thread_annotations
             WHERE mailbox_id = ?1 AND thread_id IN ({})",
            placeholders.join(", ")
        );
        let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(bind), thread_annotation_from_row)
            .map_err(sql_err)?;
        for r in rows {
            let ann = r.map_err(sql_err)?;
            map.insert(ann.thread_id.clone(), ann);
        }
    }
    Ok(map)
}

enum ResolvedMailbox {
    AllMail,
    Label {
        id: String,
        name: String,
        special_use: Option<&'static str>,
    },
}

fn resolve_imap_mailbox(
    conn: &Connection,
    mailbox_id: &str,
    mailbox_name: &str,
) -> AppResult<Option<ResolvedMailbox>> {
    if mailbox_name.eq_ignore_ascii_case("INBOX") {
        return Ok(Some(ResolvedMailbox::Label {
            id: LABEL_INBOX.to_string(),
            name: "INBOX".to_string(),
            special_use: None,
        }));
    }
    if mailbox_name == ALL_MAIL_MAILBOX {
        return Ok(Some(ResolvedMailbox::AllMail));
    }
    if mailbox_name == SENT_MAILBOX {
        return Ok(Some(ResolvedMailbox::Label {
            id: LABEL_SENT.to_string(),
            name: SENT_MAILBOX.to_string(),
            special_use: Some("\\Sent"),
        }));
    }
    if mailbox_name == DRAFTS_MAILBOX {
        return Ok(Some(ResolvedMailbox::Label {
            id: LABEL_DRAFT.to_string(),
            name: DRAFTS_MAILBOX.to_string(),
            special_use: Some("\\Drafts"),
        }));
    }
    if mailbox_name == TRASH_MAILBOX {
        return Ok(Some(ResolvedMailbox::Label {
            id: LABEL_TRASH.to_string(),
            name: TRASH_MAILBOX.to_string(),
            special_use: Some("\\Trash"),
        }));
    }
    if mailbox_name == SPAM_MAILBOX {
        return Ok(Some(ResolvedMailbox::Label {
            id: LABEL_SPAM.to_string(),
            name: SPAM_MAILBOX.to_string(),
            special_use: Some("\\Junk"),
        }));
    }
    if mailbox_name == STARRED_MAILBOX {
        return Ok(Some(ResolvedMailbox::Label {
            id: LABEL_STARRED.to_string(),
            name: STARRED_MAILBOX.to_string(),
            special_use: Some("\\Flagged"),
        }));
    }
    if mailbox_name == IMPORTANT_MAILBOX {
        return Ok(Some(ResolvedMailbox::Label {
            id: LABEL_IMPORTANT.to_string(),
            name: IMPORTANT_MAILBOX.to_string(),
            special_use: Some("\\Important"),
        }));
    }

    let user_label: Option<(String, String)> = conn
        .query_row(
            "SELECT id, name FROM labels WHERE mailbox_id = ?1 AND label_type = 'user' AND name = ?2",
            params![mailbox_id, mailbox_name],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sql_err)?;
    Ok(user_label.map(|(id, name)| ResolvedMailbox::Label {
        id,
        name,
        special_use: None,
    }))
}

fn load_imap_mailbox_info_resolved(
    conn: &Connection,
    mailbox_id: &str,
    resolved: &ResolvedMailbox,
) -> AppResult<ImapMailboxInfo> {
    match resolved {
        ResolvedMailbox::AllMail => {
            let (uv, un): (i64, i64) = conn
                .query_row(
                    "SELECT uid_validity, uid_next FROM imap_meta WHERE mailbox_id = ?1 AND mailbox_name = ?2",
                    params![mailbox_id, ALL_MAIL_MAILBOX],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(sql_err)?;
            let (messages, total_size): (i64, i64) = conn
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(MAX(m.size_estimate, 0)), 0) FROM messages m
                     WHERE m.mailbox_id = ?1
                       AND NOT EXISTS (
                           SELECT 1 FROM message_labels ml
                           WHERE ml.mailbox_id = m.mailbox_id AND ml.message_id = m.id AND ml.label_id IN (?2, ?3)
                       )",
                    params![mailbox_id, LABEL_TRASH, LABEL_SPAM],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(sql_err)?;
            let unseen: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM messages m
                     WHERE m.mailbox_id = ?1
                       AND EXISTS (
                           SELECT 1 FROM message_labels mu
                           WHERE mu.mailbox_id = m.mailbox_id AND mu.message_id = m.id AND mu.label_id = ?4
                       )
                       AND NOT EXISTS (
                           SELECT 1 FROM message_labels ml
                           WHERE ml.mailbox_id = m.mailbox_id AND ml.message_id = m.id AND ml.label_id IN (?2, ?3)
                       )",
                    params![mailbox_id, LABEL_TRASH, LABEL_SPAM, LABEL_UNREAD],
                    |row| row.get(0),
                )
                .map_err(sql_err)?;
            Ok(ImapMailboxInfo {
                name: ALL_MAIL_MAILBOX.to_string(),
                label_id: None,
                special_use: Some("\\All".to_string()),
                uid_validity: uv.max(1) as u32,
                uid_next: un.max(1) as u32,
                messages: messages.max(0) as u32,
                unseen: unseen.max(0) as u32,
                total_size_bytes: total_size.max(0) as u64,
            })
        }
        ResolvedMailbox::Label {
            id,
            name,
            special_use,
        } => {
            let (uv, un): (i64, i64) = conn
                .query_row(
                    "SELECT uid_validity, uid_next FROM labels WHERE mailbox_id = ?1 AND id = ?2",
                    params![mailbox_id, id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(sql_err)?;
            let (messages, total_size): (i64, i64) = conn
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(MAX(m.size_estimate, 0)), 0)
                     FROM message_labels ml
                     INNER JOIN messages m
                        ON m.mailbox_id = ml.mailbox_id AND m.id = ml.message_id
                     WHERE ml.mailbox_id = ?1 AND ml.label_id = ?2",
                    params![mailbox_id, id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(sql_err)?;
            let unseen: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM message_labels ml
                     INNER JOIN message_labels mu
                        ON mu.mailbox_id = ml.mailbox_id AND mu.message_id = ml.message_id AND mu.label_id = ?3
                     WHERE ml.mailbox_id = ?1 AND ml.label_id = ?2",
                    params![mailbox_id, id, LABEL_UNREAD],
                    |row| row.get(0),
                )
                .map_err(sql_err)?;
            Ok(ImapMailboxInfo {
                name: name.clone(),
                label_id: Some(id.clone()),
                special_use: special_use.map(ToString::to_string),
                uid_validity: uv.max(1) as u32,
                uid_next: un.max(1) as u32,
                messages: messages.max(0) as u32,
                unseen: unseen.max(0) as u32,
                total_size_bytes: total_size.max(0) as u64,
            })
        }
    }
}

struct RawImapEntry {
    uid: u32,
    message_id: String,
    thread_id: String,
    history_id: u64,
    internal_date_ms: i64,
    size_estimate: i32,
    is_answered: bool,
    is_deleted: bool,
}

fn load_imap_messages_resolved(
    conn: &Connection,
    mailbox_id: &str,
    resolved: &ResolvedMailbox,
) -> AppResult<Vec<ImapMessageEntry>> {
    let raw_entries: Vec<RawImapEntry> = match resolved {
        ResolvedMailbox::AllMail => {
            let mut stmt = conn
                .prepare(
                    "SELECT m.all_mail_uid, m.id, m.thread_id, m.history_id, m.internal_date_ms, m.size_estimate, m.is_answered, m.is_deleted
                     FROM messages m
                     WHERE m.mailbox_id = ?1
                       AND NOT EXISTS (
                           SELECT 1 FROM message_labels ml
                           WHERE ml.mailbox_id = m.mailbox_id AND ml.message_id = m.id AND ml.label_id IN (?2, ?3)
                       )
                     ORDER BY m.all_mail_uid ASC",
                )
                .map_err(sql_err)?;
            let rows = stmt
                .query_map(params![mailbox_id, LABEL_TRASH, LABEL_SPAM], |row| {
                    Ok(RawImapEntry {
                        uid: row.get::<_, i64>(0)?.max(1) as u32,
                        message_id: row.get::<_, String>(1)?,
                        thread_id: row.get::<_, String>(2)?,
                        history_id: row.get::<_, i64>(3)?.max(1) as u64,
                        internal_date_ms: row.get::<_, i64>(4)?,
                        size_estimate: row.get::<_, i32>(5)?,
                        is_answered: row.get::<_, i64>(6)? != 0,
                        is_deleted: row.get::<_, i64>(7)? != 0,
                    })
                })
                .map_err(sql_err)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(sql_err)?);
            }
            out
        }
        ResolvedMailbox::Label { id, .. } => {
            let mut stmt = conn
                .prepare(
                    "SELECT ml.imap_uid, m.id, m.thread_id, m.history_id, m.internal_date_ms, m.size_estimate, m.is_answered, m.is_deleted
                     FROM message_labels ml
                     INNER JOIN messages m ON m.mailbox_id = ml.mailbox_id AND m.id = ml.message_id
                     WHERE ml.mailbox_id = ?1 AND ml.label_id = ?2
                     ORDER BY ml.imap_uid ASC",
                )
                .map_err(sql_err)?;
            let rows = stmt
                .query_map(params![mailbox_id, id], |row| {
                    Ok(RawImapEntry {
                        uid: row.get::<_, i64>(0)?.max(1) as u32,
                        message_id: row.get::<_, String>(1)?,
                        thread_id: row.get::<_, String>(2)?,
                        history_id: row.get::<_, i64>(3)?.max(1) as u64,
                        internal_date_ms: row.get::<_, i64>(4)?,
                        size_estimate: row.get::<_, i32>(5)?,
                        is_answered: row.get::<_, i64>(6)? != 0,
                        is_deleted: row.get::<_, i64>(7)? != 0,
                    })
                })
                .map_err(sql_err)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(sql_err)?);
            }
            out
        }
    };

    let ids: Vec<String> = raw_entries.iter().map(|e| e.message_id.clone()).collect();
    let mut label_map = load_labels_for_messages(conn, mailbox_id, &ids)?;

    let mut entries = Vec::with_capacity(raw_entries.len());
    for (idx, raw) in raw_entries.into_iter().enumerate() {
        let label_ids = label_map.remove(&raw.message_id).unwrap_or_default();
        entries.push(ImapMessageEntry {
            seq: (idx + 1) as u32,
            uid: raw.uid,
            message_id: raw.message_id,
            thread_id: raw.thread_id,
            history_id: raw.history_id,
            internal_date_ms: raw.internal_date_ms,
            size_estimate: raw.size_estimate,
            label_ids,
            is_answered: raw.is_answered,
            is_deleted: raw.is_deleted,
        });
    }
    Ok(entries)
}

fn rewrite_search_term_labels(
    term: crate::search::SearchTerm,
    name_to_id: &HashMap<String, String>,
) -> crate::search::SearchTerm {
    use crate::search::SearchTerm;
    match term {
        SearchTerm::Label(val) => {
            let key_exact = val.to_ascii_lowercase();
            let key_hyphen = key_exact.replace('/', "-");
            if let Some(id) = name_to_id
                .get(&key_exact)
                .or_else(|| name_to_id.get(&key_hyphen))
            {
                SearchTerm::Or(vec![SearchTerm::Label(val), SearchTerm::Label(id.clone())])
            } else {
                SearchTerm::Label(val)
            }
        }
        SearchTerm::InMailbox(val) => {
            let key_exact = val.to_ascii_lowercase();
            let key_hyphen = key_exact.replace('/', "-");
            if let Some(id) = name_to_id
                .get(&key_exact)
                .or_else(|| name_to_id.get(&key_hyphen))
            {
                SearchTerm::Or(vec![
                    SearchTerm::InMailbox(val),
                    SearchTerm::Label(id.clone()),
                ])
            } else {
                SearchTerm::InMailbox(val)
            }
        }
        SearchTerm::Not(inner) => {
            SearchTerm::Not(Box::new(rewrite_search_term_labels(*inner, name_to_id)))
        }
        SearchTerm::And(terms) => SearchTerm::And(
            terms
                .into_iter()
                .map(|t| rewrite_search_term_labels(t, name_to_id))
                .collect(),
        ),
        SearchTerm::Or(terms) => SearchTerm::Or(
            terms
                .into_iter()
                .map(|t| rewrite_search_term_labels(t, name_to_id))
                .collect(),
        ),
        other => other,
    }
}

fn load_label_name_to_id_map(
    conn: &Connection,
    mailbox_id: &str,
) -> AppResult<HashMap<String, String>> {
    let mut stmt = conn
        .prepare("SELECT id, name FROM labels WHERE mailbox_id = ?1")
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(params![mailbox_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(sql_err)?;
    let mut map = HashMap::new();
    for r in rows {
        let (id, name) = r.map_err(sql_err)?;
        let lower = name.to_ascii_lowercase();
        let hyphen = lower.replace('/', "-");
        map.insert(lower, id.clone());
        map.insert(hyphen, id);
    }
    Ok(map)
}

fn parse_query_with_labels(
    conn: &Connection,
    mailbox_id: &str,
    raw_q: &str,
) -> AppResult<crate::search::SearchQuery> {
    let mut parsed = crate::search::try_parse_query(raw_q)?;
    if !parsed.terms.is_empty() {
        let map = load_label_name_to_id_map(conn, mailbox_id)?;
        parsed.terms = parsed
            .terms
            .into_iter()
            .map(|t| rewrite_search_term_labels(t, &map))
            .collect();
    }
    Ok(parsed)
}

fn resolve_label_filter_ids(
    conn: &Connection,
    mailbox_id: &str,
    label_ids: &[String],
) -> AppResult<Vec<String>> {
    let mut resolved = Vec::with_capacity(label_ids.len());
    for lid in label_ids {
        resolved
            .push(resolve_existing_label_id(conn, mailbox_id, lid)?.unwrap_or_else(|| lid.clone()));
    }
    Ok(resolved)
}

fn has_spam_or_trash_label(labels: &[String]) -> bool {
    labels
        .iter()
        .any(|l| l.eq_ignore_ascii_case(LABEL_TRASH) || l.eq_ignore_ascii_case(LABEL_SPAM))
}

fn load_messages_for_threads_cols(
    conn: &Connection,
    mailbox_id: &str,
    thread_ids: &[String],
    include_spam_trash: bool,
    cols: &str,
    row_mapper: fn(&rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage>,
) -> AppResult<HashMap<String, Vec<StoredMessage>>> {
    let mut by_thread: HashMap<String, Vec<StoredMessage>> = HashMap::new();
    if thread_ids.is_empty() {
        return Ok(by_thread);
    }

    let mut seen = HashSet::new();
    let unique: Vec<&String> = thread_ids
        .iter()
        .filter(|tid| !tid.is_empty() && seen.insert(tid.as_str()))
        .collect();
    if unique.is_empty() {
        return Ok(by_thread);
    }

    let mut messages = Vec::new();
    for chunk in unique.chunks(500) {
        let mut bind_values: Vec<SqlValue> = vec![SqlValue::Text(mailbox_id.to_string())];
        let mut placeholders = Vec::with_capacity(chunk.len());
        for tid in chunk {
            bind_values.push(SqlValue::Text((*tid).clone()));
            placeholders.push(format!("?{}", bind_values.len()));
        }

        let mut sql = format!(
            "SELECT {cols} FROM messages m WHERE m.mailbox_id = ?1 AND m.thread_id IN ({})",
            placeholders.join(", ")
        );
        if !include_spam_trash {
            bind_values.push(SqlValue::Text(LABEL_TRASH.to_string()));
            let p1 = bind_values.len();
            bind_values.push(SqlValue::Text(LABEL_SPAM.to_string()));
            let p2 = bind_values.len();
            sql.push_str(&format!(
                " AND NOT EXISTS (SELECT 1 FROM message_labels ml_ex WHERE ml_ex.mailbox_id = m.mailbox_id AND ml_ex.message_id = m.id AND ml_ex.label_id IN (?{p1}, ?{p2}))"
            ));
        }
        sql.push_str(" ORDER BY m.internal_date_ms ASC, m.id ASC");

        let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(bind_values.iter()), row_mapper)
            .map_err(sql_err)?;
        for r in rows {
            messages.push(r.map_err(sql_err)?);
        }
    }

    let ids: Vec<String> = messages.iter().map(|m| m.id.clone()).collect();
    let mut label_map = load_labels_for_messages(conn, mailbox_id, &ids)?;
    for mut m in messages {
        m.label_ids = label_map.remove(&m.id).unwrap_or_default();
        by_thread.entry(m.thread_id.clone()).or_default().push(m);
    }
    for msgs in by_thread.values_mut() {
        msgs.sort_by(|a, b| {
            a.internal_date_ms
                .cmp(&b.internal_date_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
    }
    Ok(by_thread)
}

fn load_messages_for_threads_summary(
    conn: &Connection,
    mailbox_id: &str,
    thread_ids: &[String],
    include_spam_trash: bool,
) -> AppResult<HashMap<String, Vec<StoredMessage>>> {
    load_messages_for_threads_cols(
        conn,
        mailbox_id,
        thread_ids,
        include_spam_trash,
        MESSAGE_SUMMARY_COLUMNS,
        message_summary_from_row,
    )
}

fn load_messages_for_threads_metadata(
    conn: &Connection,
    mailbox_id: &str,
    thread_ids: &[String],
) -> AppResult<HashMap<String, Vec<StoredMessage>>> {
    load_messages_for_threads_cols(
        conn,
        mailbox_id,
        thread_ids,
        true,
        MESSAGE_METADATA_COLUMNS,
        message_metadata_from_row,
    )
}

fn load_contacts_by_emails_conn(
    conn: &Connection,
    mailbox_id: &str,
    emails: &[String],
) -> AppResult<HashMap<String, ContactRecord>> {
    let mut out = HashMap::new();
    if emails.is_empty() {
        return Ok(out);
    }
    let mut seen = HashSet::new();
    let unique: Vec<String> = emails
        .iter()
        .map(|raw| normalize_contact_email(raw))
        .filter(|norm| !norm.is_empty() && seen.insert(norm.clone()))
        .collect();
    for chunk in unique.chunks(500) {
        let mut bind: Vec<SqlValue> = Vec::with_capacity(chunk.len() + 1);
        bind.push(SqlValue::Text(mailbox_id.to_string()));
        let mut placeholders = Vec::with_capacity(chunk.len());
        for email in chunk {
            bind.push(SqlValue::Text(email.clone()));
            placeholders.push(format!("?{}", bind.len()));
        }
        let sql = format!(
            "SELECT email, display_name, domain, sent_count, received_count,
                    replied_by_me_count, first_seen_at_ms, last_seen_at_ms,
                    last_replied_at_ms, is_vip, vip_override, notes
             FROM contacts
             WHERE mailbox_id = ?1 AND email IN ({})",
            placeholders.join(", ")
        );
        let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(bind.iter()), contact_from_row)
            .map_err(sql_err)?;
        for r in rows {
            let rec = r.map_err(sql_err)?;
            out.insert(rec.email.clone(), rec);
        }
    }
    Ok(out)
}

/// Build an FTS5 prefix-safe MATCH query for Gmail free-text pushdown terms.
/// Each alphanumeric token gets a trailing `*` prefix wildcard so prefix queries
/// remain a sound superset of Rust `contains_ci` post-filtering.
fn build_fts5_pushdown_query(terms: &[String]) -> Option<String> {
    let mut tokens = Vec::new();
    for raw in terms {
        for word in raw.split_whitespace() {
            if word.chars().any(|c| c.is_alphanumeric()) {
                let escaped = word.replace('"', "\"\"");
                if word.chars().last().is_some_and(|c| c.is_alphanumeric()) {
                    tokens.push(format!("\"{escaped}\"*"));
                } else {
                    tokens.push(format!("\"{escaped}\""));
                }
            }
        }
    }
    if tokens.is_empty() {
        None
    } else {
        Some(tokens.join(" "))
    }
}

/// Append SQL pushdown predicates for a parsed Gmail `SearchQuery` onto `from_sql` /
/// `where_sql` / `bind_values`, returning an optional leading CTE prefix (materialized
/// `fts_msgs` when free-text FTS5 pushdown is active).
fn append_sqlite_search_pushdown(
    pq: &crate::search::SearchQuery,
    from_sql: &mut String,
    where_sql: &mut String,
    bind_values: &mut Vec<SqlValue>,
) -> Option<String> {
    let pred = crate::search::extract_sql_pushdown(pq);
    let mut cte_sql = None;

    if let Some(fts_query) = build_fts5_pushdown_query(&pred.text_terms) {
        bind_values.push(SqlValue::Text(fts_query));
        let p = bind_values.len();
        cte_sql = Some(format!(
            "WITH fts_msgs AS MATERIALIZED (\
             SELECT DISTINCT f.message_id FROM messages_fts f \
             WHERE f.mailbox_id = ?1 AND messages_fts MATCH ?{p})"
        ));
        from_sql.push_str(" INNER JOIN fts_msgs fm ON fm.message_id = m.id");
    }

    for needle in &pred.from {
        bind_values.push(SqlValue::Text(escape_like_pattern(
            &needle.to_ascii_lowercase(),
        )));
        let p = bind_values.len();
        where_sql.push_str(&format!(" AND LOWER(m.from_addr) LIKE ?{p} ESCAPE '\\'"));
    }
    for needle in &pred.to {
        bind_values.push(SqlValue::Text(escape_like_pattern(
            &needle.to_ascii_lowercase(),
        )));
        let p = bind_values.len();
        where_sql.push_str(&format!(
            " AND LOWER(m.to_addrs_json) LIKE ?{p} ESCAPE '\\'"
        ));
    }
    for needle in &pred.cc {
        bind_values.push(SqlValue::Text(escape_like_pattern(
            &needle.to_ascii_lowercase(),
        )));
        let p = bind_values.len();
        where_sql.push_str(&format!(
            " AND LOWER(m.cc_addrs_json) LIKE ?{p} ESCAPE '\\'"
        ));
    }
    for needle in &pred.bcc {
        bind_values.push(SqlValue::Text(escape_like_pattern(
            &needle.to_ascii_lowercase(),
        )));
        let p = bind_values.len();
        where_sql.push_str(&format!(
            " AND LOWER(m.bcc_addrs_json) LIKE ?{p} ESCAPE '\\'"
        ));
    }
    for needle in &pred.subject {
        bind_values.push(SqlValue::Text(escape_like_pattern(
            &needle.to_ascii_lowercase(),
        )));
        let p = bind_values.len();
        where_sql.push_str(&format!(" AND LOWER(m.subject) LIKE ?{p} ESCAPE '\\'"));
    }
    if pred.has_attachment {
        where_sql.push_str(" AND m.has_attachments = 1");
    }
    for pattern in &pred.filenames {
        if pattern.is_empty() {
            where_sql.push_str(
                " AND EXISTS (SELECT 1 FROM attachments a WHERE a.mailbox_id = m.mailbox_id AND a.message_id = m.id AND a.filename IS NOT NULL)",
            );
        } else {
            bind_values.push(SqlValue::Text(escape_like_pattern(
                &pattern.to_ascii_lowercase(),
            )));
            let p = bind_values.len();
            where_sql.push_str(&format!(
                " AND EXISTS (SELECT 1 FROM attachments a WHERE a.mailbox_id = m.mailbox_id AND a.message_id = m.id AND LOWER(a.filename) LIKE ?{p} ESCAPE '\\')"
            ));
        }
    }
    for pattern in &pred.excluded_filenames {
        if pattern.is_empty() {
            where_sql.push_str(
                " AND NOT EXISTS (SELECT 1 FROM attachments a WHERE a.mailbox_id = m.mailbox_id AND a.message_id = m.id AND a.filename IS NOT NULL)",
            );
        } else {
            bind_values.push(SqlValue::Text(escape_like_pattern(
                &pattern.to_ascii_lowercase(),
            )));
            let p = bind_values.len();
            where_sql.push_str(&format!(
                " AND NOT EXISTS (SELECT 1 FROM attachments a WHERE a.mailbox_id = m.mailbox_id AND a.message_id = m.id AND LOWER(a.filename) LIKE ?{p} ESCAPE '\\')"
            ));
        }
    }
    if let Some(after) = pred.after_ms {
        bind_values.push(SqlValue::Integer(after));
        let p = bind_values.len();
        where_sql.push_str(&format!(" AND m.internal_date_ms >= ?{p}"));
    }
    if let Some(before) = pred.before_ms {
        bind_values.push(SqlValue::Integer(before));
        let p = bind_values.len();
        where_sql.push_str(&format!(" AND m.internal_date_ms < ?{p}"));
    }
    if let Some(larger) = pred.larger_than_bytes {
        bind_values.push(SqlValue::Integer(larger));
        let p = bind_values.len();
        where_sql.push_str(&format!(" AND m.size_estimate > ?{p}"));
    }
    if let Some(smaller) = pred.smaller_than_bytes {
        bind_values.push(SqlValue::Integer(smaller));
        let p = bind_values.len();
        where_sql.push_str(&format!(" AND m.size_estimate < ?{p}"));
    }
    if pred.is_unread {
        bind_values.push(SqlValue::Text(LABEL_UNREAD.to_string()));
        let p = bind_values.len();
        where_sql.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM message_labels ml_q WHERE ml_q.mailbox_id = m.mailbox_id AND ml_q.message_id = m.id AND ml_q.label_id = ?{p})"
        ));
    }
    if pred.is_read {
        bind_values.push(SqlValue::Text(LABEL_UNREAD.to_string()));
        let p = bind_values.len();
        where_sql.push_str(&format!(
            " AND NOT EXISTS (SELECT 1 FROM message_labels ml_q WHERE ml_q.mailbox_id = m.mailbox_id AND ml_q.message_id = m.id AND ml_q.label_id = ?{p})"
        ));
    }
    if pred.is_starred {
        bind_values.push(SqlValue::Text(LABEL_STARRED.to_string()));
        let p = bind_values.len();
        where_sql.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM message_labels ml_q WHERE ml_q.mailbox_id = m.mailbox_id AND ml_q.message_id = m.id AND ml_q.label_id = ?{p})"
        ));
    }
    if pred.is_important {
        bind_values.push(SqlValue::Text(LABEL_IMPORTANT.to_string()));
        let p = bind_values.len();
        where_sql.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM message_labels ml_q WHERE ml_q.mailbox_id = m.mailbox_id AND ml_q.message_id = m.id AND ml_q.label_id = ?{p})"
        ));
    }
    if pred.is_draft {
        bind_values.push(SqlValue::Text(LABEL_DRAFT.to_string()));
        let p = bind_values.len();
        where_sql.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM message_labels ml_q WHERE ml_q.mailbox_id = m.mailbox_id AND ml_q.message_id = m.id AND ml_q.label_id = ?{p})"
        ));
    }

    cte_sql
}

fn load_all_messages_filtered(
    conn: &Connection,
    mailbox_id: &str,
    label_ids: &[String],
    include_spam_trash: bool,
    q: Option<&str>,
) -> AppResult<Vec<StoredMessage>> {
    let parsed_q = match q.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(parse_query_with_labels(conn, mailbox_id, raw)?),
        None => None,
    };

    let resolved_labels = resolve_label_filter_ids(conn, mailbox_id, label_ids)?;
    let explicit_spam_trash = has_spam_or_trash_label(&resolved_labels);
    let effective_include_spam_trash = include_spam_trash
        || explicit_spam_trash
        || parsed_q.as_ref().is_some_and(|pq| pq.include_spam_trash);

    let mut from_sql = String::from("FROM messages m");
    let mut where_sql = String::from("m.mailbox_id = ?1");
    let mut bind_values: Vec<SqlValue> = vec![SqlValue::Text(mailbox_id.to_string())];

    let cte_sql = parsed_q.as_ref().and_then(|pq| {
        append_sqlite_search_pushdown(pq, &mut from_sql, &mut where_sql, &mut bind_values)
    });

    if !effective_include_spam_trash {
        bind_values.push(SqlValue::Text(LABEL_TRASH.to_string()));
        let p1 = bind_values.len();
        bind_values.push(SqlValue::Text(LABEL_SPAM.to_string()));
        let p2 = bind_values.len();
        where_sql.push_str(&format!(
            " AND NOT EXISTS (SELECT 1 FROM message_labels ml_ex WHERE ml_ex.mailbox_id = m.mailbox_id AND ml_ex.message_id = m.id AND ml_ex.label_id IN (?{p1}, ?{p2}))"
        ));
    }

    for resolved in &resolved_labels {
        bind_values.push(SqlValue::Text(resolved.clone()));
        let p = bind_values.len();
        where_sql.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM message_labels ml_in WHERE ml_in.mailbox_id = m.mailbox_id AND ml_in.message_id = m.id AND ml_in.label_id = ?{p})"
        ));
    }

    let cte_prefix = cte_sql.map(|c| format!("{c} ")).unwrap_or_default();
    let sql = format!(
        "{cte_prefix}SELECT {MESSAGE_SUMMARY_COLUMNS} {from_sql} WHERE {where_sql} \
         ORDER BY m.internal_date_ms DESC, m.id DESC"
    );

    let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
    let rows = stmt
        .query_map(
            rusqlite::params_from_iter(bind_values.iter()),
            message_summary_from_row,
        )
        .map_err(sql_err)?;
    let mut messages = Vec::new();
    for r in rows {
        messages.push(r.map_err(sql_err)?);
    }

    let ids: Vec<String> = messages.iter().map(|m| m.id.clone()).collect();
    let mut label_map = load_labels_for_messages(conn, mailbox_id, &ids)?;
    for m in &mut messages {
        m.label_ids = label_map.remove(&m.id).unwrap_or_default();
    }

    if let Some(ref pq) = parsed_q {
        let uses_filename = crate::search::query_uses_filename(pq);
        let att_map = if uses_filename {
            Some(load_attachment_filenames_for_messages(
                conn, mailbox_id, &ids,
            )?)
        } else {
            None
        };
        messages.retain(|m| {
            let names = att_map
                .as_ref()
                .map(|map| map.get(&m.id).map(Vec::as_slice).unwrap_or(&[]));
            crate::search::matches_message_with_attachments(pq, m, names)
        });
    }

    Ok(messages)
}

fn read_setting<T: serde::de::DeserializeOwned>(
    conn: &Connection,
    mailbox_id: &str,
    key: &str,
) -> AppResult<Option<T>> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM settings WHERE mailbox_id = ?1 AND key = ?2",
            params![mailbox_id, key],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql_err)?;
    match raw {
        Some(json) => serde_json::from_str(&json)
            .map(Some)
            .map_err(|e| AppError::Storage(format!("Failed to decode setting {key}: {e}"))),
        None => Ok(None),
    }
}

fn write_setting<T: serde::Serialize>(
    tx: &Transaction<'_>,
    mailbox_id: &str,
    key: &str,
    value: &T,
) -> AppResult<()> {
    let json = serde_json::to_string(value)
        .map_err(|e| AppError::Storage(format!("Failed to encode setting {key}: {e}")))?;
    tx.execute(
        "INSERT INTO settings (mailbox_id, key, value_json) VALUES (?1, ?2, ?3)
         ON CONFLICT(mailbox_id, key) DO UPDATE SET value_json = excluded.value_json",
        params![mailbox_id, key, json],
    )
    .map_err(sql_err)?;
    Ok(())
}

/// Single-pass label count aggregation query for `SqliteStore::list_labels`.
/// Computes `messages_total`, `messages_unread`, `threads_total`, and `threads_unread`
/// across all labels in one `GROUP BY ml.label_id` pass instead of 4 correlated scalar
/// subqueries per label.
const SQLITE_LIST_LABELS_SQL: &str = "\
SELECT
    l.id, l.name, l.label_type, l.message_list_visibility, l.label_list_visibility,
    l.color_text, l.color_background, l.uid_validity, l.uid_next, l.upstream_label_id,
    COALESCE(c.messages_total, 0) AS messages_total,
    COALESCE(c.messages_unread, 0) AS messages_unread,
    COALESCE(c.threads_total, 0) AS threads_total,
    COALESCE(c.threads_unread, 0) AS threads_unread
FROM labels l
LEFT JOIN (
    SELECT
        ml.label_id,
        COUNT(*) AS messages_total,
        COUNT(mu.message_id) AS messages_unread,
        COUNT(DISTINCT m.thread_id) AS threads_total,
        COUNT(DISTINCT CASE WHEN mu.message_id IS NOT NULL THEN m.thread_id END) AS threads_unread
    FROM message_labels ml
    INNER JOIN messages m
        ON m.mailbox_id = ml.mailbox_id AND m.id = ml.message_id
    LEFT JOIN message_labels mu
        ON mu.mailbox_id = ml.mailbox_id
       AND mu.message_id = ml.message_id
       AND mu.label_id = ?2
    WHERE ml.mailbox_id = ?1
    GROUP BY ml.label_id
) c ON c.label_id = l.id
WHERE l.mailbox_id = ?1
ORDER BY CASE WHEN l.label_type = 'system' THEN 0 ELSE 1 END, l.name ASC";

/// Build the SQLite query and bind values for `list_thread_summaries`.
/// When `query.q` is non-empty, matching `thread_id`s are materialized ONCE in a CTE
/// (`fts_threads AS MATERIALIZED` / `q_threads AS MATERIALIZED`) and joined via
/// `INNER JOIN`, avoiding per-row correlated FTS5 subqueries.
fn build_sqlite_list_thread_summaries_query(
    mb: &str,
    query: &AiThreadQuery,
    resolved_label: Option<&str>,
    effective_include_spam_trash: bool,
    cursor: Option<(i64, String)>,
    limit: usize,
) -> (String, Vec<SqlValue>) {
    let mut bind_values: Vec<SqlValue> = vec![SqlValue::Text(mb.to_string())];
    let mut visible_where = String::from("m.mailbox_id = ?1");
    if !effective_include_spam_trash {
        bind_values.push(SqlValue::Text(LABEL_TRASH.to_string()));
        let p1 = bind_values.len();
        bind_values.push(SqlValue::Text(LABEL_SPAM.to_string()));
        let p2 = bind_values.len();
        visible_where.push_str(&format!(
            " AND NOT EXISTS (SELECT 1 FROM message_labels ml_ex WHERE ml_ex.mailbox_id = m.mailbox_id AND ml_ex.message_id = m.id AND ml_ex.label_id IN (?{p1}, ?{p2}))"
        ));
    }

    let mut ctes: Vec<String> = vec![format!(
        "visible_msgs AS (SELECT m.id, m.thread_id, m.internal_date_ms FROM messages m WHERE {visible_where})"
    )];
    let mut from_sql = String::from("FROM visible_msgs vm");
    let mut thread_where: Vec<String> = Vec::new();

    if query.needs_reply.is_some() || query.waiting_on.is_some() {
        from_sql.push_str(
            " INNER JOIN thread_annotations ta ON ta.mailbox_id = ?1 AND ta.thread_id = vm.thread_id",
        );
        if let Some(nr) = query.needs_reply {
            bind_values.push(SqlValue::Integer(if nr { 1 } else { 0 }));
            let p = bind_values.len();
            thread_where.push(format!("ta.needs_reply = ?{p}"));
        }
        if let Some(wo) = query.waiting_on {
            bind_values.push(SqlValue::Text(wo.as_str().to_string()));
            let p = bind_values.len();
            thread_where.push(format!("ta.waiting_on = ?{p}"));
        }
    }

    if let Some(raw_q) = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(fts_query) = build_fts5_query(raw_q) {
            bind_values.push(SqlValue::Text(fts_query));
            let p = bind_values.len();
            ctes.push(format!(
                "fts_threads AS MATERIALIZED (\
                 SELECT DISTINCT mq.thread_id \
                 FROM messages_fts f \
                 INNER JOIN messages mq ON mq.mailbox_id = f.mailbox_id AND mq.id = f.message_id \
                 WHERE f.mailbox_id = ?1 AND messages_fts MATCH ?{p})"
            ));
            from_sql.push_str(" INNER JOIN fts_threads ft ON ft.thread_id = vm.thread_id");
        } else {
            let pat = escape_like_pattern(&raw_q.to_ascii_lowercase());
            bind_values.push(SqlValue::Text(pat));
            let p = bind_values.len();
            ctes.push(format!(
                "q_threads AS MATERIALIZED (\
                 SELECT DISTINCT mq.thread_id \
                 FROM messages mq \
                 WHERE mq.mailbox_id = ?1 AND (\
                     LOWER(mq.subject) LIKE ?{p} ESCAPE '\\' \
                     OR LOWER(mq.from_addr) LIKE ?{p} ESCAPE '\\' \
                     OR LOWER(mq.text_body) LIKE ?{p} ESCAPE '\\' \
                     OR LOWER(mq.snippet) LIKE ?{p} ESCAPE '\\'\
                 ))"
            ));
            from_sql.push_str(" INNER JOIN q_threads qt ON qt.thread_id = vm.thread_id");
        }
    }

    if let Some(req_label) = resolved_label {
        bind_values.push(SqlValue::Text(req_label.to_string()));
        let p = bind_values.len();
        thread_where.push(format!(
            "EXISTS (SELECT 1 FROM visible_msgs v_lbl INNER JOIN message_labels ml ON ml.mailbox_id = ?1 AND ml.message_id = v_lbl.id WHERE v_lbl.thread_id = vm.thread_id AND ml.label_id = ?{p})"
        ));
    }

    if query.unread_only {
        bind_values.push(SqlValue::Text(LABEL_UNREAD.to_string()));
        let p = bind_values.len();
        thread_where.push(format!(
            "EXISTS (SELECT 1 FROM visible_msgs v_unr INNER JOIN message_labels ml ON ml.mailbox_id = ?1 AND ml.message_id = v_unr.id WHERE v_unr.thread_id = vm.thread_id AND ml.label_id = ?{p})"
        ));
    }

    let mut having_sql = String::new();
    if let Some((cursor_ts, cursor_id)) = cursor {
        bind_values.push(SqlValue::Integer(cursor_ts));
        let p_ts = bind_values.len();
        bind_values.push(SqlValue::Text(cursor_id));
        let p_id = bind_values.len();
        having_sql = format!(
            " HAVING (MAX(vm.internal_date_ms) < ?{p_ts} OR (MAX(vm.internal_date_ms) = ?{p_ts} AND vm.thread_id < ?{p_id}))"
        );
    }

    bind_values.push(SqlValue::Integer((limit + 1) as i64));
    let p_lim = bind_values.len();

    let where_sql = if thread_where.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", thread_where.join(" AND "))
    };
    let sql = format!(
        "WITH {} \
         SELECT vm.thread_id, MAX(vm.internal_date_ms) AS max_ts \
         {from_sql}{where_sql} \
         GROUP BY vm.thread_id{having_sql} \
         ORDER BY max_ts DESC, vm.thread_id DESC \
         LIMIT ?{p_lim}",
        ctes.join(", ")
    );
    (sql, bind_values)
}

// ============================================================================
// `MailStore` Implementation
// ============================================================================

#[async_trait]
impl MailStore for SqliteStore {
    fn backend_name(&self) -> &'static str {
        "sqlite"
    }

    fn mailbox_id(&self) -> &str {
        &self.mailbox_id
    }

    fn for_mailbox(&self, mailbox_id: &str) -> Arc<dyn MailStore> {
        let normalized = crate::config::normalize_mailbox_id(mailbox_id);
        let target = if normalized.is_empty() {
            self.mailbox_id.clone()
        } else {
            normalized
        };

        // Never block Tokio async worker threads here; `run_blocking` lazily seeds
        // unknown mailboxes on the blocking thread pool and propagates errors via `AppResult`.
        Arc::new(Self {
            pool: self.pool.clone(),
            mailbox_id: target,
            seeded_mailboxes: self.seeded_mailboxes.clone(),
        })
    }

    async fn list_mailbox_ids(&self) -> AppResult<Vec<String>> {
        self.run_blocking(|conn, _mb| {
            let mut stmt = conn
                .prepare(
                    "SELECT DISTINCT mailbox_id FROM meta
                     UNION
                     SELECT DISTINCT mailbox_id FROM settings
                     UNION
                     SELECT DISTINCT mailbox_id FROM inbox_rules
                     ORDER BY mailbox_id ASC",
                )
                .map_err(sql_err)?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(sql_err)?;
            let mut ids = std::collections::BTreeSet::new();
            for r in rows {
                let norm = crate::config::normalize_mailbox_id(&r.map_err(sql_err)?);
                if !norm.is_empty() {
                    ids.insert(norm);
                }
            }
            Ok(ids.into_iter().collect())
        })
        .await
    }

    async fn get_profile(&self, email_address: &str) -> AppResult<Profile> {
        let email = if email_address.trim().is_empty() {
            self.mailbox_id.clone()
        } else {
            email_address.to_string()
        };
        self.run_blocking(move |conn, mb| {
            let messages_total: i32 = conn
                .query_row(
                    "SELECT COUNT(*) FROM messages WHERE mailbox_id = ?1",
                    params![mb],
                    |row| row.get(0),
                )
                .map_err(sql_err)?;
            let threads_total: i32 = conn
                .query_row(
                    "SELECT COUNT(DISTINCT thread_id) FROM messages WHERE mailbox_id = ?1",
                    params![mb],
                    |row| row.get(0),
                )
                .map_err(sql_err)?;
            let history_id = read_current_history_id(conn, mb)?;
            Ok(Profile {
                email_address: email,
                messages_total,
                threads_total,
                history_id: history_id.to_string(),
            })
        })
        .await
    }

    async fn current_history_id(&self) -> AppResult<u64> {
        self.run_blocking(|conn, mb| read_current_history_id(conn, mb))
            .await
    }

    async fn list_history(&self, query: &HistoryListQuery) -> AppResult<HistoryListPage> {
        let query = query.clone();
        self.run_blocking(move |conn, mb| {
            if query.start_history_id == 0 {
                return Err(AppError::NotFound(
                    "Invalid startHistoryId: must be greater than 0".into(),
                ));
            }
            let current_hid = read_current_history_id(conn, mb)?;
            let cursor = parse_history_page_token(query.page_token.as_deref())?;
            let effective_cursor = cursor.filter(|(c_hid, _)| *c_hid > query.start_history_id);
            let max_results = if query.max_results == 0 {
                100
            } else {
                query.max_results.min(500)
            };

            let resolved_label_filter = match query.label_id.as_deref() {
                Some(l) if !l.trim().is_empty() => {
                    Some(resolve_existing_label_id(conn, mb, l)?.unwrap_or_else(|| l.to_string()))
                }
                _ => None,
            };

            let mut kind_filters: Vec<&'static str> = Vec::new();
            for k in &query.history_types {
                let s = history_kind_to_str(*k);
                if !kind_filters.contains(&s) {
                    kind_filters.push(s);
                }
            }
            let use_sql_limit = resolved_label_filter.is_none();
            let sql = build_sqlite_list_history_sql(
                effective_cursor.is_some(),
                kind_filters.len(),
                use_sql_limit,
            );

            let mut sql_params: Vec<SqlValue> = Vec::new();
            sql_params.push(SqlValue::Text(mb.to_string()));
            if let Some((c_hid, c_id)) = effective_cursor {
                sql_params.push(SqlValue::Integer(c_hid.min(i64::MAX as u64) as i64));
                sql_params.push(SqlValue::Integer(c_id.min(i64::MAX as u64) as i64));
            } else {
                sql_params.push(SqlValue::Integer(
                    query.start_history_id.min(i64::MAX as u64) as i64,
                ));
            }
            for kind_str in &kind_filters {
                sql_params.push(SqlValue::Text((*kind_str).to_string()));
            }
            if use_sql_limit {
                sql_params.push(SqlValue::Integer((max_results + 1) as i64));
            }

            let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(sql_params.iter()), |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, String>(8)?,
                    ))
                })
                .map_err(sql_err)?;

            let mut matched: Vec<(u64, u64, StoredHistoryEntry)> = Vec::new();
            for row in rows {
                let (
                    row_id,
                    hid,
                    kind_str,
                    message_id,
                    thread_id,
                    labels_json,
                    ctx_json,
                    upstream_gmail_id,
                    source,
                ) = row.map_err(sql_err)?;
                let kind = str_to_history_kind(&kind_str)?;
                if !query.history_types.is_empty() && !query.history_types.contains(&kind) {
                    continue;
                }
                let label_ids: Vec<String> = serde_json::from_str(&labels_json).unwrap_or_default();
                let ctx_labels: Vec<String> = serde_json::from_str(&ctx_json).unwrap_or_default();
                if let Some(ref filter_lid) = resolved_label_filter
                    && !label_ids.contains(filter_lid)
                    && !ctx_labels.contains(filter_lid)
                {
                    continue;
                }
                let norm_hid = hid.max(1) as u64;
                let norm_id = row_id.max(1) as u64;
                matched.push((
                    norm_hid,
                    norm_id,
                    StoredHistoryEntry {
                        history_id: norm_hid,
                        kind,
                        message_id,
                        thread_id,
                        label_ids,
                        upstream_gmail_id,
                        source,
                    },
                ));
                if matched.len() > max_results {
                    break;
                }
            }

            let has_more = matched.len() > max_results;
            if has_more {
                matched.truncate(max_results);
            }
            let next_page_token = if has_more {
                matched
                    .last()
                    .map(|(hid, row_id, _)| format_history_page_token(*hid, *row_id))
            } else {
                None
            };
            let entries = matched.into_iter().map(|(_, _, e)| e).collect();

            Ok(HistoryListPage {
                entries,
                next_page_token,
                current_history_id: current_hid,
            })
        })
        .await
    }

    async fn insert_message(&self, input: NewMessageInput) -> AppResult<StoredMessage> {
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let msg = insert_message_tx(&tx, mb, input)?;
            tx.commit().map_err(sql_err)?;
            Ok(msg)
        })
        .await
    }

    async fn get_message(&self, id: &str) -> AppResult<Option<StoredMessage>> {
        let id = id.to_string();
        self.run_blocking(move |conn, mb| load_message_by_id(conn, mb, &id))
            .await
    }

    async fn list_messages(&self, query: &MessageListQuery) -> AppResult<MessageListPage> {
        let query = query.clone();
        self.run_blocking(move |conn, mb| {
            let max_results = if query.max_results == 0 {
                100
            } else {
                query.max_results.min(500)
            };
            let offset = parse_offset_token(query.page_token.as_deref())?;
            let raw_q = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty());

            // Fast SQL path when no Gmail `q=` operator requires in-Rust evaluation:
            // push label filtering, COUNT(*), LIMIT/OFFSET, and BLOB-free projection into SQL.
            if raw_q.is_none() {
                let resolved_labels = resolve_label_filter_ids(conn, mb, &query.label_ids)?;
                let explicit_spam_trash = has_spam_or_trash_label(&resolved_labels);
                let effective_include_spam_trash = query.include_spam_trash || explicit_spam_trash;

                let mut where_sql = String::from("m.mailbox_id = ?1");
                let mut bind_values: Vec<SqlValue> = vec![SqlValue::Text(mb.to_string())];

                if !effective_include_spam_trash {
                    bind_values.push(SqlValue::Text(LABEL_TRASH.to_string()));
                    let p1 = bind_values.len();
                    bind_values.push(SqlValue::Text(LABEL_SPAM.to_string()));
                    let p2 = bind_values.len();
                    where_sql.push_str(&format!(
                        " AND NOT EXISTS (SELECT 1 FROM message_labels ml_ex WHERE ml_ex.mailbox_id = m.mailbox_id AND ml_ex.message_id = m.id AND ml_ex.label_id IN (?{p1}, ?{p2}))"
                    ));
                }

                for resolved in &resolved_labels {
                    bind_values.push(SqlValue::Text(resolved.clone()));
                    let p = bind_values.len();
                    where_sql.push_str(&format!(
                        " AND EXISTS (SELECT 1 FROM message_labels ml_in WHERE ml_in.mailbox_id = m.mailbox_id AND ml_in.message_id = m.id AND ml_in.label_id = ?{p})"
                    ));
                }

                let count_sql = format!("SELECT COUNT(*) FROM messages m WHERE {where_sql}");
                let total_i64: i64 = conn
                    .query_row(
                        &count_sql,
                        rusqlite::params_from_iter(bind_values.iter()),
                        |row| row.get(0),
                    )
                    .map_err(sql_err)?;
                let total = total_i64.max(0) as usize;

                if offset >= total {
                    return Ok(MessageListPage {
                        messages: Vec::new(),
                        next_page_token: None,
                        result_size_estimate: total.min(u32::MAX as usize) as u32,
                    });
                }

                bind_values.push(SqlValue::Integer(max_results as i64));
                let p_lim = bind_values.len();
                bind_values.push(SqlValue::Integer(
                    i64::try_from(offset).unwrap_or(i64::MAX),
                ));
                let p_off = bind_values.len();

                let page_sql = format!(
                    "SELECT {MESSAGE_SUMMARY_COLUMNS} FROM messages m WHERE {where_sql} \
                     ORDER BY m.internal_date_ms DESC, m.id DESC LIMIT ?{p_lim} OFFSET ?{p_off}"
                );
                let mut stmt = conn.prepare(&page_sql).map_err(sql_err)?;
                let rows = stmt
                    .query_map(
                        rusqlite::params_from_iter(bind_values.iter()),
                        message_summary_from_row,
                    )
                    .map_err(sql_err)?;
                let mut page_msgs = Vec::new();
                for r in rows {
                    page_msgs.push(r.map_err(sql_err)?);
                }

                let ids: Vec<String> = page_msgs.iter().map(|m| m.id.clone()).collect();
                let mut label_map = load_labels_for_messages(conn, mb, &ids)?;
                for m in &mut page_msgs {
                    m.label_ids = label_map.remove(&m.id).unwrap_or_default();
                }

                let next_offset = offset.saturating_add(page_msgs.len());
                let next_page_token = (next_offset < total).then(|| next_offset.to_string());
                return Ok(MessageListPage {
                    messages: page_msgs,
                    next_page_token,
                    result_size_estimate: total.min(u32::MAX as usize) as u32,
                });
            }

            let all = load_all_messages_filtered(
                conn,
                mb,
                &query.label_ids,
                query.include_spam_trash,
                raw_q,
            )?;
            let total = all.len();
            let page_msgs: Vec<StoredMessage> =
                all.into_iter().skip(offset).take(max_results).collect();
            let next_offset = offset.saturating_add(page_msgs.len());
            let next_page_token = (next_offset < total).then(|| next_offset.to_string());
            Ok(MessageListPage {
                messages: page_msgs,
                next_page_token,
                result_size_estimate: total.min(u32::MAX as usize) as u32,
            })
        })
        .await
    }

    async fn modify_message_labels(
        &self,
        id: &str,
        add_labels: &[String],
        remove_labels: &[String],
    ) -> AppResult<StoredMessage> {
        let id = id.to_string();
        let add_labels = add_labels.to_vec();
        let remove_labels = remove_labels.to_vec();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let mut resolved_add = Vec::with_capacity(add_labels.len());
            for l in &add_labels {
                let lid = resolve_existing_label_id(&tx, mb, l)?
                    .ok_or_else(|| AppError::BadRequest(format!("Label not found: {l}")))?;
                resolved_add.push(lid);
            }
            let mut resolved_remove = Vec::with_capacity(remove_labels.len());
            for l in &remove_labels {
                if let Some(lid) = resolve_existing_label_id(&tx, mb, l)? {
                    resolved_remove.push(lid);
                }
            }
            let msg =
                modify_message_labels_resolved_tx(&tx, mb, &id, &resolved_add, &resolved_remove)?;
            tx.commit().map_err(sql_err)?;
            Ok(msg)
        })
        .await
    }

    async fn batch_modify_labels(
        &self,
        ids: &[String],
        add_labels: &[String],
        remove_labels: &[String],
    ) -> AppResult<()> {
        let ids = ids.to_vec();
        let add_labels = add_labels.to_vec();
        let remove_labels = remove_labels.to_vec();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let mut resolved_add = Vec::with_capacity(add_labels.len());
            for l in &add_labels {
                let lid = resolve_existing_label_id(&tx, mb, l)?
                    .ok_or_else(|| AppError::BadRequest(format!("Label not found: {l}")))?;
                resolved_add.push(lid);
            }
            let mut resolved_remove = Vec::with_capacity(remove_labels.len());
            for l in &remove_labels {
                if let Some(lid) = resolve_existing_label_id(&tx, mb, l)? {
                    resolved_remove.push(lid);
                }
            }
            for id in &ids {
                if load_message_by_id(&tx, mb, id)?.is_some() {
                    modify_message_labels_resolved_tx(
                        &tx,
                        mb,
                        id,
                        &resolved_add,
                        &resolved_remove,
                    )?;
                }
            }
            tx.commit().map_err(sql_err)?;
            Ok(())
        })
        .await
    }

    async fn trash_message(&self, id: &str) -> AppResult<StoredMessage> {
        self.modify_message_labels(id, &[LABEL_TRASH.to_string()], &[LABEL_INBOX.to_string()])
            .await
    }

    async fn untrash_message(&self, id: &str) -> AppResult<StoredMessage> {
        self.modify_message_labels(id, &[], &[LABEL_TRASH.to_string()])
            .await
    }

    async fn delete_message(&self, id: &str) -> AppResult<bool> {
        let id = id.to_string();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let deleted = delete_message_tx(&tx, mb, &id)?.is_some();
            tx.commit().map_err(sql_err)?;
            Ok(deleted)
        })
        .await
    }

    async fn batch_delete_messages(&self, ids: &[String]) -> AppResult<()> {
        let ids = ids.to_vec();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            for id in &ids {
                delete_message_tx(&tx, mb, id)?;
            }
            tx.commit().map_err(sql_err)?;
            Ok(())
        })
        .await
    }

    async fn get_attachment(
        &self,
        message_id: &str,
        attachment_id: &str,
    ) -> AppResult<Option<StoredAttachment>> {
        let message_id = message_id.to_string();
        let attachment_id = attachment_id.to_string();
        self.run_blocking(move |conn, mb| {
            conn.query_row(
                "SELECT id, message_id, part_id, filename, content_type, content_id, size_bytes, data
                 FROM attachments
                 WHERE mailbox_id = ?1 AND message_id = ?2 AND id = ?3",
                params![mb, message_id, attachment_id],
                |row| {
                    Ok(StoredAttachment {
                        id: row.get(0)?,
                        message_id: row.get(1)?,
                        part_id: row.get(2)?,
                        filename: row.get(3)?,
                        content_type: row.get(4)?,
                        content_id: row.get(5)?,
                        size_bytes: row.get::<_, i64>(6)?.max(0) as u64,
                        data: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(sql_err)
        })
        .await
    }

    async fn list_attachment_meta(&self, message_id: &str) -> AppResult<Vec<AttachmentMeta>> {
        let message_id = message_id.to_string();
        self.run_blocking(move |conn, mb| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, part_id, filename, content_type, size_bytes
                     FROM attachments
                     WHERE mailbox_id = ?1 AND message_id = ?2
                     ORDER BY part_id ASC, id ASC",
                )
                .map_err(sql_err)?;
            let rows = stmt
                .query_map(params![mb, message_id], |row| {
                    let part_id: String = row.get(1)?;
                    Ok(AttachmentMeta {
                        id: row.get(0)?,
                        part_id: (!part_id.is_empty()).then_some(part_id),
                        filename: row.get(2)?,
                        content_type: row.get(3)?,
                        size_bytes: row.get::<_, i64>(4)?.max(0) as u64,
                    })
                })
                .map_err(sql_err)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(sql_err)?);
            }
            Ok(out)
        })
        .await
    }

    async fn list_threads(&self, query: &MessageListQuery) -> AppResult<ThreadListPage> {
        let query = query.clone();
        self.run_blocking(move |conn, mb| {
            let max_results = if query.max_results == 0 {
                100
            } else {
                query.max_results.min(500)
            };
            let offset = parse_offset_token(query.page_token.as_deref())?;

            let parsed_q = match query.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => Some(parse_query_with_labels(conn, mb, raw)?),
                None => None,
            };

            let required_labels = resolve_label_filter_ids(conn, mb, &query.label_ids)?;
            let explicit_spam_trash = has_spam_or_trash_label(&required_labels);
            let effective_include_spam_trash = query.include_spam_trash
                || explicit_spam_trash
                || parsed_q.as_ref().is_some_and(|pq| pq.include_spam_trash);

            // Fast SQL path when no Gmail `q=` query requires in-Rust evaluation:
            // push GROUP BY thread_id, label EXISTS filters, COUNT(*), and LIMIT/OFFSET into SQL.
            if parsed_q.is_none() {
                let mut bind_values: Vec<SqlValue> = vec![SqlValue::Text(mb.to_string())];
                let mut visible_where = String::from("m.mailbox_id = ?1");
                if !effective_include_spam_trash {
                    bind_values.push(SqlValue::Text(LABEL_TRASH.to_string()));
                    let p1 = bind_values.len();
                    bind_values.push(SqlValue::Text(LABEL_SPAM.to_string()));
                    let p2 = bind_values.len();
                    visible_where.push_str(&format!(
                        " AND NOT EXISTS (SELECT 1 FROM message_labels ml_ex WHERE ml_ex.mailbox_id = m.mailbox_id AND ml_ex.message_id = m.id AND ml_ex.label_id IN (?{p1}, ?{p2}))"
                    ));
                }

                let mut thread_where = Vec::new();
                for req in &required_labels {
                    bind_values.push(SqlValue::Text(req.clone()));
                    let p = bind_values.len();
                    thread_where.push(format!(
                        "EXISTS (SELECT 1 FROM visible_msgs v2 INNER JOIN message_labels ml ON ml.mailbox_id = ?1 AND ml.message_id = v2.id WHERE v2.thread_id = vm.thread_id AND ml.label_id = ?{p})"
                    ));
                }
                let thread_where_sql = if thread_where.is_empty() {
                    String::new()
                } else {
                    format!(" WHERE {}", thread_where.join(" AND "))
                };

                let cte = format!(
                    "WITH visible_msgs AS (SELECT m.id, m.thread_id, m.internal_date_ms FROM messages m WHERE {visible_where})"
                );

                let count_sql = format!(
                    "{cte} SELECT COUNT(*) FROM (SELECT vm.thread_id FROM visible_msgs vm{thread_where_sql} GROUP BY vm.thread_id)"
                );
                let total_i64: i64 = conn
                    .query_row(
                        &count_sql,
                        rusqlite::params_from_iter(bind_values.iter()),
                        |row| row.get(0),
                    )
                    .map_err(sql_err)?;
                let total = total_i64.max(0) as usize;

                if offset >= total {
                    return Ok(ThreadListPage {
                        threads: Vec::new(),
                        next_page_token: None,
                        result_size_estimate: total.min(u32::MAX as usize) as u32,
                    });
                }

                bind_values.push(SqlValue::Integer(max_results as i64));
                let p_lim = bind_values.len();
                bind_values.push(SqlValue::Integer(
                    i64::try_from(offset).unwrap_or(i64::MAX),
                ));
                let p_off = bind_values.len();

                let page_sql = format!(
                    "{cte} SELECT vm.thread_id, MAX(vm.internal_date_ms) AS max_ts \
                     FROM visible_msgs vm{thread_where_sql} \
                     GROUP BY vm.thread_id \
                     ORDER BY max_ts DESC, vm.thread_id DESC \
                     LIMIT ?{p_lim} OFFSET ?{p_off}"
                );
                let mut stmt = conn.prepare(&page_sql).map_err(sql_err)?;
                let rows = stmt
                    .query_map(rusqlite::params_from_iter(bind_values.iter()), |row| {
                        row.get::<_, String>(0)
                    })
                    .map_err(sql_err)?;
                let mut page_thread_ids = Vec::new();
                for r in rows {
                    page_thread_ids.push(r.map_err(sql_err)?);
                }

                let mut by_thread = load_messages_for_threads_summary(
                    conn,
                    mb,
                    &page_thread_ids,
                    effective_include_spam_trash,
                )?;
                let mut page = Vec::with_capacity(page_thread_ids.len());
                for tid in page_thread_ids {
                    let msgs = by_thread.remove(&tid).unwrap_or_default();
                    let snippet = msgs.last().map(|m| m.snippet.clone()).unwrap_or_default();
                    let history_id = msgs.iter().map(|m| m.history_id).max().unwrap_or(1);
                    page.push(StoredThreadDetail {
                        id: tid,
                        snippet,
                        history_id,
                        messages: msgs,
                    });
                }

                let next_offset = offset.saturating_add(page.len());
                let next_page_token = (next_offset < total).then(|| next_offset.to_string());
                return Ok(ThreadListPage {
                    threads: page,
                    next_page_token,
                    result_size_estimate: total.min(u32::MAX as usize) as u32,
                });
            }

            // Gmail `q=` path: push SQL-friendly predicates (FTS5, filename EXISTS on
            // attachments, from/to/cc/bcc/subject/date/size/has:attachment/is:*) into SQL
            // without loading `raw_rfc2822` or `html_body`, run exact Rust post-filtering
            // to collect matching `thread_id`s, then batch-load full visible thread messages.
            let mut from_sql = String::from("FROM messages m");
            let mut where_sql = String::from("m.mailbox_id = ?1");
            let mut bind_values: Vec<SqlValue> = vec![SqlValue::Text(mb.to_string())];
            let cte_sql = parsed_q.as_ref().and_then(|pq| {
                append_sqlite_search_pushdown(pq, &mut from_sql, &mut where_sql, &mut bind_values)
            });
            if !effective_include_spam_trash {
                bind_values.push(SqlValue::Text(LABEL_TRASH.to_string()));
                let p1 = bind_values.len();
                bind_values.push(SqlValue::Text(LABEL_SPAM.to_string()));
                let p2 = bind_values.len();
                where_sql.push_str(&format!(
                    " AND NOT EXISTS (SELECT 1 FROM message_labels ml_ex WHERE ml_ex.mailbox_id = m.mailbox_id AND ml_ex.message_id = m.id AND ml_ex.label_id IN (?{p1}, ?{p2}))"
                ));
            }
            let cte_prefix = cte_sql.map(|c| format!("{c} ")).unwrap_or_default();
            let sql = format!(
                "{cte_prefix}SELECT {MESSAGE_SUMMARY_COLUMNS} {from_sql} WHERE {where_sql} \
                 ORDER BY m.internal_date_ms DESC, m.id DESC"
            );
            let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
            let rows = stmt
                .query_map(
                    rusqlite::params_from_iter(bind_values.iter()),
                    message_summary_from_row,
                )
                .map_err(sql_err)?;
            let mut candidate_msgs = Vec::new();
            for r in rows {
                candidate_msgs.push(r.map_err(sql_err)?);
            }
            let cand_ids: Vec<String> = candidate_msgs.iter().map(|m| m.id.clone()).collect();
            let mut label_map = load_labels_for_messages(conn, mb, &cand_ids)?;
            for m in &mut candidate_msgs {
                m.label_ids = label_map.remove(&m.id).unwrap_or_default();
            }

            let att_map = if parsed_q
                .as_ref()
                .is_some_and(crate::search::query_uses_filename)
            {
                Some(load_attachment_filenames_for_messages(conn, mb, &cand_ids)?)
            } else {
                None
            };

            let mut matched_thread_set = HashSet::new();
            let mut matched_thread_ids = Vec::new();
            for msg in &candidate_msgs {
                if matched_thread_set.contains(&msg.thread_id) {
                    continue;
                }
                let matched = match parsed_q {
                    Some(ref pq) => {
                        let names = att_map
                            .as_ref()
                            .map(|map| map.get(&msg.id).map(Vec::as_slice).unwrap_or(&[]));
                        crate::search::matches_message_with_attachments(pq, msg, names)
                    }
                    None => true,
                };
                if matched && matched_thread_set.insert(msg.thread_id.clone()) {
                    matched_thread_ids.push(msg.thread_id.clone());
                }
            }

            if matched_thread_ids.is_empty() {
                return Ok(ThreadListPage {
                    threads: Vec::new(),
                    next_page_token: None,
                    result_size_estimate: 0,
                });
            }

            let by_thread = load_messages_for_threads_summary(
                conn,
                mb,
                &matched_thread_ids,
                effective_include_spam_trash,
            )?;

            let mut matching_threads: Vec<(i64, StoredThreadDetail)> = Vec::new();
            for (tid, msgs) in by_thread {
                if !required_labels.is_empty() {
                    let thread_labels: HashSet<&String> =
                        msgs.iter().flat_map(|m| m.label_ids.iter()).collect();
                    if !required_labels
                        .iter()
                        .all(|req| thread_labels.contains(req))
                    {
                        continue;
                    }
                }

                let max_ts = msgs.iter().map(|m| m.internal_date_ms).max().unwrap_or(0);
                let snippet = msgs.last().map(|m| m.snippet.clone()).unwrap_or_default();
                let history_id = msgs.iter().map(|m| m.history_id).max().unwrap_or(1);
                matching_threads.push((
                    max_ts,
                    StoredThreadDetail {
                        id: tid,
                        snippet,
                        history_id,
                        messages: msgs,
                    },
                ));
            }

            matching_threads.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.id.cmp(&a.1.id)));
            let total = matching_threads.len();
            let page: Vec<StoredThreadDetail> = matching_threads
                .into_iter()
                .skip(offset)
                .take(max_results)
                .map(|(_, t)| t)
                .collect();
            let next_offset = offset.saturating_add(page.len());
            let next_page_token = (next_offset < total).then(|| next_offset.to_string());

            Ok(ThreadListPage {
                threads: page,
                next_page_token,
                result_size_estimate: total.min(u32::MAX as usize) as u32,
            })
        })
        .await
    }

    async fn get_thread(&self, thread_id: &str) -> AppResult<Option<StoredThreadDetail>> {
        let thread_id = thread_id.to_string();
        self.run_blocking(move |conn, mb| load_thread_detail_conn(conn, mb, &thread_id))
            .await
    }

    async fn get_threads_metadata(
        &self,
        thread_ids: &[String],
    ) -> AppResult<HashMap<String, Vec<StoredMessage>>> {
        if thread_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let thread_ids = thread_ids.to_vec();
        self.run_blocking(move |conn, mb| load_messages_for_threads_metadata(conn, mb, &thread_ids))
            .await
    }

    async fn modify_thread_labels(
        &self,
        thread_id: &str,
        add_labels: &[String],
        remove_labels: &[String],
    ) -> AppResult<StoredThreadDetail> {
        let thread_id = thread_id.to_string();
        let add_labels = add_labels.to_vec();
        let remove_labels = remove_labels.to_vec();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let mut stmt = tx
                .prepare("SELECT id FROM messages WHERE mailbox_id = ?1 AND thread_id = ?2 ORDER BY internal_date_ms ASC, id ASC")
                .map_err(sql_err)?;
            let msg_ids: Vec<String> = stmt
                .query_map(params![mb, &thread_id], |row| row.get(0))
                .map_err(sql_err)?
                .collect::<Result<_, _>>()
                .map_err(sql_err)?;
            drop(stmt);

            if msg_ids.is_empty() {
                return Err(AppError::NotFound(format!("Thread not found: {thread_id}")));
            }

            let mut resolved_add = Vec::with_capacity(add_labels.len());
            for l in &add_labels {
                let lid = resolve_existing_label_id(&tx, mb, l)?
                    .ok_or_else(|| AppError::BadRequest(format!("Label not found: {l}")))?;
                resolved_add.push(lid);
            }
            let mut resolved_remove = Vec::with_capacity(remove_labels.len());
            for l in &remove_labels {
                if let Some(lid) = resolve_existing_label_id(&tx, mb, l)? {
                    resolved_remove.push(lid);
                }
            }

            for mid in &msg_ids {
                modify_message_labels_resolved_tx(&tx, mb, mid, &resolved_add, &resolved_remove)?;
            }

            let detail = load_thread_detail_conn(&tx, mb, &thread_id)?
                .ok_or_else(|| AppError::NotFound(format!("Thread not found: {thread_id}")))?;
            tx.commit().map_err(sql_err)?;
            Ok(detail)
        })
        .await
    }

    async fn trash_thread(&self, thread_id: &str) -> AppResult<StoredThreadDetail> {
        self.modify_thread_labels(
            thread_id,
            &[LABEL_TRASH.to_string()],
            &[LABEL_INBOX.to_string()],
        )
        .await
    }

    async fn untrash_thread(&self, thread_id: &str) -> AppResult<StoredThreadDetail> {
        self.modify_thread_labels(thread_id, &[], &[LABEL_TRASH.to_string()])
            .await
    }

    async fn delete_thread(&self, thread_id: &str) -> AppResult<bool> {
        let thread_id = thread_id.to_string();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let mut stmt = tx
                .prepare("SELECT id FROM messages WHERE mailbox_id = ?1 AND thread_id = ?2")
                .map_err(sql_err)?;
            let msg_ids: Vec<String> = stmt
                .query_map(params![mb, &thread_id], |row| row.get(0))
                .map_err(sql_err)?
                .collect::<Result<_, _>>()
                .map_err(sql_err)?;
            drop(stmt);

            if msg_ids.is_empty() {
                return Ok(false);
            }
            for mid in &msg_ids {
                delete_message_tx(&tx, mb, mid)?;
            }
            tx.execute(
                "DELETE FROM thread_annotations WHERE mailbox_id = ?1 AND thread_id = ?2",
                params![mb, &thread_id],
            )
            .map_err(sql_err)?;
            tx.execute(
                "DELETE FROM snoozed_threads WHERE mailbox_id = ?1 AND thread_id = ?2",
                params![mb, &thread_id],
            )
            .map_err(sql_err)?;
            tx.commit().map_err(sql_err)?;
            Ok(true)
        })
        .await
    }

    async fn list_labels(&self) -> AppResult<Vec<StoredLabel>> {
        self.run_blocking(|conn, mb| {
            let mut stmt = conn.prepare(SQLITE_LIST_LABELS_SQL).map_err(sql_err)?;
            let rows = stmt
                .query_map(params![mb, LABEL_UNREAD], label_from_row)
                .map_err(sql_err)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(sql_err)?);
            }
            Ok(out)
        })
        .await
    }

    async fn get_label(&self, id: &str) -> AppResult<Option<StoredLabel>> {
        let id = id.to_string();
        self.run_blocking(move |conn, mb| load_label_with_counts(conn, mb, &id))
            .await
    }

    async fn create_label(&self, input: NewLabelInput) -> AppResult<StoredLabel> {
        self.run_blocking(move |conn, mb| {
            let name = input.name.trim().to_string();
            if name.is_empty() {
                return Err(AppError::BadRequest("Label name cannot be empty".into()));
            }
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;

            let conflict: Option<String> = tx
                .query_row(
                    "SELECT id FROM labels WHERE mailbox_id = ?1 AND (name = ?2 COLLATE NOCASE OR id = ?2)",
                    params![mb, &name],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_err)?;
            if conflict.is_some() {
                return Err(AppError::Conflict(format!("Label already exists: {name}")));
            }

            let id = format!("Label_{}", &new_hex_id()[..8]);
            let uv = alloc_uid_validity(&tx, mb)?;
            let msg_vis = input
                .message_list_visibility
                .unwrap_or_else(|| "show".to_string());
            let lbl_vis = input
                .label_list_visibility
                .unwrap_or_else(|| "labelShow".to_string());
            let (color_text, color_bg) = match input.color {
                Some(ref c) => (
                    Some(c.text_color.as_str()),
                    Some(c.background_color.as_str()),
                ),
                None => (None, None),
            };

            tx.execute(
                "INSERT INTO labels (
                    mailbox_id, id, name, label_type, message_list_visibility, label_list_visibility,
                    color_text, color_background, uid_validity, uid_next, upstream_label_id
                 ) VALUES (?1, ?2, ?3, 'user', ?4, ?5, ?6, ?7, ?8, 1, ?9)",
                params![
                    mb,
                    &id,
                    &name,
                    &msg_vis,
                    &lbl_vis,
                    color_text,
                    color_bg,
                    uv as i64,
                    &input.upstream_label_id
                ],
            )
            .map_err(sql_err)?;

            let created = load_label_with_counts(&tx, mb, &id)?
                .ok_or_else(|| AppError::Storage("Failed to load created label".into()))?;
            tx.commit().map_err(sql_err)?;
            Ok(created)
        })
        .await
    }

    async fn update_label(
        &self,
        id: &str,
        input: UpdateLabelInput,
        full_replace: bool,
    ) -> AppResult<StoredLabel> {
        let id = id.to_string();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let existing = load_label_with_counts(&tx, mb, &id)?
                .ok_or_else(|| AppError::NotFound(format!("Label not found: {id}")))?;
            if existing.label_type == "system" || is_system_label(&existing.id) {
                return Err(AppError::BadRequest(format!(
                    "Cannot modify system label: {id}"
                )));
            }

            let new_name = match input.name {
                Some(ref n) => {
                    let trimmed = n.trim();
                    if trimmed.is_empty() {
                        return Err(AppError::BadRequest("Label name cannot be empty".into()));
                    }
                    let conflict: Option<String> = tx
                        .query_row(
                            "SELECT id FROM labels WHERE mailbox_id = ?1 AND (name = ?2 COLLATE NOCASE OR id = ?2) AND id != ?3",
                            params![mb, trimmed, &id],
                            |row| row.get(0),
                        )
                        .optional()
                        .map_err(sql_err)?;
                    if conflict.is_some() {
                        return Err(AppError::Conflict(format!(
                            "Label name already exists: {trimmed}"
                        )));
                    }
                    trimmed.to_string()
                }
                None => existing.name.clone(),
            };

            let (msg_vis, lbl_vis, color) = if full_replace {
                (
                    input.message_list_visibility,
                    input.label_list_visibility,
                    input.color,
                )
            } else {
                (
                    input.message_list_visibility.or(existing.message_list_visibility),
                    input.label_list_visibility.or(existing.label_list_visibility),
                    input.color.or(existing.color),
                )
            };

            let (color_text, color_bg) = match color {
                Some(ref c) => (Some(c.text_color.as_str()), Some(c.background_color.as_str())),
                None => (None, None),
            };

            tx.execute(
                "UPDATE labels
                 SET name = ?1, message_list_visibility = ?2, label_list_visibility = ?3,
                     color_text = ?4, color_background = ?5
                 WHERE mailbox_id = ?6 AND id = ?7",
                params![new_name, msg_vis, lbl_vis, color_text, color_bg, mb, &id],
            )
            .map_err(sql_err)?;

            let updated = load_label_with_counts(&tx, mb, &id)?
                .ok_or_else(|| AppError::NotFound(format!("Label not found: {id}")))?;
            tx.commit().map_err(sql_err)?;
            Ok(updated)
        })
        .await
    }

    async fn delete_label(&self, id: &str) -> AppResult<()> {
        let id = id.to_string();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let existing = load_label_with_counts(&tx, mb, &id)?
                .ok_or_else(|| AppError::NotFound(format!("Label not found: {id}")))?;
            if existing.label_type == "system" || is_system_label(&existing.id) {
                return Err(AppError::BadRequest(format!(
                    "Cannot delete system label: {id}"
                )));
            }

            // Record LabelRemoved history events for messages carrying this label
            let mut stmt = tx
                .prepare(
                    "SELECT m.id, m.thread_id, m.upstream_gmail_id
                     FROM message_labels ml
                     INNER JOIN messages m ON m.mailbox_id = ml.mailbox_id AND m.id = ml.message_id
                     WHERE ml.mailbox_id = ?1 AND ml.label_id = ?2",
                )
                .map_err(sql_err)?;
            let affected: Vec<(String, String, Option<String>)> = stmt
                .query_map(params![mb, &id], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .map_err(sql_err)?
                .collect::<Result<_, _>>()
                .map_err(sql_err)?;
            drop(stmt);

            for (mid, tid, up_id) in affected {
                let ctx = load_message_labels(&tx, mb, &mid)?;
                let hid = bump_history_id(&tx, mb)?;
                tx.execute(
                    "UPDATE messages SET history_id = ?1 WHERE mailbox_id = ?2 AND id = ?3",
                    params![hid as i64, mb, &mid],
                )
                .map_err(sql_err)?;
                record_history_event(
                    &tx,
                    mb,
                    hid,
                    HistoryEventKind::LabelRemoved,
                    &mid,
                    &tid,
                    std::slice::from_ref(&id),
                    &ctx,
                    up_id.as_deref(),
                    HISTORY_SOURCE_LOCAL,
                )?;
            }

            tx.execute(
                "DELETE FROM labels WHERE mailbox_id = ?1 AND id = ?2",
                params![mb, &id],
            )
            .map_err(sql_err)?;
            tx.commit().map_err(sql_err)?;
            Ok(())
        })
        .await
    }

    async fn upsert_upstream_label(&self, input: NewLabelInput) -> AppResult<StoredLabel> {
        self.run_blocking(move |conn, mb| {
            let name = input.name.trim().to_string();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;

            // 1. Check upstream_label_id
            if let Some(ref ulid) = input.upstream_label_id
                && !ulid.trim().is_empty()
            {
                if is_system_label(ulid.trim())
                    && let Some(sys) = load_label_with_counts(&tx, mb, ulid.trim())?
                {
                    tx.commit().map_err(sql_err)?;
                    return Ok(sys);
                }
                if let Some(existing_id) = tx
                    .query_row(
                        "SELECT id FROM labels WHERE mailbox_id = ?1 AND upstream_label_id = ?2",
                        params![mb, ulid.trim()],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()
                    .map_err(sql_err)?
                {
                    if !name.is_empty() {
                        tx.execute(
                            "UPDATE labels SET name = ?1 WHERE mailbox_id = ?2 AND id = ?3 AND label_type = 'user'",
                            params![&name, mb, &existing_id],
                        )
                        .map_err(sql_err)?;
                    }
                    let lbl = load_label_with_counts(&tx, mb, &existing_id)?
                        .ok_or_else(|| AppError::Storage("Failed to load upstream label".into()))?;
                    tx.commit().map_err(sql_err)?;
                    return Ok(lbl);
                }
            }

            // 2. Check by existing id or case-insensitive name
            if !name.is_empty()
                && let Some(existing_id) = resolve_existing_label_id(&tx, mb, &name)?
            {
                let existing = load_label_with_counts(&tx, mb, &existing_id)?
                    .ok_or_else(|| AppError::Storage("Failed to load existing label".into()))?;
                if existing.label_type == "system" {
                    tx.commit().map_err(sql_err)?;
                    return Ok(existing);
                }
                if input.upstream_label_id.is_some() && existing.upstream_label_id.is_none() {
                    tx.execute(
                        "UPDATE labels SET upstream_label_id = ?1 WHERE mailbox_id = ?2 AND id = ?3",
                        params![&input.upstream_label_id, mb, &existing_id],
                    )
                    .map_err(sql_err)?;
                }
                let updated = load_label_with_counts(&tx, mb, &existing_id)?
                    .ok_or_else(|| AppError::Storage("Failed to load updated label".into()))?;
                tx.commit().map_err(sql_err)?;
                return Ok(updated);
            }

            if name.is_empty() {
                return Err(AppError::BadRequest("Label name cannot be empty".into()));
            }

            // 3. Create new user label
            let id = format!("Label_{}", &new_hex_id()[..8]);
            let uv = alloc_uid_validity(&tx, mb)?;
            let msg_vis = input
                .message_list_visibility
                .unwrap_or_else(|| "show".to_string());
            let lbl_vis = input
                .label_list_visibility
                .unwrap_or_else(|| "labelShow".to_string());
            let (color_text, color_bg) = match input.color {
                Some(ref c) => (
                    Some(c.text_color.as_str()),
                    Some(c.background_color.as_str()),
                ),
                None => (None, None),
            };
            tx.execute(
                "INSERT INTO labels (
                    mailbox_id, id, name, label_type, message_list_visibility, label_list_visibility,
                    color_text, color_background, uid_validity, uid_next, upstream_label_id
                 ) VALUES (?1, ?2, ?3, 'user', ?4, ?5, ?6, ?7, ?8, 1, ?9)",
                params![
                    mb,
                    &id,
                    &name,
                    &msg_vis,
                    &lbl_vis,
                    color_text,
                    color_bg,
                    uv as i64,
                    &input.upstream_label_id
                ],
            )
            .map_err(sql_err)?;
            let created = load_label_with_counts(&tx, mb, &id)?
                .ok_or_else(|| AppError::Storage("Failed to load created upstream label".into()))?;
            tx.commit().map_err(sql_err)?;
            Ok(created)
        })
        .await
    }

    async fn list_drafts(&self, query: &MessageListQuery) -> AppResult<DraftListPage> {
        let query = query.clone();
        self.run_blocking(move |conn, mb| {
            let max_results = if query.max_results == 0 {
                100
            } else {
                query.max_results.min(500)
            };
            let offset = parse_offset_token(query.page_token.as_deref())?;
            let parsed_q = match query.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => Some(parse_query_with_labels(conn, mb, raw)?),
                None => None,
            };
            let effective_include_spam_trash = query.include_spam_trash
                || parsed_q.as_ref().is_some_and(|pq| pq.include_spam_trash);

            let mut bind_values: Vec<SqlValue> = vec![SqlValue::Text(mb.to_string())];
            let mut where_sql = String::from("d.mailbox_id = ?1");
            if !effective_include_spam_trash {
                bind_values.push(SqlValue::Text(LABEL_TRASH.to_string()));
                let p1 = bind_values.len();
                bind_values.push(SqlValue::Text(LABEL_SPAM.to_string()));
                let p2 = bind_values.len();
                where_sql.push_str(&format!(
                    " AND NOT EXISTS (SELECT 1 FROM message_labels ml_ex WHERE ml_ex.mailbox_id = m.mailbox_id AND ml_ex.message_id = m.id AND ml_ex.label_id IN (?{p1}, ?{p2}))"
                ));
            }

            if parsed_q.is_none() {
                let count_sql = format!(
                    "SELECT COUNT(*) FROM drafts d \
                     INNER JOIN messages m ON m.mailbox_id = d.mailbox_id AND m.id = d.message_id \
                     WHERE {where_sql}"
                );
                let total_i64: i64 = conn
                    .query_row(
                        &count_sql,
                        rusqlite::params_from_iter(bind_values.iter()),
                        |row| row.get(0),
                    )
                    .map_err(sql_err)?;
                let total = total_i64.max(0) as usize;

                if offset >= total {
                    return Ok(DraftListPage {
                        drafts: Vec::new(),
                        next_page_token: None,
                        result_size_estimate: total.min(u32::MAX as usize) as u32,
                    });
                }

                bind_values.push(SqlValue::Integer(max_results as i64));
                let p_lim = bind_values.len();
                bind_values.push(SqlValue::Integer(
                    i64::try_from(offset).unwrap_or(i64::MAX),
                ));
                let p_off = bind_values.len();

                let page_sql = format!(
                    "SELECT d.id AS draft_id, d.updated_at_ms, {MESSAGE_SUMMARY_COLUMNS} \
                     FROM drafts d \
                     INNER JOIN messages m ON m.mailbox_id = d.mailbox_id AND m.id = d.message_id \
                     WHERE {where_sql} \
                     ORDER BY d.updated_at_ms DESC, d.id DESC \
                     LIMIT ?{p_lim} OFFSET ?{p_off}"
                );
                let mut stmt = conn.prepare(&page_sql).map_err(sql_err)?;
                let rows = stmt
                    .query_map(rusqlite::params_from_iter(bind_values.iter()), |row| {
                        let draft_id: String = row.get("draft_id")?;
                        let updated_ms: i64 = row.get("updated_at_ms")?;
                        let msg = message_summary_from_row(row)?;
                        Ok((draft_id, updated_ms, msg))
                    })
                    .map_err(sql_err)?;

                let mut raw = Vec::new();
                for r in rows {
                    raw.push(r.map_err(sql_err)?);
                }
                let msg_ids: Vec<String> = raw.iter().map(|(_, _, m)| m.id.clone()).collect();
                let mut label_map = load_labels_for_messages(conn, mb, &msg_ids)?;

                let page: Vec<StoredDraft> = raw
                    .into_iter()
                    .map(|(draft_id, updated_ms, mut msg)| {
                        msg.label_ids = label_map.remove(&msg.id).unwrap_or_default();
                        StoredDraft {
                            id: draft_id,
                            message: msg,
                            updated_at: DateTime::from_timestamp_millis(updated_ms)
                                .unwrap_or_else(Utc::now),
                        }
                    })
                    .collect();

                let next_offset = offset.saturating_add(page.len());
                let next_page_token = (next_offset < total).then(|| next_offset.to_string());
                return Ok(DraftListPage {
                    drafts: page,
                    next_page_token,
                    result_size_estimate: total.min(u32::MAX as usize) as u32,
                });
            }

            let mut from_sql = String::from(
                "FROM drafts d INNER JOIN messages m ON m.mailbox_id = d.mailbox_id AND m.id = d.message_id",
            );
            let cte_sql = parsed_q.as_ref().and_then(|pq| {
                append_sqlite_search_pushdown(pq, &mut from_sql, &mut where_sql, &mut bind_values)
            });
            let cte_prefix = cte_sql.map(|c| format!("{c} ")).unwrap_or_default();
            let sql = format!(
                "{cte_prefix}SELECT d.id AS draft_id, d.updated_at_ms, {MESSAGE_SUMMARY_COLUMNS} \
                 {from_sql} \
                 WHERE {where_sql} \
                 ORDER BY d.updated_at_ms DESC, d.id DESC"
            );
            let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(bind_values.iter()), |row| {
                    let draft_id: String = row.get("draft_id")?;
                    let updated_ms: i64 = row.get("updated_at_ms")?;
                    let msg = message_summary_from_row(row)?;
                    Ok((draft_id, updated_ms, msg))
                })
                .map_err(sql_err)?;

            let mut raw = Vec::new();
            for r in rows {
                raw.push(r.map_err(sql_err)?);
            }
            let msg_ids: Vec<String> = raw.iter().map(|(_, _, m)| m.id.clone()).collect();
            let mut label_map = load_labels_for_messages(conn, mb, &msg_ids)?;
            let att_map = if parsed_q
                .as_ref()
                .is_some_and(crate::search::query_uses_filename)
            {
                Some(load_attachment_filenames_for_messages(conn, mb, &msg_ids)?)
            } else {
                None
            };

            let mut drafts = Vec::new();
            for (draft_id, updated_ms, mut msg) in raw {
                msg.label_ids = label_map.remove(&msg.id).unwrap_or_default();
                if let Some(ref pq) = parsed_q {
                    let names = att_map
                        .as_ref()
                        .map(|map| map.get(&msg.id).map(Vec::as_slice).unwrap_or(&[]));
                    if !crate::search::matches_message_with_attachments(pq, &msg, names) {
                        continue;
                    }
                }
                drafts.push(StoredDraft {
                    id: draft_id,
                    message: msg,
                    updated_at: DateTime::from_timestamp_millis(updated_ms)
                        .unwrap_or_else(Utc::now),
                });
            }

            let total = drafts.len();
            let page: Vec<StoredDraft> =
                drafts.into_iter().skip(offset).take(max_results).collect();
            let next_offset = offset.saturating_add(page.len());
            let next_page_token = (next_offset < total).then(|| next_offset.to_string());

            Ok(DraftListPage {
                drafts: page,
                next_page_token,
                result_size_estimate: total.min(u32::MAX as usize) as u32,
            })
        })
        .await
    }

    async fn get_draft(&self, id: &str) -> AppResult<Option<StoredDraft>> {
        let id = id.to_string();
        self.run_blocking(move |conn, mb| {
            let row: Option<(String, i64)> = conn
                .query_row(
                    "SELECT message_id, updated_at_ms FROM drafts WHERE mailbox_id = ?1 AND id = ?2",
                    params![mb, &id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(sql_err)?;
            let Some((message_id, updated_ms)) = row else {
                return Ok(None);
            };
            let Some(message) = load_message_by_id(conn, mb, &message_id)? else {
                return Ok(None);
            };
            Ok(Some(StoredDraft {
                id,
                message,
                updated_at: DateTime::from_timestamp_millis(updated_ms).unwrap_or_else(Utc::now),
            }))
        })
        .await
    }

    async fn create_draft(&self, mut message: NewMessageInput) -> AppResult<StoredDraft> {
        if !message.label_ids.iter().any(|l| l == LABEL_DRAFT) {
            message.label_ids.push(LABEL_DRAFT.to_string());
        }
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let stored_msg = insert_message_tx(&tx, mb, message)?;
            let draft_id = format!("r{}", new_hex_id());
            let now = Utc::now();
            tx.execute(
                "INSERT INTO drafts (mailbox_id, id, message_id, updated_at_ms) VALUES (?1, ?2, ?3, ?4)",
                params![mb, &draft_id, &stored_msg.id, now.timestamp_millis()],
            )
            .map_err(sql_err)?;
            tx.commit().map_err(sql_err)?;
            Ok(StoredDraft {
                id: draft_id,
                message: stored_msg,
                updated_at: now,
            })
        })
        .await
    }

    async fn update_draft(
        &self,
        draft_id: &str,
        mut message: NewMessageInput,
    ) -> AppResult<StoredDraft> {
        let draft_id = draft_id.to_string();
        if !message.label_ids.iter().any(|l| l == LABEL_DRAFT) {
            message.label_ids.push(LABEL_DRAFT.to_string());
        }
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let old_msg_id: String = tx
                .query_row(
                    "SELECT message_id FROM drafts WHERE mailbox_id = ?1 AND id = ?2",
                    params![mb, &draft_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_err)?
                .ok_or_else(|| AppError::NotFound(format!("Draft not found: {draft_id}")))?;

            // Insert replacement message BEFORE deleting old message so ON DELETE CASCADE won't drop the draft row.
            let new_msg = insert_message_tx(&tx, mb, message)?;
            let now = Utc::now();
            tx.execute(
                "UPDATE drafts SET message_id = ?1, updated_at_ms = ?2 WHERE mailbox_id = ?3 AND id = ?4",
                params![&new_msg.id, now.timestamp_millis(), mb, &draft_id],
            )
            .map_err(sql_err)?;
            delete_message_tx(&tx, mb, &old_msg_id)?;

            tx.commit().map_err(sql_err)?;
            Ok(StoredDraft {
                id: draft_id,
                message: new_msg,
                updated_at: now,
            })
        })
        .await
    }

    async fn delete_draft(&self, draft_id: &str) -> AppResult<bool> {
        let draft_id = draft_id.to_string();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let msg_id: Option<String> = tx
                .query_row(
                    "SELECT message_id FROM drafts WHERE mailbox_id = ?1 AND id = ?2",
                    params![mb, &draft_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_err)?;
            let Some(msg_id) = msg_id else {
                return Ok(false);
            };
            tx.execute(
                "DELETE FROM drafts WHERE mailbox_id = ?1 AND id = ?2",
                params![mb, &draft_id],
            )
            .map_err(sql_err)?;
            delete_message_tx(&tx, mb, &msg_id)?;
            tx.commit().map_err(sql_err)?;
            Ok(true)
        })
        .await
    }

    async fn search_messages_ai(&self, query: &AiSearchQuery) -> AppResult<AiMessagePage> {
        let query = query.clone();
        self.run_blocking(move |conn, mb| {
            let limit = if query.limit == 0 {
                20
            } else {
                query.limit.min(100)
            };
            let cursor = match query.cursor.as_deref() {
                Some(c) if !c.trim().is_empty() => Some(decode_keyset_cursor(c.trim())?),
                _ => None,
            };

            let resolved_labels = resolve_label_filter_ids(conn, mb, &query.labels)?;
            let explicit_spam_trash = has_spam_or_trash_label(&resolved_labels);
            let effective_include_spam_trash = query.include_spam_trash || explicit_spam_trash;

            let mut sql = format!("SELECT {MESSAGE_SEARCH_COLUMNS} FROM messages m");
            let mut bind_values: Vec<SqlValue> = vec![SqlValue::Text(mb.to_string())];
            let mut where_clauses: Vec<String> = vec!["m.mailbox_id = ?1".to_string()];

            if let Some(ref raw_q) = query.q {
                let trimmed = raw_q.trim();
                if !trimmed.is_empty() {
                    if let Some(fts_query) = build_fts5_query(trimmed) {
                        sql.push_str(
                            " INNER JOIN messages_fts f ON f.mailbox_id = m.mailbox_id AND f.message_id = m.id",
                        );
                        bind_values.push(SqlValue::Text(fts_query));
                        let p = bind_values.len();
                        where_clauses.push(format!("messages_fts MATCH ?{p}"));
                    } else {
                        let like_pat = escape_like_pattern(&trimmed.to_ascii_lowercase());
                        bind_values.push(SqlValue::Text(like_pat));
                        let p = bind_values.len();
                        where_clauses.push(format!(
                            "(LOWER(m.subject) LIKE ?{p} ESCAPE '\\' OR LOWER(m.from_addr) LIKE ?{p} ESCAPE '\\' OR LOWER(m.to_addrs_json) LIKE ?{p} ESCAPE '\\' OR LOWER(m.cc_addrs_json) LIKE ?{p} ESCAPE '\\' OR LOWER(m.text_body) LIKE ?{p} ESCAPE '\\' OR LOWER(m.snippet) LIKE ?{p} ESCAPE '\\')"
                        ));
                    }
                }
            }

            if !effective_include_spam_trash {
                bind_values.push(SqlValue::Text(LABEL_TRASH.to_string()));
                let p1 = bind_values.len();
                bind_values.push(SqlValue::Text(LABEL_SPAM.to_string()));
                let p2 = bind_values.len();
                where_clauses.push(format!(
                    "NOT EXISTS (SELECT 1 FROM message_labels ml_ex WHERE ml_ex.mailbox_id = m.mailbox_id AND ml_ex.message_id = m.id AND ml_ex.label_id IN (?{p1}, ?{p2}))"
                ));
            }

            for lid in &resolved_labels {
                bind_values.push(SqlValue::Text(lid.clone()));
                let p = bind_values.len();
                where_clauses.push(format!(
                    "EXISTS (SELECT 1 FROM message_labels ml_in WHERE ml_in.mailbox_id = m.mailbox_id AND ml_in.message_id = m.id AND ml_in.label_id = ?{p})"
                ));
            }

            if let Some(want_unread) = query.unread {
                bind_values.push(SqlValue::Text(LABEL_UNREAD.to_string()));
                let p = bind_values.len();
                if want_unread {
                    where_clauses.push(format!(
                        "EXISTS (SELECT 1 FROM message_labels ml_unr WHERE ml_unr.mailbox_id = m.mailbox_id AND ml_unr.message_id = m.id AND ml_unr.label_id = ?{p})"
                    ));
                } else {
                    where_clauses.push(format!(
                        "NOT EXISTS (SELECT 1 FROM message_labels ml_unr WHERE ml_unr.mailbox_id = m.mailbox_id AND ml_unr.message_id = m.id AND ml_unr.label_id = ?{p})"
                    ));
                }
            }

            if let Some(ref tid) = query.thread_id
                && !tid.trim().is_empty()
            {
                bind_values.push(SqlValue::Text(tid.trim().to_string()));
                let p = bind_values.len();
                where_clauses.push(format!("m.thread_id = ?{p}"));
            }

            if let Some(ref from_filter) = query.from
                && !from_filter.trim().is_empty()
            {
                bind_values.push(SqlValue::Text(escape_like_pattern(
                    &from_filter.trim().to_ascii_lowercase(),
                )));
                let p = bind_values.len();
                where_clauses.push(format!("LOWER(m.from_addr) LIKE ?{p} ESCAPE '\\'"));
            }

            if let Some(ref to_filter) = query.to
                && !to_filter.trim().is_empty()
            {
                bind_values.push(SqlValue::Text(escape_like_pattern(
                    &to_filter.trim().to_ascii_lowercase(),
                )));
                let p = bind_values.len();
                where_clauses.push(format!("LOWER(m.to_addrs_json) LIKE ?{p} ESCAPE '\\'"));
            }

            if let Some(after) = query.after {
                bind_values.push(SqlValue::Integer(after.timestamp_millis()));
                let p = bind_values.len();
                where_clauses.push(format!("m.internal_date_ms >= ?{p}"));
            }

            if let Some(before) = query.before {
                bind_values.push(SqlValue::Integer(before.timestamp_millis()));
                let p = bind_values.len();
                where_clauses.push(format!("m.internal_date_ms <= ?{p}"));
            }

            if let Some(has_att) = query.has_attachment {
                bind_values.push(SqlValue::Integer(if has_att { 1 } else { 0 }));
                let p = bind_values.len();
                where_clauses.push(format!("m.has_attachments = ?{p}"));
            }

            if let Some((cursor_ts, cursor_id)) = cursor {
                bind_values.push(SqlValue::Integer(cursor_ts));
                let p_ts = bind_values.len();
                bind_values.push(SqlValue::Text(cursor_id));
                let p_id = bind_values.len();
                where_clauses.push(format!(
                    "(m.internal_date_ms < ?{p_ts} OR (m.internal_date_ms = ?{p_ts} AND m.id < ?{p_id}))"
                ));
            }

            if !where_clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&where_clauses.join(" AND "));
            }
            bind_values.push(SqlValue::Integer((limit + 1) as i64));
            let p_lim = bind_values.len();
            sql.push_str(&format!(
                " ORDER BY m.internal_date_ms DESC, m.id DESC LIMIT ?{p_lim}"
            ));

            let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
            let rows = stmt
                .query_map(
                    rusqlite::params_from_iter(bind_values.iter()),
                    message_search_from_row,
                )
                .map_err(sql_err)?;
            let mut messages = Vec::new();
            for r in rows {
                messages.push(r.map_err(sql_err)?);
            }

            let has_more = messages.len() > limit;
            if has_more {
                messages.truncate(limit);
            }

            let ids: Vec<String> = messages.iter().map(|m| m.id.clone()).collect();
            let mut label_map = load_labels_for_messages(conn, mb, &ids)?;
            for m in &mut messages {
                m.label_ids = label_map.remove(&m.id).unwrap_or_default();
            }

            let next_cursor = if has_more {
                messages
                    .last()
                    .map(|m| encode_keyset_cursor(m.internal_date_ms, &m.id))
            } else {
                None
            };

            Ok(AiMessagePage {
                messages,
                next_cursor,
                has_more,
            })
        })
        .await
    }

    async fn list_thread_summaries(&self, query: &AiThreadQuery) -> AppResult<AiThreadPage> {
        let query = query.clone();
        self.run_blocking(move |conn, mb| {
            let limit = if query.limit == 0 {
                20
            } else {
                query.limit.min(100)
            };
            let cursor = match query.cursor.as_deref() {
                Some(c) if !c.trim().is_empty() => Some(decode_keyset_cursor(c.trim())?),
                _ => None,
            };

            let resolved_label = match query.label.as_deref() {
                Some(l) if !l.trim().is_empty() => {
                    Some(resolve_existing_label_id(conn, mb, l)?.unwrap_or_else(|| l.to_string()))
                }
                _ => None,
            };
            let explicit_spam_trash = resolved_label.as_deref().is_some_and(|l| {
                l.eq_ignore_ascii_case(LABEL_TRASH) || l.eq_ignore_ascii_case(LABEL_SPAM)
            });
            let effective_include_spam_trash = query.include_spam_trash || explicit_spam_trash;

            let (sql, bind_values) = build_sqlite_list_thread_summaries_query(
                mb,
                &query,
                resolved_label.as_deref(),
                effective_include_spam_trash,
                cursor,
                limit,
            );

            let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(bind_values.iter()), |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })
                .map_err(sql_err)?;
            let mut page_threads: Vec<(String, i64)> = Vec::new();
            for r in rows {
                page_threads.push(r.map_err(sql_err)?);
            }

            let has_more = page_threads.len() > limit;
            if has_more {
                page_threads.truncate(limit);
            }

            if page_threads.is_empty() {
                return Ok(AiThreadPage {
                    threads: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                });
            }

            let thread_ids: Vec<String> = page_threads.iter().map(|(tid, _)| tid.clone()).collect();
            let mut by_thread = load_messages_for_threads_summary(
                conn,
                mb,
                &thread_ids,
                effective_include_spam_trash,
            )?;
            let mut ann_map = load_thread_annotations_for_ids(conn, mb, &thread_ids)?;

            let mut threads = Vec::with_capacity(page_threads.len());
            for (tid, _) in &page_threads {
                let msgs = by_thread.remove(tid).unwrap_or_default();
                let annotation = ann_map.remove(tid);
                threads.push(build_thread_summary(tid, &msgs, annotation));
            }

            let next_cursor = if has_more {
                page_threads
                    .last()
                    .map(|(tid, ts)| encode_keyset_cursor(*ts, tid))
            } else {
                None
            };

            Ok(AiThreadPage {
                threads,
                next_cursor,
                has_more,
            })
        })
        .await
    }

    async fn triage_thread(&self, thread_id: &str, patch: &TriagePatch) -> AppResult<TriageResult> {
        let detail = self
            .modify_thread_labels(thread_id, &patch.add_labels, &patch.remove_labels)
            .await?;
        let affected_message_ids: Vec<String> =
            detail.messages.iter().map(|m| m.id.clone()).collect();
        let mut label_set = HashSet::new();
        for m in &detail.messages {
            for l in &m.label_ids {
                label_set.insert(l.clone());
            }
        }
        let mut labels: Vec<String> = label_set.into_iter().collect();
        labels.sort();
        Ok(TriageResult {
            thread_id: detail.id,
            affected_message_ids,
            labels,
        })
    }

    async fn get_thread_annotation(&self, thread_id: &str) -> AppResult<Option<ThreadAnnotation>> {
        let thread_id = thread_id.to_string();
        self.run_blocking(move |conn, mb| load_thread_annotation_conn(conn, mb, &thread_id))
            .await
    }

    async fn get_thread_annotations(
        &self,
        thread_ids: &[String],
    ) -> AppResult<HashMap<String, ThreadAnnotation>> {
        if thread_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let thread_ids = thread_ids.to_vec();
        self.run_blocking(move |conn, mb| load_thread_annotations_for_ids(conn, mb, &thread_ids))
            .await
    }

    async fn upsert_thread_annotation(
        &self,
        thread_id: &str,
        annotation: &ThreadAnnotation,
    ) -> AppResult<ThreadAnnotation> {
        let mut stored = annotation.clone();
        stored.thread_id = thread_id.to_string();
        stored.due_at = stored.due_at.map(truncate_to_millis);
        stored.updated_at = truncate_to_millis(stored.updated_at);
        self.run_blocking(move |conn, mb| {
            upsert_thread_annotation_conn(conn, mb, &stored)?;
            Ok(stored)
        })
        .await
    }

    async fn patch_thread_annotation(
        &self,
        thread_id: &str,
        patch: &ThreadAnnotationPatch,
        updated_by: Option<&str>,
    ) -> AppResult<ThreadAnnotation> {
        let thread_id = thread_id.to_string();
        let patch = patch.clone();
        let updated_by = updated_by.map(ToString::to_string);
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let existing = load_thread_annotation_conn(&tx, mb, &thread_id)?;
            let merged = apply_thread_annotation_patch(
                existing,
                &thread_id,
                &patch,
                updated_by.as_deref(),
                Utc::now(),
            );
            upsert_thread_annotation_conn(&tx, mb, &merged)?;
            tx.commit().map_err(sql_err)?;
            Ok(merged)
        })
        .await
    }

    async fn delete_thread_annotation(&self, thread_id: &str) -> AppResult<()> {
        let thread_id = thread_id.to_string();
        self.run_blocking(move |conn, mb| {
            conn.execute(
                "DELETE FROM thread_annotations WHERE mailbox_id = ?1 AND thread_id = ?2",
                params![mb, &thread_id],
            )
            .map_err(sql_err)?;
            Ok(())
        })
        .await
    }

    async fn find_message_by_resend_id(&self, resend_id: &str) -> AppResult<Option<StoredMessage>> {
        let resend_id = resend_id.to_string();
        self.run_blocking(move |conn, mb| {
            let id: Option<String> = conn
                .query_row(
                    "SELECT id FROM messages WHERE mailbox_id = ?1 AND resend_id = ?2 LIMIT 1",
                    params![mb, resend_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_err)?;
            match id {
                Some(mid) => load_message_by_id(conn, mb, &mid),
                None => Ok(None),
            }
        })
        .await
    }

    async fn find_message_by_rfc_message_id(
        &self,
        rfc822_message_id: &str,
    ) -> AppResult<Option<StoredMessage>> {
        let Some(norm) = normalize_rfc_message_id(rfc822_message_id) else {
            return Ok(None);
        };
        self.run_blocking(move |conn, mb| {
            let id: Option<String> = conn
                .query_row(
                    "SELECT id FROM messages WHERE mailbox_id = ?1 AND rfc822_message_id_norm = ?2 LIMIT 1",
                    params![mb, norm],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_err)?;
            match id {
                Some(mid) => load_message_by_id(conn, mb, &mid),
                None => Ok(None),
            }
        })
        .await
    }

    async fn record_delivery_status(
        &self,
        resend_id: &str,
        status: &str,
    ) -> AppResult<Option<StoredMessage>> {
        let resend_id = resend_id.to_string();
        let status = status.to_string();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let id: Option<String> = tx
                .query_row(
                    "SELECT id FROM messages WHERE mailbox_id = ?1 AND resend_id = ?2 LIMIT 1",
                    params![mb, &resend_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_err)?;
            let Some(mid) = id else {
                return Ok(None);
            };
            tx.execute(
                "UPDATE messages SET delivery_status = ?1 WHERE mailbox_id = ?2 AND id = ?3",
                params![&status, mb, &mid],
            )
            .map_err(sql_err)?;
            let msg = load_message_by_id(&tx, mb, &mid)?;
            tx.commit().map_err(sql_err)?;
            Ok(msg)
        })
        .await
    }

    async fn record_delivery_status_by_message_id(
        &self,
        message_id: &str,
        status: &str,
    ) -> AppResult<Option<StoredMessage>> {
        let message_id = message_id.to_string();
        let status = status.to_string();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let updated = tx
                .execute(
                    "UPDATE messages SET delivery_status = ?1 WHERE mailbox_id = ?2 AND id = ?3",
                    params![&status, mb, &message_id],
                )
                .map_err(sql_err)?;
            if updated == 0 {
                return Ok(None);
            }
            let msg = load_message_by_id(&tx, mb, &message_id)?;
            tx.commit().map_err(sql_err)?;
            Ok(msg)
        })
        .await
    }

    async fn imap_list_mailboxes(&self) -> AppResult<Vec<ImapMailboxInfo>> {
        self.run_blocking(|conn, mb| {
            // 1. Load all label metadata (system + user) in a single query.
            let mut label_stmt = conn
                .prepare(
                    "SELECT id, name, label_type, uid_validity, uid_next
                     FROM labels
                     WHERE mailbox_id = ?1
                     ORDER BY name ASC",
                )
                .map_err(sql_err)?;
            let label_rows: Vec<(String, String, String, i64, i64)> = label_stmt
                .query_map(params![mb], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })
                .map_err(sql_err)?
                .collect::<Result<_, _>>()
                .map_err(sql_err)?;
            drop(label_stmt);

            let mut label_meta: HashMap<String, (u32, u32)> = HashMap::with_capacity(label_rows.len());
            let mut user_labels: Vec<(String, String)> = Vec::new();
            for (id, name, label_type, uv, un) in label_rows {
                label_meta.insert(id.clone(), (uv.max(1) as u32, un.max(1) as u32));
                if label_type == "user" {
                    user_labels.push((id, name));
                }
            }

            // 2. Batch total, unseen, and RFC 822 size totals across every label in a single GROUP BY query.
            let mut counts_stmt = conn
                .prepare(
                    "SELECT ml.label_id,
                            COUNT(*) AS total,
                            SUM(CASE WHEN mu.message_id IS NOT NULL THEN 1 ELSE 0 END) AS unseen,
                            COALESCE(SUM(MAX(m.size_estimate, 0)), 0) AS total_size
                     FROM message_labels ml
                     INNER JOIN messages m
                        ON m.mailbox_id = ml.mailbox_id
                       AND m.id = ml.message_id
                     LEFT JOIN message_labels mu
                        ON mu.mailbox_id = ml.mailbox_id
                       AND mu.message_id = ml.message_id
                       AND mu.label_id = ?2
                     WHERE ml.mailbox_id = ?1
                     GROUP BY ml.label_id",
                )
                .map_err(sql_err)?;
            let mut label_counts: HashMap<String, (u32, u32, u64)> = HashMap::new();
            let count_rows = counts_stmt
                .query_map(params![mb, LABEL_UNREAD], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?.max(0) as u32,
                        row.get::<_, i64>(2)?.max(0) as u32,
                        row.get::<_, i64>(3)?.max(0) as u64,
                    ))
                })
                .map_err(sql_err)?;
            for r in count_rows {
                let (lid, total, unseen, total_size) = r.map_err(sql_err)?;
                label_counts.insert(lid, (total, unseen, total_size));
            }
            drop(counts_stmt);

            // 3. Load `[Gmail]/All Mail` UID metadata + total/unseen/size counts in a single query.
            let (all_uv, all_un, all_messages, all_unseen, all_size): (i64, i64, i64, i64, i64) =
                conn.query_row(
                    "SELECT im.uid_validity,
                            im.uid_next,
                            (SELECT COUNT(*) FROM messages m
                             WHERE m.mailbox_id = ?1
                               AND NOT EXISTS (
                                   SELECT 1 FROM message_labels ml
                                   WHERE ml.mailbox_id = m.mailbox_id AND ml.message_id = m.id AND ml.label_id IN (?3, ?4)
                               )),
                            (SELECT COUNT(*) FROM messages m
                             WHERE m.mailbox_id = ?1
                               AND EXISTS (
                                   SELECT 1 FROM message_labels mu
                                   WHERE mu.mailbox_id = m.mailbox_id AND mu.message_id = m.id AND mu.label_id = ?5
                               )
                               AND NOT EXISTS (
                                   SELECT 1 FROM message_labels ml
                                   WHERE ml.mailbox_id = m.mailbox_id AND ml.message_id = m.id AND ml.label_id IN (?3, ?4)
                               )),
                            (SELECT COALESCE(SUM(MAX(m.size_estimate, 0)), 0) FROM messages m
                             WHERE m.mailbox_id = ?1
                               AND NOT EXISTS (
                                   SELECT 1 FROM message_labels ml
                                   WHERE ml.mailbox_id = m.mailbox_id AND ml.message_id = m.id AND ml.label_id IN (?3, ?4)
                               ))
                     FROM imap_meta im
                     WHERE im.mailbox_id = ?1 AND im.mailbox_name = ?2",
                    params![mb, ALL_MAIL_MAILBOX, LABEL_TRASH, LABEL_SPAM, LABEL_UNREAD],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
                )
                .map_err(sql_err)?;

            let make_label_info = |id: &str, name: &str, special_use: Option<&str>| {
                let (uid_validity, uid_next) = label_meta.get(id).copied().unwrap_or((1, 1));
                let (messages, unseen, total_size_bytes) =
                    label_counts.get(id).copied().unwrap_or((0, 0, 0));
                ImapMailboxInfo {
                    name: name.to_string(),
                    label_id: Some(id.to_string()),
                    special_use: special_use.map(ToString::to_string),
                    uid_validity,
                    uid_next,
                    messages,
                    unseen,
                    total_size_bytes,
                }
            };

            let mut mailboxes = Vec::with_capacity(8 + user_labels.len());
            mailboxes.push(make_label_info(LABEL_INBOX, "INBOX", None));
            mailboxes.push(ImapMailboxInfo {
                name: ALL_MAIL_MAILBOX.to_string(),
                label_id: None,
                special_use: Some("\\All".to_string()),
                uid_validity: all_uv.max(1) as u32,
                uid_next: all_un.max(1) as u32,
                messages: all_messages.max(0) as u32,
                unseen: all_unseen.max(0) as u32,
                total_size_bytes: all_size.max(0) as u64,
            });
            mailboxes.push(make_label_info(LABEL_SENT, SENT_MAILBOX, Some("\\Sent")));
            mailboxes.push(make_label_info(LABEL_DRAFT, DRAFTS_MAILBOX, Some("\\Drafts")));
            mailboxes.push(make_label_info(LABEL_TRASH, TRASH_MAILBOX, Some("\\Trash")));
            mailboxes.push(make_label_info(LABEL_SPAM, SPAM_MAILBOX, Some("\\Junk")));
            mailboxes.push(make_label_info(
                LABEL_STARRED,
                STARRED_MAILBOX,
                Some("\\Flagged"),
            ));
            mailboxes.push(make_label_info(
                LABEL_IMPORTANT,
                IMPORTANT_MAILBOX,
                Some("\\Important"),
            ));

            for (id, name) in user_labels {
                mailboxes.push(make_label_info(&id, &name, None));
            }
            Ok(mailboxes)
        })
        .await
    }

    async fn imap_mailbox_info(&self, mailbox_name: &str) -> AppResult<Option<ImapMailboxInfo>> {
        let mailbox_name = mailbox_name.to_string();
        self.run_blocking(move |conn, mb| {
            let Some(resolved) = resolve_imap_mailbox(conn, mb, &mailbox_name)? else {
                return Ok(None);
            };
            Ok(Some(load_imap_mailbox_info_resolved(conn, mb, &resolved)?))
        })
        .await
    }

    async fn imap_total_storage_bytes(&self) -> AppResult<u64> {
        self.run_blocking(|conn, mb| {
            let total: i64 = conn
                .query_row(
                    "SELECT COALESCE(SUM(MAX(size_estimate, 0)), 0) FROM messages WHERE mailbox_id = ?1",
                    params![mb],
                    |row| row.get(0),
                )
                .map_err(sql_err)?;
            Ok(total.max(0) as u64)
        })
        .await
    }

    async fn imap_list_messages(&self, mailbox_name: &str) -> AppResult<Vec<ImapMessageEntry>> {
        let mailbox_name = mailbox_name.to_string();
        self.run_blocking(move |conn, mb| {
            let resolved = resolve_imap_mailbox(conn, mb, &mailbox_name)?
                .ok_or_else(|| AppError::NotFound(format!("Mailbox not found: {mailbox_name}")))?;
            load_imap_messages_resolved(conn, mb, &resolved)
        })
        .await
    }

    async fn imap_set_flags(
        &self,
        message_id: &str,
        is_seen: bool,
        is_flagged: bool,
        is_draft: bool,
        is_answered: bool,
        is_deleted: bool,
    ) -> AppResult<StoredMessage> {
        let message_id = message_id.to_string();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let Some(old_msg) = load_message_by_id(&tx, mb, &message_id)? else {
                return Err(AppError::NotFound(format!(
                    "Message not found: {message_id}"
                )));
            };
            let flags_changed =
                old_msg.is_answered != is_answered || old_msg.is_deleted != is_deleted;

            let mut add = Vec::new();
            let mut rem = Vec::new();
            if is_seen {
                rem.push(LABEL_UNREAD.to_string());
            } else {
                add.push(LABEL_UNREAD.to_string());
            }
            if is_flagged {
                add.push(LABEL_STARRED.to_string());
            } else {
                rem.push(LABEL_STARRED.to_string());
            }
            if is_draft {
                add.push(LABEL_DRAFT.to_string());
            } else {
                rem.push(LABEL_DRAFT.to_string());
            }

            tx.execute(
                "UPDATE messages SET is_answered = ?1, is_deleted = ?2 WHERE mailbox_id = ?3 AND id = ?4",
                params![
                    if is_answered { 1_i64 } else { 0_i64 },
                    if is_deleted { 1_i64 } else { 0_i64 },
                    mb,
                    &message_id
                ],
            )
            .map_err(sql_err)?;

            let mut msg = modify_message_labels_resolved_tx(&tx, mb, &message_id, &add, &rem)?;
            if flags_changed && msg.history_id == old_msg.history_id {
                let new_hid = bump_history_id(&tx, mb)?;
                tx.execute(
                    "UPDATE messages SET history_id = ?1 WHERE mailbox_id = ?2 AND id = ?3",
                    params![new_hid as i64, mb, &message_id],
                )
                .map_err(sql_err)?;
                msg.history_id = new_hid;
            }
            tx.commit().map_err(sql_err)?;
            Ok(msg)
        })
        .await
    }

    async fn imap_store_flags(
        &self,
        message_id: &str,
        action: ImapFlagAction,
        flags: ImapFlagSet,
        unchanged_since: Option<u64>,
    ) -> AppResult<ImapStoreFlagsOutcome> {
        let message_id = message_id.to_string();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let Some(old_msg) = load_message_by_id(&tx, mb, &message_id)? else {
                return Ok(ImapStoreFlagsOutcome::NotFound);
            };
            if let Some(limit) = unchanged_since
                && old_msg.history_id.max(1) > limit
            {
                return Ok(ImapStoreFlagsOutcome::Modified);
            }
            let next = flags.apply(ImapFlagSet::from_message(&old_msg), action);
            let flags_changed =
                old_msg.is_answered != next.answered || old_msg.is_deleted != next.deleted;

            let mut add = Vec::new();
            let mut rem = Vec::new();
            if next.seen {
                rem.push(LABEL_UNREAD.to_string());
            } else {
                add.push(LABEL_UNREAD.to_string());
            }
            if next.flagged {
                add.push(LABEL_STARRED.to_string());
            } else {
                rem.push(LABEL_STARRED.to_string());
            }
            if next.draft {
                add.push(LABEL_DRAFT.to_string());
            } else {
                rem.push(LABEL_DRAFT.to_string());
            }

            tx.execute(
                "UPDATE messages SET is_answered = ?1, is_deleted = ?2 WHERE mailbox_id = ?3 AND id = ?4",
                params![
                    if next.answered { 1_i64 } else { 0_i64 },
                    if next.deleted { 1_i64 } else { 0_i64 },
                    mb,
                    &message_id
                ],
            )
            .map_err(sql_err)?;

            let mut msg = modify_message_labels_resolved_tx(&tx, mb, &message_id, &add, &rem)?;
            if flags_changed && msg.history_id == old_msg.history_id {
                let new_hid = bump_history_id(&tx, mb)?;
                tx.execute(
                    "UPDATE messages SET history_id = ?1 WHERE mailbox_id = ?2 AND id = ?3",
                    params![new_hid as i64, mb, &message_id],
                )
                .map_err(sql_err)?;
                msg.history_id = new_hid;
            }
            tx.commit().map_err(sql_err)?;
            Ok(ImapStoreFlagsOutcome::Updated(Box::new(msg)))
        })
        .await
    }

    async fn imap_store_xgm_labels(
        &self,
        message_id: &str,
        action: ImapFlagAction,
        label_ids: &[String],
        unchanged_since: Option<u64>,
    ) -> AppResult<ImapStoreFlagsOutcome> {
        let message_id = message_id.to_string();
        let label_ids = label_ids.to_vec();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let Some(old_msg) = load_message_by_id(&tx, mb, &message_id)? else {
                return Ok(ImapStoreFlagsOutcome::NotFound);
            };
            if let Some(limit) = unchanged_since
                && old_msg.history_id.max(1) > limit
            {
                return Ok(ImapStoreFlagsOutcome::Modified);
            }
            let (add_labels, remove_labels) =
                compute_xgm_label_delta(&old_msg.label_ids, action, &label_ids);
            let mut resolved_add = Vec::with_capacity(add_labels.len());
            for l in &add_labels {
                let lid = resolve_existing_label_id(&tx, mb, l)?
                    .ok_or_else(|| AppError::BadRequest(format!("Label not found: {l}")))?;
                resolved_add.push(lid);
            }
            let mut resolved_remove = Vec::with_capacity(remove_labels.len());
            for l in &remove_labels {
                if let Some(lid) = resolve_existing_label_id(&tx, mb, l)? {
                    resolved_remove.push(lid);
                }
            }
            let msg = if resolved_add.is_empty() && resolved_remove.is_empty() {
                old_msg
            } else {
                modify_message_labels_resolved_tx(
                    &tx,
                    mb,
                    &message_id,
                    &resolved_add,
                    &resolved_remove,
                )?
            };
            tx.commit().map_err(sql_err)?;
            Ok(ImapStoreFlagsOutcome::Updated(Box::new(msg)))
        })
        .await
    }

    async fn imap_expunge(&self, mailbox_name: &str) -> AppResult<Vec<u32>> {
        let entries = self.imap_expunge_uids(mailbox_name, None).await?;
        Ok(entries.into_iter().map(|e| e.seq).collect())
    }

    async fn imap_expunge_uids(
        &self,
        mailbox_name: &str,
        uid_ranges: Option<&[(u32, u32)]>,
    ) -> AppResult<Vec<ImapExpungedEntry>> {
        let mailbox_name = mailbox_name.to_string();
        let uid_ranges = uid_ranges.map(|r| r.to_vec());
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let resolved = resolve_imap_mailbox(&tx, mb, &mailbox_name)?
                .ok_or_else(|| AppError::NotFound(format!("Mailbox not found: {mailbox_name}")))?;
            let entries = load_imap_messages_resolved(&tx, mb, &resolved)?;

            let mut expunged = Vec::new();
            for entry in entries {
                if !entry.is_deleted {
                    continue;
                }
                if let Some(ref ranges) = uid_ranges
                    && !ranges.iter().any(|&(lo, hi)| entry.uid >= lo && entry.uid <= hi)
                {
                    continue;
                }
                match &resolved {
                    ResolvedMailbox::Label { id, .. } if id == LABEL_TRASH => {
                        let attachment_ids = {
                            let mut stmt = tx
                                .prepare(
                                    "SELECT id FROM attachments WHERE mailbox_id = ?1 AND message_id = ?2 ORDER BY id ASC",
                                )
                                .map_err(sql_err)?;
                            let rows = stmt
                                .query_map(params![mb, &entry.message_id], |row| row.get::<_, String>(0))
                                .map_err(sql_err)?;
                            let mut ids = Vec::new();
                            for row in rows {
                                ids.push(row.map_err(sql_err)?);
                            }
                            ids
                        };
                        delete_message_tx(&tx, mb, &entry.message_id)?;
                        expunged.push(ImapExpungedEntry {
                            seq: entry.seq,
                            uid: entry.uid,
                            message_id: entry.message_id,
                            thread_id: entry.thread_id,
                            label_ids: entry.label_ids,
                            permanently_deleted: true,
                            attachment_ids,
                        });
                    }
                    ResolvedMailbox::AllMail => {
                        tx.execute(
                            "UPDATE messages SET is_deleted = 0 WHERE mailbox_id = ?1 AND id = ?2",
                            params![mb, &entry.message_id],
                        )
                        .map_err(sql_err)?;
                        modify_message_labels_resolved_tx(
                            &tx,
                            mb,
                            &entry.message_id,
                            &[LABEL_TRASH.to_string()],
                            &[LABEL_INBOX.to_string()],
                        )?;
                        expunged.push(ImapExpungedEntry {
                            seq: entry.seq,
                            uid: entry.uid,
                            message_id: entry.message_id,
                            thread_id: entry.thread_id,
                            label_ids: entry.label_ids,
                            permanently_deleted: false,
                            attachment_ids: Vec::new(),
                        });
                    }
                    ResolvedMailbox::Label { id, .. } => {
                        tx.execute(
                            "UPDATE messages SET is_deleted = 0 WHERE mailbox_id = ?1 AND id = ?2",
                            params![mb, &entry.message_id],
                        )
                        .map_err(sql_err)?;
                        modify_message_labels_resolved_tx(
                            &tx,
                            mb,
                            &entry.message_id,
                            &[LABEL_TRASH.to_string()],
                            std::slice::from_ref(id),
                        )?;
                        expunged.push(ImapExpungedEntry {
                            seq: entry.seq,
                            uid: entry.uid,
                            message_id: entry.message_id,
                            thread_id: entry.thread_id,
                            label_ids: entry.label_ids,
                            permanently_deleted: false,
                            attachment_ids: Vec::new(),
                        });
                    }
                }
            }
            tx.commit().map_err(sql_err)?;
            Ok(expunged)
        })
        .await
    }

    async fn imap_copy_or_move(
        &self,
        src_mailbox: &str,
        dst_mailbox: &str,
        message_ids: &[String],
        is_move: bool,
    ) -> AppResult<Vec<(u32, u32)>> {
        let src_mailbox = src_mailbox.to_string();
        let dst_mailbox = dst_mailbox.to_string();
        let message_ids = message_ids.to_vec();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let src = resolve_imap_mailbox(&tx, mb, &src_mailbox)?
                .ok_or_else(|| AppError::NotFound(format!("Mailbox not found: {src_mailbox}")))?;
            let dst = resolve_imap_mailbox(&tx, mb, &dst_mailbox)?
                .ok_or_else(|| AppError::NotFound(format!("Mailbox not found: {dst_mailbox}")))?;

            let same_mailbox = match (&src, &dst) {
                (ResolvedMailbox::AllMail, ResolvedMailbox::AllMail) => true,
                (
                    ResolvedMailbox::Label { id: a, .. },
                    ResolvedMailbox::Label { id: b, .. },
                ) => a == b,
                _ => false,
            };

            let src_entries = load_imap_messages_resolved(&tx, mb, &src)?;
            let src_uid_map: HashMap<String, u32> = src_entries
                .into_iter()
                .map(|e| (e.message_id, e.uid))
                .collect();

            let mut pairs = Vec::new();
            for mid in &message_ids {
                let Some(&src_uid) = src_uid_map.get(mid) else {
                    continue;
                };

                let mut add_labels = Vec::new();
                let mut remove_labels = Vec::new();

                match &dst {
                    ResolvedMailbox::AllMail => {
                        remove_labels.push(LABEL_TRASH.to_string());
                        remove_labels.push(LABEL_SPAM.to_string());
                    }
                    ResolvedMailbox::Label { id: dst_id, .. } => {
                        add_labels.push(dst_id.clone());
                    }
                }

                if is_move && !same_mailbox
                    && let ResolvedMailbox::Label { id: src_id, .. } = &src
                {
                    remove_labels.push(src_id.clone());
                }

                let updated_msg =
                    modify_message_labels_resolved_tx(&tx, mb, mid, &add_labels, &remove_labels)?;

                let dst_uid = match &dst {
                    ResolvedMailbox::AllMail => updated_msg.all_mail_uid,
                    ResolvedMailbox::Label { id: dst_id, .. } => tx
                        .query_row(
                            "SELECT imap_uid FROM message_labels WHERE mailbox_id = ?1 AND message_id = ?2 AND label_id = ?3",
                            params![mb, mid, dst_id],
                            |row| row.get::<_, i64>(0),
                        )
                        .map_err(sql_err)?
                        .max(1) as u32,
                };

                pairs.push((src_uid, dst_uid));
            }

            tx.commit().map_err(sql_err)?;
            Ok(pairs)
        })
        .await
    }

    async fn imap_append(
        &self,
        mailbox_name: &str,
        mut input: NewMessageInput,
    ) -> AppResult<(u32, u32, StoredMessage)> {
        let mailbox_name = mailbox_name.to_string();
        if input.source.trim().is_empty() {
            input.source = "imap_append".to_string();
        }
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let resolved = resolve_imap_mailbox(&tx, mb, &mailbox_name)?
                .ok_or_else(|| AppError::NotFound(format!("Mailbox not found: {mailbox_name}")))?;

            match &resolved {
                ResolvedMailbox::AllMail => {
                    input
                        .label_ids
                        .retain(|l| l != LABEL_TRASH && l != LABEL_SPAM);
                }
                ResolvedMailbox::Label { id, .. } => {
                    if !input.label_ids.iter().any(|l| l == id) {
                        input.label_ids.push(id.clone());
                    }
                }
            }

            let msg = insert_message_tx(&tx, mb, input)?;
            let (uid_validity, assigned_uid) = match &resolved {
                ResolvedMailbox::AllMail => {
                    let uv: i64 = tx
                        .query_row(
                            "SELECT uid_validity FROM imap_meta WHERE mailbox_id = ?1 AND mailbox_name = ?2",
                            params![mb, ALL_MAIL_MAILBOX],
                            |row| row.get(0),
                        )
                        .map_err(sql_err)?;
                    (uv.max(1) as u32, msg.all_mail_uid)
                }
                ResolvedMailbox::Label { id, .. } => {
                    let uv: i64 = tx
                        .query_row(
                            "SELECT uid_validity FROM labels WHERE mailbox_id = ?1 AND id = ?2",
                            params![mb, id],
                            |row| row.get(0),
                        )
                        .map_err(sql_err)?;
                    let uid: i64 = tx
                        .query_row(
                            "SELECT imap_uid FROM message_labels WHERE mailbox_id = ?1 AND message_id = ?2 AND label_id = ?3",
                            params![mb, &msg.id, id],
                            |row| row.get(0),
                        )
                        .map_err(sql_err)?;
                    (uv.max(1) as u32, uid.max(1) as u32)
                }
            };

            tx.commit().map_err(sql_err)?;
            Ok((uid_validity, assigned_uid, msg))
        })
        .await
    }

    async fn imap_vanished_uids(
        &self,
        mailbox_name: &str,
        since_modseq: u64,
    ) -> AppResult<Vec<u32>> {
        let mailbox_name = mailbox_name.to_string();
        self.run_blocking(move |conn, mb| {
            let resolved = resolve_imap_mailbox(conn, mb, &mailbox_name)?
                .ok_or_else(|| AppError::NotFound(format!("Mailbox not found: {mailbox_name}")))?;
            let mailbox_key = match &resolved {
                ResolvedMailbox::AllMail => ALL_MAIL_MAILBOX.to_string(),
                ResolvedMailbox::Label { id, .. } => id.clone(),
            };
            let mut stmt = conn
                .prepare(
                    "SELECT imap_uid FROM imap_expunged_uids
                     WHERE mailbox_id = ?1 AND mailbox_key = ?2 AND modseq > ?3
                     ORDER BY imap_uid ASC",
                )
                .map_err(sql_err)?;
            let rows = stmt
                .query_map(
                    params![mb, mailbox_key, since_modseq.min(i64::MAX as u64) as i64],
                    |row| Ok(row.get::<_, i64>(0)?.max(1) as u32),
                )
                .map_err(sql_err)?;
            let mut uids = Vec::new();
            for r in rows {
                uids.push(r.map_err(sql_err)?);
            }
            Ok(uids)
        })
        .await
    }

    async fn upsert_synced_message(&self, input: NewMessageInput) -> AppResult<UpsertOutcome> {
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;

            // 1. Match by upstream_gmail_id
            if let Some(ref ugid) = input.upstream_gmail_id
                && !ugid.trim().is_empty()
                && let Some(existing_id) = tx
                    .query_row(
                        "SELECT id FROM messages WHERE mailbox_id = ?1 AND upstream_gmail_id = ?2 LIMIT 1",
                        params![mb, ugid.trim()],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()
                    .map_err(sql_err)?
            {
                let existing = load_message_by_id(&tx, mb, &existing_id)?
                    .ok_or_else(|| AppError::Storage("Missing matched upstream message".into()))?;

                let mut desired_labels = Vec::new();
                let mut seen = HashSet::new();
                for raw_l in &input.label_ids {
                    let lid = ensure_label_exists_tx(&tx, mb, raw_l)?;
                    if seen.insert(lid.clone()) {
                        desired_labels.push(lid);
                    }
                }
                desired_labels.sort();

                let to_add: Vec<String> = desired_labels
                    .iter()
                    .filter(|l| !existing.label_ids.contains(l))
                    .cloned()
                    .collect();
                let to_remove: Vec<String> = existing
                    .label_ids
                    .iter()
                    .filter(|l| !desired_labels.contains(l))
                    .cloned()
                    .collect();

                let flags_changed = existing.is_answered != input.is_answered
                    || existing.is_deleted != input.is_deleted;
                let labels_changed = !to_add.is_empty() || !to_remove.is_empty();

                if flags_changed {
                    if !labels_changed {
                        let new_hid = bump_history_id(&tx, mb)?;
                        tx.execute(
                            "UPDATE messages SET is_answered = ?1, is_deleted = ?2, history_id = ?3 WHERE mailbox_id = ?4 AND id = ?5",
                            params![
                                if input.is_answered { 1_i64 } else { 0_i64 },
                                if input.is_deleted { 1_i64 } else { 0_i64 },
                                new_hid as i64,
                                mb,
                                &existing_id
                            ],
                        )
                        .map_err(sql_err)?;
                    } else {
                        tx.execute(
                            "UPDATE messages SET is_answered = ?1, is_deleted = ?2 WHERE mailbox_id = ?3 AND id = ?4",
                            params![
                                if input.is_answered { 1_i64 } else { 0_i64 },
                                if input.is_deleted { 1_i64 } else { 0_i64 },
                                mb,
                                &existing_id
                            ],
                        )
                        .map_err(sql_err)?;
                    }
                }

                if existing
                    .upstream_thread_id
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
                    && let Some(ref utid) = input.upstream_thread_id
                    && !utid.trim().is_empty()
                {
                    tx.execute(
                        "UPDATE messages SET upstream_thread_id = ?1 WHERE mailbox_id = ?2 AND id = ?3",
                        params![utid.trim(), mb, &existing_id],
                    )
                    .map_err(sql_err)?;
                }

                let updated = if labels_changed {
                    modify_message_labels_resolved_tx_with_source(
                        &tx,
                        mb,
                        &existing_id,
                        &to_add,
                        &to_remove,
                        HISTORY_SOURCE_SYNC,
                    )?
                } else {
                    load_message_by_id(&tx, mb, &existing_id)?.ok_or_else(|| {
                        AppError::Storage("Missing message after sync update".into())
                    })?
                };

                let kind = if labels_changed || flags_changed {
                    UpsertOutcomeKind::Updated
                } else {
                    UpsertOutcomeKind::Deduplicated
                };
                tx.commit().map_err(sql_err)?;
                return Ok(UpsertOutcome {
                    kind,
                    message: updated,
                });
            }

            // 2. Match by normalized rfc822_message_id (dedup across Resend <-> Gmail)
            if let Some(norm) = input
                .rfc822_message_id
                .as_deref()
                .and_then(normalize_rfc_message_id)
                && let Some(existing_id) = tx
                    .query_row(
                        "SELECT id FROM messages WHERE mailbox_id = ?1 AND rfc822_message_id_norm = ?2 LIMIT 1",
                        params![mb, norm],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()
                    .map_err(sql_err)?
            {
                let existing = load_message_by_id(&tx, mb, &existing_id)?
                    .ok_or_else(|| AppError::Storage("Missing matched rfc822 message".into()))?;

                // Backfill upstream IDs if absent
                if existing.upstream_gmail_id.is_none() && input.upstream_gmail_id.is_some() {
                    tx.execute(
                        "UPDATE messages SET upstream_gmail_id = ?1 WHERE mailbox_id = ?2 AND id = ?3",
                        params![&input.upstream_gmail_id, mb, &existing_id],
                    )
                    .map_err(sql_err)?;
                }
                if existing.upstream_thread_id.is_none() && input.upstream_thread_id.is_some() {
                    tx.execute(
                        "UPDATE messages SET upstream_thread_id = ?1 WHERE mailbox_id = ?2 AND id = ?3",
                        params![&input.upstream_thread_id, mb, &existing_id],
                    )
                    .map_err(sql_err)?;
                }

                // Merge incoming labels into existing labels
                let mut to_add = Vec::new();
                for raw_l in &input.label_ids {
                    let lid = ensure_label_exists_tx(&tx, mb, raw_l)?;
                    if !existing.label_ids.contains(&lid) && !to_add.contains(&lid) {
                        to_add.push(lid);
                    }
                }
                let updated = if !to_add.is_empty() {
                    modify_message_labels_resolved_tx_with_source(
                        &tx,
                        mb,
                        &existing_id,
                        &to_add,
                        &[],
                        HISTORY_SOURCE_SYNC,
                    )?
                } else {
                    load_message_by_id(&tx, mb, &existing_id)?
                        .ok_or_else(|| AppError::Storage("Missing message after dedup".into()))?
                };
                tx.commit().map_err(sql_err)?;
                return Ok(UpsertOutcome {
                    kind: UpsertOutcomeKind::Deduplicated,
                    message: updated,
                });
            }

            // 3. Insert new message
            let inserted = insert_message_tx_with_source(&tx, mb, input, HISTORY_SOURCE_SYNC)?;
            tx.commit().map_err(sql_err)?;
            Ok(UpsertOutcome {
                kind: UpsertOutcomeKind::Inserted,
                message: inserted,
            })
        })
        .await
    }

    async fn modify_synced_message_labels(
        &self,
        id: &str,
        add_labels: &[String],
        remove_labels: &[String],
    ) -> AppResult<StoredMessage> {
        let id = id.to_string();
        let add_labels = add_labels.to_vec();
        let remove_labels = remove_labels.to_vec();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let mut resolved_add = Vec::with_capacity(add_labels.len());
            for l in &add_labels {
                let lid = resolve_existing_label_id(&tx, mb, l)?
                    .ok_or_else(|| AppError::BadRequest(format!("Label not found: {l}")))?;
                resolved_add.push(lid);
            }
            let mut resolved_remove = Vec::with_capacity(remove_labels.len());
            for l in &remove_labels {
                if let Some(lid) = resolve_existing_label_id(&tx, mb, l)? {
                    resolved_remove.push(lid);
                }
            }
            let updated = modify_message_labels_resolved_tx_with_source(
                &tx,
                mb,
                &id,
                &resolved_add,
                &resolved_remove,
                HISTORY_SOURCE_SYNC,
            )?;
            tx.commit().map_err(sql_err)?;
            Ok(updated)
        })
        .await
    }

    async fn update_synced_message_flags(
        &self,
        id: &str,
        is_answered: bool,
        is_deleted: bool,
    ) -> AppResult<Option<StoredMessage>> {
        let id = id.to_string();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let Some(existing) = load_message_by_id(&tx, mb, &id)? else {
                return Ok(None);
            };
            if existing.is_answered != is_answered || existing.is_deleted != is_deleted {
                let new_hid = bump_history_id(&tx, mb)?;
                tx.execute(
                    "UPDATE messages SET is_answered = ?1, is_deleted = ?2, history_id = ?3
                     WHERE mailbox_id = ?4 AND id = ?5",
                    params![
                        if is_answered { 1_i64 } else { 0_i64 },
                        if is_deleted { 1_i64 } else { 0_i64 },
                        new_hid as i64,
                        mb,
                        &id,
                    ],
                )
                .map_err(sql_err)?;
                let updated = load_message_by_id(&tx, mb, &id)?;
                tx.commit().map_err(sql_err)?;
                return Ok(updated);
            }
            tx.commit().map_err(sql_err)?;
            Ok(Some(existing))
        })
        .await
    }

    async fn link_message_upstream_id(
        &self,
        message_id: &str,
        upstream_gmail_id: &str,
        upstream_thread_id: Option<&str>,
    ) -> AppResult<bool> {
        let message_id = message_id.to_string();
        let upstream_gmail_id = upstream_gmail_id.to_string();
        let upstream_thread_id = upstream_thread_id.map(str::to_string);
        self.run_blocking(move |conn, mb| {
            let changed = if let Some(ref tid) = upstream_thread_id {
                conn.execute(
                    "UPDATE messages SET upstream_gmail_id = ?1, upstream_thread_id = ?2
                     WHERE mailbox_id = ?3 AND id = ?4",
                    params![&upstream_gmail_id, tid, mb, &message_id],
                )
                .map_err(sql_err)?
            } else {
                conn.execute(
                    "UPDATE messages SET upstream_gmail_id = ?1
                     WHERE mailbox_id = ?2 AND id = ?3",
                    params![&upstream_gmail_id, mb, &message_id],
                )
                .map_err(sql_err)?
            };
            Ok(changed > 0)
        })
        .await
    }

    async fn find_message_by_upstream_id(
        &self,
        upstream_gmail_id: &str,
    ) -> AppResult<Option<StoredMessage>> {
        let upstream_gmail_id = upstream_gmail_id.to_string();
        self.run_blocking(move |conn, mb| {
            let id: Option<String> = conn
                .query_row(
                    "SELECT id FROM messages WHERE mailbox_id = ?1 AND upstream_gmail_id = ?2 LIMIT 1",
                    params![mb, upstream_gmail_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_err)?;
            match id {
                Some(mid) => load_message_by_id(conn, mb, &mid),
                None => Ok(None),
            }
        })
        .await
    }

    async fn delete_message_by_upstream_id(
        &self,
        upstream_gmail_id: &str,
    ) -> AppResult<Option<StoredMessage>> {
        let upstream_gmail_id = upstream_gmail_id.to_string();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let id: Option<String> = tx
                .query_row(
                    "SELECT id FROM messages WHERE mailbox_id = ?1 AND upstream_gmail_id = ?2 LIMIT 1",
                    params![mb, upstream_gmail_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_err)?;
            let deleted = match id {
                Some(mid) => delete_message_tx_with_source(&tx, mb, &mid, HISTORY_SOURCE_SYNC)?,
                None => None,
            };
            tx.commit().map_err(sql_err)?;
            Ok(deleted)
        })
        .await
    }

    async fn get_sync_state(&self, account_key: &str) -> AppResult<Option<SyncState>> {
        let account_key = account_key.to_string();
        self.run_blocking(move |conn, mb| {
            conn.query_row(
                "SELECT account_key, provider, last_history_id, imap_mailbox, imap_uid_validity,
                        imap_last_uid, last_sync_at_ms, last_full_sync_at_ms, status, last_error,
                        messages_synced, last_pushed_history_id, messages_pushed,
                        imap_highest_modseq, imap_folder_states_json
                 FROM sync_state WHERE mailbox_id = ?1 AND account_key = ?2",
                params![mb, account_key],
                sync_state_from_row,
            )
            .optional()
            .map_err(sql_err)
        })
        .await
    }

    async fn save_sync_state(&self, state: SyncState) -> AppResult<()> {
        self.run_blocking(move |conn, mb| {
            let folder_states_json = serde_json::to_string(&state.imap_folder_states)
                .map_err(|e| AppError::Storage(format!("JSON encode error: {e}")))?;
            conn.execute(
                "INSERT INTO sync_state (
                    mailbox_id, account_key, provider, last_history_id, imap_mailbox, imap_uid_validity,
                    imap_last_uid, last_sync_at_ms, last_full_sync_at_ms, status, last_error,
                    messages_synced, last_pushed_history_id, messages_pushed,
                    imap_highest_modseq, imap_folder_states_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                 ON CONFLICT(mailbox_id, account_key) DO UPDATE SET
                    provider = excluded.provider,
                    last_history_id = excluded.last_history_id,
                    imap_mailbox = excluded.imap_mailbox,
                    imap_uid_validity = excluded.imap_uid_validity,
                    imap_last_uid = excluded.imap_last_uid,
                    last_sync_at_ms = excluded.last_sync_at_ms,
                    last_full_sync_at_ms = excluded.last_full_sync_at_ms,
                    status = excluded.status,
                    last_error = excluded.last_error,
                    messages_synced = excluded.messages_synced,
                    last_pushed_history_id = excluded.last_pushed_history_id,
                    messages_pushed = excluded.messages_pushed,
                    imap_highest_modseq = excluded.imap_highest_modseq,
                    imap_folder_states_json = excluded.imap_folder_states_json",
                params![
                    mb,
                    &state.account_key,
                    &state.provider,
                    &state.last_history_id,
                    &state.imap_mailbox,
                    state.imap_uid_validity.map(|v| v as i64),
                    state.imap_last_uid.map(|v| v as i64),
                    state.last_sync_at.map(|dt| dt.timestamp_millis()),
                    state.last_full_sync_at.map(|dt| dt.timestamp_millis()),
                    &state.status,
                    &state.last_error,
                    state.messages_synced as i64,
                    state.last_pushed_history_id.map(|v| v as i64),
                    state.messages_pushed as i64,
                    state.imap_highest_modseq.map(|v| v.min(i64::MAX as u64) as i64),
                    &folder_states_json,
                ],
            )
            .map_err(sql_err)?;
            Ok(())
        })
        .await
    }

    async fn list_sync_states(&self) -> AppResult<Vec<SyncState>> {
        self.run_blocking(|conn, mb| {
            let mut stmt = conn
                .prepare(
                    "SELECT account_key, provider, last_history_id, imap_mailbox, imap_uid_validity,
                            imap_last_uid, last_sync_at_ms, last_full_sync_at_ms, status, last_error,
                            messages_synced, last_pushed_history_id, messages_pushed,
                            imap_highest_modseq, imap_folder_states_json
                     FROM sync_state WHERE mailbox_id = ?1 ORDER BY account_key ASC",
                )
                .map_err(sql_err)?;
            let rows = stmt
                .query_map(params![mb], sync_state_from_row)
                .map_err(sql_err)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(sql_err)?);
            }
            Ok(out)
        })
        .await
    }

    async fn set_message_upstream_ids(
        &self,
        id: &str,
        upstream_gmail_id: &str,
        upstream_thread_id: Option<&str>,
    ) -> AppResult<Option<StoredMessage>> {
        let id = id.to_string();
        let ugid = upstream_gmail_id.to_string();
        let utid = upstream_thread_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        self.run_blocking(move |conn, mb| {
            let updated = conn
                .execute(
                    "UPDATE messages
                     SET upstream_gmail_id = ?1,
                         upstream_thread_id = COALESCE(?2, upstream_thread_id)
                     WHERE mailbox_id = ?3 AND id = ?4",
                    params![&ugid, &utid, mb, &id],
                )
                .map_err(sql_err)?;
            if updated == 0 {
                return Ok(None);
            }
            load_message_by_id(conn, mb, &id)
        })
        .await
    }

    async fn set_label_upstream_id(
        &self,
        id: &str,
        upstream_label_id: &str,
    ) -> AppResult<Option<StoredLabel>> {
        let id = id.to_string();
        let ulid = upstream_label_id.to_string();
        self.run_blocking(move |conn, mb| {
            let updated = conn
                .execute(
                    "UPDATE labels SET upstream_label_id = ?1 WHERE mailbox_id = ?2 AND id = ?3",
                    params![&ulid, mb, &id],
                )
                .map_err(sql_err)?;
            if updated == 0 {
                return Ok(None);
            }
            load_label_with_counts(conn, mb, &id)
        })
        .await
    }

    async fn get_sync_metadata(&self, key: &str) -> AppResult<Option<String>> {
        let full_key = format!("sync_meta:{key}");
        self.run_blocking(move |conn, mb| {
            conn.query_row(
                "SELECT value_json FROM settings WHERE mailbox_id = ?1 AND key = ?2",
                params![mb, &full_key],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(sql_err)
        })
        .await
    }

    async fn put_sync_metadata(&self, key: &str, value_json: &str) -> AppResult<()> {
        let full_key = format!("sync_meta:{key}");
        let value = value_json.to_string();
        self.run_blocking(move |conn, mb| {
            conn.execute(
                "INSERT INTO settings (mailbox_id, key, value_json) VALUES (?1, ?2, ?3)
                 ON CONFLICT(mailbox_id, key) DO UPDATE SET value_json = excluded.value_json",
                params![mb, &full_key, &value],
            )
            .map_err(sql_err)?;
            Ok(())
        })
        .await
    }

    async fn set_watch(&self, watch: WatchSubscription) -> AppResult<WatchSubscription> {
        self.run_blocking(move |conn, mb| {
            let labels_json = serde_json::to_string(&watch.label_ids)
                .map_err(|e| AppError::Storage(format!("JSON encode error: {e}")))?;
            conn.execute(
                "INSERT INTO watch_state (mailbox_id, topic_name, label_ids_json, label_filter_behavior, history_id, expiration_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(mailbox_id) DO UPDATE SET
                    topic_name = excluded.topic_name,
                    label_ids_json = excluded.label_ids_json,
                    label_filter_behavior = excluded.label_filter_behavior,
                    history_id = excluded.history_id,
                    expiration_ms = excluded.expiration_ms",
                params![
                    mb,
                    &watch.topic_name,
                    labels_json,
                    &watch.label_filter_behavior,
                    watch.history_id as i64,
                    watch.expiration_ms,
                ],
            )
            .map_err(sql_err)?;
            Ok(watch)
        })
        .await
    }

    async fn get_watch(&self) -> AppResult<Option<WatchSubscription>> {
        self.run_blocking(|conn, mb| {
            conn.query_row(
                "SELECT topic_name, label_ids_json, label_filter_behavior, history_id, expiration_ms
                 FROM watch_state WHERE mailbox_id = ?1",
                params![mb],
                |row| {
                    let labels_json: String = row.get(1)?;
                    let label_ids: Vec<String> =
                        serde_json::from_str(&labels_json).unwrap_or_default();
                    Ok(WatchSubscription {
                        topic_name: row.get(0)?,
                        label_ids,
                        label_filter_behavior: row.get(2)?,
                        history_id: row.get::<_, i64>(3)?.max(0) as u64,
                        expiration_ms: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(sql_err)
        })
        .await
    }

    async fn clear_watch(&self) -> AppResult<()> {
        self.run_blocking(|conn, mb| {
            conn.execute("DELETE FROM watch_state WHERE mailbox_id = ?1", params![mb])
                .map_err(sql_err)?;
            Ok(())
        })
        .await
    }

    async fn get_settings(&self) -> AppResult<UserSettings> {
        self.run_blocking(move |conn, mb| {
            let defaults = UserSettings::default_for_email(mb);
            let send_as: Vec<SendAs> =
                read_setting(conn, mb, "send_as")?.unwrap_or(defaults.send_as);
            let vacation: VacationSettings =
                read_setting(conn, mb, "vacation")?.unwrap_or(defaults.vacation);
            let auto_forwarding: AutoForwarding =
                read_setting(conn, mb, "auto_forwarding")?.unwrap_or(defaults.auto_forwarding);
            let imap: ImapSettings = read_setting(conn, mb, "imap")?.unwrap_or(defaults.imap);
            let pop: PopSettings = read_setting(conn, mb, "pop")?.unwrap_or(defaults.pop);
            let filters: Vec<GmailFilter> =
                read_setting(conn, mb, "filters")?.unwrap_or(defaults.filters);
            let forwarding_addresses: Vec<ForwardingAddress> =
                read_setting(conn, mb, "forwarding_addresses")?
                    .unwrap_or(defaults.forwarding_addresses);
            let delegates: Vec<Delegate> =
                read_setting(conn, mb, "delegates")?.unwrap_or(defaults.delegates);
            let language: LanguageSettings =
                read_setting(conn, mb, "language")?.unwrap_or(defaults.language);
            Ok(UserSettings {
                send_as,
                vacation,
                auto_forwarding,
                imap,
                pop,
                filters,
                forwarding_addresses,
                delegates,
                language,
            })
        })
        .await
    }

    async fn save_settings(&self, settings: UserSettings) -> AppResult<UserSettings> {
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            write_setting(&tx, mb, "send_as", &settings.send_as)?;
            write_setting(&tx, mb, "vacation", &settings.vacation)?;
            write_setting(&tx, mb, "auto_forwarding", &settings.auto_forwarding)?;
            write_setting(&tx, mb, "imap", &settings.imap)?;
            write_setting(&tx, mb, "pop", &settings.pop)?;
            write_setting(&tx, mb, "filters", &settings.filters)?;
            write_setting(
                &tx,
                mb,
                "forwarding_addresses",
                &settings.forwarding_addresses,
            )?;
            write_setting(&tx, mb, "delegates", &settings.delegates)?;
            write_setting(&tx, mb, "language", &settings.language)?;
            tx.commit().map_err(sql_err)?;
            Ok(settings)
        })
        .await
    }

    async fn create_pending_approval(
        &self,
        input: NewPendingApprovalInput,
    ) -> AppResult<PendingApproval> {
        self.run_blocking(move |conn, mb| {
            let id = input
                .id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("apr_{}", Uuid::new_v4().simple()));
            let requester_json = input
                .requester
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let outbound_json = serde_json::to_string(&input.outbound_message)?;

            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let inserted = tx.execute(
                "INSERT INTO pending_approvals (
                    mailbox_id, id, status, reason, requester_json, outbound_message_json,
                    reply_to_message_id, thread_id, draft_id,
                    sent_message_id, provider_message_id, decided_by, decision_note,
                    created_at_ms, expires_at_ms, decided_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, NULL, NULL, ?10, ?11, NULL)",
                params![
                    mb,
                    id,
                    ApprovalStatus::Pending.as_str(),
                    input.reason,
                    requester_json,
                    outbound_json,
                    input.reply_to_message_id,
                    input.thread_id,
                    input.draft_id,
                    input.created_at_ms,
                    input.expires_at_ms,
                ],
            );
            if let Err(err) = inserted {
                if let rusqlite::Error::SqliteFailure(ref sf, _) = err
                    && sf.code == rusqlite::ErrorCode::ConstraintViolation
                {
                    return Err(AppError::Conflict(format!(
                        "Approval '{id}' already exists"
                    )));
                }
                return Err(sql_err(err));
            }
            tx.commit().map_err(sql_err)?;

            Ok(PendingApproval {
                id,
                status: ApprovalStatus::Pending,
                reason: input.reason,
                requester: input.requester,
                outbound_message: input.outbound_message,
                reply_to_message_id: input.reply_to_message_id,
                thread_id: input.thread_id,
                draft_id: input.draft_id,
                sent_message_id: None,
                provider_message_id: None,
                decided_by: None,
                decision_note: None,
                created_at_ms: input.created_at_ms,
                expires_at_ms: input.expires_at_ms,
                decided_at_ms: None,
            })
        })
        .await
    }

    async fn get_pending_approval(&self, id: &str) -> AppResult<Option<PendingApproval>> {
        let id = id.to_string();
        self.run_blocking(move |conn, mb| {
            let now_ms = Utc::now().timestamp_millis();
            let row = conn
                .query_row(
                    "SELECT id, status, reason, requester_json, outbound_message_json,
                            reply_to_message_id, thread_id, draft_id,
                            sent_message_id, provider_message_id, decided_by, decision_note,
                            created_at_ms, expires_at_ms, decided_at_ms
                     FROM pending_approvals
                     WHERE mailbox_id = ?1 AND id = ?2",
                    params![mb, id],
                    pending_approval_from_row,
                )
                .optional()
                .map_err(sql_err)?;
            row.map(|parsed| normalize_pending_approval(parsed?, now_ms))
                .transpose()
        })
        .await
    }

    async fn list_pending_approvals(
        &self,
        status: Option<ApprovalStatus>,
        limit: usize,
    ) -> AppResult<Vec<PendingApproval>> {
        let limit = clamp_sql_limit(limit, 20, MAX_SQL_LIMIT);
        self.run_blocking(move |conn, mb| {
            let now_ms = Utc::now().timestamp_millis();
            let mut results = Vec::new();
            match status {
                None => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, status, reason, requester_json, outbound_message_json,
                                    reply_to_message_id, thread_id, draft_id,
                                    sent_message_id, provider_message_id, decided_by, decision_note,
                                    created_at_ms, expires_at_ms, decided_at_ms
                             FROM pending_approvals
                             WHERE mailbox_id = ?1
                             ORDER BY created_at_ms DESC, id DESC
                             LIMIT ?2",
                        )
                        .map_err(sql_err)?;
                    let rows = stmt
                        .query_map(params![mb, limit], pending_approval_from_row)
                        .map_err(sql_err)?;
                    for row in rows {
                        let parsed = row.map_err(sql_err)??;
                        results.push(normalize_pending_approval(parsed, now_ms)?);
                    }
                }
                Some(ApprovalStatus::Pending) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, status, reason, requester_json, outbound_message_json,
                                    reply_to_message_id, thread_id, draft_id,
                                    sent_message_id, provider_message_id, decided_by, decision_note,
                                    created_at_ms, expires_at_ms, decided_at_ms
                             FROM pending_approvals
                             WHERE mailbox_id = ?1 AND status = 'pending' AND expires_at_ms > ?2
                             ORDER BY created_at_ms DESC, id DESC
                             LIMIT ?3",
                        )
                        .map_err(sql_err)?;
                    let rows = stmt
                        .query_map(params![mb, now_ms, limit], pending_approval_from_row)
                        .map_err(sql_err)?;
                    for row in rows {
                        let parsed = row.map_err(sql_err)??;
                        results.push(normalize_pending_approval(parsed, now_ms)?);
                    }
                }
                Some(ApprovalStatus::Expired) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, status, reason, requester_json, outbound_message_json,
                                    reply_to_message_id, thread_id, draft_id,
                                    sent_message_id, provider_message_id, decided_by, decision_note,
                                    created_at_ms, expires_at_ms, decided_at_ms
                             FROM pending_approvals
                             WHERE mailbox_id = ?1
                               AND (status = 'expired' OR (status = 'pending' AND expires_at_ms <= ?2))
                             ORDER BY created_at_ms DESC, id DESC
                             LIMIT ?3",
                        )
                        .map_err(sql_err)?;
                    let rows = stmt
                        .query_map(params![mb, now_ms, limit], pending_approval_from_row)
                        .map_err(sql_err)?;
                    for row in rows {
                        let parsed = row.map_err(sql_err)??;
                        results.push(normalize_pending_approval(parsed, now_ms)?);
                    }
                }
                Some(
                    other @ (ApprovalStatus::Approving
                    | ApprovalStatus::Approved
                    | ApprovalStatus::Rejected),
                ) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, status, reason, requester_json, outbound_message_json,
                                    reply_to_message_id, thread_id, draft_id,
                                    sent_message_id, provider_message_id, decided_by, decision_note,
                                    created_at_ms, expires_at_ms, decided_at_ms
                             FROM pending_approvals
                             WHERE mailbox_id = ?1 AND status = ?2
                             ORDER BY created_at_ms DESC, id DESC
                             LIMIT ?3",
                        )
                        .map_err(sql_err)?;
                    let rows = stmt
                        .query_map(
                            params![mb, other.as_str(), limit],
                            pending_approval_from_row,
                        )
                        .map_err(sql_err)?;
                    for row in rows {
                        let parsed = row.map_err(sql_err)??;
                        results.push(normalize_pending_approval(parsed, now_ms)?);
                    }
                }
            }
            Ok(results)
        })
        .await
    }

    async fn claim_pending_approval(&self, id: &str, now_ms: i64) -> AppResult<PendingApproval> {
        let id = id.to_string();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;

            let existing = tx
                .query_row(
                    "SELECT id, status, reason, requester_json, outbound_message_json,
                            reply_to_message_id, thread_id, draft_id,
                            sent_message_id, provider_message_id, decided_by, decision_note,
                            created_at_ms, expires_at_ms, decided_at_ms
                     FROM pending_approvals
                     WHERE mailbox_id = ?1 AND id = ?2",
                    params![mb, id],
                    pending_approval_from_row,
                )
                .optional()
                .map_err(sql_err)?
                .ok_or_else(|| AppError::NotFound(format!("Approval '{id}' not found")))??;

            if existing.status == ApprovalStatus::Pending && existing.expires_at_ms <= now_ms {
                tx.execute(
                    "UPDATE pending_approvals
                     SET status = 'expired', decided_at_ms = COALESCE(decided_at_ms, ?1)
                     WHERE mailbox_id = ?2 AND id = ?3 AND status = 'pending'",
                    params![now_ms, mb, id],
                )
                .map_err(sql_err)?;
                tx.commit().map_err(sql_err)?;
                return Err(AppError::Conflict(format!("Approval '{id}' has expired")));
            }

            if existing.status != ApprovalStatus::Pending {
                return Err(AppError::Conflict(format!(
                    "Approval '{id}' is already {}",
                    existing.status
                )));
            }

            let changed = tx
                .execute(
                    "UPDATE pending_approvals
                     SET status = 'approving'
                     WHERE mailbox_id = ?1 AND id = ?2 AND status = 'pending'",
                    params![mb, id],
                )
                .map_err(sql_err)?;
            if changed != 1 {
                return Err(AppError::Conflict(format!(
                    "Approval '{id}' was already claimed or resolved"
                )));
            }
            tx.commit().map_err(sql_err)?;

            Ok(PendingApproval {
                status: ApprovalStatus::Approving,
                ..existing
            })
        })
        .await
    }

    async fn release_claimed_approval(&self, id: &str) -> AppResult<()> {
        let id = id.to_string();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            tx.execute(
                "UPDATE pending_approvals
                 SET status = 'pending'
                 WHERE mailbox_id = ?1 AND id = ?2 AND status = 'approving'",
                params![mb, id],
            )
            .map_err(sql_err)?;
            tx.commit().map_err(sql_err)?;
            Ok(())
        })
        .await
    }

    async fn resolve_pending_approval(
        &self,
        id: &str,
        status: ApprovalStatus,
        decided_by: Option<String>,
        note: Option<String>,
        sent_message_id: Option<String>,
        provider_message_id: Option<String>,
    ) -> AppResult<PendingApproval> {
        if !matches!(status, ApprovalStatus::Approved | ApprovalStatus::Rejected) {
            return Err(AppError::BadRequest(
                "Target approval resolution status must be 'approved' or 'rejected'".to_string(),
            ));
        }

        let id = id.to_string();
        self.run_blocking(move |conn, mb| {
            let now_ms = Utc::now().timestamp_millis();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;

            let existing = tx
                .query_row(
                    "SELECT id, status, reason, requester_json, outbound_message_json,
                            reply_to_message_id, thread_id, draft_id,
                            sent_message_id, provider_message_id, decided_by, decision_note,
                            created_at_ms, expires_at_ms, decided_at_ms
                     FROM pending_approvals
                     WHERE mailbox_id = ?1 AND id = ?2",
                    params![mb, id],
                    pending_approval_from_row,
                )
                .optional()
                .map_err(sql_err)?
                .ok_or_else(|| AppError::NotFound(format!("Approval '{id}' not found")))??;

            let allowed = match status {
                ApprovalStatus::Approved => matches!(
                    existing.status,
                    ApprovalStatus::Pending | ApprovalStatus::Approving
                ),
                ApprovalStatus::Rejected => existing.status == ApprovalStatus::Pending,
                _ => false,
            };
            if !allowed {
                return Err(AppError::Conflict(format!(
                    "Approval '{id}' is already {}",
                    existing.status
                )));
            }

            if existing.status == ApprovalStatus::Pending && existing.expires_at_ms <= now_ms {
                tx.execute(
                    "UPDATE pending_approvals
                     SET status = 'expired', decided_at_ms = COALESCE(decided_at_ms, ?1)
                     WHERE mailbox_id = ?2 AND id = ?3 AND status = 'pending'",
                    params![now_ms, mb, id],
                )
                .map_err(sql_err)?;
                tx.commit().map_err(sql_err)?;
                return Err(AppError::Conflict(format!("Approval '{id}' has expired")));
            }

            let expected_status = existing.status.as_str();
            let changed = tx
                .execute(
                    "UPDATE pending_approvals
                     SET status = ?1,
                         decided_by = ?2,
                         decision_note = ?3,
                         sent_message_id = ?4,
                         provider_message_id = ?5,
                         decided_at_ms = ?6
                     WHERE mailbox_id = ?7 AND id = ?8 AND status = ?9",
                    params![
                        status.as_str(),
                        decided_by,
                        note,
                        sent_message_id,
                        provider_message_id,
                        now_ms,
                        mb,
                        id,
                        expected_status,
                    ],
                )
                .map_err(sql_err)?;

            if changed != 1 {
                return Err(AppError::Conflict(format!(
                    "Approval '{id}' was already resolved"
                )));
            }

            tx.commit().map_err(sql_err)?;

            Ok(PendingApproval {
                status,
                decided_by,
                decision_note: note,
                sent_message_id,
                provider_message_id,
                decided_at_ms: Some(now_ms),
                ..existing
            })
        })
        .await
    }

    async fn record_contact_interaction(
        &self,
        interaction: &ContactInteraction,
    ) -> AppResult<ContactRecord> {
        let (email, domain) = validate_and_normalize_contact_email(&interaction.email)?;
        let parsed_name =
            normalize_optional_text(interaction.display_name.as_deref()).or_else(|| {
                let parsed = parse_simple_email_address(&interaction.email);
                normalize_optional_text(parsed.name.as_deref())
            });
        let is_sent = interaction.direction == ContactDirection::Sent;
        let is_received = interaction.direction == ContactDirection::Received;
        let is_reply = is_sent && interaction.is_reply;
        let ts = interaction.timestamp_ms;

        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;

            let existing = tx
                .query_row(
                    "SELECT email, display_name, domain, sent_count, received_count,
                            replied_by_me_count, first_seen_at_ms, last_seen_at_ms,
                            last_replied_at_ms, is_vip, vip_override, notes
                     FROM contacts
                     WHERE mailbox_id = ?1 AND email = ?2",
                    params![mb, &email],
                    contact_from_row,
                )
                .optional()
                .map_err(sql_err)?;

            let record = match existing {
                Some(mut rec) => {
                    if rec.display_name.is_none() && parsed_name.is_some() {
                        rec.display_name = parsed_name;
                    }
                    if is_sent {
                        rec.sent_count = rec.sent_count.saturating_add(1);
                    }
                    if is_received {
                        rec.received_count = rec.received_count.saturating_add(1);
                    }
                    if is_reply {
                        rec.replied_by_me_count = rec.replied_by_me_count.saturating_add(1);
                        rec.last_replied_at_ms =
                            Some(rec.last_replied_at_ms.map_or(ts, |prev| prev.max(ts)));
                    }
                    rec.first_seen_at_ms = rec.first_seen_at_ms.min(ts);
                    rec.last_seen_at_ms = rec.last_seen_at_ms.max(ts);
                    rec.is_vip = compute_contact_is_vip(rec.vip_override, rec.replied_by_me_count);

                    tx.execute(
                        "UPDATE contacts
                         SET display_name = ?1,
                             sent_count = ?2,
                             received_count = ?3,
                             replied_by_me_count = ?4,
                             first_seen_at_ms = ?5,
                             last_seen_at_ms = ?6,
                             last_replied_at_ms = ?7,
                             is_vip = ?8
                         WHERE mailbox_id = ?9 AND email = ?10",
                        params![
                            &rec.display_name,
                            rec.sent_count as i64,
                            rec.received_count as i64,
                            rec.replied_by_me_count as i64,
                            rec.first_seen_at_ms,
                            rec.last_seen_at_ms,
                            rec.last_replied_at_ms,
                            i64::from(rec.is_vip),
                            mb,
                            &rec.email,
                        ],
                    )
                    .map_err(sql_err)?;
                    rec
                }
                None => {
                    let replied = if is_reply { 1 } else { 0 };
                    let rec = ContactRecord {
                        email: email.clone(),
                        display_name: parsed_name,
                        domain,
                        sent_count: if is_sent { 1 } else { 0 },
                        received_count: if is_received { 1 } else { 0 },
                        replied_by_me_count: replied,
                        first_seen_at_ms: ts,
                        last_seen_at_ms: ts,
                        last_replied_at_ms: is_reply.then_some(ts),
                        is_vip: compute_contact_is_vip(None, replied),
                        vip_override: None,
                        notes: None,
                    };
                    tx.execute(
                        "INSERT INTO contacts (
                            mailbox_id, email, display_name, domain,
                            sent_count, received_count, replied_by_me_count,
                            first_seen_at_ms, last_seen_at_ms, last_replied_at_ms,
                            is_vip, vip_override, notes
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, NULL)",
                        params![
                            mb,
                            &rec.email,
                            &rec.display_name,
                            &rec.domain,
                            rec.sent_count as i64,
                            rec.received_count as i64,
                            rec.replied_by_me_count as i64,
                            rec.first_seen_at_ms,
                            rec.last_seen_at_ms,
                            rec.last_replied_at_ms,
                            i64::from(rec.is_vip),
                        ],
                    )
                    .map_err(sql_err)?;
                    rec
                }
            };

            tx.commit().map_err(sql_err)?;
            Ok(record)
        })
        .await
    }

    async fn get_contact(&self, email: &str) -> AppResult<Option<ContactRecord>> {
        let normalized = normalize_contact_email(email);
        if normalized.is_empty() {
            return Ok(None);
        }
        self.run_blocking(move |conn, mb| {
            conn.query_row(
                "SELECT email, display_name, domain, sent_count, received_count,
                        replied_by_me_count, first_seen_at_ms, last_seen_at_ms,
                        last_replied_at_ms, is_vip, vip_override, notes
                 FROM contacts
                 WHERE mailbox_id = ?1 AND email = ?2",
                params![mb, &normalized],
                contact_from_row,
            )
            .optional()
            .map_err(sql_err)
        })
        .await
    }

    async fn get_contacts_by_emails(
        &self,
        emails: &[String],
    ) -> AppResult<HashMap<String, ContactRecord>> {
        if emails.is_empty() {
            return Ok(HashMap::new());
        }
        let emails = emails.to_vec();
        self.run_blocking(move |conn, mb| load_contacts_by_emails_conn(conn, mb, &emails))
            .await
    }

    async fn list_contacts(&self, query: &ContactQuery) -> AppResult<Vec<ContactRecord>> {
        let limit = clamp_sql_limit(query.limit, 50, MAX_SQL_LIMIT);
        let q_pattern = query
            .q
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", escape_sql_like(&s.to_ascii_lowercase())));
        let domain_filter = query
            .domain
            .as_deref()
            .map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let vip_only = query.vip_only;
        let replied_only = query.replied_only;

        self.run_blocking(move |conn, mb| {
            let mut sql = String::from(
                "SELECT email, display_name, domain, sent_count, received_count,
                        replied_by_me_count, first_seen_at_ms, last_seen_at_ms,
                        last_replied_at_ms, is_vip, vip_override, notes
                 FROM contacts
                 WHERE mailbox_id = ?1",
            );
            let mut values: Vec<SqlValue> = vec![SqlValue::from(mb.to_string())];

            if vip_only {
                sql.push_str(" AND is_vip = 1");
            }
            if replied_only {
                sql.push_str(" AND replied_by_me_count > 0");
            }
            if let Some(dom) = domain_filter {
                values.push(SqlValue::from(dom));
                sql.push_str(&format!(" AND domain = ?{}", values.len()));
            }
            if let Some(pat) = q_pattern {
                values.push(SqlValue::from(pat));
                let idx = values.len();
                sql.push_str(&format!(
                    " AND (LOWER(email) LIKE ?{idx} ESCAPE '\\' \
                           OR LOWER(COALESCE(display_name, '')) LIKE ?{idx} ESCAPE '\\' \
                           OR LOWER(domain) LIKE ?{idx} ESCAPE '\\' \
                           OR LOWER(COALESCE(notes, '')) LIKE ?{idx} ESCAPE '\\')"
                ));
            }

            values.push(SqlValue::from(limit));
            sql.push_str(&format!(
                " ORDER BY is_vip DESC, replied_by_me_count DESC, last_seen_at_ms DESC, email ASC \
                  LIMIT ?{}",
                values.len()
            ));

            let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(values.iter()), contact_from_row)
                .map_err(sql_err)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(sql_err)?);
            }
            Ok(out)
        })
        .await
    }

    async fn patch_contact(&self, email: &str, patch: &ContactPatch) -> AppResult<ContactRecord> {
        let (email, domain) = validate_and_normalize_contact_email(email)?;
        let patch = patch.clone();
        self.run_blocking(move |conn, mb| {
            let now_ms = Utc::now().timestamp_millis();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;

            let existing = tx
                .query_row(
                    "SELECT email, display_name, domain, sent_count, received_count,
                            replied_by_me_count, first_seen_at_ms, last_seen_at_ms,
                            last_replied_at_ms, is_vip, vip_override, notes
                     FROM contacts
                     WHERE mailbox_id = ?1 AND email = ?2",
                    params![mb, &email],
                    contact_from_row,
                )
                .optional()
                .map_err(sql_err)?;

            let record = match existing {
                Some(mut rec) => {
                    if let Some(vip) = patch.is_vip {
                        rec.vip_override = Some(vip);
                    }
                    rec.is_vip = compute_contact_is_vip(rec.vip_override, rec.replied_by_me_count);
                    if let Some(ref name) = patch.display_name {
                        rec.display_name = normalize_optional_text(Some(name.as_str()));
                    }
                    if let Some(ref notes) = patch.notes {
                        rec.notes = normalize_optional_text(Some(notes.as_str()));
                    }
                    tx.execute(
                        "UPDATE contacts
                         SET display_name = ?1,
                             is_vip = ?2,
                             vip_override = ?3,
                             notes = ?4
                         WHERE mailbox_id = ?5 AND email = ?6",
                        params![
                            &rec.display_name,
                            i64::from(rec.is_vip),
                            rec.vip_override.map(i64::from),
                            &rec.notes,
                            mb,
                            &rec.email,
                        ],
                    )
                    .map_err(sql_err)?;
                    rec
                }
                None => {
                    let rec = ContactRecord {
                        email: email.clone(),
                        display_name: patch
                            .display_name
                            .as_deref()
                            .and_then(|s| normalize_optional_text(Some(s))),
                        domain,
                        sent_count: 0,
                        received_count: 0,
                        replied_by_me_count: 0,
                        first_seen_at_ms: now_ms,
                        last_seen_at_ms: now_ms,
                        last_replied_at_ms: None,
                        is_vip: compute_contact_is_vip(patch.is_vip, 0),
                        vip_override: patch.is_vip,
                        notes: patch
                            .notes
                            .as_deref()
                            .and_then(|s| normalize_optional_text(Some(s))),
                    };
                    tx.execute(
                        "INSERT INTO contacts (
                            mailbox_id, email, display_name, domain,
                            sent_count, received_count, replied_by_me_count,
                            first_seen_at_ms, last_seen_at_ms, last_replied_at_ms,
                            is_vip, vip_override, notes
                         ) VALUES (?1, ?2, ?3, ?4, 0, 0, 0, ?5, ?6, NULL, ?7, ?8, ?9)",
                        params![
                            mb,
                            &rec.email,
                            &rec.display_name,
                            &rec.domain,
                            rec.first_seen_at_ms,
                            rec.last_seen_at_ms,
                            i64::from(rec.is_vip),
                            rec.vip_override.map(i64::from),
                            &rec.notes,
                        ],
                    )
                    .map_err(sql_err)?;
                    rec
                }
            };

            tx.commit().map_err(sql_err)?;
            Ok(record)
        })
        .await
    }

    async fn get_idempotency_key(
        &self,
        scope: &str,
        key: &str,
        now_ms: i64,
    ) -> AppResult<Option<IdempotencyRecord>> {
        let scope = scope.to_string();
        let key = key.to_string();
        self.run_blocking(move |conn, mb| {
            let row = conn
                .query_row(
                    "SELECT scope, key, response_json, created_at_ms, expires_at_ms
                     FROM idempotency_keys
                     WHERE mailbox_id = ?1 AND scope = ?2 AND key = ?3 AND expires_at_ms > ?4",
                    params![mb, scope, key, now_ms],
                    |r| {
                        Ok(IdempotencyRecord {
                            scope: r.get(0)?,
                            key: r.get(1)?,
                            response_json: r.get(2)?,
                            created_at_ms: r.get(3)?,
                            expires_at_ms: r.get(4)?,
                        })
                    },
                )
                .optional()
                .map_err(sql_err)?;
            Ok(row)
        })
        .await
    }

    async fn put_idempotency_key(
        &self,
        scope: &str,
        key: &str,
        response_json: &str,
        ttl_secs: i64,
    ) -> AppResult<()> {
        let scope = scope.to_string();
        let key = key.to_string();
        let response_json = response_json.to_string();
        self.run_blocking(move |conn, mb| {
            let created_at_ms = Utc::now().timestamp_millis();
            let expires_at_ms = created_at_ms.saturating_add(ttl_secs.saturating_mul(1000));
            conn.execute(
                "DELETE FROM idempotency_keys WHERE mailbox_id = ?1 AND expires_at_ms <= ?2",
                params![mb, created_at_ms],
            )
            .map_err(sql_err)?;
            conn.execute(
                "INSERT INTO idempotency_keys (
                    mailbox_id, scope, key, response_json, created_at_ms, expires_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (mailbox_id, scope, key) DO UPDATE SET
                    response_json = excluded.response_json,
                    created_at_ms = excluded.created_at_ms,
                    expires_at_ms = excluded.expires_at_ms",
                params![mb, scope, key, response_json, created_at_ms, expires_at_ms],
            )
            .map_err(sql_err)?;
            Ok(())
        })
        .await
    }

    async fn append_audit_log(&self, entry: &NewAuditLogEntry) -> AppResult<AuditLogEntry> {
        let entry = entry.clone();
        self.run_blocking(move |conn, mb| {
            let id = format!("aud_{}", Uuid::new_v4().simple());
            let timestamp_ms = entry
                .timestamp_ms
                .unwrap_or_else(|| Utc::now().timestamp_millis());
            let scopes_json = serde_json::to_string(&entry.scopes)?;
            let target_ids_json = serde_json::to_string(&entry.target_ids)?;

            conn.execute(
                "INSERT INTO audit_log (
                    id, mailbox_id, timestamp_ms, actor, scopes_json, channel,
                    action, target_ids_json, outcome, detail
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    id,
                    mb,
                    timestamp_ms,
                    entry.actor,
                    scopes_json,
                    entry.channel,
                    entry.action,
                    target_ids_json,
                    entry.outcome,
                    entry.detail,
                ],
            )
            .map_err(sql_err)?;

            Ok(AuditLogEntry {
                id,
                mailbox_id: mb.to_string(),
                timestamp_ms,
                actor: entry.actor,
                scopes: entry.scopes,
                channel: entry.channel,
                action: entry.action,
                target_ids: entry.target_ids,
                outcome: entry.outcome,
                detail: entry.detail,
            })
        })
        .await
    }

    async fn list_audit_log(&self, query: &AuditLogQuery) -> AppResult<Vec<AuditLogEntry>> {
        let query = query.clone();
        self.run_blocking(move |conn, mb| {
            let limit = clamp_sql_limit(query.limit, 50, MAX_SQL_LIMIT);
            let mut sql = String::from(
                "SELECT id, mailbox_id, timestamp_ms, actor, scopes_json, channel,
                        action, target_ids_json, outcome, detail
                 FROM audit_log
                 WHERE mailbox_id = ?1",
            );
            let mut values: Vec<SqlValue> = vec![SqlValue::Text(mb.to_string())];
            let mut next_idx = 2usize;

            if let Some(action) = query
                .action
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                sql.push_str(&format!(" AND LOWER(action) = LOWER(?{next_idx})"));
                values.push(SqlValue::Text(action.to_string()));
                next_idx += 1;
            }
            if let Some(actor) = query
                .actor
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                sql.push_str(&format!(" AND LOWER(actor) = LOWER(?{next_idx})"));
                values.push(SqlValue::Text(actor.to_string()));
                next_idx += 1;
            }
            if let Some(since_ms) = query.since_ms {
                sql.push_str(&format!(" AND timestamp_ms >= ?{next_idx}"));
                values.push(SqlValue::Integer(since_ms));
                next_idx += 1;
            }

            sql.push_str(&format!(
                " ORDER BY timestamp_ms DESC, seq DESC LIMIT ?{next_idx}"
            ));
            values.push(SqlValue::Integer(limit));

            let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
            let rows = stmt
                .query_map(
                    rusqlite::params_from_iter(values.iter()),
                    audit_log_from_row,
                )
                .map_err(sql_err)?;
            let mut results = Vec::new();
            for row in rows {
                results.push(row.map_err(sql_err)??);
            }
            Ok(results)
        })
        .await
    }

    async fn snooze_thread(&self, thread_id: &str, until_ms: i64) -> AppResult<SnoozedThread> {
        let thread_id = thread_id.to_string();
        self.run_blocking(move |conn, mb| {
            let created_at_ms = Utc::now().timestamp_millis();
            conn.execute(
                "INSERT INTO snoozed_threads (mailbox_id, thread_id, snooze_until_ms, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (mailbox_id, thread_id) DO UPDATE SET
                    snooze_until_ms = excluded.snooze_until_ms,
                    created_at_ms = excluded.created_at_ms",
                params![mb, thread_id, until_ms, created_at_ms],
            )
            .map_err(sql_err)?;
            Ok(SnoozedThread {
                thread_id,
                mailbox_id: mb.to_string(),
                snooze_until_ms: until_ms,
                created_at_ms,
            })
        })
        .await
    }

    async fn unsnooze_thread(&self, thread_id: &str) -> AppResult<bool> {
        let thread_id = thread_id.to_string();
        self.run_blocking(move |conn, mb| {
            let deleted = conn
                .execute(
                    "DELETE FROM snoozed_threads WHERE mailbox_id = ?1 AND thread_id = ?2",
                    params![mb, thread_id],
                )
                .map_err(sql_err)?;
            Ok(deleted > 0)
        })
        .await
    }

    async fn list_snoozed_threads(
        &self,
        due_before_ms: Option<i64>,
    ) -> AppResult<Vec<SnoozedThread>> {
        self.run_blocking(move |conn, mb| {
            let mut results = Vec::new();
            match due_before_ms {
                Some(cutoff) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT thread_id, mailbox_id, snooze_until_ms, created_at_ms
                             FROM snoozed_threads
                             WHERE mailbox_id = ?1 AND snooze_until_ms <= ?2
                             ORDER BY snooze_until_ms ASC, thread_id ASC",
                        )
                        .map_err(sql_err)?;
                    let rows = stmt
                        .query_map(params![mb, cutoff], |r| {
                            Ok(SnoozedThread {
                                thread_id: r.get(0)?,
                                mailbox_id: r.get(1)?,
                                snooze_until_ms: r.get(2)?,
                                created_at_ms: r.get(3)?,
                            })
                        })
                        .map_err(sql_err)?;
                    for row in rows {
                        results.push(row.map_err(sql_err)?);
                    }
                }
                None => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT thread_id, mailbox_id, snooze_until_ms, created_at_ms
                             FROM snoozed_threads
                             WHERE mailbox_id = ?1
                             ORDER BY snooze_until_ms ASC, thread_id ASC",
                        )
                        .map_err(sql_err)?;
                    let rows = stmt
                        .query_map(params![mb], |r| {
                            Ok(SnoozedThread {
                                thread_id: r.get(0)?,
                                mailbox_id: r.get(1)?,
                                snooze_until_ms: r.get(2)?,
                                created_at_ms: r.get(3)?,
                            })
                        })
                        .map_err(sql_err)?;
                    for row in rows {
                        results.push(row.map_err(sql_err)?);
                    }
                }
            }
            Ok(results)
        })
        .await
    }

    async fn list_all_due_snoozes(&self, now_ms: i64) -> AppResult<Vec<SnoozedThread>> {
        self.run_blocking(move |conn, _mb| {
            let mut stmt = conn
                .prepare(
                    "SELECT thread_id, mailbox_id, snooze_until_ms, created_at_ms
                     FROM snoozed_threads
                     WHERE snooze_until_ms <= ?1
                     ORDER BY snooze_until_ms ASC, mailbox_id ASC, thread_id ASC",
                )
                .map_err(sql_err)?;
            let rows = stmt
                .query_map(params![now_ms], |r| {
                    Ok(SnoozedThread {
                        thread_id: r.get(0)?,
                        mailbox_id: r.get(1)?,
                        snooze_until_ms: r.get(2)?,
                        created_at_ms: r.get(3)?,
                    })
                })
                .map_err(sql_err)?;
            let mut results = Vec::new();
            for row in rows {
                results.push(row.map_err(sql_err)?);
            }
            Ok(results)
        })
        .await
    }

    async fn create_scheduled_send(&self, input: &NewScheduledSend) -> AppResult<ScheduledSend> {
        let input = input.clone();
        self.run_blocking(move |conn, mb| {
            let id = input
                .id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("sch_{}", Uuid::new_v4().simple()));
            let outbound_json = serde_json::to_string(&input.outbound_message)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let inserted = tx.execute(
                "INSERT INTO scheduled_sends (
                    mailbox_id, id, status, send_at_ms, outbound_message_json,
                    reply_to_message_id, thread_id, sent_message_id, provider_message_id,
                    last_error, created_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL, NULL, ?8, ?8)",
                params![
                    mb,
                    id,
                    ScheduledSendStatus::Pending.as_str(),
                    input.send_at_ms,
                    outbound_json,
                    input.reply_to_message_id,
                    input.thread_id,
                    input.created_at_ms,
                ],
            );
            if let Err(err) = inserted {
                if let rusqlite::Error::SqliteFailure(ref sf, _) = err
                    && sf.code == rusqlite::ErrorCode::ConstraintViolation
                {
                    return Err(AppError::Conflict(format!(
                        "Scheduled send '{id}' already exists"
                    )));
                }
                return Err(sql_err(err));
            }
            tx.commit().map_err(sql_err)?;

            Ok(ScheduledSend {
                id,
                mailbox_id: mb.to_string(),
                status: ScheduledSendStatus::Pending,
                send_at_ms: input.send_at_ms,
                outbound_message: input.outbound_message,
                reply_to_message_id: input.reply_to_message_id,
                thread_id: input.thread_id,
                sent_message_id: None,
                provider_message_id: None,
                last_error: None,
                created_at_ms: input.created_at_ms,
                updated_at_ms: input.created_at_ms,
            })
        })
        .await
    }

    async fn get_scheduled_send(&self, id: &str) -> AppResult<Option<ScheduledSend>> {
        let id = id.to_string();
        self.run_blocking(move |conn, mb| {
            let row = conn
                .query_row(
                    "SELECT id, mailbox_id, status, send_at_ms, outbound_message_json,
                            reply_to_message_id, thread_id, sent_message_id, provider_message_id,
                            last_error, created_at_ms, updated_at_ms
                     FROM scheduled_sends
                     WHERE mailbox_id = ?1 AND id = ?2",
                    params![mb, id],
                    scheduled_send_from_row,
                )
                .optional()
                .map_err(sql_err)?;
            row.transpose()
        })
        .await
    }

    async fn list_scheduled_sends(
        &self,
        status: Option<ScheduledSendStatus>,
        limit: usize,
    ) -> AppResult<Vec<ScheduledSend>> {
        let limit = clamp_sql_limit(limit, 20, MAX_SQL_LIMIT);
        self.run_blocking(move |conn, mb| {
            let mut results = Vec::new();
            match status {
                None => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, mailbox_id, status, send_at_ms, outbound_message_json,
                                    reply_to_message_id, thread_id, sent_message_id, provider_message_id,
                                    last_error, created_at_ms, updated_at_ms
                             FROM scheduled_sends
                             WHERE mailbox_id = ?1
                             ORDER BY send_at_ms ASC, created_at_ms ASC, id ASC
                             LIMIT ?2",
                        )
                        .map_err(sql_err)?;
                    let rows = stmt
                        .query_map(params![mb, limit], scheduled_send_from_row)
                        .map_err(sql_err)?;
                    for row in rows {
                        results.push(row.map_err(sql_err)??);
                    }
                }
                Some(st) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, mailbox_id, status, send_at_ms, outbound_message_json,
                                    reply_to_message_id, thread_id, sent_message_id, provider_message_id,
                                    last_error, created_at_ms, updated_at_ms
                             FROM scheduled_sends
                             WHERE mailbox_id = ?1 AND status = ?2
                             ORDER BY send_at_ms ASC, created_at_ms ASC, id ASC
                             LIMIT ?3",
                        )
                        .map_err(sql_err)?;
                    let rows = stmt
                        .query_map(params![mb, st.as_str(), limit], scheduled_send_from_row)
                        .map_err(sql_err)?;
                    for row in rows {
                        results.push(row.map_err(sql_err)??);
                    }
                }
            }
            Ok(results)
        })
        .await
    }

    async fn cancel_scheduled_send(&self, id: &str) -> AppResult<ScheduledSend> {
        let id = id.to_string();
        self.run_blocking(move |conn, mb| {
            let now_ms = Utc::now().timestamp_millis();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let existing = tx
                .query_row(
                    "SELECT id, mailbox_id, status, send_at_ms, outbound_message_json,
                            reply_to_message_id, thread_id, sent_message_id, provider_message_id,
                            last_error, created_at_ms, updated_at_ms
                     FROM scheduled_sends
                     WHERE mailbox_id = ?1 AND id = ?2",
                    params![mb, id],
                    scheduled_send_from_row,
                )
                .optional()
                .map_err(sql_err)?
                .ok_or_else(|| AppError::NotFound(format!("Scheduled send '{id}' not found")))??;

            if existing.status != ScheduledSendStatus::Pending {
                return Err(AppError::Conflict(format!(
                    "Scheduled send '{id}' is already {}",
                    existing.status
                )));
            }

            let changed = tx
                .execute(
                    "UPDATE scheduled_sends
                     SET status = 'canceled', updated_at_ms = ?1
                     WHERE mailbox_id = ?2 AND id = ?3 AND status = 'pending'",
                    params![now_ms, mb, id],
                )
                .map_err(sql_err)?;
            if changed != 1 {
                return Err(AppError::Conflict(format!(
                    "Scheduled send '{id}' is no longer pending"
                )));
            }
            tx.commit().map_err(sql_err)?;

            Ok(ScheduledSend {
                status: ScheduledSendStatus::Canceled,
                updated_at_ms: now_ms,
                ..existing
            })
        })
        .await
    }

    async fn claim_due_scheduled_sends(
        &self,
        now_ms: i64,
        stale_lease_ms: i64,
    ) -> AppResult<Vec<ScheduledSend>> {
        let stale_cutoff = now_ms.saturating_sub(stale_lease_ms);
        self.run_blocking(move |conn, _mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let mut results = Vec::new();
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT id, mailbox_id, status, send_at_ms, outbound_message_json,
                                reply_to_message_id, thread_id, sent_message_id, provider_message_id,
                                last_error, created_at_ms, updated_at_ms
                         FROM scheduled_sends
                         WHERE (status = 'pending' AND send_at_ms <= ?1)
                            OR (?2 > 0 AND status = 'sending' AND updated_at_ms <= ?3)
                         ORDER BY send_at_ms ASC, created_at_ms ASC, mailbox_id ASC, id ASC",
                    )
                    .map_err(sql_err)?;
                let rows = stmt
                    .query_map(
                        params![now_ms, stale_lease_ms, stale_cutoff],
                        scheduled_send_from_row,
                    )
                    .map_err(sql_err)?;
                for row in rows {
                    results.push(row.map_err(sql_err)??);
                }
            }
            for item in &mut results {
                tx.execute(
                    "UPDATE scheduled_sends
                     SET status = 'sending', updated_at_ms = ?1
                     WHERE mailbox_id = ?2 AND id = ?3",
                    params![now_ms, item.mailbox_id, item.id],
                )
                .map_err(sql_err)?;
                item.status = ScheduledSendStatus::Sending;
                item.updated_at_ms = now_ms;
            }
            tx.commit().map_err(sql_err)?;
            Ok(results)
        })
        .await
    }

    async fn complete_scheduled_send(
        &self,
        id: &str,
        sent_message_id: &str,
        provider_message_id: &str,
    ) -> AppResult<ScheduledSend> {
        let id = id.to_string();
        let sent_message_id = sent_message_id.to_string();
        let provider_message_id = provider_message_id.to_string();
        self.run_blocking(move |conn, mb| {
            let now_ms = Utc::now().timestamp_millis();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let existing = tx
                .query_row(
                    "SELECT id, mailbox_id, status, send_at_ms, outbound_message_json,
                            reply_to_message_id, thread_id, sent_message_id, provider_message_id,
                            last_error, created_at_ms, updated_at_ms
                     FROM scheduled_sends
                     WHERE mailbox_id = ?1 AND id = ?2",
                    params![mb, id],
                    scheduled_send_from_row,
                )
                .optional()
                .map_err(sql_err)?
                .ok_or_else(|| AppError::NotFound(format!("Scheduled send '{id}' not found")))??;

            if !matches!(
                existing.status,
                ScheduledSendStatus::Pending | ScheduledSendStatus::Sending
            ) {
                return Err(AppError::Conflict(format!(
                    "Scheduled send '{id}' is already {}",
                    existing.status
                )));
            }

            let changed = tx
                .execute(
                    "UPDATE scheduled_sends
                     SET status = 'sent',
                         sent_message_id = ?1,
                         provider_message_id = ?2,
                         last_error = NULL,
                         updated_at_ms = ?3
                     WHERE mailbox_id = ?4 AND id = ?5 AND status IN ('pending', 'sending')",
                    params![sent_message_id, provider_message_id, now_ms, mb, id],
                )
                .map_err(sql_err)?;
            if changed != 1 {
                return Err(AppError::Conflict(format!(
                    "Scheduled send '{id}' is no longer pending or sending"
                )));
            }
            tx.commit().map_err(sql_err)?;

            Ok(ScheduledSend {
                status: ScheduledSendStatus::Sent,
                sent_message_id: Some(sent_message_id),
                provider_message_id: Some(provider_message_id),
                last_error: None,
                updated_at_ms: now_ms,
                ..existing
            })
        })
        .await
    }

    async fn fail_scheduled_send(&self, id: &str, error: &str) -> AppResult<ScheduledSend> {
        let id = id.to_string();
        let error = error.to_string();
        self.run_blocking(move |conn, mb| {
            let now_ms = Utc::now().timestamp_millis();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let existing = tx
                .query_row(
                    "SELECT id, mailbox_id, status, send_at_ms, outbound_message_json,
                            reply_to_message_id, thread_id, sent_message_id, provider_message_id,
                            last_error, created_at_ms, updated_at_ms
                     FROM scheduled_sends
                     WHERE mailbox_id = ?1 AND id = ?2",
                    params![mb, id],
                    scheduled_send_from_row,
                )
                .optional()
                .map_err(sql_err)?
                .ok_or_else(|| AppError::NotFound(format!("Scheduled send '{id}' not found")))??;

            if !matches!(
                existing.status,
                ScheduledSendStatus::Pending | ScheduledSendStatus::Sending
            ) {
                return Err(AppError::Conflict(format!(
                    "Scheduled send '{id}' is already {}",
                    existing.status
                )));
            }

            let changed = tx
                .execute(
                    "UPDATE scheduled_sends
                     SET status = 'failed',
                         last_error = ?1,
                         updated_at_ms = ?2
                     WHERE mailbox_id = ?3 AND id = ?4 AND status IN ('pending', 'sending')",
                    params![error, now_ms, mb, id],
                )
                .map_err(sql_err)?;
            if changed != 1 {
                return Err(AppError::Conflict(format!(
                    "Scheduled send '{id}' is no longer pending or sending"
                )));
            }
            tx.commit().map_err(sql_err)?;

            Ok(ScheduledSend {
                status: ScheduledSendStatus::Failed,
                last_error: Some(error),
                updated_at_ms: now_ms,
                ..existing
            })
        })
        .await
    }

    async fn create_inbox_rule(&self, input: &NewInboxRule) -> AppResult<InboxRule> {
        let input = input.clone();
        self.run_blocking(move |conn, mb| {
            let now_ms = Utc::now().timestamp_millis();
            let id = format!("rule_{}", Uuid::new_v4().simple());
            let name = input.name.trim().to_string();
            let match_query = input.match_query.trim().to_string();
            let actions = normalize_inbox_rule_actions(&input.actions);
            let actions_json = serde_json::to_string(&actions)?;
            let enabled_int: i64 = i64::from(input.enabled);
            let vip_only_int: i64 = i64::from(input.vip_only);

            conn.execute(
                "INSERT INTO inbox_rules (
                    mailbox_id, id, name, enabled, match_query, vip_only,
                    actions_json, created_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    mb,
                    &id,
                    &name,
                    enabled_int,
                    &match_query,
                    vip_only_int,
                    &actions_json,
                    now_ms,
                    now_ms
                ],
            )
            .map_err(sql_err)?;

            Ok(InboxRule {
                id,
                mailbox_id: mb.to_string(),
                name,
                enabled: input.enabled,
                match_query,
                vip_only: input.vip_only,
                actions,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
            })
        })
        .await
    }

    async fn get_inbox_rule(&self, id: &str) -> AppResult<Option<InboxRule>> {
        let id = id.to_string();
        self.run_blocking(move |conn, mb| {
            let row = conn
                .query_row(
                    "SELECT id, mailbox_id, name, enabled, match_query, vip_only,
                            actions_json, created_at_ms, updated_at_ms
                     FROM inbox_rules
                     WHERE mailbox_id = ?1 AND id = ?2",
                    params![mb, &id],
                    inbox_rule_from_row,
                )
                .optional()
                .map_err(sql_err)?;
            row.transpose()
        })
        .await
    }

    async fn list_inbox_rules(&self) -> AppResult<Vec<InboxRule>> {
        self.run_blocking(move |conn, mb| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, mailbox_id, name, enabled, match_query, vip_only,
                            actions_json, created_at_ms, updated_at_ms
                     FROM inbox_rules
                     WHERE mailbox_id = ?1
                     ORDER BY created_at_ms ASC, id ASC",
                )
                .map_err(sql_err)?;
            let rows = stmt
                .query_map(params![mb], inbox_rule_from_row)
                .map_err(sql_err)?;
            let mut results = Vec::new();
            for row in rows {
                results.push(row.map_err(sql_err)??);
            }
            Ok(results)
        })
        .await
    }

    async fn patch_inbox_rule(&self, id: &str, patch: &InboxRulePatch) -> AppResult<InboxRule> {
        let id = id.to_string();
        let patch = patch.clone();
        self.run_blocking(move |conn, mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let existing = tx
                .query_row(
                    "SELECT id, mailbox_id, name, enabled, match_query, vip_only,
                            actions_json, created_at_ms, updated_at_ms
                     FROM inbox_rules
                     WHERE mailbox_id = ?1 AND id = ?2",
                    params![mb, &id],
                    inbox_rule_from_row,
                )
                .optional()
                .map_err(sql_err)?
                .transpose()?
                .ok_or_else(|| AppError::NotFound(format!("Inbox rule not found: {id}")))?;

            let now_ms = Utc::now().timestamp_millis();
            let updated = apply_inbox_rule_patch(existing, &patch, now_ms);
            let actions_json = serde_json::to_string(&updated.actions)?;
            let enabled_int: i64 = i64::from(updated.enabled);
            let vip_only_int: i64 = i64::from(updated.vip_only);

            tx.execute(
                "UPDATE inbox_rules
                 SET name = ?1, enabled = ?2, match_query = ?3, vip_only = ?4,
                     actions_json = ?5, updated_at_ms = ?6
                 WHERE mailbox_id = ?7 AND id = ?8",
                params![
                    &updated.name,
                    enabled_int,
                    &updated.match_query,
                    vip_only_int,
                    &actions_json,
                    updated.updated_at_ms,
                    mb,
                    &id
                ],
            )
            .map_err(sql_err)?;
            tx.commit().map_err(sql_err)?;
            Ok(updated)
        })
        .await
    }

    async fn delete_inbox_rule(&self, id: &str) -> AppResult<()> {
        let id = id.to_string();
        self.run_blocking(move |conn, mb| {
            let affected = conn
                .execute(
                    "DELETE FROM inbox_rules WHERE mailbox_id = ?1 AND id = ?2",
                    params![mb, &id],
                )
                .map_err(sql_err)?;
            if affected == 0 {
                return Err(AppError::NotFound(format!("Inbox rule not found: {id}")));
            }
            Ok(())
        })
        .await
    }

    async fn create_domain(&self, input: NewDomainInput) -> AppResult<DomainRecord> {
        let domain = normalize_and_validate_domain(&input.domain)?;
        let mailbox_id = crate::config::normalize_mailbox_id(&input.mailbox_id);
        if mailbox_id.is_empty() {
            return Err(AppError::BadRequest(
                "Domain mailbox_id must not be empty".to_string(),
            ));
        }
        let catch_all_mailbox = input
            .catch_all_mailbox
            .as_deref()
            .map(crate::config::normalize_mailbox_id)
            .filter(|s| !s.is_empty());
        let provider_domain_id = normalize_optional_text(input.provider_domain_id.as_deref());
        let last_error = normalize_optional_text(input.last_error.as_deref());

        let now = truncate_to_millis(Utc::now());
        let verified_at = (input.status == DomainStatus::Verified).then_some(now);
        let id = input
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("dom_{}", new_hex_id()));
        let dns_records_json = serde_json::to_string(&input.dns_records)?;

        let record = DomainRecord {
            id: id.clone(),
            domain: domain.clone(),
            mailbox_id: mailbox_id.clone(),
            provider: input.provider,
            provider_domain_id: provider_domain_id.clone(),
            status: input.status,
            dns_records: input.dns_records,
            dkim_verified: input.dkim_verified,
            spf_verified: input.spf_verified,
            dmarc_verified: input.dmarc_verified,
            mx_verified: input.mx_verified,
            catch_all_mailbox: catch_all_mailbox.clone(),
            created_at: now,
            verified_at,
            last_checked_at: None,
            last_error: last_error.clone(),
        };

        self.run_blocking(move |conn, _mb| {
            let res = conn.execute(
                "INSERT INTO domains (
                     id, domain, mailbox_id, provider, provider_domain_id, status,
                     dns_records_json, dkim_verified, spf_verified, dmarc_verified, mx_verified,
                     catch_all_mailbox, created_at_ms, verified_at_ms, last_checked_at_ms, last_error
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                params![
                    &record.id,
                    &record.domain,
                    &record.mailbox_id,
                    record.provider.as_str(),
                    &record.provider_domain_id,
                    record.status.as_str(),
                    &dns_records_json,
                    i64::from(record.dkim_verified),
                    i64::from(record.spf_verified),
                    i64::from(record.dmarc_verified),
                    i64::from(record.mx_verified),
                    &record.catch_all_mailbox,
                    record.created_at.timestamp_millis(),
                    record.verified_at.map(|t| t.timestamp_millis()),
                    record.last_checked_at.map(|t| t.timestamp_millis()),
                    &record.last_error,
                ],
            );
            match res {
                Ok(_) => Ok(record),
                Err(rusqlite::Error::SqliteFailure(sf, _))
                    if sf.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    Err(AppError::Conflict(format!(
                        "Domain '{}' is already registered",
                        record.domain
                    )))
                }
                Err(err) => Err(sql_err(err)),
            }
        })
        .await
    }

    async fn get_domain(&self, domain: &str) -> AppResult<Option<DomainRecord>> {
        let key = normalize_domain_lookup_key(domain);
        if key.is_empty() {
            return Ok(None);
        }
        self.run_blocking(move |conn, _mb| {
            let row = conn
                .query_row(
                    "SELECT id, domain, mailbox_id, provider, provider_domain_id, status,
                            dns_records_json, dkim_verified, spf_verified, dmarc_verified,
                            mx_verified, catch_all_mailbox, created_at_ms, verified_at_ms,
                            last_checked_at_ms, last_error
                     FROM domains
                     WHERE domain = ?1",
                    params![&key],
                    domain_from_row,
                )
                .optional()
                .map_err(sql_err)?;
            row.transpose()
        })
        .await
    }

    async fn list_domains(&self, mailbox_id: Option<&str>) -> AppResult<Vec<DomainRecord>> {
        let filter_mb = mailbox_id
            .map(crate::config::normalize_mailbox_id)
            .filter(|s| !s.is_empty());
        self.run_blocking(move |conn, _mb| {
            let mut results = Vec::new();
            if let Some(mb) = filter_mb {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, domain, mailbox_id, provider, provider_domain_id, status,
                                dns_records_json, dkim_verified, spf_verified, dmarc_verified,
                                mx_verified, catch_all_mailbox, created_at_ms, verified_at_ms,
                                last_checked_at_ms, last_error
                         FROM domains
                         WHERE mailbox_id = ?1
                         ORDER BY created_at_ms ASC, domain ASC",
                    )
                    .map_err(sql_err)?;
                let rows = stmt
                    .query_map(params![&mb], domain_from_row)
                    .map_err(sql_err)?;
                for row in rows {
                    results.push(row.map_err(sql_err)??);
                }
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, domain, mailbox_id, provider, provider_domain_id, status,
                                dns_records_json, dkim_verified, spf_verified, dmarc_verified,
                                mx_verified, catch_all_mailbox, created_at_ms, verified_at_ms,
                                last_checked_at_ms, last_error
                         FROM domains
                         ORDER BY created_at_ms ASC, domain ASC",
                    )
                    .map_err(sql_err)?;
                let rows = stmt.query_map([], domain_from_row).map_err(sql_err)?;
                for row in rows {
                    results.push(row.map_err(sql_err)??);
                }
            }
            Ok(results)
        })
        .await
    }

    async fn update_domain(&self, domain: &str, update: &DomainUpdate) -> AppResult<DomainRecord> {
        let key = normalize_domain_lookup_key(domain);
        let update = update.clone();
        self.run_blocking(move |conn, _mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let existing = tx
                .query_row(
                    "SELECT id, domain, mailbox_id, provider, provider_domain_id, status,
                            dns_records_json, dkim_verified, spf_verified, dmarc_verified,
                            mx_verified, catch_all_mailbox, created_at_ms, verified_at_ms,
                            last_checked_at_ms, last_error
                     FROM domains
                     WHERE domain = ?1",
                    params![&key],
                    domain_from_row,
                )
                .optional()
                .map_err(sql_err)?
                .ok_or_else(|| AppError::NotFound(format!("Domain '{key}' not found")))??;

            let updated = apply_domain_update(existing, &update);
            let dns_records_json = serde_json::to_string(&updated.dns_records)?;

            tx.execute(
                "UPDATE domains
                 SET provider_domain_id = ?1,
                     status = ?2,
                     dns_records_json = ?3,
                     dkim_verified = ?4,
                     spf_verified = ?5,
                     dmarc_verified = ?6,
                     mx_verified = ?7,
                     catch_all_mailbox = ?8,
                     verified_at_ms = ?9,
                     last_checked_at_ms = ?10,
                     last_error = ?11
                 WHERE domain = ?12",
                params![
                    &updated.provider_domain_id,
                    updated.status.as_str(),
                    &dns_records_json,
                    i64::from(updated.dkim_verified),
                    i64::from(updated.spf_verified),
                    i64::from(updated.dmarc_verified),
                    i64::from(updated.mx_verified),
                    &updated.catch_all_mailbox,
                    updated.verified_at.map(|t| t.timestamp_millis()),
                    updated.last_checked_at.map(|t| t.timestamp_millis()),
                    &updated.last_error,
                    &key,
                ],
            )
            .map_err(sql_err)?;
            tx.commit().map_err(sql_err)?;
            Ok(updated)
        })
        .await
    }

    async fn delete_domain(&self, domain: &str) -> AppResult<bool> {
        let key = normalize_domain_lookup_key(domain);
        if key.is_empty() {
            return Ok(false);
        }
        self.run_blocking(move |conn, _mb| {
            let affected = conn
                .execute("DELETE FROM domains WHERE domain = ?1", params![&key])
                .map_err(sql_err)?;
            Ok(affected > 0)
        })
        .await
    }

    async fn upsert_suppression(&self, input: NewSuppressionInput) -> AppResult<SuppressionEntry> {
        let email = validate_and_normalize_suppression_email(&input.email)?;
        let created_at_ms = input
            .created_at_ms
            .unwrap_or_else(|| Utc::now().timestamp_millis());
        let entry = SuppressionEntry {
            email,
            reason: input.reason,
            source: input.source,
            detail: normalize_optional_text(input.detail.as_deref()),
            created_at_ms,
            expires_at_ms: input.expires_at_ms,
        };
        self.run_blocking(move |conn, _mb| {
            conn.execute(
                "INSERT INTO suppression_list (
                     email, reason, source, detail, created_at_ms, expires_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(email) DO UPDATE SET
                     reason = excluded.reason,
                     source = excluded.source,
                     detail = excluded.detail,
                     created_at_ms = excluded.created_at_ms,
                     expires_at_ms = excluded.expires_at_ms",
                params![
                    &entry.email,
                    entry.reason.as_str(),
                    entry.source.as_str(),
                    &entry.detail,
                    entry.created_at_ms,
                    entry.expires_at_ms,
                ],
            )
            .map_err(sql_err)?;
            Ok(entry)
        })
        .await
    }

    async fn get_suppression(
        &self,
        email: &str,
        now_ms: i64,
    ) -> AppResult<Option<SuppressionEntry>> {
        let key = normalize_contact_email(email);
        if key.is_empty() {
            return Ok(None);
        }
        self.run_blocking(move |conn, _mb| {
            let row = conn
                .query_row(
                    "SELECT email, reason, source, detail, created_at_ms, expires_at_ms
                     FROM suppression_list
                     WHERE email = ?1
                       AND (expires_at_ms IS NULL OR expires_at_ms > ?2)",
                    params![&key, now_ms],
                    suppression_from_row,
                )
                .optional()
                .map_err(sql_err)?;
            row.transpose()
        })
        .await
    }

    async fn find_suppressed_emails(
        &self,
        emails: &[String],
        now_ms: i64,
    ) -> AppResult<Vec<SuppressionEntry>> {
        let mut keys = Vec::new();
        let mut seen = HashSet::new();
        for raw in emails {
            let key = normalize_contact_email(raw);
            if !key.is_empty() && seen.insert(key.clone()) {
                keys.push(key);
            }
        }
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        self.run_blocking(move |conn, _mb| {
            let placeholders: Vec<String> =
                (0..keys.len()).map(|i| format!("?{}", i + 2)).collect();
            let sql = format!(
                "SELECT email, reason, source, detail, created_at_ms, expires_at_ms
                 FROM suppression_list
                 WHERE (expires_at_ms IS NULL OR expires_at_ms > ?1)
                   AND email IN ({})
                 ORDER BY email ASC",
                placeholders.join(", ")
            );
            let mut param_values: Vec<SqlValue> = Vec::with_capacity(keys.len() + 1);
            param_values.push(SqlValue::Integer(now_ms));
            for k in keys {
                param_values.push(SqlValue::Text(k));
            }
            let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
            let rows = stmt
                .query_map(
                    rusqlite::params_from_iter(param_values),
                    suppression_from_row,
                )
                .map_err(sql_err)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(sql_err)??);
            }
            Ok(out)
        })
        .await
    }

    async fn list_suppressions(
        &self,
        query: &SuppressionQuery,
        now_ms: i64,
    ) -> AppResult<Vec<SuppressionEntry>> {
        let limit = clamp_sql_limit(query.limit, 100, MAX_SQL_LIMIT);
        let q = query
            .q
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", escape_sql_like(&s.to_ascii_lowercase())));
        let reason = query.reason.map(|r| r.as_str().to_string());
        let source = query.source.map(|s| s.as_str().to_string());
        let include_expired = query.include_expired;

        self.run_blocking(move |conn, _mb| {
            let mut clauses: Vec<String> = Vec::new();
            let mut param_values: Vec<SqlValue> = Vec::new();
            if !include_expired {
                param_values.push(SqlValue::Integer(now_ms));
                clauses.push(format!(
                    "(expires_at_ms IS NULL OR expires_at_ms > ?{})",
                    param_values.len()
                ));
            }
            if let Some(r) = reason {
                param_values.push(SqlValue::Text(r));
                clauses.push(format!("reason = ?{}", param_values.len()));
            }
            if let Some(s) = source {
                param_values.push(SqlValue::Text(s));
                clauses.push(format!("source = ?{}", param_values.len()));
            }
            if let Some(pattern) = q {
                param_values.push(SqlValue::Text(pattern.clone()));
                let p1 = param_values.len();
                param_values.push(SqlValue::Text(pattern));
                let p2 = param_values.len();
                clauses.push(format!(
                    "(LOWER(email) LIKE ?{p1} ESCAPE '\\' OR LOWER(COALESCE(detail, '')) LIKE ?{p2} ESCAPE '\\')"
                ));
            }
            let where_sql = if clauses.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", clauses.join(" AND "))
            };
            param_values.push(SqlValue::Integer(limit));
            let limit_idx = param_values.len();
            let sql = format!(
                "SELECT email, reason, source, detail, created_at_ms, expires_at_ms
                 FROM suppression_list
                 {where_sql}
                 ORDER BY created_at_ms DESC, email ASC
                 LIMIT ?{limit_idx}"
            );
            let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
            let rows = stmt
                .query_map(
                    rusqlite::params_from_iter(param_values),
                    suppression_from_row,
                )
                .map_err(sql_err)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(sql_err)??);
            }
            Ok(out)
        })
        .await
    }

    async fn count_active_suppressions(&self, now_ms: i64) -> AppResult<u64> {
        self.run_blocking(move |conn, _mb| {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*)
                     FROM suppression_list
                     WHERE expires_at_ms IS NULL OR expires_at_ms > ?1",
                    params![now_ms],
                    |r| r.get(0),
                )
                .map_err(sql_err)?;
            Ok(count.max(0) as u64)
        })
        .await
    }

    async fn delete_suppression(&self, email: &str) -> AppResult<bool> {
        let key = normalize_contact_email(email);
        if key.is_empty() {
            return Ok(false);
        }
        self.run_blocking(move |conn, _mb| {
            let affected = conn
                .execute(
                    "DELETE FROM suppression_list WHERE email = ?1",
                    params![&key],
                )
                .map_err(sql_err)?;
            Ok(affected > 0)
        })
        .await
    }

    async fn record_deliverability_event(
        &self,
        input: NewDeliverabilityEvent,
    ) -> AppResult<DeliverabilityEvent> {
        let domain = validate_deliverability_domain(&input.domain)?;
        let mailbox_id = input
            .mailbox_id
            .as_deref()
            .map(crate::config::normalize_mailbox_id)
            .filter(|s| !s.is_empty());
        let recipient = input
            .recipient
            .as_deref()
            .map(normalize_contact_email)
            .filter(|s| !s.is_empty());
        let provider = normalize_optional_text(input.provider.as_deref());
        let detail = normalize_optional_text(input.detail.as_deref());
        let created_at_ms = input
            .created_at_ms
            .unwrap_or_else(|| Utc::now().timestamp_millis());
        let event = DeliverabilityEvent {
            id: format!("dlv_{}", new_hex_id()),
            domain,
            mailbox_id,
            kind: input.kind,
            recipient,
            provider,
            detail,
            created_at_ms,
        };
        self.run_blocking(move |conn, _mb| {
            conn.execute(
                "INSERT INTO deliverability_events (
                     id, domain, mailbox_id, kind, recipient, provider, detail, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    &event.id,
                    &event.domain,
                    &event.mailbox_id,
                    event.kind.as_str(),
                    &event.recipient,
                    &event.provider,
                    &event.detail,
                    event.created_at_ms,
                ],
            )
            .map_err(sql_err)?;
            Ok(event)
        })
        .await
    }

    async fn count_deliverability_events(
        &self,
        domain: &str,
        since_ms: i64,
    ) -> AppResult<DeliverabilityCounts> {
        let key = normalize_deliverability_domain(domain);
        if key.is_empty() {
            return Ok(DeliverabilityCounts::default());
        }
        self.run_blocking(move |conn, _mb| {
            let mut counts = DeliverabilityCounts {
                domain: key.clone(),
                ..Default::default()
            };
            let mut stmt = conn
                .prepare(
                    "SELECT kind, COUNT(*)
                     FROM deliverability_events
                     WHERE domain = ?1 AND created_at_ms >= ?2
                     GROUP BY kind",
                )
                .map_err(sql_err)?;
            let rows = stmt
                .query_map(params![&key, since_ms], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })
                .map_err(sql_err)?;
            for row in rows {
                let (kind_raw, count_raw) = row.map_err(sql_err)?;
                let n = count_raw.max(0) as u64;
                if let Some(kind) = DeliverabilityEventKind::parse_str(&kind_raw) {
                    match kind {
                        DeliverabilityEventKind::Sent => counts.sent = n,
                        DeliverabilityEventKind::HardBounce => counts.hard_bounce = n,
                        DeliverabilityEventKind::SoftBounce => counts.soft_bounce = n,
                        DeliverabilityEventKind::Complaint => counts.complaint = n,
                    }
                }
            }
            Ok(counts)
        })
        .await
    }

    async fn list_deliverability_domains(&self) -> AppResult<Vec<String>> {
        self.run_blocking(move |conn, _mb| {
            let mut stmt = conn
                .prepare(
                    "SELECT domain FROM deliverability_events
                     UNION
                     SELECT domain FROM deliverability_domain_state
                     ORDER BY domain ASC",
                )
                .map_err(sql_err)?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(sql_err)?;
            let mut out = Vec::new();
            for row in rows {
                let d = row.map_err(sql_err)?;
                if !d.is_empty() {
                    out.push(d);
                }
            }
            Ok(out)
        })
        .await
    }

    async fn get_domain_deliverability_state(
        &self,
        domain: &str,
    ) -> AppResult<Option<DomainDeliverabilityState>> {
        let key = normalize_deliverability_domain(domain);
        if key.is_empty() {
            return Ok(None);
        }
        self.run_blocking(move |conn, _mb| {
            conn.query_row(
                "SELECT domain, manually_paused, pause_reason, resumed_at_ms, updated_at_ms
                 FROM deliverability_domain_state
                 WHERE domain = ?1",
                params![&key],
                |row| {
                    Ok(DomainDeliverabilityState {
                        domain: row.get(0)?,
                        manually_paused: row.get::<_, i64>(1)? != 0,
                        pause_reason: row.get(2)?,
                        resumed_at_ms: row.get(3)?,
                        updated_at_ms: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(sql_err)
        })
        .await
    }

    async fn set_domain_deliverability_paused(
        &self,
        domain: &str,
        paused: bool,
        reason: Option<String>,
        now_ms: i64,
    ) -> AppResult<DomainDeliverabilityState> {
        let key = validate_deliverability_domain(domain)?;
        let pause_reason = if paused {
            normalize_optional_text(reason.as_deref())
        } else {
            None
        };
        self.run_blocking(move |conn, _mb| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let existing_resumed: Option<i64> = tx
                .query_row(
                    "SELECT resumed_at_ms FROM deliverability_domain_state WHERE domain = ?1",
                    params![&key],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_err)?
                .flatten();
            let resumed_at_ms = if paused {
                existing_resumed
            } else {
                Some(now_ms)
            };
            tx.execute(
                "INSERT INTO deliverability_domain_state (
                     domain, manually_paused, pause_reason, resumed_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(domain) DO UPDATE SET
                     manually_paused = excluded.manually_paused,
                     pause_reason = excluded.pause_reason,
                     resumed_at_ms = excluded.resumed_at_ms,
                     updated_at_ms = excluded.updated_at_ms",
                params![
                    &key,
                    i64::from(paused),
                    &pause_reason,
                    resumed_at_ms,
                    now_ms,
                ],
            )
            .map_err(sql_err)?;
            tx.commit().map_err(sql_err)?;
            Ok(DomainDeliverabilityState {
                domain: key,
                manually_paused: paused,
                pause_reason,
                resumed_at_ms,
                updated_at_ms: now_ms,
            })
        })
        .await
    }
}

fn suppression_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AppResult<SuppressionEntry>> {
    let email: String = row.get(0)?;
    let reason_raw: String = row.get(1)?;
    let source_raw: String = row.get(2)?;
    let detail: Option<String> = row.get(3)?;
    let created_at_ms: i64 = row.get(4)?;
    let expires_at_ms: Option<i64> = row.get(5)?;

    let Some(reason) = SuppressionReason::parse_str(&reason_raw) else {
        return Ok(Err(AppError::Storage(format!(
            "Unknown suppression reason '{reason_raw}'"
        ))));
    };
    let Some(source) = SuppressionSource::parse_str(&source_raw) else {
        return Ok(Err(AppError::Storage(format!(
            "Unknown suppression source '{source_raw}'"
        ))));
    };

    Ok(Ok(SuppressionEntry {
        email,
        reason,
        source,
        detail,
        created_at_ms,
        expires_at_ms,
    }))
}

fn domain_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AppResult<DomainRecord>> {
    let id: String = row.get(0)?;
    let domain: String = row.get(1)?;
    let mailbox_id: String = row.get(2)?;
    let provider_raw: String = row.get(3)?;
    let provider_domain_id: Option<String> = row.get(4)?;
    let status_raw: String = row.get(5)?;
    let dns_records_json: String = row.get(6)?;
    let dkim_verified: i64 = row.get(7)?;
    let spf_verified: i64 = row.get(8)?;
    let dmarc_verified: i64 = row.get(9)?;
    let mx_verified: i64 = row.get(10)?;
    let catch_all_mailbox: Option<String> = row.get(11)?;
    let created_at_ms: i64 = row.get(12)?;
    let verified_at_ms: Option<i64> = row.get(13)?;
    let last_checked_at_ms: Option<i64> = row.get(14)?;
    let last_error: Option<String> = row.get(15)?;

    let Some(provider) = DomainProviderKind::parse_str(&provider_raw) else {
        return Ok(Err(AppError::Storage(format!(
            "Unknown domain provider '{provider_raw}'"
        ))));
    };
    let Some(status) = DomainStatus::parse_str(&status_raw) else {
        return Ok(Err(AppError::Storage(format!(
            "Unknown domain status '{status_raw}'"
        ))));
    };
    let dns_records: Vec<DnsRecord> = match serde_json::from_str(&dns_records_json) {
        Ok(v) => v,
        Err(e) => {
            return Ok(Err(AppError::Storage(format!(
                "Corrupt domains dns_records_json: {e}"
            ))));
        }
    };
    let created_at = DateTime::from_timestamp_millis(created_at_ms).unwrap_or_else(Utc::now);
    let verified_at = verified_at_ms.and_then(DateTime::from_timestamp_millis);
    let last_checked_at = last_checked_at_ms.and_then(DateTime::from_timestamp_millis);

    Ok(Ok(DomainRecord {
        id,
        domain,
        mailbox_id,
        provider,
        provider_domain_id,
        status,
        dns_records,
        dkim_verified: dkim_verified != 0,
        spf_verified: spf_verified != 0,
        dmarc_verified: dmarc_verified != 0,
        mx_verified: mx_verified != 0,
        catch_all_mailbox,
        created_at,
        verified_at,
        last_checked_at,
        last_error,
    }))
}

fn scheduled_send_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AppResult<ScheduledSend>> {
    let id: String = row.get(0)?;
    let mailbox_id: String = row.get(1)?;
    let status_raw: String = row.get(2)?;
    let send_at_ms: i64 = row.get(3)?;
    let outbound_json: String = row.get(4)?;
    let reply_to_message_id: Option<String> = row.get(5)?;
    let thread_id: Option<String> = row.get(6)?;
    let sent_message_id: Option<String> = row.get(7)?;
    let provider_message_id: Option<String> = row.get(8)?;
    let last_error: Option<String> = row.get(9)?;
    let created_at_ms: i64 = row.get(10)?;
    let updated_at_ms: i64 = row.get(11)?;

    let parsed = (|| -> AppResult<ScheduledSend> {
        let status = ScheduledSendStatus::parse_str(&status_raw).ok_or_else(|| {
            AppError::Storage(format!("Unknown scheduled_send status '{status_raw}'"))
        })?;
        let outbound_message = serde_json::from_str(&outbound_json)
            .map_err(|e| AppError::Storage(format!("Corrupt outbound_message_json: {e}")))?;
        Ok(ScheduledSend {
            id,
            mailbox_id,
            status,
            send_at_ms,
            outbound_message,
            reply_to_message_id,
            thread_id,
            sent_message_id,
            provider_message_id,
            last_error,
            created_at_ms,
            updated_at_ms,
        })
    })();

    Ok(parsed)
}

fn inbox_rule_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AppResult<InboxRule>> {
    let id: String = row.get(0)?;
    let mailbox_id: String = row.get(1)?;
    let name: String = row.get(2)?;
    let enabled_int: i64 = row.get(3)?;
    let match_query: String = row.get(4)?;
    let vip_only_int: i64 = row.get(5)?;
    let actions_json: String = row.get(6)?;
    let created_at_ms: i64 = row.get(7)?;
    let updated_at_ms: i64 = row.get(8)?;

    let actions: InboxRuleActions = match serde_json::from_str(&actions_json) {
        Ok(a) => a,
        Err(e) => {
            return Ok(Err(AppError::Storage(format!(
                "Corrupt inbox_rules actions_json: {e}"
            ))));
        }
    };

    Ok(Ok(InboxRule {
        id,
        mailbox_id,
        name,
        enabled: enabled_int != 0,
        match_query,
        vip_only: vip_only_int != 0,
        actions,
        created_at_ms,
        updated_at_ms,
    }))
}

fn contact_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ContactRecord> {
    let email: String = row.get(0)?;
    let display_name: Option<String> = row.get(1)?;
    let domain: String = row.get(2)?;
    let sent_count: i64 = row.get(3)?;
    let received_count: i64 = row.get(4)?;
    let replied_by_me_count: i64 = row.get(5)?;
    let first_seen_at_ms: i64 = row.get(6)?;
    let last_seen_at_ms: i64 = row.get(7)?;
    let last_replied_at_ms: Option<i64> = row.get(8)?;
    let is_vip_int: i64 = row.get(9)?;
    let vip_override_int: Option<i64> = row.get(10)?;
    let notes: Option<String> = row.get(11)?;

    Ok(ContactRecord {
        email,
        display_name,
        domain,
        sent_count: sent_count.max(0) as u64,
        received_count: received_count.max(0) as u64,
        replied_by_me_count: replied_by_me_count.max(0) as u64,
        first_seen_at_ms,
        last_seen_at_ms,
        last_replied_at_ms,
        is_vip: is_vip_int != 0,
        vip_override: vip_override_int.map(|v| v != 0),
        notes,
    })
}

fn escape_sql_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

fn audit_log_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AppResult<AuditLogEntry>> {
    let id: String = row.get(0)?;
    let mailbox_id: String = row.get(1)?;
    let timestamp_ms: i64 = row.get(2)?;
    let actor: String = row.get(3)?;
    let scopes_json: String = row.get(4)?;
    let channel: String = row.get(5)?;
    let action: String = row.get(6)?;
    let target_ids_json: String = row.get(7)?;
    let outcome: String = row.get(8)?;
    let detail: Option<String> = row.get(9)?;

    let parsed = (|| -> AppResult<AuditLogEntry> {
        let scopes: Vec<String> = serde_json::from_str(&scopes_json)
            .map_err(|e| AppError::Storage(format!("Corrupt scopes_json: {e}")))?;
        let target_ids: Vec<String> = serde_json::from_str(&target_ids_json)
            .map_err(|e| AppError::Storage(format!("Corrupt target_ids_json: {e}")))?;
        Ok(AuditLogEntry {
            id,
            mailbox_id,
            timestamp_ms,
            actor,
            scopes,
            channel,
            action,
            target_ids,
            outcome,
            detail,
        })
    })();
    Ok(parsed)
}

fn pending_approval_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AppResult<PendingApproval>> {
    let id: String = row.get(0)?;
    let status_raw: String = row.get(1)?;
    let reason: String = row.get(2)?;
    let requester_json: Option<String> = row.get(3)?;
    let outbound_json: String = row.get(4)?;
    let reply_to_message_id: Option<String> = row.get(5)?;
    let thread_id: Option<String> = row.get(6)?;
    let draft_id: Option<String> = row.get(7)?;
    let sent_message_id: Option<String> = row.get(8)?;
    let provider_message_id: Option<String> = row.get(9)?;
    let decided_by: Option<String> = row.get(10)?;
    let decision_note: Option<String> = row.get(11)?;
    let created_at_ms: i64 = row.get(12)?;
    let expires_at_ms: i64 = row.get(13)?;
    let decided_at_ms: Option<i64> = row.get(14)?;

    let parsed = (|| -> AppResult<PendingApproval> {
        let status = ApprovalStatus::parse_str(&status_raw).ok_or_else(|| {
            AppError::Storage(format!("Invalid approval status in DB: '{status_raw}'"))
        })?;
        let requester = requester_json
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|e| AppError::Storage(format!("Corrupt requester_json: {e}")))?;
        let outbound_message = serde_json::from_str(&outbound_json)
            .map_err(|e| AppError::Storage(format!("Corrupt outbound_message_json: {e}")))?;
        Ok(PendingApproval {
            id,
            status,
            reason,
            requester,
            outbound_message,
            reply_to_message_id,
            thread_id,
            draft_id,
            sent_message_id,
            provider_message_id,
            decided_by,
            decision_note,
            created_at_ms,
            expires_at_ms,
            decided_at_ms,
        })
    })();

    Ok(parsed)
}

fn normalize_pending_approval(
    mut item: PendingApproval,
    now_ms: i64,
) -> AppResult<PendingApproval> {
    if item.status == ApprovalStatus::Pending && item.expires_at_ms <= now_ms {
        item.status = ApprovalStatus::Expired;
    }
    Ok(item)
}

fn sync_state_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SyncState> {
    let last_sync_ms: Option<i64> = row.get(6)?;
    let last_full_ms: Option<i64> = row.get(7)?;
    let folder_states_raw: Option<String> = row.get(14)?;
    let imap_folder_states = folder_states_raw
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    Ok(SyncState {
        account_key: row.get(0)?,
        provider: row.get(1)?,
        last_history_id: row.get(2)?,
        imap_mailbox: row.get(3)?,
        imap_uid_validity: row.get::<_, Option<i64>>(4)?.map(|v| v.max(0) as u32),
        imap_last_uid: row.get::<_, Option<i64>>(5)?.map(|v| v.max(0) as u32),
        imap_highest_modseq: row.get::<_, Option<i64>>(13)?.map(|v| v.max(0) as u64),
        imap_folder_states,
        last_sync_at: last_sync_ms.and_then(DateTime::from_timestamp_millis),
        last_full_sync_at: last_full_ms.and_then(DateTime::from_timestamp_millis),
        status: row.get(8)?,
        last_error: row.get(9)?,
        messages_synced: row.get::<_, i64>(10)?.max(0) as u64,
        last_pushed_history_id: row.get::<_, Option<i64>>(11)?.map(|v| v.max(0) as u64),
        messages_pushed: row.get::<_, i64>(12)?.max(0) as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::NewAttachmentInput;

    fn sample_message(subject: &str, from: &str, text: &str, ts_ms: i64) -> NewMessageInput {
        NewMessageInput {
            id: None,
            thread_id: None,
            label_ids: vec![LABEL_INBOX.to_string(), LABEL_UNREAD.to_string()],
            raw_rfc2822: format!(
                "From: {from}\r\nTo: me@example.com\r\nSubject: {subject}\r\n\r\n{text}"
            )
            .into_bytes(),
            snippet: text.chars().take(120).collect(),
            internal_date_ms: ts_ms,
            subject: subject.to_string(),
            from_addr: from.to_string(),
            to_addrs: vec!["me@example.com".to_string()],
            cc_addrs: vec![],
            bcc_addrs: vec![],
            text_body: text.to_string(),
            html_body: None,
            rfc822_message_id: None,
            in_reply_to: None,
            references_header: None,
            resend_id: None,
            upstream_gmail_id: None,
            upstream_thread_id: None,
            source: "local".to_string(),
            is_answered: false,
            is_deleted: false,
            attachments: vec![],
        }
    }

    #[tokio::test]
    async fn sqlite_wal_file_persistence_and_seeding() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("nogml.db");

        {
            let store = SqliteStore::open(&db_path, "alice@example.com").unwrap();
            let journal_mode: String = store
                .pool
                .get()
                .unwrap()
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .unwrap();
            assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

            let labels = store.list_labels().await.unwrap();
            assert_eq!(labels.len(), SYSTEM_LABEL_IDS.len());
            for sys in SYSTEM_LABEL_IDS {
                assert!(
                    labels
                        .iter()
                        .any(|l| l.id == *sys && l.label_type == "system")
                );
            }

            let settings = store.get_settings().await.unwrap();
            assert_eq!(settings.send_as.len(), 1);
            assert_eq!(settings.send_as[0].send_as_email, "alice@example.com");
            assert_eq!(settings.send_as[0].is_primary, Some(true));

            store
                .insert_message(sample_message(
                    "Persist check",
                    "bob@example.com",
                    "Persisted across reopen",
                    1_700_000_000_000,
                ))
                .await
                .unwrap();
        }

        // Reopen from disk and confirm data + history + settings persist
        let store = SqliteStore::open(&db_path, "alice@example.com").unwrap();
        let profile = store.get_profile("alice@example.com").await.unwrap();
        assert_eq!(profile.messages_total, 1);
        assert_eq!(profile.threads_total, 1);
        assert!(store.current_history_id().await.unwrap() >= 2);
    }

    #[tokio::test]
    async fn sqlite_fts5_search_filters_and_cursor_pagination() {
        let store = SqliteStore::open_in_memory("me@example.com").unwrap();

        let mut m1 = sample_message(
            "Quarterly financial report",
            "Alice <alice@acme.com>",
            "Here are the Q3 revenue numbers and budgets.",
            1_700_000_001_000,
        );
        m1.attachments.push(NewAttachmentInput {
            part_id: "2".to_string(),
            filename: Some("q3.pdf".to_string()),
            content_type: "application/pdf".to_string(),
            content_id: None,
            data: b"%PDF-1.7 fake".to_vec(),
        });
        let stored1 = store.insert_message(m1).await.unwrap();

        let m2 = sample_message(
            "Quarterly planning notes",
            "Bob <bob@acme.com>",
            "Let us review quarterly goals tomorrow.",
            1_700_000_002_000,
        );
        let stored2 = store.insert_message(m2).await.unwrap();

        let m3 = sample_message(
            "Weekend hike",
            "Carol <carol@other.org>",
            "Trailhead opens at 8am.",
            1_700_000_003_000,
        );
        let stored3 = store.insert_message(m3).await.unwrap();

        // FTS5 stemmed search + pagination (limit=1)
        let p1 = store
            .search_messages_ai(&AiSearchQuery {
                q: Some("quarterly".to_string()),
                limit: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(p1.messages.len(), 1);
        assert_eq!(p1.messages[0].id, stored2.id);
        assert!(p1.has_more);
        assert!(p1.next_cursor.is_some());

        let p2 = store
            .search_messages_ai(&AiSearchQuery {
                q: Some("quarterly".to_string()),
                limit: 1,
                cursor: p1.next_cursor.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(p2.messages.len(), 1);
        assert_eq!(p2.messages[0].id, stored1.id);
        assert!(!p2.has_more);

        // Structured filters: from + has_attachment + punctuation-safe FTS5 query
        let filtered = store
            .search_messages_ai(&AiSearchQuery {
                q: Some("alice@acme.com".to_string()),
                from: Some("acme.com".to_string()),
                has_attachment: Some(true),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(filtered.messages.len(), 1);
        assert_eq!(filtered.messages[0].id, stored1.id);

        // Attachment retrieval & metadata
        let meta = store.list_attachment_meta(&stored1.id).await.unwrap();
        assert_eq!(meta.len(), 1);
        assert_eq!(meta[0].filename.as_deref(), Some("q3.pdf"));
        let att = store
            .get_attachment(&stored1.id, &meta[0].id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(att.data, b"%PDF-1.7 fake");

        // Deleting removes from FTS5 index too
        assert!(store.delete_message(&stored3.id).await.unwrap());
        let after_del = store
            .search_messages_ai(&AiSearchQuery {
                q: Some("trailhead".to_string()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(after_del.messages.is_empty());
    }

    #[tokio::test]
    async fn sqlite_history_labels_threads_and_drafts() {
        let store = SqliteStore::open_in_memory("me@example.com").unwrap();
        let start_hid = store.current_history_id().await.unwrap();
        assert_eq!(start_hid, 1);

        // startHistoryId == 0 must return NotFound
        let err = store
            .list_history(&HistoryListQuery {
                start_history_id: 0,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)));

        let work = store
            .create_label(NewLabelInput {
                name: "Work".to_string(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(work.label_type, "user");

        // Threading via In-Reply-To
        let mut m1 = sample_message("Project Kickoff", "a@ex.com", "First msg", 1000);
        m1.rfc822_message_id = Some("<MSG-1@EX.COM>".to_string());
        let s1 = store.insert_message(m1).await.unwrap();

        let mut m2 = sample_message("Re: Project Kickoff", "b@ex.com", "Second msg", 2000);
        m2.in_reply_to = Some("msg-1@ex.com".to_string());
        m2.label_ids = vec![LABEL_INBOX.to_string()]; // read
        let s2 = store.insert_message(m2).await.unwrap();
        assert_eq!(s1.thread_id, s2.thread_id);

        // Label counts: 2 msgs in INBOX, 1 unread; 1 thread in INBOX, 1 unread
        let inbox = store.get_label(LABEL_INBOX).await.unwrap().unwrap();
        assert_eq!(inbox.messages_total, 2);
        assert_eq!(inbox.messages_unread, 1);
        assert_eq!(inbox.threads_total, 1);
        assert_eq!(inbox.threads_unread, 1);

        // Triage thread: add Work, mark read
        let triage = store
            .triage_thread(
                &s1.thread_id,
                &TriagePatch {
                    add_labels: vec![work.id.clone()],
                    remove_labels: vec![LABEL_UNREAD.to_string()],
                },
            )
            .await
            .unwrap();
        assert_eq!(triage.affected_message_ids.len(), 2);
        assert!(triage.labels.contains(&work.id));
        assert!(!triage.labels.contains(&LABEL_UNREAD.to_string()));

        // Thread summaries
        let summaries = store
            .list_thread_summaries(&AiThreadQuery {
                label: Some("Work".to_string()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(summaries.threads.len(), 1);
        assert_eq!(summaries.threads[0].message_count, 2);
        assert!(!summaries.threads[0].unread);

        // History events captured additions + label changes
        let hist = store
            .list_history(&HistoryListQuery {
                start_history_id: start_hid,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(hist.entries.len() >= 4);
        assert!(
            hist.entries
                .iter()
                .any(|e| e.kind == HistoryEventKind::MessageAdded)
        );
        assert!(
            hist.entries
                .iter()
                .any(|e| e.kind == HistoryEventKind::LabelAdded)
        );
        assert!(
            hist.entries
                .iter()
                .any(|e| e.kind == HistoryEventKind::LabelRemoved)
        );

        // Draft lifecycle
        let d = store
            .create_draft(sample_message("Draft 1", "me@example.com", "v1", 3000))
            .await
            .unwrap();
        assert!(d.message.label_ids.contains(&LABEL_DRAFT.to_string()));
        let d_upd = store
            .update_draft(
                &d.id,
                sample_message("Draft 1 edited", "me@example.com", "v2", 4000),
            )
            .await
            .unwrap();
        assert_eq!(d_upd.id, d.id);
        assert_ne!(d_upd.message.id, d.message.id);
        assert_eq!(d_upd.message.text_body, "v2");
        assert!(store.get_message(&d.message.id).await.unwrap().is_none());
        assert!(store.delete_draft(&d.id).await.unwrap());
        assert!(store.get_draft(&d.id).await.unwrap().is_none());

        // Cannot delete system label
        assert!(matches!(
            store.delete_label(LABEL_INBOX).await,
            Err(AppError::BadRequest(_))
        ));
    }

    #[tokio::test]
    async fn sqlite_imap_per_mailbox_uids_flags_move_expunge() {
        let store = SqliteStore::open_in_memory("me@example.com").unwrap();
        let work = store
            .create_label(NewLabelInput {
                name: "Work".to_string(),
                ..Default::default()
            })
            .await
            .unwrap();

        let (uv, uid1, m1) = store
            .imap_append("INBOX", sample_message("One", "a@ex.com", "body1", 1000))
            .await
            .unwrap();
        assert!(uv >= 1);
        assert_eq!(uid1, 1);

        let (_, uid2, m2) = store
            .imap_append("INBOX", sample_message("Two", "b@ex.com", "body2", 2000))
            .await
            .unwrap();
        assert_eq!(uid2, 2);

        // Attach Work to m2 first, then m1 -> UIDs in Work must still be strictly monotonic (m2=1, m1=2)!
        store
            .modify_message_labels(&m2.id, std::slice::from_ref(&work.id), &[])
            .await
            .unwrap();
        store
            .modify_message_labels(&m1.id, std::slice::from_ref(&work.id), &[])
            .await
            .unwrap();

        let work_entries = store.imap_list_messages("Work").await.unwrap();
        assert_eq!(work_entries.len(), 2);
        assert_eq!(work_entries[0].message_id, m2.id);
        assert_eq!(work_entries[0].uid, 1);
        assert_eq!(work_entries[1].message_id, m1.id);
        assert_eq!(work_entries[1].uid, 2);

        // Set flags on m1
        let flagged = store
            .imap_set_flags(&m1.id, true, true, false, true, true)
            .await
            .unwrap();
        assert!(!flagged.label_ids.contains(&LABEL_UNREAD.to_string()));
        assert!(flagged.label_ids.contains(&LABEL_STARRED.to_string()));
        assert!(flagged.is_answered);
        assert!(flagged.is_deleted);

        // Expunge INBOX -> moves m1 to TRASH, returns seq 1
        let expunged = store.imap_expunge("INBOX").await.unwrap();
        assert_eq!(expunged, vec![1]);
        let m1_after = store.get_message(&m1.id).await.unwrap().unwrap();
        assert!(m1_after.label_ids.contains(&LABEL_TRASH.to_string()));
        assert!(!m1_after.label_ids.contains(&LABEL_INBOX.to_string()));
        assert!(!m1_after.is_deleted);

        // All Mail excludes TRASH
        let all_mail = store.imap_list_messages(ALL_MAIL_MAILBOX).await.unwrap();
        assert_eq!(all_mail.len(), 1);
        assert_eq!(all_mail[0].message_id, m2.id);

        // Move m2 from INBOX to [Gmail]/Starred
        let moved = store
            .imap_copy_or_move("INBOX", STARRED_MAILBOX, std::slice::from_ref(&m2.id), true)
            .await
            .unwrap();
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].0, 2); // src UID in INBOX
        let inbox_after = store.imap_list_messages("INBOX").await.unwrap();
        assert!(inbox_after.is_empty());

        // Expunge in Trash permanently deletes
        store
            .imap_set_flags(&m1.id, true, false, false, false, true)
            .await
            .unwrap();
        let trash_expunged = store.imap_expunge(TRASH_MAILBOX).await.unwrap();
        assert_eq!(trash_expunged, vec![1]);
        assert!(store.get_message(&m1.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn sqlite_upsert_synced_message_dedup_and_watch_sync_state() {
        let store = SqliteStore::open_in_memory("me@example.com").unwrap();

        // Local message sent via Resend with RFC Message-ID
        let mut local = sample_message("Hello", "me@example.com", "Sent locally", 1000);
        local.label_ids = vec![LABEL_SENT.to_string()];
        local.rfc822_message_id = Some("<abc-123@example.com>".to_string());
        local.resend_id = Some("re_999".to_string());
        let local_stored = store.insert_message(local).await.unwrap();

        // Resend webhook delivery status update
        let delivered = store
            .record_delivery_status("re_999", "delivered")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(delivered.delivery_status.as_deref(), Some("delivered"));

        // Upstream Gmail sync sees same RFC Message-ID (different case, no brackets) -> deduplicates!
        let mut synced = sample_message("Hello", "me@example.com", "Sent locally", 1000);
        synced.label_ids = vec![LABEL_SENT.to_string(), LABEL_STARRED.to_string()];
        synced.rfc822_message_id = Some("ABC-123@EXAMPLE.COM".to_string());
        synced.upstream_gmail_id = Some("18f0001".to_string());
        synced.upstream_thread_id = Some("18f0001".to_string());
        synced.source = "gmail_api".to_string();

        let outcome = store.upsert_synced_message(synced.clone()).await.unwrap();
        assert_eq!(outcome.kind, UpsertOutcomeKind::Deduplicated);
        assert_eq!(outcome.message.id, local_stored.id);
        assert_eq!(
            outcome.message.upstream_gmail_id.as_deref(),
            Some("18f0001")
        );
        assert!(
            outcome
                .message
                .label_ids
                .contains(&LABEL_STARRED.to_string())
        );

        // Re-syncing same upstream_gmail_id with changed labels -> Updated
        let mut synced2 = synced;
        synced2.label_ids = vec![LABEL_SENT.to_string()];
        let outcome2 = store.upsert_synced_message(synced2).await.unwrap();
        assert_eq!(outcome2.kind, UpsertOutcomeKind::Updated);
        assert!(
            !outcome2
                .message
                .label_ids
                .contains(&LABEL_STARRED.to_string())
        );

        // Watch & SyncState round-trip
        let watch = WatchSubscription {
            topic_name: "projects/p/topics/t".to_string(),
            label_ids: vec![LABEL_INBOX.to_string()],
            label_filter_behavior: "include".to_string(),
            history_id: 42,
            expiration_ms: 9_999_999,
        };
        store.set_watch(watch.clone()).await.unwrap();
        assert_eq!(
            store.get_watch().await.unwrap().unwrap().topic_name,
            watch.topic_name
        );
        store.clear_watch().await.unwrap();
        assert!(store.get_watch().await.unwrap().is_none());

        let st = SyncState {
            account_key: "primary".to_string(),
            provider: "gmail_api".to_string(),
            last_history_id: Some("12345".to_string()),
            status: "ok".to_string(),
            messages_synced: 10,
            ..Default::default()
        };
        store.save_sync_state(st).await.unwrap();
        assert_eq!(
            store
                .get_sync_state("primary")
                .await
                .unwrap()
                .unwrap()
                .last_history_id
                .as_deref(),
            Some("12345")
        );
        assert_eq!(store.list_sync_states().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn sqlite_list_mailbox_ids_unions_meta_settings_and_inbox_rules() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("mailboxes.db");
        let store = SqliteStore::open(&db_path, "primary@example.com").unwrap();

        // Insert mailboxes that exist ONLY in settings or ONLY in inbox_rules (no meta row).
        store
            .run_blocking(|conn, _mb| {
                conn.execute(
                    "INSERT INTO settings (mailbox_id, key, value_json) VALUES (?1, 'user_settings', '{}')",
                    params!["Settings-Only@Example.COM"],
                )
                .map_err(sql_err)?;
                conn.execute(
                    "INSERT INTO inbox_rules (mailbox_id, id, name, enabled, match_query, vip_only, actions_json, created_at_ms, updated_at_ms)
                     VALUES (?1, 'rule_1', 'r', 1, '', 0, '{}', 1, 1)",
                    params!["rules-only@example.com"],
                )
                .map_err(sql_err)?;
                Ok(())
            })
            .await
            .unwrap();

        let expected = vec![
            "primary@example.com".to_string(),
            "rules-only@example.com".to_string(),
            "settings-only@example.com".to_string(),
        ];
        assert_eq!(store.list_mailbox_ids().await.unwrap(), expected);
        assert_eq!(SqliteStore::list_mailbox_ids(&db_path).unwrap(), expected);
    }

    #[tokio::test]
    async fn sqlite_list_history_uses_index_without_temp_btree_and_paginates() {
        let store = SqliteStore::open_in_memory("me@example.com").unwrap();
        let start_hid = store.current_history_id().await.unwrap();

        let mut msg_ids = Vec::new();
        for i in 0..5 {
            let m = store
                .insert_message(sample_message(
                    &format!("Subject {i}"),
                    "alice@example.com",
                    "body",
                    1_700_000_000_000 + i * 1000,
                ))
                .await
                .unwrap();
            msg_ids.push(m.id);
        }
        // Batch modify creates multiple history_events rows sharing the SAME history_id
        store
            .batch_modify_labels(&msg_ids, &[LABEL_STARRED.to_string()], &[])
            .await
            .unwrap();

        // Verify EXPLAIN QUERY PLAN for both initial and keyset-cursor queries (with/without kind filter and LIMIT)
        store
            .run_blocking(|conn, _mb| {
                let cases = [
                    (false, 0usize, true),
                    (true, 0usize, true),
                    (true, 2usize, true),
                    (false, 1usize, false),
                    (true, 0usize, false),
                ];
                for (has_cursor, kind_count, sql_limit) in cases {
                    let sql = build_sqlite_list_history_sql(has_cursor, kind_count, sql_limit);
                    let explain = format!("EXPLAIN QUERY PLAN {sql}");
                    let mut stmt = conn.prepare(&explain).map_err(sql_err)?;
                    let mut plan_params: Vec<SqlValue> = Vec::new();
                    plan_params.push(SqlValue::Text("me@example.com".to_string()));
                    if has_cursor {
                        plan_params.push(SqlValue::Integer(2));
                        plan_params.push(SqlValue::Integer(2));
                    } else {
                        plan_params.push(SqlValue::Integer(1));
                    }
                    for i in 0..kind_count {
                        plan_params.push(SqlValue::Text(if i == 0 {
                            "messageAdded".to_string()
                        } else {
                            "labelAdded".to_string()
                        }));
                    }
                    if sql_limit {
                        plan_params.push(SqlValue::Integer(11));
                    }
                    let details: Vec<String> = stmt
                        .query_map(rusqlite::params_from_iter(plan_params.iter()), |row| {
                            row.get::<_, String>(3)
                        })
                        .map_err(sql_err)?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(sql_err)?;
                    let joined = details.join(" | ");
                    assert!(
                        joined.contains("idx_history_events_mailbox_hid"),
                        "expected idx_history_events_mailbox_hid for case ({has_cursor}, {kind_count}, {sql_limit}), got: {joined}"
                    );
                    assert!(
                        !joined.to_ascii_uppercase().contains("TEMP B-TREE"),
                        "unexpected TEMP B-TREE sort for case ({has_cursor}, {kind_count}, {sql_limit}), got: {joined}"
                    );
                }
                Ok(())
            })
            .await
            .unwrap();

        // Paginate across shared history_id boundaries using page size 2
        let full = store
            .list_history(&HistoryListQuery {
                start_history_id: start_hid,
                max_results: 500,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(full.entries.len(), 10);
        assert!(full.next_page_token.is_none());

        let mut paged = Vec::new();
        let mut token = None;
        let mut pages = 0;
        loop {
            let page = store
                .list_history(&HistoryListQuery {
                    start_history_id: start_hid,
                    max_results: 2,
                    page_token: token,
                    ..Default::default()
                })
                .await
                .unwrap();
            pages += 1;
            paged.extend(page.entries);
            match page.next_page_token {
                Some(tok) => {
                    assert!(
                        tok.contains(':'),
                        "expected keyset cursor '<hid>:<id>', got {tok}"
                    );
                    token = Some(tok);
                }
                None => break,
            }
        }
        assert_eq!(pages, 5);
        assert_eq!(paged.len(), full.entries.len());
        for (a, b) in paged.iter().zip(full.entries.iter()) {
            assert_eq!(a.history_id, b.history_id);
            assert_eq!(a.kind, b.kind);
            assert_eq!(a.message_id, b.message_id);
        }

        // Malformed page_token must return BadRequest
        let bad = store
            .list_history(&HistoryListQuery {
                start_history_id: start_hid,
                page_token: Some("not-a-cursor".to_string()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(bad, AppError::BadRequest(_)));
    }

    #[tokio::test]
    async fn sqlite_list_thread_summaries_with_q_materializes_fts_without_correlated_subquery() {
        let store = SqliteStore::open_in_memory("me@example.com").unwrap();
        let m1 = store
            .insert_message(sample_message(
                "Quarterly Budget Review",
                "alice@example.com",
                "Please review the Q4 budget spreadsheet.",
                1_700_000_001_000,
            ))
            .await
            .unwrap();
        let mut m2_in = sample_message(
            "Re: Quarterly Budget Review",
            "bob@example.com",
            "Looks good to me.",
            1_700_000_002_000,
        );
        m2_in.thread_id = Some(m1.thread_id.clone());
        store.insert_message(m2_in).await.unwrap();

        let _m3 = store
            .insert_message(sample_message(
                "Unrelated Lunch Plans",
                "carol@example.com",
                "Tacos at noon?",
                1_700_000_003_000,
            ))
            .await
            .unwrap();

        store
            .run_blocking(|conn, mb| {
                for raw_q in ["budget", "!!!"] {
                    let query = AiThreadQuery {
                        q: Some(raw_q.to_string()),
                        label: Some(LABEL_INBOX.to_string()),
                        unread_only: true,
                        limit: 20,
                        ..Default::default()
                    };
                    let (sql, bind_values) = build_sqlite_list_thread_summaries_query(
                        mb,
                        &query,
                        Some(LABEL_INBOX),
                        false,
                        None,
                        20,
                    );
                    let explain = format!("EXPLAIN QUERY PLAN {sql}");
                    let mut stmt = conn.prepare(&explain).map_err(sql_err)?;
                    let details: Vec<String> = stmt
                        .query_map(rusqlite::params_from_iter(bind_values.iter()), |row| {
                            row.get::<_, String>(3)
                        })
                        .map_err(sql_err)?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(sql_err)?;
                    let joined = details.join(" | ");
                    let upper = joined.to_ascii_uppercase();
                    if raw_q == "budget" {
                        assert!(
                            upper.contains("MATERIALIZE FTS_THREADS"),
                            "expected MATERIALIZE fts_threads for q={raw_q}, got: {joined}"
                        );
                        // Ensure messages_fts is never scanned inside a correlated scalar subquery
                        let mut in_correlated = false;
                        for line in &details {
                            let lu = line.to_ascii_uppercase();
                            if lu.contains("CORRELATED SCALAR SUBQUERY") {
                                in_correlated = true;
                            } else if !lu.starts_with("SEARCH") && !lu.starts_with("SCAN") {
                                in_correlated = false;
                            }
                            assert!(
                                !(in_correlated && lu.contains("MESSAGES_FTS")),
                                "unexpected correlated FTS5 scan for q={raw_q}: {joined}"
                            );
                        }
                    } else {
                        assert!(
                            upper.contains("MATERIALIZE Q_THREADS"),
                            "expected MATERIALIZE q_threads for punctuation q={raw_q}, got: {joined}"
                        );
                    }
                }
                Ok(())
            })
            .await
            .unwrap();

        let page = store
            .list_thread_summaries(&AiThreadQuery {
                q: Some("budget".to_string()),
                label: Some(LABEL_INBOX.to_string()),
                unread_only: true,
                limit: 20,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.threads.len(), 1);
        assert_eq!(page.threads[0].id, m1.thread_id);
        assert_eq!(page.threads[0].message_count, 2);
    }

    #[tokio::test]
    async fn sqlite_list_labels_uses_single_pass_group_by_without_correlated_subqueries() {
        let store = SqliteStore::open_in_memory("me@example.com").unwrap();
        let custom = store
            .create_label(NewLabelInput {
                name: "Projects/Perf".to_string(),
                ..Default::default()
            })
            .await
            .unwrap();
        let empty_custom = store
            .create_label(NewLabelInput {
                name: "Projects/Empty".to_string(),
                ..Default::default()
            })
            .await
            .unwrap();

        // Thread 1: 2 messages in INBOX + custom (1 unread, 1 read)
        let mut m1_in = sample_message("T1 M1", "a@example.com", "body 1", 1_700_000_001_000);
        m1_in.label_ids = vec![
            LABEL_INBOX.to_string(),
            LABEL_UNREAD.to_string(),
            custom.id.clone(),
        ];
        let m1 = store.insert_message(m1_in).await.unwrap();

        let mut m2_in = sample_message("T1 M2", "b@example.com", "body 2", 1_700_000_002_000);
        m2_in.thread_id = Some(m1.thread_id.clone());
        m2_in.label_ids = vec![LABEL_INBOX.to_string(), custom.id.clone()];
        store.insert_message(m2_in).await.unwrap();

        // Thread 2: 1 read message in INBOX
        let mut m3_in = sample_message("T2 M1", "c@example.com", "body 3", 1_700_000_003_000);
        m3_in.label_ids = vec![LABEL_INBOX.to_string()];
        store.insert_message(m3_in).await.unwrap();

        // Verify EXPLAIN QUERY PLAN has NO correlated scalar subqueries
        store
            .run_blocking(|conn, mb| {
                let explain = format!("EXPLAIN QUERY PLAN {SQLITE_LIST_LABELS_SQL}");
                let mut stmt = conn.prepare(&explain).map_err(sql_err)?;
                let details: Vec<String> = stmt
                    .query_map(params![mb, LABEL_UNREAD], |row| row.get::<_, String>(3))
                    .map_err(sql_err)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(sql_err)?;
                let joined = details.join(" | ");
                let upper = joined.to_ascii_uppercase();
                assert!(
                    !upper.contains("CORRELATED SCALAR SUBQUERY"),
                    "list_labels must not use correlated scalar subqueries, got: {joined}"
                );
                Ok(())
            })
            .await
            .unwrap();

        // Verify single-pass counts match get_label(id) for every label
        let labels = store.list_labels().await.unwrap();
        let inbox = labels.iter().find(|l| l.id == LABEL_INBOX).unwrap();
        assert_eq!(inbox.messages_total, 3);
        assert_eq!(inbox.messages_unread, 1);
        assert_eq!(inbox.threads_total, 2);
        assert_eq!(inbox.threads_unread, 1);

        let perf_lbl = labels.iter().find(|l| l.id == custom.id).unwrap();
        assert_eq!(perf_lbl.messages_total, 2);
        assert_eq!(perf_lbl.messages_unread, 1);
        assert_eq!(perf_lbl.threads_total, 1);
        assert_eq!(perf_lbl.threads_unread, 1);

        let empty_lbl = labels.iter().find(|l| l.id == empty_custom.id).unwrap();
        assert_eq!(empty_lbl.messages_total, 0);
        assert_eq!(empty_lbl.messages_unread, 0);
        assert_eq!(empty_lbl.threads_total, 0);
        assert_eq!(empty_lbl.threads_unread, 0);

        for lbl in &labels {
            let single = store.get_label(&lbl.id).await.unwrap().unwrap();
            assert_eq!(lbl.messages_total, single.messages_total);
            assert_eq!(lbl.messages_unread, single.messages_unread);
            assert_eq!(lbl.threads_total, single.threads_total);
            assert_eq!(lbl.threads_unread, single.threads_unread);
        }
    }

    #[tokio::test]
    async fn suppression_list_uses_created_index_without_temp_btree_and_escapes_like_wildcards() {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("suppression_plan.db");
        let store = SqliteStore::open(&db_path, "agent@example.com").unwrap();
        let now_ms = 1_750_000_000_000i64;

        // Seed rows including literal `%` and `_` in email/detail.
        store
            .upsert_suppression(NewSuppressionInput {
                email: "alpha_1@example.com".to_string(),
                reason: SuppressionReason::HardBounce,
                source: SuppressionSource::SesSns,
                detail: Some("100% hard bounce".to_string()),
                created_at_ms: Some(now_ms - 3_000),
                expires_at_ms: None,
            })
            .await
            .unwrap();
        store
            .upsert_suppression(NewSuppressionInput {
                email: "alphax1@example.com".to_string(),
                reason: SuppressionReason::HardBounce,
                source: SuppressionSource::SesSns,
                detail: Some("500 bounce".to_string()),
                created_at_ms: Some(now_ms - 2_000),
                expires_at_ms: None,
            })
            .await
            .unwrap();
        store
            .upsert_suppression(NewSuppressionInput {
                email: "expired@example.com".to_string(),
                reason: SuppressionReason::Manual,
                source: SuppressionSource::Manual,
                detail: Some("expired entry".to_string()),
                created_at_ms: Some(now_ms - 1_000),
                expires_at_ms: Some(now_ms - 10),
            })
            .await
            .unwrap();

        // count_active_suppressions counts only non-expired rows via COUNT(*).
        assert_eq!(store.count_active_suppressions(now_ms).await.unwrap(), 2);

        // LIKE wildcard escaping: `%` matches only literal `%` in detail, not all rows.
        let pct_rows = store
            .list_suppressions(
                &SuppressionQuery {
                    q: Some("%".to_string()),
                    include_expired: false,
                    limit: 50,
                    ..Default::default()
                },
                now_ms,
            )
            .await
            .unwrap();
        assert_eq!(pct_rows.len(), 1);
        assert_eq!(pct_rows[0].email, "alpha_1@example.com");

        // LIKE wildcard escaping: `_1` matches only literal `_1`, not `x1`.
        let underscore_rows = store
            .list_suppressions(
                &SuppressionQuery {
                    q: Some("_1".to_string()),
                    include_expired: false,
                    limit: 50,
                    ..Default::default()
                },
                now_ms,
            )
            .await
            .unwrap();
        assert_eq!(underscore_rows.len(), 1);
        assert_eq!(underscore_rows[0].email, "alpha_1@example.com");

        // EXPLAIN QUERY PLAN verifies default list_suppressions uses idx_suppression_list_created
        // with zero temp B-tree.
        let plan_lines: Vec<String> = store
            .run_blocking(move |conn, _mb| {
                let mut stmt = conn
                    .prepare(
                        "EXPLAIN QUERY PLAN
                         SELECT email, reason, source, detail, created_at_ms, expires_at_ms
                         FROM suppression_list
                         WHERE (expires_at_ms IS NULL OR expires_at_ms > ?1)
                         ORDER BY created_at_ms DESC, email ASC
                         LIMIT ?2",
                    )
                    .map_err(sql_err)?;
                let rows = stmt
                    .query_map(params![now_ms, 100i64], |r| r.get::<_, String>(3))
                    .map_err(sql_err)?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row.map_err(sql_err)?);
                }
                Ok(out)
            })
            .await
            .unwrap();
        let joined = plan_lines.join(" | ");
        assert!(
            joined.contains("idx_suppression_list_created"),
            "expected idx_suppression_list_created in query plan, got: {joined}"
        );
        assert!(
            !joined.to_ascii_uppercase().contains("TEMP B-TREE"),
            "unexpected TEMP B-TREE in suppression_list query plan: {joined}"
        );
    }
}
