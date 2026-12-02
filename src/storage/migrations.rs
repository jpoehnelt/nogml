//! Append-only, versioned SQL schema migrations for SQLite and PostgreSQL.
//!
//! Both backends track applied versions in `schema_migrations`:
//! ```sql
//! CREATE TABLE IF NOT EXISTS schema_migrations (
//!     version INTEGER PRIMARY KEY,
//!     name TEXT NOT NULL,
//!     applied_at_ms BIGINT NOT NULL
//! );
//! ```
//!
//! Every [`Migration`] entry is immutable once shipped and written idempotently
//! (`IF NOT EXISTS` / `IF EXISTS`) so pre-`schema_migrations` SQLite and PostgreSQL
//! databases upgrade seamlessly without data loss. Future schema changes MUST append
//! a new migration with `version = CURRENT_SCHEMA_VERSION + 1` to BOTH
//! [`SQLITE_MIGRATIONS`] and [`POSTGRES_MIGRATIONS`] and bump [`CURRENT_SCHEMA_VERSION`].

use std::collections::BTreeSet;

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::error::{AppError, AppResult};

/// Current schema migration version across both SQLite and PostgreSQL backends.
pub const CURRENT_SCHEMA_VERSION: i32 = 12;

/// DDL creating the `schema_migrations` tracking table (compatible with SQLite and PostgreSQL).
pub const SCHEMA_MIGRATIONS_TABLE_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at_ms BIGINT NOT NULL
);
"#;

/// One immutable, ordered SQL schema migration step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Migration {
    pub version: i32,
    pub name: &'static str,
    pub sql: &'static str,
}

/// Ordered append-only migrations for the SQLite backend.
pub const SQLITE_MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "core_mail_schema",
        sql: r#"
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
"#,
    },
    Migration {
        version: 2,
        name: "contacts_and_annotations",
        sql: r#"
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
"#,
    },
    Migration {
        version: 3,
        name: "idempotency_and_audit_log",
        sql: r#"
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
"#,
    },
    Migration {
        version: 4,
        name: "snooze_and_scheduled_sends",
        sql: r#"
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
"#,
    },
    Migration {
        version: 5,
        name: "inbox_rules",
        sql: r#"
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
"#,
    },
    Migration {
        version: 6,
        name: "message_embeddings",
        sql: r#"
CREATE TABLE IF NOT EXISTS message_embeddings (
    mailbox_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    model TEXT NOT NULL,
    dims INTEGER NOT NULL,
    vector BLOB NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_message_embeddings_mailbox_model
    ON message_embeddings (mailbox_id, model);
"#,
    },
    Migration {
        version: 7,
        name: "unsubscribe_and_normalized_indexes",
        sql: r#"
DROP INDEX IF EXISTS idx_audit_log_mailbox_action_ts;
DROP INDEX IF EXISTS idx_audit_log_mailbox_actor_ts;
CREATE UNIQUE INDEX IF NOT EXISTS idx_labels_mailbox_name_nocase
    ON labels (mailbox_id, name COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_audit_log_mailbox_lower_action_ts
    ON audit_log (mailbox_id, LOWER(action), timestamp_ms DESC, seq DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_mailbox_lower_actor_ts
    ON audit_log (mailbox_id, LOWER(actor), timestamp_ms DESC, seq DESC);
"#,
    },
    Migration {
        version: 8,
        name: "history_event_source",
        sql: r#"
CREATE INDEX IF NOT EXISTS idx_history_events_mailbox_hid
    ON history_events (mailbox_id, history_id, id);
"#,
    },
    Migration {
        version: 9,
        name: "custom_domains",
        sql: r#"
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
"#,
    },
    Migration {
        version: 10,
        name: "sync_state_imap_condstore",
        sql: r#"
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
"#,
    },
    Migration {
        version: 11,
        name: "deliverability_protection",
        sql: r#"
CREATE TABLE IF NOT EXISTS suppression_list (
    email TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    source TEXT NOT NULL,
    detail TEXT,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER
);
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
"#,
    },
    Migration {
        version: 12,
        name: "suppression_list_created_index",
        sql: r#"
CREATE INDEX IF NOT EXISTS idx_suppression_list_created
    ON suppression_list (created_at_ms DESC, email ASC);
"#,
    },
];

/// Ordered append-only migrations for the PostgreSQL backend.
pub const POSTGRES_MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "core_mail_schema",
        sql: r#"
CREATE TABLE IF NOT EXISTS nogml_schema_meta (
    version INTEGER PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS meta (
    mailbox_id TEXT NOT NULL,
    key TEXT NOT NULL,
    int_val BIGINT,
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
    uid_validity BIGINT NOT NULL,
    uid_next BIGINT NOT NULL DEFAULT 1,
    upstream_label_id TEXT,
    PRIMARY KEY (mailbox_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_labels_mailbox_name_lower
    ON labels (mailbox_id, LOWER(name));
CREATE UNIQUE INDEX IF NOT EXISTS idx_labels_mailbox_upstream
    ON labels (mailbox_id, upstream_label_id) WHERE upstream_label_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS imap_meta (
    mailbox_id TEXT NOT NULL,
    mailbox_name TEXT NOT NULL,
    uid_validity BIGINT NOT NULL,
    uid_next BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (mailbox_id, mailbox_name)
);

CREATE TABLE IF NOT EXISTS imap_expunged_uids (
    mailbox_id TEXT NOT NULL,
    mailbox_key TEXT NOT NULL,
    imap_uid BIGINT NOT NULL,
    modseq BIGINT NOT NULL,
    PRIMARY KEY (mailbox_id, mailbox_key, imap_uid)
);
CREATE INDEX IF NOT EXISTS idx_imap_expunged_mailbox_modseq
    ON imap_expunged_uids (mailbox_id, mailbox_key, modseq);

CREATE TABLE IF NOT EXISTS messages (
    mailbox_id TEXT NOT NULL,
    id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    raw_rfc2822 BYTEA NOT NULL,
    snippet TEXT NOT NULL,
    history_id BIGINT NOT NULL,
    internal_date_ms BIGINT NOT NULL,
    size_estimate INTEGER NOT NULL,
    subject TEXT NOT NULL,
    from_addr TEXT NOT NULL,
    to_addrs_json TEXT NOT NULL,
    cc_addrs_json TEXT NOT NULL,
    bcc_addrs_json TEXT NOT NULL,
    text_body TEXT NOT NULL,
    html_body TEXT,
    has_attachments BOOLEAN NOT NULL DEFAULT FALSE,
    rfc822_message_id TEXT,
    rfc822_message_id_norm TEXT,
    in_reply_to TEXT,
    references_header TEXT,
    resend_id TEXT,
    delivery_status TEXT,
    upstream_gmail_id TEXT,
    upstream_thread_id TEXT,
    source TEXT NOT NULL DEFAULT 'local',
    all_mail_uid BIGINT NOT NULL,
    is_answered BOOLEAN NOT NULL DEFAULT FALSE,
    is_deleted BOOLEAN NOT NULL DEFAULT FALSE,
    unsubscribe_json TEXT,
    search_tsv TSVECTOR GENERATED ALWAYS AS (
        to_tsvector(
            'english',
            coalesce(subject, '') || ' ' ||
            coalesce(from_addr, '') || ' ' ||
            coalesce(to_addrs_json, '') || ' ' ||
            coalesce(cc_addrs_json, '') || ' ' ||
            coalesce(text_body, '') || ' ' ||
            coalesce(snippet, '')
        )
    ) STORED,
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
CREATE INDEX IF NOT EXISTS idx_messages_search_tsv
    ON messages USING GIN (search_tsv);

CREATE TABLE IF NOT EXISTS message_labels (
    mailbox_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    label_id TEXT NOT NULL,
    imap_uid BIGINT NOT NULL,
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
    size_bytes BIGINT NOT NULL,
    data BYTEA NOT NULL,
    PRIMARY KEY (mailbox_id, id),
    FOREIGN KEY (mailbox_id, message_id) REFERENCES messages(mailbox_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_attachments_mailbox_message_id
    ON attachments (mailbox_id, message_id, part_id, id);

CREATE TABLE IF NOT EXISTS drafts (
    mailbox_id TEXT NOT NULL,
    id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (mailbox_id, id),
    UNIQUE (mailbox_id, message_id),
    FOREIGN KEY (mailbox_id, message_id) REFERENCES messages(mailbox_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_drafts_mailbox_updated
    ON drafts (mailbox_id, updated_at_ms DESC, id DESC);

CREATE TABLE IF NOT EXISTS history_events (
    id BIGSERIAL PRIMARY KEY,
    mailbox_id TEXT NOT NULL,
    history_id BIGINT NOT NULL,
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

CREATE TABLE IF NOT EXISTS sync_state (
    mailbox_id TEXT NOT NULL,
    account_key TEXT NOT NULL,
    provider TEXT NOT NULL,
    last_history_id TEXT,
    imap_mailbox TEXT,
    imap_uid_validity BIGINT,
    imap_last_uid BIGINT,
    imap_highest_modseq BIGINT,
    imap_folder_states_json TEXT NOT NULL DEFAULT '{}',
    last_sync_at_ms BIGINT,
    last_full_sync_at_ms BIGINT,
    status TEXT NOT NULL,
    last_error TEXT,
    messages_synced BIGINT NOT NULL DEFAULT 0,
    last_pushed_history_id BIGINT,
    messages_pushed BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (mailbox_id, account_key)
);

CREATE TABLE IF NOT EXISTS watch_state (
    mailbox_id TEXT PRIMARY KEY,
    topic_name TEXT NOT NULL,
    label_ids_json TEXT NOT NULL,
    label_filter_behavior TEXT NOT NULL,
    history_id BIGINT NOT NULL,
    expiration_ms BIGINT NOT NULL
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
    created_at_ms BIGINT NOT NULL,
    expires_at_ms BIGINT NOT NULL,
    decided_at_ms BIGINT,
    PRIMARY KEY (mailbox_id, id)
);
CREATE INDEX IF NOT EXISTS idx_pending_approvals_mailbox_status_created
    ON pending_approvals (mailbox_id, status, created_at_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_pending_approvals_mailbox_created
    ON pending_approvals (mailbox_id, created_at_ms DESC, id DESC);
"#,
    },
    Migration {
        version: 2,
        name: "contacts_and_annotations",
        sql: r#"
CREATE TABLE IF NOT EXISTS contacts (
    mailbox_id TEXT NOT NULL,
    email TEXT NOT NULL,
    display_name TEXT,
    domain TEXT NOT NULL,
    sent_count BIGINT NOT NULL DEFAULT 0,
    received_count BIGINT NOT NULL DEFAULT 0,
    replied_by_me_count BIGINT NOT NULL DEFAULT 0,
    first_seen_at_ms BIGINT NOT NULL,
    last_seen_at_ms BIGINT NOT NULL,
    last_replied_at_ms BIGINT,
    is_vip BOOLEAN NOT NULL DEFAULT FALSE,
    vip_override BOOLEAN,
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
    needs_reply BOOLEAN,
    waiting_on TEXT,
    priority TEXT,
    due_at_ms BIGINT,
    extracted_json TEXT NOT NULL DEFAULT '{}',
    updated_by TEXT,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (mailbox_id, thread_id)
);
CREATE INDEX IF NOT EXISTS idx_thread_annotations_mailbox_triage
    ON thread_annotations (mailbox_id, needs_reply, waiting_on);
"#,
    },
    Migration {
        version: 3,
        name: "idempotency_and_audit_log",
        sql: r#"
CREATE TABLE IF NOT EXISTS idempotency_keys (
    mailbox_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    key TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    expires_at_ms BIGINT NOT NULL,
    PRIMARY KEY (mailbox_id, scope, key)
);
CREATE INDEX IF NOT EXISTS idx_idempotency_keys_expires
    ON idempotency_keys (mailbox_id, expires_at_ms);

CREATE TABLE IF NOT EXISTS audit_log (
    seq BIGSERIAL PRIMARY KEY,
    id TEXT NOT NULL,
    mailbox_id TEXT NOT NULL,
    timestamp_ms BIGINT NOT NULL,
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
"#,
    },
    Migration {
        version: 4,
        name: "snooze_and_scheduled_sends",
        sql: r#"
CREATE TABLE IF NOT EXISTS snoozed_threads (
    mailbox_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    snooze_until_ms BIGINT NOT NULL,
    created_at_ms BIGINT NOT NULL,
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
    send_at_ms BIGINT NOT NULL,
    outbound_message_json TEXT NOT NULL,
    reply_to_message_id TEXT,
    thread_id TEXT,
    sent_message_id TEXT,
    provider_message_id TEXT,
    last_error TEXT,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (mailbox_id, id)
);
CREATE INDEX IF NOT EXISTS idx_scheduled_sends_mailbox_status_send_at
    ON scheduled_sends (mailbox_id, status, send_at_ms, id);
CREATE INDEX IF NOT EXISTS idx_scheduled_sends_due_status
    ON scheduled_sends (status, send_at_ms, mailbox_id, id);
"#,
    },
    Migration {
        version: 5,
        name: "inbox_rules",
        sql: r#"
CREATE TABLE IF NOT EXISTS inbox_rules (
    mailbox_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    match_query TEXT NOT NULL,
    vip_only BOOLEAN NOT NULL DEFAULT FALSE,
    actions_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (mailbox_id, id)
);
CREATE INDEX IF NOT EXISTS idx_inbox_rules_mailbox_created
    ON inbox_rules (mailbox_id, created_at_ms ASC, id ASC);
"#,
    },
    Migration {
        version: 6,
        name: "message_embeddings",
        sql: r#"
CREATE TABLE IF NOT EXISTS message_embeddings (
    mailbox_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    model TEXT NOT NULL,
    dims INTEGER NOT NULL,
    vector BYTEA NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (mailbox_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_message_embeddings_mailbox_model
    ON message_embeddings (mailbox_id, model);
"#,
    },
    Migration {
        version: 7,
        name: "unsubscribe_and_normalized_indexes",
        sql: r#"
DO $$
BEGIN
    IF to_regclass('messages') IS NOT NULL THEN
        ALTER TABLE messages ADD COLUMN IF NOT EXISTS unsubscribe_json TEXT;
    END IF;
    IF to_regclass('idx_labels_mailbox_name_lower') IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1
            FROM pg_index i
            JOIN pg_class c ON c.oid = i.indexrelid
            WHERE c.relname = 'idx_labels_mailbox_name_lower'
              AND i.indisunique
        ) THEN
            DROP INDEX idx_labels_mailbox_name_lower;
        END IF;
    END IF;
END $$;
DROP INDEX IF EXISTS idx_audit_log_mailbox_action_ts;
DROP INDEX IF EXISTS idx_audit_log_mailbox_actor_ts;
CREATE UNIQUE INDEX IF NOT EXISTS idx_labels_mailbox_name_lower
    ON labels (mailbox_id, LOWER(name));
CREATE INDEX IF NOT EXISTS idx_audit_log_mailbox_lower_action_ts
    ON audit_log (mailbox_id, LOWER(action), timestamp_ms DESC, seq DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_mailbox_lower_actor_ts
    ON audit_log (mailbox_id, LOWER(actor), timestamp_ms DESC, seq DESC);
"#,
    },
    Migration {
        version: 8,
        name: "history_event_source",
        sql: r#"
ALTER TABLE history_events ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'local';
CREATE INDEX IF NOT EXISTS idx_history_events_mailbox_hid
    ON history_events (mailbox_id, history_id, id);
"#,
    },
    Migration {
        version: 9,
        name: "custom_domains",
        sql: r#"
CREATE TABLE IF NOT EXISTS domains (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL UNIQUE,
    mailbox_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    provider_domain_id TEXT,
    status TEXT NOT NULL,
    dns_records_json TEXT NOT NULL,
    dkim_verified BOOLEAN NOT NULL DEFAULT FALSE,
    spf_verified BOOLEAN NOT NULL DEFAULT FALSE,
    dmarc_verified BOOLEAN NOT NULL DEFAULT FALSE,
    mx_verified BOOLEAN NOT NULL DEFAULT FALSE,
    catch_all_mailbox TEXT,
    created_at_ms BIGINT NOT NULL,
    verified_at_ms BIGINT,
    last_checked_at_ms BIGINT,
    last_error TEXT
);
CREATE INDEX IF NOT EXISTS idx_domains_mailbox_created
    ON domains (mailbox_id, created_at_ms ASC, domain ASC);
CREATE INDEX IF NOT EXISTS idx_domains_status
    ON domains (status, domain);
"#,
    },
    Migration {
        version: 10,
        name: "sync_state_imap_condstore",
        sql: r#"
ALTER TABLE sync_state ADD COLUMN IF NOT EXISTS imap_highest_modseq BIGINT;
ALTER TABLE sync_state ADD COLUMN IF NOT EXISTS imap_folder_states_json TEXT NOT NULL DEFAULT '{}';
"#,
    },
    Migration {
        version: 11,
        name: "deliverability_protection",
        sql: r#"
CREATE TABLE IF NOT EXISTS suppression_list (
    email TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    source TEXT NOT NULL,
    detail TEXT,
    created_at_ms BIGINT NOT NULL,
    expires_at_ms BIGINT
);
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
    created_at_ms BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deliverability_events_domain_ts
    ON deliverability_events (domain, created_at_ms DESC, kind);
CREATE INDEX IF NOT EXISTS idx_deliverability_events_ts
    ON deliverability_events (created_at_ms DESC);

CREATE TABLE IF NOT EXISTS deliverability_domain_state (
    domain TEXT PRIMARY KEY,
    manually_paused BOOLEAN NOT NULL DEFAULT FALSE,
    pause_reason TEXT,
    resumed_at_ms BIGINT,
    updated_at_ms BIGINT NOT NULL
);
"#,
    },
    Migration {
        version: 12,
        name: "suppression_list_created_index",
        sql: r#"
CREATE INDEX IF NOT EXISTS idx_suppression_list_created
    ON suppression_list (created_at_ms DESC, email ASC);
"#,
    },
];

fn sql_err(err: rusqlite::Error) -> AppError {
    AppError::Storage(format!("SQLite migration error: {err}"))
}

fn sqlite_table_exists(conn: &Connection, table: &str) -> AppResult<bool> {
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

fn sqlite_column_exists(conn: &Connection, table: &str, column: &str) -> AppResult<bool> {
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

fn sqlite_ensure_column_exists(
    conn: &Connection,
    table: &str,
    column: &str,
    column_def: &str,
) -> AppResult<()> {
    if sqlite_table_exists(conn, table)? && !sqlite_column_exists(conn, table, column)? {
        conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {column_def}"),
            [],
        )
        .map_err(sql_err)?;
    }
    Ok(())
}

/// Apply all pending SQLite migrations atomically and idempotently inside an `IMMEDIATE`
/// transaction, upgrading seamlessly from pre-`schema_migrations` databases.
pub fn apply_sqlite_migrations(conn: &mut Connection) -> AppResult<()> {
    // Fast path: if `schema_migrations` already records `CURRENT_SCHEMA_VERSION`, skip write tx.
    if sqlite_table_exists(conn, "schema_migrations")? {
        let max_ver: Option<i32> = conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .map_err(sql_err)?;
        if max_ver.unwrap_or(0) >= CURRENT_SCHEMA_VERSION {
            return Ok(());
        }
    }

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sql_err)?;

    tx.execute_batch(SCHEMA_MIGRATIONS_TABLE_SQL)
        .map_err(sql_err)?;

    let applied: BTreeSet<i32> = {
        let mut stmt = tx
            .prepare("SELECT version FROM schema_migrations")
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, i32>(0))
            .map_err(sql_err)?;
        rows.collect::<Result<_, _>>().map_err(sql_err)?
    };

    let now_ms = Utc::now().timestamp_millis();
    for migration in SQLITE_MIGRATIONS {
        if applied.contains(&migration.version) {
            continue;
        }
        // SQLite lacks `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` and index-uniqueness probes in
        // plain DDL, so handle legacy pre-`schema_migrations` column/index upgrades right before
        // executing the corresponding version's SQL.
        match migration.version {
            7 => {
                sqlite_ensure_column_exists(&tx, "messages", "unsubscribe_json", "TEXT")?;
                let label_idx_sql: Option<String> = tx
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
                    tx.execute("DROP INDEX IF EXISTS idx_labels_mailbox_name_nocase", [])
                        .map_err(sql_err)?;
                }
            }
            8 => {
                sqlite_ensure_column_exists(
                    &tx,
                    "history_events",
                    "source",
                    "TEXT NOT NULL DEFAULT 'local'",
                )?;
            }
            10 => {
                sqlite_ensure_column_exists(&tx, "sync_state", "imap_highest_modseq", "INTEGER")?;
                sqlite_ensure_column_exists(
                    &tx,
                    "sync_state",
                    "imap_folder_states_json",
                    "TEXT NOT NULL DEFAULT '{}'",
                )?;
            }
            _ => {}
        }

        tx.execute_batch(migration.sql).map_err(sql_err)?;
        tx.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at_ms)
             VALUES (?1, ?2, ?3)",
            params![migration.version, migration.name, now_ms],
        )
        .map_err(sql_err)?;
    }

    tx.commit().map_err(sql_err)?;
    Ok(())
}

/// Concatenate all SQLite migration SQL statements (used by legacy v1 multi-mailbox rebuild).
pub(crate) fn combined_sqlite_migrations_sql() -> String {
    let mut out = String::new();
    for m in SQLITE_MIGRATIONS {
        out.push_str(m.sql);
        out.push('\n');
    }
    out
}

/// Concatenate all PostgreSQL migration SQL statements (used by DDL unit tests).
#[cfg(test)]
pub(crate) fn combined_postgres_migrations_sql() -> String {
    let mut out = String::new();
    out.push_str(SCHEMA_MIGRATIONS_TABLE_SQL);
    out.push('\n');
    for m in POSTGRES_MIGRATIONS {
        out.push_str(m.sql);
        out.push('\n');
    }
    out
}

#[cfg(feature = "postgres")]
pub(crate) async fn is_postgres_schema_current(
    client: &impl deadpool_postgres::GenericClient,
) -> AppResult<bool> {
    let pg_err = |e: tokio_postgres::Error| AppError::Storage(format!("Postgres error: {e}"));
    let migrations_exists: bool = client
        .query_one("SELECT to_regclass('schema_migrations') IS NOT NULL", &[])
        .await
        .map_err(pg_err)?
        .get(0);
    if !migrations_exists {
        return Ok(false);
    }
    let current: bool = client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version >= $1)",
            &[&CURRENT_SCHEMA_VERSION],
        )
        .await
        .map_err(pg_err)?
        .get(0);
    Ok(current)
}

#[cfg(feature = "postgres")]
pub(crate) async fn apply_postgres_migrations_in_tx(
    tx: &deadpool_postgres::Transaction<'_>,
) -> AppResult<()> {
    let pg_err = |e: tokio_postgres::Error| AppError::Storage(format!("Postgres error: {e}"));

    tx.batch_execute(SCHEMA_MIGRATIONS_TABLE_SQL)
        .await
        .map_err(pg_err)?;

    let applied_rows = tx
        .query("SELECT version FROM schema_migrations", &[])
        .await
        .map_err(pg_err)?;
    let applied: BTreeSet<i32> = applied_rows.into_iter().map(|r| r.get(0)).collect();

    let now_ms = Utc::now().timestamp_millis();
    for migration in POSTGRES_MIGRATIONS {
        if applied.contains(&migration.version) {
            continue;
        }
        tx.batch_execute(migration.sql).await.map_err(pg_err)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at_ms)
             VALUES ($1, $2, $3)
             ON CONFLICT (version) DO NOTHING",
            &[&migration.version, &migration.name, &now_ms],
        )
        .await
        .map_err(pg_err)?;
    }

    // Keep legacy `nogml_schema_meta` synchronized for existing deployments and contract tests.
    tx.execute(
        "INSERT INTO nogml_schema_meta (version) VALUES ($1)
         ON CONFLICT (version) DO NOTHING",
        &[&CURRENT_SCHEMA_VERSION],
    )
    .await
    .map_err(pg_err)?;

    Ok(())
}

/// Extract created table and index names from a slice of SQL [`Migration`]s.
///
/// Used by schema-parity tests to verify SQLite and PostgreSQL define the exact same logical
/// tables and core indexes.
#[cfg(test)]
pub(crate) fn extract_ddl_objects(
    migrations: &[Migration],
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut tables = BTreeSet::new();
    let mut indexes = BTreeSet::new();

    for m in migrations {
        for raw_stmt in m.sql.split(';') {
            // Strip SQL line comments so commented words never match.
            let cleaned: String = raw_stmt
                .lines()
                .map(|line| line.split("--").next().unwrap_or(""))
                .collect::<Vec<_>>()
                .join(" ");
            let tokens: Vec<&str> = cleaned.split_whitespace().collect();
            let mut i = 0;
            while i < tokens.len() {
                if tokens[i].eq_ignore_ascii_case("CREATE") {
                    let mut j = i + 1;
                    if j < tokens.len()
                        && (tokens[j].eq_ignore_ascii_case("VIRTUAL")
                            || tokens[j].eq_ignore_ascii_case("UNIQUE"))
                    {
                        j += 1;
                    }
                    if j < tokens.len() && tokens[j].eq_ignore_ascii_case("TABLE") {
                        j += 1;
                        if j + 2 < tokens.len()
                            && tokens[j].eq_ignore_ascii_case("IF")
                            && tokens[j + 1].eq_ignore_ascii_case("NOT")
                            && tokens[j + 2].eq_ignore_ascii_case("EXISTS")
                        {
                            j += 3;
                        }
                        if let Some(raw_name) = tokens.get(j) {
                            let name = raw_name
                                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                                .to_ascii_lowercase();
                            if !name.is_empty() {
                                tables.insert(name);
                            }
                        }
                    } else if j < tokens.len() && tokens[j].eq_ignore_ascii_case("INDEX") {
                        j += 1;
                        if j + 2 < tokens.len()
                            && tokens[j].eq_ignore_ascii_case("IF")
                            && tokens[j + 1].eq_ignore_ascii_case("NOT")
                            && tokens[j + 2].eq_ignore_ascii_case("EXISTS")
                        {
                            j += 3;
                        }
                        if let Some(raw_name) = tokens.get(j) {
                            let name = raw_name
                                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                                .to_ascii_lowercase();
                            if !name.is_empty() {
                                indexes.insert(name);
                            }
                        }
                    }
                }
                i += 1;
            }
        }
    }

    (tables, indexes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::SqliteStore;

    fn canonicalize_tables(raw: BTreeSet<String>) -> BTreeSet<String> {
        raw.into_iter()
            // Backend-specific search / legacy metadata tables:
            // - SQLite uses FTS5 `messages_fts` where Postgres uses generated `search_tsv` + GIN.
            // - Postgres retains `nogml_schema_meta` alongside `schema_migrations` for legacy compat.
            // - SQLite auto-creates `sqlite_sequence` for AUTOINCREMENT columns.
            .filter(|t| {
                t != "messages_fts"
                    && !t.starts_with("messages_fts_")
                    && t != "nogml_schema_meta"
                    && t != "sqlite_sequence"
                    && t != "schema_migrations"
            })
            .collect()
    }

    fn canonicalize_indexes(raw: BTreeSet<String>) -> BTreeSet<String> {
        raw.into_iter()
            // Postgres uses a GIN index on `messages.search_tsv`; SQLite uses FTS5 `messages_fts`.
            .filter(|idx| idx != "idx_messages_search_tsv" && !idx.starts_with("sqlite_autoindex_"))
            // Case-insensitive unique label index uses COLLATE NOCASE on SQLite and LOWER(name) on Postgres.
            .map(|idx| {
                if idx == "idx_labels_mailbox_name_nocase" || idx == "idx_labels_mailbox_name_lower"
                {
                    "idx_labels_mailbox_name_ci".to_string()
                } else {
                    idx
                }
            })
            .collect()
    }

    #[test]
    fn migrations_are_strictly_ordered_contiguous_and_matched_across_backends() {
        assert_eq!(SQLITE_MIGRATIONS.len(), CURRENT_SCHEMA_VERSION as usize);
        assert_eq!(POSTGRES_MIGRATIONS.len(), CURRENT_SCHEMA_VERSION as usize);

        for (idx, (sq, pg)) in SQLITE_MIGRATIONS
            .iter()
            .zip(POSTGRES_MIGRATIONS.iter())
            .enumerate()
        {
            let expected_ver = (idx + 1) as i32;
            assert_eq!(
                sq.version, expected_ver,
                "SQLite migration version mismatch"
            );
            assert_eq!(
                pg.version, expected_ver,
                "Postgres migration version mismatch"
            );
            assert_eq!(
                sq.name, pg.name,
                "Migration v{expected_ver} name drifted between SQLite and Postgres"
            );
            assert!(
                !sq.name.trim().is_empty(),
                "Migration v{expected_ver} name must not be empty"
            );
            assert!(
                !sq.sql.trim().is_empty(),
                "SQLite migration v{expected_ver} SQL must not be empty"
            );
            assert!(
                !pg.sql.trim().is_empty(),
                "Postgres migration v{expected_ver} SQL must not be empty"
            );
        }
    }

    #[test]
    fn sqlite_and_postgres_schemas_have_exact_table_and_index_parity() {
        let (sq_tables_raw, sq_indexes_raw) = extract_ddl_objects(SQLITE_MIGRATIONS);
        let (pg_tables_raw, pg_indexes_raw) = extract_ddl_objects(POSTGRES_MIGRATIONS);

        let sq_tables = canonicalize_tables(sq_tables_raw);
        let pg_tables = canonicalize_tables(pg_tables_raw);
        assert_eq!(
            sq_tables,
            pg_tables,
            "SQLite and PostgreSQL logical tables drifted!\nSQLite only: {:?}\nPostgres only: {:?}",
            sq_tables.difference(&pg_tables).collect::<Vec<_>>(),
            pg_tables.difference(&sq_tables).collect::<Vec<_>>(),
        );

        let sq_indexes = canonicalize_indexes(sq_indexes_raw);
        let pg_indexes = canonicalize_indexes(pg_indexes_raw);
        assert_eq!(
            sq_indexes,
            pg_indexes,
            "SQLite and PostgreSQL logical indexes drifted!\nSQLite only: {:?}\nPostgres only: {:?}",
            sq_indexes.difference(&pg_indexes).collect::<Vec<_>>(),
            pg_indexes.difference(&sq_indexes).collect::<Vec<_>>(),
        );

        // Also verify against a live migrated SQLite database's `sqlite_master` catalog!
        let mut conn = Connection::open_in_memory().unwrap();
        apply_sqlite_migrations(&mut conn).unwrap();

        let live_tables: BTreeSet<String> = {
            let mut stmt = conn
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
                .unwrap();
            stmt.query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .map(|r| r.unwrap().to_ascii_lowercase())
                .collect()
        };
        assert!(
            live_tables.contains("schema_migrations"),
            "live SQLite DB must contain schema_migrations"
        );
        assert_eq!(
            canonicalize_tables(live_tables),
            pg_tables,
            "Live migrated SQLite tables must match PostgreSQL logical tables"
        );

        let live_indexes: BTreeSet<String> = {
            let mut stmt = conn
                .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
                .unwrap();
            stmt.query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .map(|r| r.unwrap().to_ascii_lowercase())
                .collect()
        };
        assert_eq!(
            canonicalize_indexes(live_indexes),
            pg_indexes,
            "Live migrated SQLite indexes must match PostgreSQL logical indexes"
        );
    }

    #[test]
    fn sqlite_upgrades_seamlessly_from_legacy_pre_schema_migrations_db() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy.db");

        // Build a legacy SQLite DB without `schema_migrations`, without `messages.unsubscribe_json`,
        // without `history_events.source`, without `sync_state.imap_highest_modseq`, without
        // `domains`/`suppression_list`, and with a legacy non-unique label index + old audit indexes.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE meta (
                    mailbox_id TEXT NOT NULL,
                    key TEXT NOT NULL,
                    int_val INTEGER,
                    text_val TEXT,
                    PRIMARY KEY (mailbox_id, key)
                );
                CREATE TABLE labels (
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
                CREATE INDEX idx_labels_mailbox_name_nocase ON labels (mailbox_id, name COLLATE NOCASE);
                CREATE TABLE messages (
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
                    PRIMARY KEY (mailbox_id, id)
                );
                CREATE TABLE history_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    mailbox_id TEXT NOT NULL,
                    history_id INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    label_ids_json TEXT NOT NULL,
                    context_labels_json TEXT NOT NULL DEFAULT '[]',
                    upstream_gmail_id TEXT
                );
                CREATE TABLE sync_state (
                    mailbox_id TEXT NOT NULL,
                    account_key TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    last_history_id TEXT,
                    imap_mailbox TEXT,
                    imap_uid_validity INTEGER,
                    imap_last_uid INTEGER,
                    last_sync_at_ms INTEGER,
                    last_full_sync_at_ms INTEGER,
                    status TEXT NOT NULL,
                    last_error TEXT,
                    messages_synced INTEGER NOT NULL DEFAULT 0,
                    last_pushed_history_id INTEGER,
                    messages_pushed INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (mailbox_id, account_key)
                );
                CREATE TABLE audit_log (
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
                CREATE INDEX idx_audit_log_mailbox_action_ts ON audit_log (mailbox_id, action, timestamp_ms DESC, seq DESC);
                CREATE INDEX idx_audit_log_mailbox_actor_ts ON audit_log (mailbox_id, actor, timestamp_ms DESC, seq DESC);

                INSERT INTO messages (
                    mailbox_id, id, thread_id, raw_rfc2822, snippet, history_id, internal_date_ms,
                    size_estimate, subject, from_addr, to_addrs_json, cc_addrs_json, bcc_addrs_json,
                    text_body, all_mail_uid
                ) VALUES (
                    'legacy@example.com', 'm_legacy_1', 't_legacy_1', X'48656C6C6F', 'Legacy snippet',
                    5, 1700000000000, 5, 'Legacy Subject', 'alice@example.com', '["legacy@example.com"]',
                    '[]', '[]', 'Hello', 1
                );
                INSERT INTO history_events (
                    mailbox_id, history_id, kind, message_id, thread_id, label_ids_json
                ) VALUES (
                    'legacy@example.com', 5, 'messageAdded', 'm_legacy_1', 't_legacy_1', '["INBOX"]'
                );
                "#,
            )
            .unwrap();
        }

        // Open with SqliteStore: must migrate seamlessly without losing existing rows.
        let _store = SqliteStore::open(&db_path, "legacy@example.com").unwrap();
        // Re-open must be completely idempotent.
        let _store2 = SqliteStore::open(&db_path, "legacy@example.com").unwrap();

        let conn = Connection::open(&db_path).unwrap();
        let versions: Vec<(i32, String, i64)> = {
            let mut stmt = conn
                .prepare(
                    "SELECT version, name, applied_at_ms FROM schema_migrations ORDER BY version",
                )
                .unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert_eq!(versions.len(), CURRENT_SCHEMA_VERSION as usize);
        assert_eq!(versions.last().unwrap().0, CURRENT_SCHEMA_VERSION);
        assert!(
            versions
                .iter()
                .all(|(_, name, ts)| !name.is_empty() && *ts > 0)
        );

        // Verify legacy data survived intact and backfilled columns carry expected defaults.
        let (subj, unsub): (String, Option<String>) = conn
            .query_row(
                "SELECT subject, unsubscribe_json FROM messages WHERE id = 'm_legacy_1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(subj, "Legacy Subject");
        assert_eq!(unsub, None);

        let hist_src: String = conn
            .query_row(
                "SELECT source FROM history_events WHERE message_id = 'm_legacy_1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(hist_src, "local");

        // Verify upgraded unique label index, dropped legacy audit indexes, and new v12 index.
        let label_idx_sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_labels_mailbox_name_nocase'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(label_idx_sql.to_ascii_uppercase().contains("UNIQUE"));

        let old_audit_idx: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_audit_log_mailbox_action_ts'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        assert!(old_audit_idx.is_none());

        let v12_idx: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_suppression_list_created'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        assert_eq!(v12_idx.as_deref(), Some("idx_suppression_list_created"));
    }

    #[test]
    fn postgres_migrations_include_schema_migrations_and_deliverability_v12_ddl() {
        let combined = combined_postgres_migrations_sql();
        assert!(combined.contains("CREATE TABLE IF NOT EXISTS schema_migrations"));
        assert!(combined.contains("version INTEGER PRIMARY KEY"));
        assert!(combined.contains("name TEXT NOT NULL"));
        assert!(combined.contains("applied_at_ms BIGINT NOT NULL"));
        assert!(combined.contains("CREATE INDEX IF NOT EXISTS idx_suppression_list_created"));
        assert!(combined.contains("ON suppression_list (created_at_ms DESC, email ASC)"));
    }
}
