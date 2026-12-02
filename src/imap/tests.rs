use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use base64::Engine as _;
use futures_util::TryStreamExt;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
};

use crate::{
    AppState,
    config::Config,
    error::{AppError, AppResult},
    events::{EventSource, MailEvent},
    imap::{
        mime_fmt::{
            extract_body_section, format_bodystructure, format_envelope, parse_body_section,
        },
        parser::{
            ImapArg, ReadCommandOutcome, format_internal_date, imap_wildcard_match,
            parse_command_line, parse_imap_date_time, parse_imap_search_date, parse_sequence_set,
            read_command, seq_set_contains,
        },
        serve_plain_listener,
    },
    models::{
        AttachmentMeta, LABEL_DRAFT, LABEL_IMPORTANT, LABEL_INBOX, LABEL_SENT, LABEL_SPAM,
        LABEL_STARRED, LABEL_TRASH, LABEL_UNREAD, Profile, ResendReceivedAttachment,
        ResendReceivedEmail, ResendSendEmailRequest, ResendSendEmailResponse, SYSTEM_LABEL_IDS,
    },
    resend::ResendClient,
    storage::{
        AiMessagePage, AiSearchQuery, AiThreadPage, AiThreadQuery, DraftListPage, HistoryListPage,
        HistoryListQuery, ImapExpungedEntry, ImapMailboxInfo, ImapMessageEntry, MailStore,
        MessageListPage, MessageListQuery, NewLabelInput, NewMessageInput, StoredAttachment,
        StoredDraft, StoredLabel, StoredMessage, StoredThreadDetail, SyncState, ThreadListPage,
        TriagePatch, TriageResult, UpdateLabelInput, UpsertOutcome, UpsertOutcomeKind,
        UserSettings, WatchSubscription,
    },
};

// ============================================================================
// Self-contained test harness (`TestMailStore` + `DummyResendClient`)
// ============================================================================

pub(crate) struct DummyResendClient;

#[async_trait]
impl ResendClient for DummyResendClient {
    async fn send_email(
        &self,
        _req: &ResendSendEmailRequest,
        _idempotency_key: Option<&str>,
    ) -> AppResult<ResendSendEmailResponse> {
        Ok(ResendSendEmailResponse {
            id: "re_test".to_string(),
        })
    }

    async fn get_received_email(&self, _email_id: &str) -> AppResult<ResendReceivedEmail> {
        Err(AppError::NotFound("not used".to_string()))
    }

    async fn list_received_attachments(
        &self,
        _email_id: &str,
    ) -> AppResult<Vec<ResendReceivedAttachment>> {
        Ok(Vec::new())
    }

    async fn download_bytes(&self, _url: &str) -> AppResult<Vec<u8>> {
        Ok(Vec::new())
    }
}

#[derive(Default)]
struct StoreInner {
    next_id: u64,
    all_mail_uid_next: u32,
    messages: HashMap<String, StoredMessage>,
    labels: HashMap<String, StoredLabel>,
    /// `(label_id, message_id) -> per-mailbox UID`
    label_uids: HashMap<(String, String), u32>,
    sync_states: HashMap<String, SyncState>,
}

/// Pure in-memory `MailStore` for `imap` & `sync` unit tests.
#[derive(Clone)]
pub(crate) struct TestMailStore {
    inner: Arc<Mutex<StoreInner>>,
}

impl TestMailStore {
    pub(crate) fn new() -> Self {
        let mut labels = HashMap::new();
        for (i, &id) in SYSTEM_LABEL_IDS.iter().enumerate() {
            labels.insert(
                id.to_string(),
                StoredLabel {
                    id: id.to_string(),
                    name: id.to_string(),
                    label_type: "system".to_string(),
                    message_list_visibility: None,
                    label_list_visibility: None,
                    color: None,
                    messages_total: 0,
                    messages_unread: 0,
                    threads_total: 0,
                    threads_unread: 0,
                    uid_validity: 100 + i as u32,
                    uid_next: 1,
                    upstream_label_id: None,
                },
            );
        }
        Self {
            inner: Arc::new(Mutex::new(StoreInner {
                next_id: 1,
                all_mail_uid_next: 1,
                messages: HashMap::new(),
                labels,
                label_uids: HashMap::new(),
                sync_states: HashMap::new(),
            })),
        }
    }

    fn mailbox_to_label(inner: &StoreInner, name: &str) -> Option<(String, Option<String>)> {
        if name.eq_ignore_ascii_case("INBOX") {
            return Some(("INBOX".to_string(), Some(LABEL_INBOX.to_string())));
        }
        match name {
            "[Gmail]/All Mail" => Some(("[Gmail]/All Mail".to_string(), None)),
            "[Gmail]/Sent Mail" => Some((
                "[Gmail]/Sent Mail".to_string(),
                Some(LABEL_SENT.to_string()),
            )),
            "[Gmail]/Drafts" => Some(("[Gmail]/Drafts".to_string(), Some(LABEL_DRAFT.to_string()))),
            "[Gmail]/Trash" => Some(("[Gmail]/Trash".to_string(), Some(LABEL_TRASH.to_string()))),
            "[Gmail]/Spam" => Some(("[Gmail]/Spam".to_string(), Some(LABEL_SPAM.to_string()))),
            "[Gmail]/Starred" => Some((
                "[Gmail]/Starred".to_string(),
                Some(LABEL_STARRED.to_string()),
            )),
            "[Gmail]/Important" => Some((
                "[Gmail]/Important".to_string(),
                Some(LABEL_IMPORTANT.to_string()),
            )),
            other => inner
                .labels
                .values()
                .find(|l| l.label_type == "user" && l.name == other)
                .map(|l| (l.name.clone(), Some(l.id.clone()))),
        }
    }

    fn alloc_label_uid(inner: &mut StoreInner, label_id: &str, msg_id: &str) -> u32 {
        if let Some(&existing) = inner
            .label_uids
            .get(&(label_id.to_string(), msg_id.to_string()))
        {
            return existing;
        }
        let uid = if let Some(lbl) = inner.labels.get_mut(label_id) {
            let u = lbl.uid_next;
            lbl.uid_next += 1;
            u
        } else {
            1
        };
        inner
            .label_uids
            .insert((label_id.to_string(), msg_id.to_string()), uid);
        uid
    }

    fn insert_locked(inner: &mut StoreInner, input: NewMessageInput) -> StoredMessage {
        let id = input.id.unwrap_or_else(|| {
            let n = inner.next_id;
            inner.next_id += 1;
            format!("{n:016x}")
        });
        let thread_id = input.thread_id.unwrap_or_else(|| {
            input
                .upstream_thread_id
                .clone()
                .unwrap_or_else(|| format!("th_{id}"))
        });
        let all_mail_uid = inner.all_mail_uid_next;
        inner.all_mail_uid_next += 1;

        for lbl in &input.label_ids {
            Self::alloc_label_uid(inner, lbl, &id);
        }

        let stored = StoredMessage {
            id: id.clone(),
            thread_id,
            label_ids: input.label_ids,
            size_estimate: input.raw_rfc2822.len() as i32,
            raw_rfc2822: input.raw_rfc2822,
            snippet: input.snippet,
            history_id: all_mail_uid as u64,
            internal_date_ms: input.internal_date_ms,
            subject: input.subject,
            from_addr: input.from_addr,
            to_addrs: input.to_addrs,
            cc_addrs: input.cc_addrs,
            bcc_addrs: input.bcc_addrs,
            text_body: input.text_body,
            html_body: input.html_body,
            has_attachments: !input.attachments.is_empty(),
            rfc822_message_id: input.rfc822_message_id,
            in_reply_to: input.in_reply_to,
            references_header: input.references_header,
            resend_id: input.resend_id,
            delivery_status: None,
            upstream_gmail_id: input.upstream_gmail_id,
            upstream_thread_id: input.upstream_thread_id,
            source: input.source,
            all_mail_uid,
            is_answered: input.is_answered,
            is_deleted: input.is_deleted,
            unsubscribe: None,
        };
        inner.messages.insert(id, stored.clone());
        stored
    }

    fn list_mailbox_entries_locked(
        inner: &StoreInner,
        mailbox_name: &str,
    ) -> AppResult<Vec<ImapMessageEntry>> {
        let Some((_, label_opt)) = Self::mailbox_to_label(inner, mailbox_name) else {
            return Err(AppError::NotFound(format!(
                "Mailbox not found: {mailbox_name}"
            )));
        };

        let mut items: Vec<(u32, &StoredMessage)> = Vec::new();
        for msg in inner.messages.values() {
            match &label_opt {
                None => {
                    if !msg
                        .label_ids
                        .iter()
                        .any(|l| l == LABEL_TRASH || l == LABEL_SPAM)
                    {
                        items.push((msg.all_mail_uid, msg));
                    }
                }
                Some(lid) => {
                    if msg.label_ids.iter().any(|l| l == lid) {
                        let uid = inner
                            .label_uids
                            .get(&(lid.clone(), msg.id.clone()))
                            .copied()
                            .unwrap_or(msg.all_mail_uid);
                        items.push((uid, msg));
                    }
                }
            }
        }
        items.sort_by_key(|(uid, _)| *uid);
        Ok(items
            .into_iter()
            .enumerate()
            .map(|(idx, (uid, msg))| ImapMessageEntry {
                seq: (idx + 1) as u32,
                uid,
                message_id: msg.id.clone(),
                thread_id: msg.thread_id.clone(),
                history_id: msg.history_id.max(1),
                internal_date_ms: msg.internal_date_ms,
                size_estimate: msg.size_estimate,
                label_ids: msg.label_ids.clone(),
                is_answered: msg.is_answered,
                is_deleted: msg.is_deleted,
            })
            .collect())
    }
}

#[async_trait]
impl MailStore for TestMailStore {
    fn mailbox_id(&self) -> &str {
        "agent@example.com"
    }
    fn for_mailbox(&self, _mailbox_id: &str) -> Arc<dyn MailStore> {
        Arc::new(self.clone())
    }
    async fn get_profile(&self, email_address: &str) -> AppResult<Profile> {
        let inner = self.inner.lock().unwrap();
        let threads: HashSet<&str> = inner
            .messages
            .values()
            .map(|m| m.thread_id.as_str())
            .collect();
        Ok(Profile {
            email_address: email_address.to_string(),
            messages_total: inner.messages.len() as i32,
            threads_total: threads.len() as i32,
            history_id: inner.all_mail_uid_next.to_string(),
        })
    }
    async fn current_history_id(&self) -> AppResult<u64> {
        Ok(self.inner.lock().unwrap().all_mail_uid_next as u64)
    }
    async fn list_history(&self, _: &HistoryListQuery) -> AppResult<HistoryListPage> {
        Ok(HistoryListPage {
            entries: Vec::new(),
            next_page_token: None,
            current_history_id: self.inner.lock().unwrap().all_mail_uid_next as u64,
        })
    }
    async fn insert_message(&self, input: NewMessageInput) -> AppResult<StoredMessage> {
        let mut inner = self.inner.lock().unwrap();
        Ok(Self::insert_locked(&mut inner, input))
    }
    async fn get_message(&self, id: &str) -> AppResult<Option<StoredMessage>> {
        Ok(self.inner.lock().unwrap().messages.get(id).cloned())
    }
    async fn list_messages(&self, _: &MessageListQuery) -> AppResult<MessageListPage> {
        let inner = self.inner.lock().unwrap();
        let msgs: Vec<_> = inner.messages.values().cloned().collect();
        let len = msgs.len() as u32;
        Ok(MessageListPage {
            messages: msgs,
            next_page_token: None,
            result_size_estimate: len,
        })
    }
    async fn modify_message_labels(
        &self,
        id: &str,
        add_labels: &[String],
        remove_labels: &[String],
    ) -> AppResult<StoredMessage> {
        let mut inner = self.inner.lock().unwrap();
        let mut msg = inner
            .messages
            .get(id)
            .cloned()
            .ok_or_else(|| AppError::NotFound(id.to_string()))?;
        for r in remove_labels {
            msg.label_ids.retain(|l| l != r);
        }
        for a in add_labels {
            if !msg.label_ids.contains(a) {
                msg.label_ids.push(a.clone());
                Self::alloc_label_uid(&mut inner, a, id);
            }
        }
        inner.next_id += 1;
        msg.history_id = msg.history_id.max(inner.next_id) + 1;
        inner.messages.insert(id.to_string(), msg.clone());
        Ok(msg)
    }
    async fn batch_modify_labels(&self, _: &[String], _: &[String], _: &[String]) -> AppResult<()> {
        unimplemented!()
    }
    async fn trash_message(&self, _: &str) -> AppResult<StoredMessage> {
        unimplemented!()
    }
    async fn untrash_message(&self, _: &str) -> AppResult<StoredMessage> {
        unimplemented!()
    }
    async fn delete_message(&self, id: &str) -> AppResult<bool> {
        Ok(self.inner.lock().unwrap().messages.remove(id).is_some())
    }
    async fn batch_delete_messages(&self, _: &[String]) -> AppResult<()> {
        unimplemented!()
    }
    async fn get_attachment(&self, _: &str, _: &str) -> AppResult<Option<StoredAttachment>> {
        Ok(None)
    }
    async fn list_attachment_meta(&self, _: &str) -> AppResult<Vec<AttachmentMeta>> {
        Ok(Vec::new())
    }
    async fn list_threads(&self, _: &MessageListQuery) -> AppResult<ThreadListPage> {
        unimplemented!()
    }
    async fn get_thread(&self, _: &str) -> AppResult<Option<StoredThreadDetail>> {
        unimplemented!()
    }
    async fn modify_thread_labels(
        &self,
        _: &str,
        _: &[String],
        _: &[String],
    ) -> AppResult<StoredThreadDetail> {
        unimplemented!()
    }
    async fn trash_thread(&self, _: &str) -> AppResult<StoredThreadDetail> {
        unimplemented!()
    }
    async fn untrash_thread(&self, _: &str) -> AppResult<StoredThreadDetail> {
        unimplemented!()
    }
    async fn delete_thread(&self, _: &str) -> AppResult<bool> {
        unimplemented!()
    }
    async fn list_labels(&self) -> AppResult<Vec<StoredLabel>> {
        let inner = self.inner.lock().unwrap();
        let mut out: Vec<StoredLabel> = inner.labels.values().cloned().collect();
        for lbl in &mut out {
            let count = inner
                .messages
                .values()
                .filter(|m| m.label_ids.contains(&lbl.id))
                .count() as i32;
            lbl.messages_total = count;
        }
        Ok(out)
    }
    async fn get_label(&self, id: &str) -> AppResult<Option<StoredLabel>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.labels.get(id).cloned().map(|mut lbl| {
            lbl.messages_total = inner
                .messages
                .values()
                .filter(|m| m.label_ids.contains(&lbl.id))
                .count() as i32;
            lbl
        }))
    }
    async fn create_label(&self, input: NewLabelInput) -> AppResult<StoredLabel> {
        let mut inner = self.inner.lock().unwrap();
        if inner.labels.values().any(|l| l.name == input.name) {
            return Err(AppError::Conflict(format!(
                "Label already exists: {}",
                input.name
            )));
        }
        let id = format!("Label_{}", inner.next_id);
        inner.next_id += 1;
        let lbl = StoredLabel {
            id: id.clone(),
            name: input.name,
            label_type: "user".to_string(),
            message_list_visibility: input.message_list_visibility,
            label_list_visibility: input.label_list_visibility,
            color: input.color,
            messages_total: 0,
            messages_unread: 0,
            threads_total: 0,
            threads_unread: 0,
            uid_validity: 500 + inner.next_id as u32,
            uid_next: 1,
            upstream_label_id: input.upstream_label_id,
        };
        inner.labels.insert(id, lbl.clone());
        Ok(lbl)
    }
    async fn update_label(
        &self,
        id: &str,
        input: UpdateLabelInput,
        _: bool,
    ) -> AppResult<StoredLabel> {
        let mut inner = self.inner.lock().unwrap();
        let lbl = inner
            .labels
            .get_mut(id)
            .ok_or_else(|| AppError::NotFound(id.to_string()))?;
        if let Some(name) = input.name {
            lbl.name = name;
        }
        Ok(lbl.clone())
    }
    async fn delete_label(&self, id: &str) -> AppResult<()> {
        let mut inner = self.inner.lock().unwrap();
        inner
            .labels
            .remove(id)
            .ok_or_else(|| AppError::NotFound(id.to_string()))?;
        Ok(())
    }
    async fn upsert_upstream_label(&self, input: NewLabelInput) -> AppResult<StoredLabel> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(ref up) = input.upstream_label_id
            && let Some(existing) = inner
                .labels
                .values_mut()
                .find(|l| l.upstream_label_id.as_deref() == Some(up.as_str()))
        {
            existing.name = input.name;
            return Ok(existing.clone());
        }
        if let Some(existing) = inner
            .labels
            .values_mut()
            .find(|l| l.label_type == "user" && l.name == input.name)
        {
            existing.upstream_label_id = input.upstream_label_id;
            return Ok(existing.clone());
        }
        let id = format!("Label_{}", inner.next_id);
        inner.next_id += 1;
        let lbl = StoredLabel {
            id: id.clone(),
            name: input.name,
            label_type: "user".to_string(),
            message_list_visibility: input.message_list_visibility,
            label_list_visibility: input.label_list_visibility,
            color: input.color,
            messages_total: 0,
            messages_unread: 0,
            threads_total: 0,
            threads_unread: 0,
            uid_validity: 700 + inner.next_id as u32,
            uid_next: 1,
            upstream_label_id: input.upstream_label_id,
        };
        inner.labels.insert(id, lbl.clone());
        Ok(lbl)
    }
    async fn list_drafts(&self, _: &MessageListQuery) -> AppResult<DraftListPage> {
        unimplemented!()
    }
    async fn get_draft(&self, _: &str) -> AppResult<Option<StoredDraft>> {
        unimplemented!()
    }
    async fn create_draft(&self, _: NewMessageInput) -> AppResult<StoredDraft> {
        unimplemented!()
    }
    async fn update_draft(&self, _: &str, _: NewMessageInput) -> AppResult<StoredDraft> {
        unimplemented!()
    }
    async fn delete_draft(&self, _: &str) -> AppResult<bool> {
        unimplemented!()
    }
    async fn search_messages_ai(&self, _: &AiSearchQuery) -> AppResult<AiMessagePage> {
        unimplemented!()
    }
    async fn list_thread_summaries(&self, _: &AiThreadQuery) -> AppResult<AiThreadPage> {
        unimplemented!()
    }
    async fn triage_thread(&self, _: &str, _: &TriagePatch) -> AppResult<TriageResult> {
        unimplemented!()
    }
    async fn find_message_by_resend_id(&self, _: &str) -> AppResult<Option<StoredMessage>> {
        Ok(None)
    }
    async fn find_message_by_rfc_message_id(&self, rfc: &str) -> AppResult<Option<StoredMessage>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .messages
            .values()
            .find(|m| m.rfc822_message_id.as_deref() == Some(rfc))
            .cloned())
    }
    async fn record_delivery_status(&self, _: &str, _: &str) -> AppResult<Option<StoredMessage>> {
        Ok(None)
    }
    async fn imap_list_mailboxes(&self) -> AppResult<Vec<ImapMailboxInfo>> {
        let inner = self.inner.lock().unwrap();
        let mut names = vec![
            ("INBOX".to_string(), Some(LABEL_INBOX.to_string()), None),
            (
                "[Gmail]/All Mail".to_string(),
                None,
                Some("\\All".to_string()),
            ),
            (
                "[Gmail]/Sent Mail".to_string(),
                Some(LABEL_SENT.to_string()),
                Some("\\Sent".to_string()),
            ),
            (
                "[Gmail]/Drafts".to_string(),
                Some(LABEL_DRAFT.to_string()),
                Some("\\Drafts".to_string()),
            ),
            (
                "[Gmail]/Trash".to_string(),
                Some(LABEL_TRASH.to_string()),
                Some("\\Trash".to_string()),
            ),
            (
                "[Gmail]/Spam".to_string(),
                Some(LABEL_SPAM.to_string()),
                Some("\\Junk".to_string()),
            ),
            (
                "[Gmail]/Starred".to_string(),
                Some(LABEL_STARRED.to_string()),
                Some("\\Flagged".to_string()),
            ),
            (
                "[Gmail]/Important".to_string(),
                Some(LABEL_IMPORTANT.to_string()),
                Some("\\Important".to_string()),
            ),
        ];
        let mut user_labels: Vec<_> = inner
            .labels
            .values()
            .filter(|l| l.label_type == "user")
            .cloned()
            .collect();
        user_labels.sort_by(|a, b| a.name.cmp(&b.name));
        for ul in user_labels {
            names.push((ul.name, Some(ul.id), None));
        }

        let mut out = Vec::new();
        for (name, label_id, special_use) in names {
            let entries = Self::list_mailbox_entries_locked(&inner, &name)?;
            let unseen = entries
                .iter()
                .filter(|e| e.label_ids.iter().any(|l| l == LABEL_UNREAD))
                .count() as u32;
            let total_size_bytes = entries.iter().fold(0u64, |acc, e| {
                acc.saturating_add(e.size_estimate.max(0) as u64)
            });
            let (uid_validity, uid_next) = match &label_id {
                Some(lid) => inner
                    .labels
                    .get(lid)
                    .map(|l| (l.uid_validity, l.uid_next))
                    .unwrap_or((1, 1)),
                None => (999, inner.all_mail_uid_next),
            };
            out.push(ImapMailboxInfo {
                name,
                label_id,
                special_use,
                uid_validity,
                uid_next,
                messages: entries.len() as u32,
                unseen,
                total_size_bytes,
            });
        }
        Ok(out)
    }
    async fn imap_mailbox_info(&self, mailbox_name: &str) -> AppResult<Option<ImapMailboxInfo>> {
        let list = self.imap_list_mailboxes().await?;
        Ok(list.into_iter().find(|m| {
            m.name == mailbox_name
                || (mailbox_name.eq_ignore_ascii_case("INBOX") && m.name == "INBOX")
        }))
    }
    async fn imap_total_storage_bytes(&self) -> AppResult<u64> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.messages.values().fold(0u64, |acc, m| {
            acc.saturating_add(m.size_estimate.max(0) as u64)
        }))
    }
    async fn imap_list_messages(&self, mailbox_name: &str) -> AppResult<Vec<ImapMessageEntry>> {
        let inner = self.inner.lock().unwrap();
        Self::list_mailbox_entries_locked(&inner, mailbox_name)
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
        let mut inner = self.inner.lock().unwrap();
        let mut msg = inner
            .messages
            .get(message_id)
            .cloned()
            .ok_or_else(|| AppError::NotFound(message_id.to_string()))?;

        if is_seen {
            msg.label_ids.retain(|l| l != LABEL_UNREAD);
        } else if !msg.label_ids.iter().any(|l| l == LABEL_UNREAD) {
            msg.label_ids.push(LABEL_UNREAD.to_string());
        }

        if is_flagged {
            if !msg.label_ids.iter().any(|l| l == LABEL_STARRED) {
                msg.label_ids.push(LABEL_STARRED.to_string());
                Self::alloc_label_uid(&mut inner, LABEL_STARRED, message_id);
            }
        } else {
            msg.label_ids.retain(|l| l != LABEL_STARRED);
        }

        if is_draft {
            if !msg.label_ids.iter().any(|l| l == LABEL_DRAFT) {
                msg.label_ids.push(LABEL_DRAFT.to_string());
                Self::alloc_label_uid(&mut inner, LABEL_DRAFT, message_id);
            }
        } else {
            msg.label_ids.retain(|l| l != LABEL_DRAFT);
        }

        msg.is_answered = is_answered;
        msg.is_deleted = is_deleted;
        inner.messages.insert(message_id.to_string(), msg.clone());
        Ok(msg)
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
        let mut inner = self.inner.lock().unwrap();
        let entries = Self::list_mailbox_entries_locked(&inner, mailbox_name)?;
        let Some((_, label_opt)) = Self::mailbox_to_label(&inner, mailbox_name) else {
            return Err(AppError::NotFound(mailbox_name.to_string()));
        };
        let mut expunged = Vec::new();
        for entry in entries {
            if !entry.is_deleted {
                continue;
            }
            if let Some(ranges) = uid_ranges
                && !ranges
                    .iter()
                    .any(|&(lo, hi)| entry.uid >= lo && entry.uid <= hi)
            {
                continue;
            }
            if label_opt.as_deref() == Some(LABEL_TRASH) {
                inner.messages.remove(&entry.message_id);
                expunged.push(ImapExpungedEntry {
                    seq: entry.seq,
                    uid: entry.uid,
                    message_id: entry.message_id,
                    thread_id: entry.thread_id,
                    label_ids: entry.label_ids,
                    permanently_deleted: true,
                    attachment_ids: Vec::new(),
                });
            } else if let Some(mut msg) = inner.messages.get(&entry.message_id).cloned() {
                if let Some(ref lid) = label_opt {
                    msg.label_ids.retain(|l| l != lid);
                }
                if !msg.label_ids.iter().any(|l| l == LABEL_TRASH) {
                    msg.label_ids.push(LABEL_TRASH.to_string());
                    Self::alloc_label_uid(&mut inner, LABEL_TRASH, &entry.message_id);
                }
                msg.is_deleted = false;
                inner.messages.insert(entry.message_id.clone(), msg);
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
        Ok(expunged)
    }
    async fn imap_copy_or_move(
        &self,
        src_mailbox: &str,
        dst_mailbox: &str,
        message_ids: &[String],
        is_move: bool,
    ) -> AppResult<Vec<(u32, u32)>> {
        let mut inner = self.inner.lock().unwrap();
        let Some((_, src_lbl)) = Self::mailbox_to_label(&inner, src_mailbox) else {
            return Err(AppError::NotFound(src_mailbox.to_string()));
        };
        let Some((_, dst_lbl)) = Self::mailbox_to_label(&inner, dst_mailbox) else {
            return Err(AppError::NotFound(dst_mailbox.to_string()));
        };

        let mut pairs = Vec::new();
        for mid in message_ids {
            let Some(mut msg) = inner.messages.get(mid).cloned() else {
                continue;
            };
            let src_uid = match &src_lbl {
                Some(lid) => inner
                    .label_uids
                    .get(&(lid.clone(), mid.clone()))
                    .copied()
                    .unwrap_or(msg.all_mail_uid),
                None => msg.all_mail_uid,
            };
            let dst_uid = match &dst_lbl {
                Some(lid) => {
                    if !msg.label_ids.contains(lid) {
                        msg.label_ids.push(lid.clone());
                    }
                    Self::alloc_label_uid(&mut inner, lid, mid)
                }
                None => msg.all_mail_uid,
            };
            if is_move
                && let Some(ref s_lid) = src_lbl
                && src_lbl != dst_lbl
            {
                msg.label_ids.retain(|l| l != s_lid);
            }
            inner.messages.insert(mid.clone(), msg);
            pairs.push((src_uid, dst_uid));
        }
        Ok(pairs)
    }
    async fn imap_append(
        &self,
        mailbox_name: &str,
        mut input: NewMessageInput,
    ) -> AppResult<(u32, u32, StoredMessage)> {
        let mut inner = self.inner.lock().unwrap();
        let Some((_, lbl_opt)) = Self::mailbox_to_label(&inner, mailbox_name) else {
            return Err(AppError::NotFound(format!(
                "Mailbox does not exist: {mailbox_name}"
            )));
        };
        if let Some(ref lid) = lbl_opt
            && !input.label_ids.contains(lid)
        {
            input.label_ids.push(lid.clone());
        }
        let stored = Self::insert_locked(&mut inner, input);
        let (uv, uid) = match lbl_opt {
            Some(ref lid) => {
                let uv = inner.labels.get(lid).map(|l| l.uid_validity).unwrap_or(1);
                let u = inner
                    .label_uids
                    .get(&(lid.clone(), stored.id.clone()))
                    .copied()
                    .unwrap_or(stored.all_mail_uid);
                (uv, u)
            }
            None => (999, stored.all_mail_uid),
        };
        Ok((uv, uid, stored))
    }
    async fn upsert_synced_message(&self, input: NewMessageInput) -> AppResult<UpsertOutcome> {
        let mut inner = self.inner.lock().unwrap();
        // 1. Match by upstream_gmail_id
        if let Some(ref up_id) = input.upstream_gmail_id
            && let Some(existing_id) = inner
                .messages
                .values()
                .find(|m| m.upstream_gmail_id.as_deref() == Some(up_id.as_str()))
                .map(|m| m.id.clone())
        {
            let mut msg = inner.messages.get(&existing_id).cloned().unwrap();
            let changed = msg.label_ids != input.label_ids;
            msg.label_ids = input.label_ids;
            for l in &msg.label_ids {
                Self::alloc_label_uid(&mut inner, l, &existing_id);
            }
            inner.messages.insert(existing_id, msg.clone());
            return Ok(UpsertOutcome {
                kind: if changed {
                    UpsertOutcomeKind::Updated
                } else {
                    UpsertOutcomeKind::Deduplicated
                },
                message: msg,
            });
        }
        // 2. Match by rfc822_message_id
        if let Some(ref rfc_id) = input.rfc822_message_id
            && let Some(existing_id) = inner
                .messages
                .values()
                .find(|m| m.rfc822_message_id.as_deref() == Some(rfc_id.as_str()))
                .map(|m| m.id.clone())
        {
            let mut msg = inner.messages.get(&existing_id).cloned().unwrap();
            msg.upstream_gmail_id = input.upstream_gmail_id.or(msg.upstream_gmail_id);
            msg.upstream_thread_id = input.upstream_thread_id.or(msg.upstream_thread_id);
            for l in input.label_ids {
                if !msg.label_ids.contains(&l) {
                    msg.label_ids.push(l.clone());
                    Self::alloc_label_uid(&mut inner, &l, &existing_id);
                }
            }
            inner.messages.insert(existing_id, msg.clone());
            return Ok(UpsertOutcome {
                kind: UpsertOutcomeKind::Deduplicated,
                message: msg,
            });
        }
        // 3. Insert new
        let msg = Self::insert_locked(&mut inner, input);
        Ok(UpsertOutcome {
            kind: UpsertOutcomeKind::Inserted,
            message: msg,
        })
    }
    async fn find_message_by_upstream_id(
        &self,
        upstream_gmail_id: &str,
    ) -> AppResult<Option<StoredMessage>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .messages
            .values()
            .find(|m| m.upstream_gmail_id.as_deref() == Some(upstream_gmail_id))
            .cloned())
    }
    async fn delete_message_by_upstream_id(
        &self,
        upstream_gmail_id: &str,
    ) -> AppResult<Option<StoredMessage>> {
        let mut inner = self.inner.lock().unwrap();
        let id = inner
            .messages
            .values()
            .find(|m| m.upstream_gmail_id.as_deref() == Some(upstream_gmail_id))
            .map(|m| m.id.clone());
        Ok(id.and_then(|k| inner.messages.remove(&k)))
    }
    async fn get_sync_state(&self, account_key: &str) -> AppResult<Option<SyncState>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .sync_states
            .get(account_key)
            .cloned())
    }
    async fn save_sync_state(&self, state: SyncState) -> AppResult<()> {
        self.inner
            .lock()
            .unwrap()
            .sync_states
            .insert(state.account_key.clone(), state);
        Ok(())
    }
    async fn list_sync_states(&self) -> AppResult<Vec<SyncState>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .sync_states
            .values()
            .cloned()
            .collect())
    }
    async fn set_watch(&self, _: WatchSubscription) -> AppResult<WatchSubscription> {
        unimplemented!()
    }
    async fn get_watch(&self) -> AppResult<Option<WatchSubscription>> {
        Ok(None)
    }
    async fn clear_watch(&self) -> AppResult<()> {
        Ok(())
    }
    async fn get_settings(&self) -> AppResult<UserSettings> {
        Ok(UserSettings::default_for_email(self.mailbox_id()))
    }
    async fn save_settings(&self, settings: UserSettings) -> AppResult<UserSettings> {
        Ok(settings)
    }
    async fn create_pending_approval(
        &self,
        _: crate::storage::NewPendingApprovalInput,
    ) -> AppResult<crate::storage::PendingApproval> {
        unimplemented!()
    }
    async fn get_pending_approval(
        &self,
        _: &str,
    ) -> AppResult<Option<crate::storage::PendingApproval>> {
        unimplemented!()
    }
    async fn list_pending_approvals(
        &self,
        _: Option<crate::storage::ApprovalStatus>,
        _: usize,
    ) -> AppResult<Vec<crate::storage::PendingApproval>> {
        unimplemented!()
    }
    async fn get_thread_annotation(
        &self,
        _: &str,
    ) -> AppResult<Option<crate::models::ThreadAnnotation>> {
        Ok(None)
    }
    async fn upsert_thread_annotation(
        &self,
        _: &str,
        _: &crate::models::ThreadAnnotation,
    ) -> AppResult<crate::models::ThreadAnnotation> {
        unimplemented!()
    }
    async fn patch_thread_annotation(
        &self,
        _: &str,
        _: &crate::models::ThreadAnnotationPatch,
        _: Option<&str>,
    ) -> AppResult<crate::models::ThreadAnnotation> {
        unimplemented!()
    }
    async fn delete_thread_annotation(&self, _: &str) -> AppResult<()> {
        Ok(())
    }
    async fn resolve_pending_approval(
        &self,
        _: &str,
        _: crate::storage::ApprovalStatus,
        _: Option<String>,
        _: Option<String>,
        _: Option<String>,
        _: Option<String>,
    ) -> AppResult<crate::storage::PendingApproval> {
        unimplemented!()
    }
    async fn record_contact_interaction(
        &self,
        interaction: &crate::storage::ContactInteraction,
    ) -> AppResult<crate::storage::ContactRecord> {
        let (email, domain) =
            crate::storage::validate_and_normalize_contact_email(&interaction.email)?;
        Ok(crate::storage::ContactRecord {
            email,
            display_name: interaction.display_name.clone(),
            domain,
            sent_count: u64::from(interaction.direction == crate::storage::ContactDirection::Sent),
            received_count: u64::from(
                interaction.direction == crate::storage::ContactDirection::Received,
            ),
            replied_by_me_count: u64::from(
                interaction.direction == crate::storage::ContactDirection::Sent
                    && interaction.is_reply,
            ),
            first_seen_at_ms: interaction.timestamp_ms,
            last_seen_at_ms: interaction.timestamp_ms,
            last_replied_at_ms: None,
            is_vip: false,
            vip_override: None,
            notes: None,
        })
    }
    async fn get_contact(&self, _email: &str) -> AppResult<Option<crate::storage::ContactRecord>> {
        Ok(None)
    }
    async fn list_contacts(
        &self,
        _query: &crate::storage::ContactQuery,
    ) -> AppResult<Vec<crate::storage::ContactRecord>> {
        Ok(Vec::new())
    }
    async fn patch_contact(
        &self,
        email: &str,
        patch: &crate::storage::ContactPatch,
    ) -> AppResult<crate::storage::ContactRecord> {
        let (email, domain) = crate::storage::validate_and_normalize_contact_email(email)?;
        Ok(crate::storage::ContactRecord {
            email,
            display_name: patch.display_name.clone(),
            domain,
            sent_count: 0,
            received_count: 0,
            replied_by_me_count: 0,
            first_seen_at_ms: 0,
            last_seen_at_ms: 0,
            last_replied_at_ms: None,
            is_vip: patch.is_vip.unwrap_or(false),
            vip_override: patch.is_vip,
            notes: patch.notes.clone(),
        })
    }
    async fn get_idempotency_key(
        &self,
        _: &str,
        _: &str,
        _: i64,
    ) -> AppResult<Option<crate::storage::IdempotencyRecord>> {
        Ok(None)
    }
    async fn put_idempotency_key(&self, _: &str, _: &str, _: &str, _: i64) -> AppResult<()> {
        Ok(())
    }
    async fn append_audit_log(
        &self,
        entry: &crate::storage::NewAuditLogEntry,
    ) -> AppResult<crate::storage::AuditLogEntry> {
        Ok(crate::storage::AuditLogEntry {
            id: format!("aud_{}", uuid::Uuid::new_v4().simple()),
            mailbox_id: self.mailbox_id().to_string(),
            timestamp_ms: entry
                .timestamp_ms
                .unwrap_or_else(|| chrono::Utc::now().timestamp_millis()),
            actor: entry.actor.clone(),
            scopes: entry.scopes.clone(),
            channel: entry.channel.clone(),
            action: entry.action.clone(),
            target_ids: entry.target_ids.clone(),
            outcome: entry.outcome.clone(),
            detail: entry.detail.clone(),
        })
    }
    async fn list_audit_log(
        &self,
        _: &crate::storage::AuditLogQuery,
    ) -> AppResult<Vec<crate::storage::AuditLogEntry>> {
        Ok(Vec::new())
    }
    async fn snooze_thread(&self, _: &str, _: i64) -> AppResult<crate::storage::SnoozedThread> {
        unimplemented!()
    }
    async fn unsnooze_thread(&self, _: &str) -> AppResult<bool> {
        Ok(false)
    }
    async fn list_snoozed_threads(
        &self,
        _: Option<i64>,
    ) -> AppResult<Vec<crate::storage::SnoozedThread>> {
        Ok(Vec::new())
    }
    async fn list_all_due_snoozes(&self, _: i64) -> AppResult<Vec<crate::storage::SnoozedThread>> {
        Ok(Vec::new())
    }
    async fn create_scheduled_send(
        &self,
        _: &crate::storage::NewScheduledSend,
    ) -> AppResult<crate::storage::ScheduledSend> {
        unimplemented!()
    }
    async fn get_scheduled_send(
        &self,
        _: &str,
    ) -> AppResult<Option<crate::storage::ScheduledSend>> {
        Ok(None)
    }
    async fn list_scheduled_sends(
        &self,
        _: Option<crate::storage::ScheduledSendStatus>,
        _: usize,
    ) -> AppResult<Vec<crate::storage::ScheduledSend>> {
        Ok(Vec::new())
    }
    async fn cancel_scheduled_send(&self, _: &str) -> AppResult<crate::storage::ScheduledSend> {
        unimplemented!()
    }
    async fn claim_due_scheduled_sends(
        &self,
        _: i64,
        _: i64,
    ) -> AppResult<Vec<crate::storage::ScheduledSend>> {
        Ok(Vec::new())
    }
    async fn complete_scheduled_send(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> AppResult<crate::storage::ScheduledSend> {
        unimplemented!()
    }
    async fn fail_scheduled_send(
        &self,
        _: &str,
        _: &str,
    ) -> AppResult<crate::storage::ScheduledSend> {
        unimplemented!()
    }

    async fn create_inbox_rule(
        &self,
        _: &crate::storage::NewInboxRule,
    ) -> AppResult<crate::storage::InboxRule> {
        Err(AppError::Storage("unimplemented in mock".to_string()))
    }

    async fn get_inbox_rule(&self, _: &str) -> AppResult<Option<crate::storage::InboxRule>> {
        Ok(None)
    }

    async fn list_inbox_rules(&self) -> AppResult<Vec<crate::storage::InboxRule>> {
        Ok(Vec::new())
    }

    async fn patch_inbox_rule(
        &self,
        id: &str,
        _: &crate::storage::InboxRulePatch,
    ) -> AppResult<crate::storage::InboxRule> {
        Err(AppError::NotFound(format!("Inbox rule not found: {id}")))
    }

    async fn delete_inbox_rule(&self, id: &str) -> AppResult<()> {
        Err(AppError::NotFound(format!("Inbox rule not found: {id}")))
    }

    async fn create_domain(
        &self,
        _input: crate::storage::NewDomainInput,
    ) -> AppResult<crate::storage::DomainRecord> {
        Err(AppError::Internal(
            "TestMailStore domains unsupported".into(),
        ))
    }

    async fn get_domain(&self, _domain: &str) -> AppResult<Option<crate::storage::DomainRecord>> {
        Ok(None)
    }

    async fn list_domains(
        &self,
        _mailbox_id: Option<&str>,
    ) -> AppResult<Vec<crate::storage::DomainRecord>> {
        Ok(Vec::new())
    }

    async fn update_domain(
        &self,
        domain: &str,
        _update: &crate::storage::DomainUpdate,
    ) -> AppResult<crate::storage::DomainRecord> {
        Err(AppError::NotFound(format!("Domain '{domain}' not found")))
    }

    async fn delete_domain(&self, _domain: &str) -> AppResult<bool> {
        Ok(false)
    }
    async fn upsert_suppression(
        &self,
        input: crate::storage::NewSuppressionInput,
    ) -> AppResult<crate::storage::SuppressionEntry> {
        Ok(crate::storage::SuppressionEntry {
            email: input.email.to_ascii_lowercase(),
            reason: input.reason,
            source: input.source,
            detail: input.detail,
            created_at_ms: input.created_at_ms.unwrap_or(0),
            expires_at_ms: input.expires_at_ms,
        })
    }
    async fn get_suppression(
        &self,
        _email: &str,
        _now_ms: i64,
    ) -> AppResult<Option<crate::storage::SuppressionEntry>> {
        Ok(None)
    }
    async fn find_suppressed_emails(
        &self,
        _emails: &[String],
        _now_ms: i64,
    ) -> AppResult<Vec<crate::storage::SuppressionEntry>> {
        Ok(Vec::new())
    }
    async fn list_suppressions(
        &self,
        _query: &crate::storage::SuppressionQuery,
        _now_ms: i64,
    ) -> AppResult<Vec<crate::storage::SuppressionEntry>> {
        Ok(Vec::new())
    }
    async fn count_active_suppressions(&self, _now_ms: i64) -> AppResult<u64> {
        Ok(0)
    }
    async fn delete_suppression(&self, _email: &str) -> AppResult<bool> {
        Ok(false)
    }
    async fn record_deliverability_event(
        &self,
        input: crate::storage::NewDeliverabilityEvent,
    ) -> AppResult<crate::storage::DeliverabilityEvent> {
        Ok(crate::storage::DeliverabilityEvent {
            id: "dlv_mock".to_string(),
            domain: input.domain,
            mailbox_id: input.mailbox_id,
            kind: input.kind,
            recipient: input.recipient,
            provider: input.provider,
            detail: input.detail,
            created_at_ms: input.created_at_ms.unwrap_or(0),
        })
    }
    async fn count_deliverability_events(
        &self,
        domain: &str,
        _since_ms: i64,
    ) -> AppResult<crate::storage::DeliverabilityCounts> {
        Ok(crate::storage::DeliverabilityCounts {
            domain: domain.to_string(),
            ..Default::default()
        })
    }
    async fn list_deliverability_domains(&self) -> AppResult<Vec<String>> {
        Ok(Vec::new())
    }
    async fn get_domain_deliverability_state(
        &self,
        _domain: &str,
    ) -> AppResult<Option<crate::storage::DomainDeliverabilityState>> {
        Ok(None)
    }
    async fn set_domain_deliverability_paused(
        &self,
        domain: &str,
        paused: bool,
        reason: Option<String>,
        now_ms: i64,
    ) -> AppResult<crate::storage::DomainDeliverabilityState> {
        Ok(crate::storage::DomainDeliverabilityState {
            domain: domain.to_string(),
            manually_paused: paused,
            pause_reason: reason,
            resumed_at_ms: (!paused).then_some(now_ms),
            updated_at_ms: now_ms,
        })
    }
}

pub(crate) fn test_app_state(mut config: Config) -> AppState {
    if config.imap_username.is_none() {
        config.imap_username = Some("agent@example.com".to_string());
    }
    if config.imap_password.is_none() {
        config.imap_password = Some("secret-pass".to_string());
    }
    AppState::with_backends(
        config,
        Arc::new(TestMailStore::new()),
        Arc::new(DummyResendClient),
    )
}

// ============================================================================
// Parser & MIME Formatter Unit Tests
// ============================================================================

#[test]
fn test_command_parser_brackets_quotes_and_lists() {
    let cmd = parse_command_line(
        r#"A01 UID FETCH 1:5,8:* (UID FLAGS BODY.PEEK[HEADER.FIELDS (Subject From)]<0.128>)"#,
    )
    .unwrap();
    assert_eq!(cmd.tag, "A01");
    assert_eq!(cmd.name, "UID");
    assert_eq!(cmd.args[0], ImapArg::Atom("FETCH".to_string()));
    assert_eq!(cmd.args[1], ImapArg::Atom("1:5,8:*".to_string()));
    let items = cmd.args[2].as_list().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(
        items[2],
        ImapArg::Atom("BODY.PEEK[HEADER.FIELDS (Subject From)]<0.128>".to_string())
    );
}

#[tokio::test]
async fn test_read_command_sync_and_literal_plus() {
    let (mut client, server) = tokio::io::duplex(4096);
    let mut server_reader = BufReader::new(server);

    // Synchronizing literal `{5}` should trigger `+ Ready\r\n`.
    let client_task = tokio::spawn(async move {
        client.write_all(b"A1 APPEND INBOX {5}\r\n").await.unwrap();
        let mut resp = [0u8; 9];
        tokio::io::AsyncReadExt::read_exact(&mut client, &mut resp)
            .await
            .unwrap();
        assert_eq!(&resp, b"+ Ready\r\n");
        client.write_all(b"hello\r\n").await.unwrap();

        // Non-synchronizing LITERAL+ `{3+}` sends bytes immediately.
        client
            .write_all(b"A2 APPEND INBOX {3+}\r\nbye\r\n")
            .await
            .unwrap();
    });

    let ReadCommandOutcome::Command(c1) = read_command(&mut server_reader, 1024).await.unwrap()
    else {
        panic!("expected command");
    };
    assert_eq!(c1.tag, "A1");
    assert_eq!(c1.name, "APPEND");
    assert_eq!(c1.args[1], ImapArg::Literal(b"hello".to_vec()));

    let ReadCommandOutcome::Command(c2) = read_command(&mut server_reader, 1024).await.unwrap()
    else {
        panic!("expected command");
    };
    assert_eq!(c2.tag, "A2");
    assert_eq!(c2.args[1], ImapArg::Literal(b"bye".to_vec()));

    client_task.await.unwrap();
}

#[test]
fn test_sequence_set_and_wildcards_and_dates() {
    let ranges = parse_sequence_set("1,5:3,8:*", 10).unwrap();
    assert!(seq_set_contains(&ranges, 1));
    assert!(!seq_set_contains(&ranges, 2));
    assert!(seq_set_contains(&ranges, 4));
    assert!(seq_set_contains(&ranges, 9));
    assert!(seq_set_contains(&ranges, 10));

    assert!(imap_wildcard_match("*", "[Gmail]/All Mail", '/'));
    assert!(!imap_wildcard_match("%", "[Gmail]/All Mail", '/'));
    assert!(imap_wildcard_match("%", "[Gmail]", '/'));
    assert!(imap_wildcard_match("inbox", "INBOX", '/'));

    let ms = parse_imap_date_time("15-Mar-2025 10:20:30 +0000").unwrap();
    assert_eq!(format_internal_date(ms), "15-Mar-2025 10:20:30 +0000");
    assert_eq!(
        parse_imap_search_date("5-Jan-2025").unwrap().to_string(),
        "2025-01-05"
    );
}

#[test]
fn test_mime_envelope_bodystructure_and_sections() {
    let raw = concat!(
        "Date: Mon, 06 Jan 2025 12:00:00 +0000\r\n",
        "From: Alice <alice@example.com>\r\n",
        "To: Bob <bob@example.com>\r\n",
        "Subject: Multipart Test\r\n",
        "Message-ID: <msg-1@example.com>\r\n",
        "Content-Type: multipart/mixed; boundary=\"bnd\"\r\n",
        "\r\n",
        "--bnd\r\n",
        "Content-Type: text/plain; charset=\"utf-8\"\r\n",
        "\r\n",
        "Hello World!\r\n",
        "--bnd\r\n",
        "Content-Type: text/html; charset=\"utf-8\"\r\n",
        "\r\n",
        "<p>Hello HTML</p>\r\n",
        "--bnd--\r\n",
    )
    .as_bytes();

    let env = format_envelope(raw);
    assert!(env.contains("\"Multipart Test\""));
    assert!(env.contains("\"alice\" \"example.com\""));
    assert!(env.contains("\"<msg-1@example.com>\""));

    let bs = format_bodystructure(raw, true);
    assert!(bs.contains("\"TEXT\" \"PLAIN\""));
    assert!(bs.contains("\"TEXT\" \"HTML\""));
    assert!(bs.contains("\"MIXED\""));

    let hdr_subj = extract_body_section(raw, &parse_body_section("HEADER.FIELDS (Subject)"), None);
    let hdr_str = String::from_utf8_lossy(&hdr_subj);
    assert!(hdr_str.contains("Subject: Multipart Test"));
    assert!(!hdr_str.contains("From: Alice"));

    let part1 = extract_body_section(raw, &parse_body_section("1"), Some((0, 5)));
    assert_eq!(part1, b"Hello");
}

// ============================================================================
// End-to-End IMAP4rev1 Server Tests (Raw TCP + `async-imap` + `IDLE`)
// ============================================================================

async fn spawn_test_imap(state: AppState) -> (std::net::SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_plain_listener(listener, state, None, rx).await;
    });
    (addr, tx)
}

async fn send_cmd(reader: &mut BufReader<TcpStream>, tag: &str, cmd: &str) -> Vec<String> {
    reader
        .get_mut()
        .write_all(format!("{tag} {cmd}\r\n").as_bytes())
        .await
        .unwrap();
    let mut lines = Vec::new();
    let prefix = format!("{tag} ");
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.unwrap();
        assert!(n > 0, "unexpected EOF waiting for {tag}");
        lines.push(line.clone());
        if line.starts_with(&prefix) {
            break;
        }
    }
    lines
}

#[tokio::test]
async fn test_imap_full_protocol_flow_and_async_imap_client() {
    let state = test_app_state(Config::for_test());
    let (addr, shutdown_tx) = spawn_test_imap(state.clone()).await;

    // 1. Raw TCP test for AUTHENTICATE PLAIN, CREATE/RENAME/DELETE, APPEND LITERAL+, SEARCH, STORE, COPY, MOVE, EXPUNGE, LOGOUT
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();
    assert!(greeting.contains("* OK [CAPABILITY"));
    assert!(greeting.contains("X-GM-EXT-1"));

    // ID & CAPABILITY
    let id_res = send_cmd(&mut reader, "T0", "ID (\"name\" \"test\")").await;
    assert!(id_res.iter().any(|l| l.starts_with("* ID ")));
    assert!(id_res.last().unwrap().starts_with("T0 OK"));

    // AUTHENTICATE PLAIN with SASL-IR
    let sasl = base64::engine::general_purpose::STANDARD.encode("\0agent@example.com\0secret-pass");
    let auth_res = send_cmd(&mut reader, "T1", &format!("AUTHENTICATE PLAIN {sasl}")).await;
    assert!(auth_res.last().unwrap().starts_with("T1 OK"));

    // NAMESPACE & LIST
    let ns_res = send_cmd(&mut reader, "T2", "NAMESPACE").await;
    assert!(ns_res.iter().any(|l| l.contains("* NAMESPACE")));

    let list_res = send_cmd(&mut reader, "T3", r#"LIST "" "*""#).await;
    assert!(list_res.iter().any(|l| l.contains(r#""INBOX""#)));
    assert!(list_res.iter().any(|l| l.contains(r#"\All"#)));
    assert!(
        list_res
            .iter()
            .any(|l| l.contains(r#"\Noselect \HasChildren"#))
    );

    // CREATE / RENAME / DELETE user label + reject system folder
    assert!(
        send_cmd(&mut reader, "T4", r#"CREATE "Work""#)
            .await
            .last()
            .unwrap()
            .starts_with("T4 OK")
    );
    assert!(
        send_cmd(&mut reader, "T5", r#"RENAME "Work" "Projects""#)
            .await
            .last()
            .unwrap()
            .starts_with("T5 OK")
    );
    assert!(
        send_cmd(&mut reader, "T6", r#"DELETE "INBOX""#)
            .await
            .last()
            .unwrap()
            .starts_with("T6 NO")
    );

    // APPEND with LITERAL+
    let raw_msg = concat!(
        "From: alice@example.com\r\n",
        "To: agent@example.com\r\n",
        "Subject: Quarterly Plan\r\n",
        "Message-ID: <plan-1@example.com>\r\n",
        "\r\n",
        "Let us ship nogml today.\r\n"
    );
    let append_cmd = format!(
        "T7 APPEND INBOX (\\Flagged) \"10-Feb-2025 09:00:00 +0000\" {{{}+}}\r\n{raw_msg}\r\n",
        raw_msg.len()
    );
    reader
        .get_mut()
        .write_all(append_cmd.as_bytes())
        .await
        .unwrap();
    let mut append_line = String::new();
    reader.read_line(&mut append_line).await.unwrap();
    assert!(append_line.starts_with("T7 OK [APPENDUID "));

    // STATUS & SELECT
    let status_res = send_cmd(&mut reader, "T8", "STATUS INBOX (MESSAGES UNSEEN UIDNEXT)").await;
    assert!(status_res.iter().any(|l| l.contains("MESSAGES 1 UNSEEN 1")));

    let select_res = send_cmd(&mut reader, "T9", "SELECT INBOX").await;
    assert!(select_res.iter().any(|l| l.contains("* 1 EXISTS")));
    assert!(select_res.last().unwrap().contains("[READ-WRITE]"));

    // UID SEARCH
    let search_res = send_cmd(
        &mut reader,
        "T10",
        r#"UID SEARCH FLAGGED SUBJECT "Quarterly""#,
    )
    .await;
    assert!(search_res.iter().any(|l| l.trim() == "* SEARCH 1"));

    // UID STORE +FLAGS (\Seen \Deleted)
    let store_res = send_cmd(&mut reader, "T11", r#"UID STORE 1 +FLAGS (\Seen)"#).await;
    assert!(store_res.iter().any(|l| l.contains("\\Seen")));

    // UID COPY to Projects
    let copy_res = send_cmd(&mut reader, "T12", r#"UID COPY 1 "Projects""#).await;
    assert!(copy_res.last().unwrap().contains("[COPYUID "));

    // UID MOVE to [Gmail]/Trash
    let move_res = send_cmd(&mut reader, "T13", r#"UID MOVE 1 "[Gmail]/Trash""#).await;
    assert!(move_res.iter().any(|l| l.contains("EXPUNGE")));
    assert!(move_res.last().unwrap().starts_with("T13 OK"));

    // LOGOUT
    let bye = send_cmd(&mut reader, "T14", "LOGOUT").await;
    assert!(bye.iter().any(|l| l.starts_with("* BYE")));

    // 2. Real `async-imap` client connecting to verify RFC 3501 + X-GM-EXT-1 interoperability
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut client = async_imap::Client::new(tcp);
    let _ = client.read_response().await.unwrap();
    let mut session = client
        .login("agent@example.com", "secret-pass")
        .await
        .map_err(|(e, _)| e)
        .unwrap();

    let caps = session.capabilities().await.unwrap();
    assert!(caps.has_str("X-GM-EXT-1"));
    assert!(caps.has_str("IDLE"));
    assert!(caps.has_str("MOVE"));

    let mbx = session.select("Projects").await.unwrap();
    assert_eq!(mbx.exists, 1);

    let fetches: Vec<_> = session
        .uid_fetch(
            "1:*",
            "(UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODYSTRUCTURE BODY.PEEK[] X-GM-MSGID X-GM-LABELS)",
        )
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(fetches.len(), 1);
    let f = &fetches[0];
    assert_eq!(f.uid, Some(1));
    assert!(f.gmail_msg_id().is_some());
    assert!(
        f.body()
            .unwrap()
            .windows(b"Quarterly Plan".len())
            .any(|w| w == b"Quarterly Plan")
    );
    assert!(f.envelope().is_some());
    assert!(f.bodystructure().is_some());

    session.logout().await.unwrap();
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_imap_idle_live_exists_push() {
    let state = test_app_state(Config::for_test());
    let (addr, shutdown_tx) = spawn_test_imap(state.clone()).await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();

    let _ = send_cmd(&mut reader, "A1", "LOGIN agent@example.com secret-pass").await;
    let _ = send_cmd(&mut reader, "A2", "SELECT INBOX").await;

    // Start IDLE
    reader.get_mut().write_all(b"A3 IDLE\r\n").await.unwrap();
    let mut cont = String::new();
    reader.read_line(&mut cont).await.unwrap();
    assert!(cont.starts_with("+ idling"), "unexpected cont: {cont}");

    // Inject a new message into INBOX and publish MailEvent::MessageReceived
    let raw = b"From: sender@example.com\r\nSubject: Live Push\r\n\r\nHello IDLE!\r\n".to_vec();
    let input = crate::imap::mime_fmt::parse_raw_to_new_message_input(
        raw,
        vec![LABEL_INBOX.to_string(), LABEL_UNREAD.to_string()],
        None,
        "local",
        None,
        None,
        false,
        false,
    );
    let stored = state.store.insert_message(input).await.unwrap();
    state.events.publish(
        EventSource::Api,
        MailEvent::MessageReceived {
            message_id: stored.id,
            thread_id: stored.thread_id,
            from: stored.from_addr,
            subject: stored.subject,
            snippet: stored.snippet,
            labels: stored.label_ids,
        },
    );

    // Client should receive `* 1 EXISTS` immediately while idling
    let mut push_line = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        reader.read_line(&mut push_line),
    )
    .await
    .expect("IDLE EXISTS timeout")
    .unwrap();
    assert_eq!(push_line.trim(), "* 1 EXISTS");

    // End IDLE with DONE
    reader.get_mut().write_all(b"DONE\r\n").await.unwrap();
    let mut done_line = String::new();
    reader.read_line(&mut done_line).await.unwrap();
    assert!(done_line.starts_with("A3 OK"));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_imap_auth_continuation_examine_expunge_search_and_body_peek_vs_body() {
    // Exercise against the real `MemoryStore` backend to verify full trait integration!
    let mut cfg = Config::for_test();
    cfg.imap_username = Some("agent@example.com".to_string());
    cfg.imap_password = Some("secret-pass".to_string());
    let state = AppState::with_backends(
        cfg,
        Arc::new(crate::storage::MemoryStore::new("agent@example.com")),
        Arc::new(DummyResendClient),
    );
    let (addr, shutdown_tx) = spawn_test_imap(state.clone()).await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    // AUTHENTICATE PLAIN with server continuation `+ \r\n`
    reader
        .get_mut()
        .write_all(b"A1 AUTHENTICATE PLAIN\r\n")
        .await
        .unwrap();
    let mut cont = String::new();
    reader.read_line(&mut cont).await.unwrap();
    assert!(cont.starts_with("+ "), "expected continuation, got: {cont}");

    let sasl = base64::engine::general_purpose::STANDARD.encode("\0agent@example.com\0secret-pass");
    reader
        .get_mut()
        .write_all(format!("{sasl}\r\n").as_bytes())
        .await
        .unwrap();
    let mut auth_done = String::new();
    reader.read_line(&mut auth_done).await.unwrap();
    assert!(auth_done.starts_with("A1 OK"));

    // APPEND two messages using synchronizing literal `{N}`
    let m1 = "From: one@example.com\r\nSubject: Alpha\r\n\r\nFirst message body\r\n";
    reader
        .get_mut()
        .write_all(format!("A2 APPEND INBOX {{{}}}\r\n", m1.len()).as_bytes())
        .await
        .unwrap();
    let mut ready = String::new();
    reader.read_line(&mut ready).await.unwrap();
    assert_eq!(ready, "+ Ready\r\n");
    reader
        .get_mut()
        .write_all(format!("{m1}\r\n").as_bytes())
        .await
        .unwrap();
    let mut app1 = String::new();
    reader.read_line(&mut app1).await.unwrap();
    assert!(app1.starts_with("A2 OK [APPENDUID "));

    let m2 = "From: two@example.com\r\nSubject: Beta\r\n\r\nSecond longer message body here\r\n";
    let app2 = send_cmd(
        &mut reader,
        "A3",
        &format!("APPEND INBOX {{{}+}}\r\n{m2}", m2.len()),
    )
    .await;
    assert!(app2.last().unwrap().starts_with("A3 OK [APPENDUID "));

    // EXAMINE INBOX (read-only) should reject STORE / EXPUNGE
    let ex = send_cmd(&mut reader, "A4", "EXAMINE INBOX").await;
    assert!(ex.last().unwrap().contains("[READ-ONLY]"));
    let ro_store = send_cmd(&mut reader, "A5", r#"STORE 1 +FLAGS (\Seen)"#).await;
    assert!(ro_store.last().unwrap().starts_with("A5 NO"));

    // SELECT INBOX (read-write)
    let sel = send_cmd(&mut reader, "A6", "SELECT INBOX").await;
    assert!(sel.iter().any(|l| l.contains("* 2 EXISTS")));

    // BODY.PEEK[TEXT] must NOT set \Seen
    let peek = send_cmd(&mut reader, "A7", "FETCH 1 (FLAGS BODY.PEEK[TEXT])").await;
    assert!(!peek.iter().any(|l| l.contains("\\Seen")));

    // BODY[TEXT] (non-peek) MUST set \Seen in read-write mode
    let body = send_cmd(&mut reader, "A8", "FETCH 1 (BODY[TEXT]<0.5>)").await;
    assert!(body.iter().any(|l| l.contains("BODY[TEXT]<0>")));
    assert!(body.iter().any(|l| l.contains("\\Seen")));

    // SEARCH with NOT / OR / FROM / UNSEEN
    let s1 = send_cmd(&mut reader, "A9", r#"SEARCH UNSEEN"#).await;
    assert!(s1.iter().any(|l| l.trim() == "* SEARCH 2"));
    let s2 = send_cmd(
        &mut reader,
        "A10",
        r#"SEARCH OR FROM "one@example.com" SUBJECT "Beta""#,
    )
    .await;
    assert!(s2.iter().any(|l| l.trim() == "* SEARCH 1 2"));
    let s3 = send_cmd(&mut reader, "A11", r#"SEARCH NOT FROM "one@example.com""#).await;
    assert!(s3.iter().any(|l| l.trim() == "* SEARCH 2"));

    // Mark message 1 \Deleted and EXPUNGE
    let _ = send_cmd(&mut reader, "A12", r#"STORE 1 +FLAGS.SILENT (\Deleted)"#).await;
    let exp = send_cmd(&mut reader, "A13", "EXPUNGE").await;
    assert!(exp.iter().any(|l| l.trim() == "* 1 EXPUNGE"));
    assert!(exp.last().unwrap().starts_with("A13 OK"));

    // CLOSE & LOGOUT
    assert!(
        send_cmd(&mut reader, "A14", "CLOSE")
            .await
            .last()
            .unwrap()
            .starts_with("A14 OK")
    );
    let _ = send_cmd(&mut reader, "A15", "LOGOUT").await;
    let _ = shutdown_tx.send(true);
}

#[test]
fn test_format_sequence_set_compact_ranges() {
    use crate::imap::parser::format_sequence_set;

    assert_eq!(format_sequence_set(&[]), "");
    assert_eq!(format_sequence_set(&[0]), "");
    assert_eq!(format_sequence_set(&[5]), "5");
    assert_eq!(format_sequence_set(&[1, 2, 3]), "1:3");
    assert_eq!(format_sequence_set(&[8, 2, 1, 3, 5, 7, 3, 0]), "1:3,5,7:8");
}

#[tokio::test]
async fn test_imap_condstore_qresync_enable_and_edge_cases() {
    use crate::storage::MemoryStore;

    let store = Arc::new(MemoryStore::new("agent@example.com"));
    let cfg = Config {
        user_email: "agent@example.com".to_string(),
        imap_username: Some("agent@example.com".to_string()),
        imap_password: Some("secret-pass".to_string()),
        ..Config::default()
    };
    let state = AppState::with_backends(cfg, store.clone(), Arc::new(DummyResendClient));
    let (addr, shutdown_tx) = spawn_test_imap(state).await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();
    // Pre-auth greeting should not advertise post-auth CONDSTORE/QRESYNC.
    assert!(!greeting.contains("CONDSTORE"));
    assert!(!greeting.contains("QRESYNC"));

    // ENABLE before authentication is rejected with NO.
    let pre_enable = send_cmd(&mut reader, "E0", "ENABLE CONDSTORE").await;
    assert!(pre_enable.last().unwrap().starts_with("E0 NO"));

    // Authenticate and confirm post-auth CAPABILITY advertises ENABLE, CONDSTORE, QRESYNC.
    let login = send_cmd(&mut reader, "L1", "LOGIN agent@example.com secret-pass").await;
    let login_line = login.last().unwrap();
    assert!(login_line.starts_with("L1 OK"));
    assert!(login_line.contains("ENABLE"));
    assert!(login_line.contains("CONDSTORE"));
    assert!(login_line.contains("QRESYNC"));

    let cap = send_cmd(&mut reader, "C1", "CAPABILITY").await;
    let cap_joined = cap.join("");
    assert!(cap_joined.contains("ENABLE"));
    assert!(cap_joined.contains("CONDSTORE"));
    assert!(cap_joined.contains("QRESYNC"));

    // SELECT ... (QRESYNC ...) before ENABLE QRESYNC must fail with BAD (RFC 7162 §3.2.5.1).
    let bad_qresync = send_cmd(&mut reader, "Q0", "SELECT INBOX (QRESYNC (1 1))").await;
    assert!(bad_qresync.last().unwrap().starts_with("Q0 BAD"));

    // ENABLE ignores unknown extensions and returns enabled ones.
    let en = send_cmd(&mut reader, "E1", "ENABLE CONDSTORE QRESYNC X-UNKNOWN-EXT").await;
    assert!(
        en.iter().any(|l| l.trim() == "* ENABLED CONDSTORE QRESYNC"),
        "expected * ENABLED CONDSTORE QRESYNC, got {en:?}"
    );
    assert!(en.last().unwrap().starts_with("E1 OK"));

    // Append 3 messages into INBOX.
    for (idx, subj) in ["One", "Two", "Three"].iter().enumerate() {
        let raw = format!("From: s{idx}@example.com\r\nSubject: {subj}\r\n\r\nBody {subj}\r\n");
        let app = send_cmd(
            &mut reader,
            &format!("AP{idx}"),
            &format!("APPEND INBOX {{{}+}}\r\n{raw}", raw.len()),
        )
        .await;
        assert!(app.last().unwrap().contains("OK [APPENDUID "));
    }

    // STATUS INBOX (HIGHESTMODSEQ UIDVALIDITY MESSAGES)
    let st = send_cmd(
        &mut reader,
        "S1",
        "STATUS INBOX (MESSAGES UIDVALIDITY HIGHESTMODSEQ)",
    )
    .await;
    let st_line = st
        .iter()
        .find(|l| l.starts_with("* STATUS "))
        .expect("STATUS response");
    assert!(st_line.contains("MESSAGES 3"), "got {st_line}");
    assert!(st_line.contains("HIGHESTMODSEQ "), "got {st_line}");

    // SELECT INBOX (CONDSTORE) emits HIGHESTMODSEQ.
    let sel = send_cmd(&mut reader, "SEL1", "SELECT INBOX (CONDSTORE)").await;
    let hms_line = sel
        .iter()
        .find(|l| l.contains("[HIGHESTMODSEQ "))
        .expect("HIGHESTMODSEQ in SELECT");
    let uv_line = sel
        .iter()
        .find(|l| l.contains("[UIDVALIDITY "))
        .expect("UIDVALIDITY in SELECT");
    let extract_bracket_num = |line: &str, key: &str| -> u64 {
        let start = line.find(key).unwrap() + key.len();
        let rest = &line[start..];
        let end = rest.find(']').unwrap();
        rest[..end].trim().parse::<u64>().unwrap()
    };
    let uid_validity = extract_bracket_num(uv_line, "[UIDVALIDITY ");
    let initial_modseq = extract_bracket_num(hms_line, "[HIGHESTMODSEQ ");
    assert!(initial_modseq >= 1);

    // ENABLE while Selected must fail with BAD per RFC 5161.
    let bad_en = send_cmd(&mut reader, "E2", "ENABLE CONDSTORE").await;
    assert!(bad_en.last().unwrap().starts_with("E2 BAD"));

    // Modify ONLY UID 2 flags -> bumps UID 2 modseq above initial_modseq and returns MODSEQ.
    let st2 = send_cmd(&mut reader, "ST1", r#"UID STORE 2 +FLAGS (\Seen \Flagged)"#).await;
    assert!(
        st2.iter()
            .any(|l| l.contains("UID 2") && l.contains("\\Flagged") && l.contains("MODSEQ (")),
        "expected MODSEQ in STORE response, got {st2:?}"
    );
    assert!(st2.last().unwrap().starts_with("ST1 OK"));

    // UID FETCH 1:* (FLAGS MODSEQ) (CHANGEDSINCE <initial_modseq>) returns ONLY UID 2!
    let delta = send_cmd(
        &mut reader,
        "F1",
        &format!("UID FETCH 1:* (FLAGS MODSEQ) (CHANGEDSINCE {initial_modseq})"),
    )
    .await;
    let fetch_lines: Vec<&String> = delta.iter().filter(|l| l.contains(" FETCH (")).collect();
    assert_eq!(fetch_lines.len(), 1, "expected only UID 2, got {delta:?}");
    assert!(fetch_lines[0].contains("UID 2"));
    assert!(fetch_lines[0].contains("MODSEQ ("));

    // SEARCH MODSEQ returns only messages with modseq >= initial_modseq + 1 and includes (MODSEQ <max>).
    let srch = send_cmd(
        &mut reader,
        "SR1",
        &format!("UID SEARCH MODSEQ {}", initial_modseq + 1),
    )
    .await;
    assert!(
        srch.iter().any(|l| l.starts_with("* SEARCH 2 (MODSEQ ")),
        "expected UID 2 with MODSEQ in SEARCH, got {srch:?}"
    );

    // UID STORE 2 (UNCHANGEDSINCE <initial_modseq>) must NOT modify UID 2 and report [MODIFIED 2].
    let stale = send_cmd(
        &mut reader,
        "ST2",
        &format!(r#"UID STORE 2 (UNCHANGEDSINCE {initial_modseq}) +FLAGS (\Answered)"#),
    )
    .await;
    assert!(
        stale.last().unwrap().contains("[MODIFIED 2]"),
        "expected [MODIFIED 2], got {stale:?}"
    );
    // Confirm \Answered was NOT applied to UID 2.
    let chk = send_cmd(&mut reader, "F2", "UID FETCH 2 (FLAGS)").await;
    assert!(!chk.join("").contains("\\Answered"));

    // UID STORE 1 (UNCHANGEDSINCE <initial_modseq>) succeeds because UID 1 <= initial_modseq.
    let ok_store = send_cmd(
        &mut reader,
        "ST3",
        &format!(r#"UID STORE 1 (UNCHANGEDSINCE {initial_modseq}) +FLAGS.SILENT (\Answered)"#),
    )
    .await;
    assert!(
        ok_store
            .iter()
            .any(|l| l.contains("UID 1") && l.contains("MODSEQ (")),
        "RFC 7162 .SILENT + UNCHANGEDSINCE must return MODSEQ, got {ok_store:?}"
    );
    assert!(!ok_store.last().unwrap().contains("[MODIFIED"));

    // Mark UID 3 \Deleted and EXPUNGE -> with QRESYNC enabled, emits `* VANISHED 3` instead of EXPUNGE!
    let before_expunge_modseq = store.current_history_id().await.unwrap();
    let _ = send_cmd(&mut reader, "ST4", r#"UID STORE 3 +FLAGS (\Deleted)"#).await;
    let exp = send_cmd(&mut reader, "EX1", "EXPUNGE").await;
    assert!(
        exp.iter().any(|l| l.trim() == "* VANISHED 3"),
        "expected * VANISHED 3 with QRESYNC enabled, got {exp:?}"
    );
    assert!(
        !exp.iter()
            .any(|l| l.starts_with("* ") && l.contains(" EXPUNGE")),
        "expected no untagged EXPUNGE with QRESYNC enabled, got {exp:?}"
    );

    // UID FETCH 1:* (FLAGS) (CHANGEDSINCE <before_expunge_modseq> VANISHED) emits * VANISHED (EARLIER) 3
    let vf = send_cmd(
        &mut reader,
        "F3",
        &format!("UID FETCH 1:* (FLAGS) (CHANGEDSINCE {before_expunge_modseq} VANISHED)"),
    )
    .await;
    assert!(
        vf.iter().any(|l| l.trim() == "* VANISHED (EARLIER) 3"),
        "expected * VANISHED (EARLIER) 3, got {vf:?}"
    );

    // Non-UID FETCH with VANISHED must be rejected with BAD.
    let bad_vf = send_cmd(
        &mut reader,
        "F4",
        &format!("FETCH 1:* (FLAGS) (CHANGEDSINCE {before_expunge_modseq} VANISHED)"),
    )
    .await;
    assert!(bad_vf.last().unwrap().starts_with("F4 BAD"));

    // Re-SELECT INBOX with QRESYNC (<uid_validity> <initial_modseq>) emits:
    //   * OK [CLOSED] ...
    //   * VANISHED (EARLIER) 3
    //   * FETCH for UID 1 and UID 2 (both modified after initial_modseq)
    let qsel = send_cmd(
        &mut reader,
        "Q1",
        &format!("SELECT INBOX (QRESYNC ({uid_validity} {initial_modseq}))"),
    )
    .await;
    assert!(
        qsel.iter().any(|l| l.contains("[CLOSED]")),
        "expected [CLOSED], got {qsel:?}"
    );
    assert!(
        qsel.iter().any(|l| l.trim() == "* VANISHED (EARLIER) 3"),
        "expected * VANISHED (EARLIER) 3 in QRESYNC SELECT, got {qsel:?}"
    );
    assert!(
        qsel.iter()
            .any(|l| l.contains("FETCH (UID 1") && l.contains("MODSEQ (")),
        "expected UID 1 FETCH in QRESYNC SELECT, got {qsel:?}"
    );
    assert!(
        qsel.iter()
            .any(|l| l.contains("FETCH (UID 2") && l.contains("MODSEQ (")),
        "expected UID 2 FETCH in QRESYNC SELECT, got {qsel:?}"
    );

    // QRESYNC with mismatched UIDVALIDITY must ignore QRESYNC and emit NO VANISHED / FETCH.
    let qmismatch = send_cmd(
        &mut reader,
        "Q2",
        &format!(
            "SELECT INBOX (QRESYNC ({} {initial_modseq}))",
            uid_validity + 999
        ),
    )
    .await;
    assert!(!qmismatch.iter().any(|l| l.contains("VANISHED")));
    assert!(!qmismatch.iter().any(|l| l.contains(" FETCH ")));
    assert!(qmismatch.last().unwrap().starts_with("Q2 OK"));

    let _ = send_cmd(&mut reader, "BYE1", "LOGOUT").await;
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_imap_xgm_raw_search_and_xgm_labels_store_and_search() {
    use crate::{
        mime::{ComposeEmailInput, build_rfc2822},
        storage::{HISTORY_SOURCE_LOCAL, HistoryEventKind, MemoryStore, NewAttachmentInput},
    };

    let store = Arc::new(MemoryStore::new("agent@example.com"));
    let cfg = Config {
        user_email: "agent@example.com".to_string(),
        imap_username: Some("agent@example.com".to_string()),
        imap_password: Some("secret-pass".to_string()),
        ..Config::default()
    };

    // Seed 3 messages covering Gmail query operators (from, to, subject, has:attachment,
    // filename, is:unread, is:starred, label, before, after, quotes, -negation, OR).
    let raw1 = build_rfc2822(&ComposeEmailInput {
        from: "Alice <alice@example.com>".to_string(),
        to: vec!["Bob <bob@example.com>".to_string()],
        subject: "Q4 Finance Report".to_string(),
        text: Some("Attached is the Q4 budget review.".to_string()),
        attachments: vec![NewAttachmentInput {
            part_id: "1".to_string(),
            filename: Some("Q4_Report.pdf".to_string()),
            content_type: "application/pdf".to_string(),
            content_id: None,
            data: b"%PDF-1.4 sample".to_vec(),
        }],
        ..Default::default()
    })
    .unwrap();

    let raw2 = build_rfc2822(&ComposeEmailInput {
        from: "Alice <alice@example.com>".to_string(),
        to: vec!["Carol <carol@example.com>".to_string()],
        subject: "Q4 Finance Report".to_string(),
        text: Some("Updated Q4 invoice attached.".to_string()),
        attachments: vec![NewAttachmentInput {
            part_id: "1".to_string(),
            filename: Some("Invoice_2026.csv".to_string()),
            content_type: "text/csv".to_string(),
            content_id: None,
            data: b"item,amount\ncloud,42\n".to_vec(),
        }],
        ..Default::default()
    })
    .unwrap();

    let raw3 = build_rfc2822(&ComposeEmailInput {
        from: "Dave <dave@example.com>".to_string(),
        to: vec!["Bob <bob@example.com>".to_string()],
        subject: "Lunch Plans".to_string(),
        text: Some("Tacos at noon?".to_string()),
        ..Default::default()
    })
    .unwrap();

    // Timestamps:
    // Msg 1: 2026-06-15T12:00:00Z
    // Msg 2: 2026-06-20T12:00:00Z
    // Msg 3: 2026-06-01T12:00:00Z
    let mut input1 = crate::imap::mime_fmt::parse_raw_to_new_message_input(
        raw1,
        vec![
            LABEL_INBOX.to_string(),
            LABEL_UNREAD.to_string(),
            LABEL_STARRED.to_string(),
        ],
        Some(1_781_524_800_000),
        "test",
        None,
        None,
        false,
        false,
    );
    input1.attachments = vec![NewAttachmentInput {
        part_id: "1".to_string(),
        filename: Some("Q4_Report.pdf".to_string()),
        content_type: "application/pdf".to_string(),
        content_id: None,
        data: b"%PDF-1.4 sample".to_vec(),
    }];
    store.insert_message(input1).await.unwrap();

    let mut input2 = crate::imap::mime_fmt::parse_raw_to_new_message_input(
        raw2,
        vec![LABEL_INBOX.to_string()],
        Some(1_781_956_800_000),
        "test",
        None,
        None,
        false,
        false,
    );
    input2.attachments = vec![NewAttachmentInput {
        part_id: "1".to_string(),
        filename: Some("Invoice_2026.csv".to_string()),
        content_type: "text/csv".to_string(),
        content_id: None,
        data: b"item,amount\ncloud,42\n".to_vec(),
    }];
    store.insert_message(input2).await.unwrap();

    let input3 = crate::imap::mime_fmt::parse_raw_to_new_message_input(
        raw3,
        vec![LABEL_INBOX.to_string(), LABEL_UNREAD.to_string()],
        Some(1_780_315_200_000),
        "test",
        None,
        None,
        false,
        false,
    );
    store.insert_message(input3).await.unwrap();

    let state = AppState::with_backends(cfg, store.clone(), Arc::new(DummyResendClient));
    let (addr, shutdown_tx) = spawn_test_imap(state).await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    let login = send_cmd(&mut reader, "L1", "LOGIN agent@example.com secret-pass").await;
    assert!(login.last().unwrap().starts_with("L1 OK"));
    let sel = send_cmd(&mut reader, "S1", "SELECT INBOX").await;
    assert!(sel.iter().any(|l| l.contains("* 3 EXISTS")));

    // 1. Complex X-GM-RAW queries
    let r1 = send_cmd(
        &mut reader,
        "G1",
        r#"UID SEARCH X-GM-RAW "from:alice has:attachment -is:unread""#,
    )
    .await;
    assert!(
        r1.iter().any(|l| l.trim() == "* SEARCH 2"),
        "expected UID 2, got {r1:?}"
    );

    let r2 = send_cmd(
        &mut reader,
        "G2",
        r#"UID SEARCH X-GM-RAW "from:alice has:attachment is:unread is:starred""#,
    )
    .await;
    assert!(
        r2.iter().any(|l| l.trim() == "* SEARCH 1"),
        "expected UID 1, got {r2:?}"
    );

    let r3 = send_cmd(
        &mut reader,
        "G3",
        r#"UID SEARCH X-GM-RAW "filename:Q4_Report.pdf""#,
    )
    .await;
    assert!(
        r3.iter().any(|l| l.trim() == "* SEARCH 1"),
        "expected UID 1 for filename:, got {r3:?}"
    );

    let r4 = send_cmd(
        &mut reader,
        "G4",
        r#"UID SEARCH X-GM-RAW "from:dave OR subject:\"Q4 Finance\"""#,
    )
    .await;
    assert!(
        r4.iter().any(|l| l.trim() == "* SEARCH 1 2 3"),
        "expected UIDs 1 2 3 for OR query, got {r4:?}"
    );

    let r5 = send_cmd(
        &mut reader,
        "G5",
        r#"UID SEARCH X-GM-RAW "before:2026/06/10""#,
    )
    .await;
    assert!(
        r5.iter().any(|l| l.trim() == "* SEARCH 3"),
        "expected UID 3 for before:, got {r5:?}"
    );

    let r6 = send_cmd(
        &mut reader,
        "G6",
        r#"UID SEARCH X-GM-RAW "after:2026/06/18 to:carol""#,
    )
    .await;
    assert!(
        r6.iter().any(|l| l.trim() == "* SEARCH 2"),
        "expected UID 2 for after: + to:, got {r6:?}"
    );

    // 2. UID STORE +X-GM-LABELS: system label + auto-created custom label + HistoryEvent(local).
    // CONDSTORE has not been enabled yet, so untagged FETCH must NOT include MODSEQ (RFC 7162 §3.1.3).
    let before_hid = store.current_history_id().await.unwrap();
    let st_add = send_cmd(
        &mut reader,
        "ST1",
        r#"UID STORE 2 +X-GM-LABELS (\Important "Work/Urgent")"#,
    )
    .await;
    assert!(
        st_add.iter().any(|l| {
            l.contains("FETCH (")
                && l.contains("UID 2")
                && l.contains("X-GM-LABELS (")
                && l.contains("\\Important")
                && l.contains("\"Work/Urgent\"")
                && !l.contains("MODSEQ (")
        }),
        "expected FETCH with X-GM-LABELS and no MODSEQ before CONDSTORE enabled, got {st_add:?}"
    );
    assert!(st_add.last().unwrap().starts_with("ST1 OK"));

    // 2b. STORE +/-X-GM-LABELS ("UNREAD") must be rejected and must NOT mutate LABEL_UNREAD.
    let bad_unread_rem =
        send_cmd(&mut reader, "UN1", r#"UID STORE 1 -X-GM-LABELS ("UNREAD")"#).await;
    assert!(
        bad_unread_rem.last().unwrap().starts_with("UN1 NO"),
        "removing UNREAD via X-GM-LABELS must be rejected, got {bad_unread_rem:?}"
    );
    let bad_unread_add =
        send_cmd(&mut reader, "UN2", r#"UID STORE 2 +X-GM-LABELS ("UNREAD")"#).await;
    assert!(
        bad_unread_add.last().unwrap().starts_with("UN2 NO"),
        "adding UNREAD via X-GM-LABELS must be rejected, got {bad_unread_add:?}"
    );
    let bad_unread_lower =
        send_cmd(&mut reader, "UN3", r#"UID STORE 2 +X-GM-LABELS ("unread")"#).await;
    assert!(
        bad_unread_lower.last().unwrap().starts_with("UN3 NO"),
        "adding lowercase unread via X-GM-LABELS must be rejected, got {bad_unread_lower:?}"
    );
    let unseen_before_condstore = send_cmd(&mut reader, "UN4", "UID SEARCH UNSEEN").await;
    assert!(
        unseen_before_condstore
            .iter()
            .any(|l| l.trim() == "* SEARCH 1 3"),
        "UNREAD state must remain unchanged after rejected X-GM-LABELS mutations, got {unseen_before_condstore:?}"
    );

    // 2c. Non-ASCII custom label is emitted as an RFC 3501 literal in FETCH/STORE X-GM-LABELS
    // rather than raw UTF-8 bytes inside a quoted string.
    let utf8_label = "Café/重要";
    let utf8_len = utf8_label.len();
    let st_utf8 = send_cmd(
        &mut reader,
        "UTF1",
        &format!("UID STORE 2 +X-GM-LABELS ({{{utf8_len}+}}\r\n{utf8_label})"),
    )
    .await;
    let st_utf8_wire = st_utf8.concat();
    assert!(
        st_utf8_wire.contains(&format!("{{{utf8_len}}}\r\n{utf8_label}")),
        "expected RFC 3501 literal for non-ASCII X-GM-LABELS in STORE, got {st_utf8_wire:?}"
    );
    assert!(
        !st_utf8_wire.contains(&format!("\"{utf8_label}\"")),
        "non-ASCII X-GM-LABELS must not be emitted inside quoted string, got {st_utf8_wire:?}"
    );
    let fetch_utf8 = send_cmd(&mut reader, "UTF2", "UID FETCH 2 (X-GM-LABELS)").await;
    let fetch_utf8_wire = fetch_utf8.concat();
    assert!(
        fetch_utf8_wire.contains(&format!("{{{utf8_len}}}\r\n{utf8_label}")),
        "expected RFC 3501 literal for non-ASCII X-GM-LABELS in FETCH, got {fetch_utf8_wire:?}"
    );
    assert!(
        !fetch_utf8_wire.contains(&format!("\"{utf8_label}\"")),
        "non-ASCII X-GM-LABELS in FETCH must not be quoted, got {fetch_utf8_wire:?}"
    );

    // Clean up non-ASCII label from UID 2 before continuing CONDSTORE checks.
    let _ = send_cmd(
        &mut reader,
        "UTF3",
        &format!("UID STORE 2 -X-GM-LABELS.SILENT ({{{utf8_len}+}}\r\n{utf8_label})"),
    )
    .await;

    // Re-select INBOX with (CONDSTORE) so subsequent STORE X-GM-LABELS responses include MODSEQ (RFC 7162 §3.1.3).
    let sel_cond = send_cmd(&mut reader, "EN1", "SELECT INBOX (CONDSTORE)").await;
    assert!(
        sel_cond.last().unwrap().starts_with("EN1 OK"),
        "SELECT INBOX (CONDSTORE) must succeed, got {sel_cond:?}"
    );

    let after_hid = store.current_history_id().await.unwrap();
    assert!(
        after_hid > before_hid,
        "modseq/history_id must advance after +X-GM-LABELS"
    );

    // Verify HistoryEvent with HistorySource::Local ("local") was recorded for upstream sync.
    let hist = store
        .list_history(&HistoryListQuery {
            start_history_id: before_hid,
            max_results: 50,
            page_token: None,
            label_id: None,
            history_types: Vec::new(),
        })
        .await
        .unwrap();
    assert!(
        hist.entries.iter().any(|rec| {
            rec.kind == HistoryEventKind::LabelAdded && rec.source == HISTORY_SOURCE_LOCAL
        }),
        "expected local LabelAdded history event, got {:?}",
        hist.entries
    );

    // Verify SEARCH X-GM-LABELS matches both system labels and custom label names,
    // and X-GM-RAW label: also resolves the auto-created custom label.
    let sl1 = send_cmd(
        &mut reader,
        "SL1",
        r#"UID SEARCH X-GM-LABELS "Work/Urgent""#,
    )
    .await;
    assert!(
        sl1.iter().any(|l| l.trim() == "* SEARCH 2"),
        "expected UID 2 for X-GM-LABELS custom label, got {sl1:?}"
    );
    let sl2 = send_cmd(&mut reader, "SL2", r#"UID SEARCH X-GM-LABELS \Important"#).await;
    assert!(
        sl2.iter().any(|l| l.trim() == "* SEARCH 2"),
        "expected UID 2 for X-GM-LABELS \\Important, got {sl2:?}"
    );
    let sl3 = send_cmd(
        &mut reader,
        "SL3",
        r#"UID SEARCH X-GM-RAW "label:Work/Urgent""#,
    )
    .await;
    assert!(
        sl3.iter().any(|l| l.trim() == "* SEARCH 2"),
        "expected UID 2 for X-GM-RAW label:, got {sl3:?}"
    );

    // 3. +X-GM-LABELS.SILENT suppresses untagged FETCH while persisting label
    let st_silent = send_cmd(
        &mut reader,
        "ST2",
        r#"UID STORE 2 +X-GM-LABELS.SILENT (\Starred)"#,
    )
    .await;
    assert!(
        !st_silent.iter().any(|l| l.contains("FETCH")),
        ".SILENT must suppress untagged FETCH, got {st_silent:?}"
    );
    assert!(st_silent.last().unwrap().starts_with("ST2 OK"));
    let sl_star = send_cmd(&mut reader, "SL4", r#"UID SEARCH X-GM-LABELS \Starred"#).await;
    assert!(
        sl_star.iter().any(|l| l.trim() == "* SEARCH 1 2"),
        "expected UIDs 1 2 starred, got {sl_star:?}"
    );

    // 4. -X-GM-LABELS removes specified label and emits updated X-GM-LABELS + MODSEQ
    let st_rem = send_cmd(
        &mut reader,
        "ST3",
        r#"UID STORE 2 -X-GM-LABELS (\Important)"#,
    )
    .await;
    assert!(
        st_rem.iter().any(|l| {
            l.contains("X-GM-LABELS (")
                && !l.contains("\\Important")
                && l.contains("\"Work/Urgent\"")
                && l.contains("MODSEQ (")
        }),
        "expected FETCH without \\Important, got {st_rem:?}"
    );
    let sl_imp_after = send_cmd(&mut reader, "SL5", r#"UID SEARCH X-GM-LABELS \Important"#).await;
    assert!(
        sl_imp_after.iter().any(|l| l.trim() == "* SEARCH"),
        "expected empty search after removing \\Important, got {sl_imp_after:?}"
    );

    // 5. X-GM-LABELS (replace) replaces Gmail labels while preserving UNREAD (\Seen state)
    let st_rep = send_cmd(
        &mut reader,
        "ST4",
        r#"UID STORE 1 X-GM-LABELS (\Inbox "ReplacedLabel")"#,
    )
    .await;
    assert!(
        st_rep.iter().any(|l| {
            l.contains("X-GM-LABELS (")
                && l.contains("\\Inbox")
                && l.contains("\"ReplacedLabel\"")
                && !l.contains("\\Starred")
                && l.contains("MODSEQ (")
        }),
        "expected replaced labels on UID 1, got {st_rep:?}"
    );
    let unseen_chk = send_cmd(&mut reader, "SL6", "UID SEARCH UNSEEN").await;
    assert!(
        unseen_chk.iter().any(|l| l.trim() == "* SEARCH 1 3"),
        "replace X-GM-LABELS must preserve UNREAD state on UID 1, got {unseen_chk:?}"
    );

    // 6. UNCHANGEDSINCE CAS protects against stale X-GM-LABELS writes
    let stale = send_cmd(
        &mut reader,
        "ST5",
        &format!(r#"UID STORE 2 (UNCHANGEDSINCE {before_hid}) +X-GM-LABELS ("StaleTag")"#),
    )
    .await;
    assert!(
        stale.last().unwrap().contains("[MODIFIED 2]"),
        "expected [MODIFIED 2] on stale UNCHANGEDSINCE, got {stale:?}"
    );

    // 7. Unsupported Gmail system label rejected cleanly
    let bad_sys = send_cmd(&mut reader, "ST6", r#"UID STORE 1 +X-GM-LABELS (\Bogus)"#).await;
    assert!(bad_sys.last().unwrap().starts_with("ST6 NO"));

    let _ = send_cmd(&mut reader, "BYE1", "LOGOUT").await;
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_imap_unselect_and_list_extended_list_status() {
    use crate::storage::MemoryStore;

    let store = Arc::new(MemoryStore::new("agent@example.com"));
    let cfg = Config {
        user_email: "agent@example.com".to_string(),
        imap_username: Some("agent@example.com".to_string()),
        imap_password: Some("secret-pass".to_string()),
        ..Config::default()
    };
    let state = AppState::with_backends(cfg, store.clone(), Arc::new(DummyResendClient));
    let (addr, shutdown_tx) = spawn_test_imap(state).await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();
    assert!(greeting.contains("UNSELECT"));
    assert!(greeting.contains("LIST-EXTENDED"));
    assert!(greeting.contains("LIST-STATUS"));

    let login = send_cmd(&mut reader, "L1", "LOGIN agent@example.com secret-pass").await;
    assert!(login.last().unwrap().starts_with("L1 OK"));

    // UNSELECT before selecting a mailbox returns NO.
    let unsel_err = send_cmd(&mut reader, "U0", "UNSELECT").await;
    assert!(unsel_err.last().unwrap().starts_with("U0 NO"));

    // Create folder "Projects", append messages to INBOX and Projects.
    assert!(
        send_cmd(&mut reader, "C1", r#"CREATE "Projects""#)
            .await
            .last()
            .unwrap()
            .starts_with("C1 OK")
    );
    let raw1 = "From: a@example.com\r\nSubject: Msg1\r\n\r\nOne\r\n";
    let raw2 = "From: b@example.com\r\nSubject: Msg2\r\n\r\nTwo\r\n";
    let a1 = send_cmd(
        &mut reader,
        "A1",
        &format!("APPEND INBOX {{{}+}}\r\n{raw1}", raw1.len()),
    )
    .await;
    assert!(a1.last().unwrap().starts_with("A1 OK"));
    let a2 = send_cmd(
        &mut reader,
        "A2",
        &format!(
            r#"APPEND "Projects" (\Seen) {{{}+}}{}{raw2}"#,
            raw2.len(),
            "\r\n"
        ),
    )
    .await;
    assert!(a2.last().unwrap().starts_with("A2 OK"));

    // Select INBOX, mark UID 1 \Deleted, and UNSELECT -> must NOT expunge!
    let _ = send_cmd(&mut reader, "S1", "SELECT INBOX").await;
    let _ = send_cmd(&mut reader, "F1", r#"UID STORE 1 +FLAGS (\Deleted)"#).await;
    let unsel = send_cmd(&mut reader, "U1", "UNSELECT").await;
    assert!(
        unsel.last().unwrap().starts_with("U1 OK"),
        "expected U1 OK, got {unsel:?}"
    );

    // Re-select INBOX and confirm message 1 is still there with \Deleted flag intact.
    let sel2 = send_cmd(&mut reader, "S2", "SELECT INBOX").await;
    assert!(
        sel2.iter().any(|l| l.trim() == "* 1 EXISTS"),
        "UNSELECT must not expunge \\Deleted message, got {sel2:?}"
    );
    let flags = send_cmd(&mut reader, "F2", "UID FETCH 1 (FLAGS)").await;
    assert!(
        flags.iter().any(|l| l.contains("\\Deleted")),
        "\\Deleted flag must be preserved after UNSELECT, got {flags:?}"
    );
    // Contrast with CLOSE, which DOES expunge \Deleted.
    let cls = send_cmd(&mut reader, "CL1", "CLOSE").await;
    assert!(cls.last().unwrap().starts_with("CL1 OK"));
    let sel3 = send_cmd(&mut reader, "S3", "SELECT INBOX").await;
    assert!(
        sel3.iter().any(|l| l.trim() == "* 0 EXISTS"),
        "CLOSE must expunge \\Deleted message, got {sel3:?}"
    );
    let _ = send_cmd(&mut reader, "U2", "UNSELECT").await;

    // LIST-STATUS: interleaved * LIST and * STATUS in one round-trip.
    let ls = send_cmd(
        &mut reader,
        "LS1",
        r#"LIST "" "*" RETURN (STATUS (MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN HIGHESTMODSEQ))"#,
    )
    .await;
    assert!(ls.last().unwrap().starts_with("LS1 OK"));
    // Projects has 1 message, 0 unseen (appended with \Seen).
    let proj_list_idx = ls
        .iter()
        .position(|l| l.starts_with("* LIST ") && l.contains(r#""Projects""#))
        .expect("Projects LIST line");
    let proj_status = &ls[proj_list_idx + 1];
    assert!(
        proj_status.starts_with(r#"* STATUS "Projects" ("#)
            && proj_status.contains("MESSAGES 1")
            && proj_status.contains("RECENT 0")
            && proj_status.contains("UIDNEXT ")
            && proj_status.contains("UIDVALIDITY ")
            && proj_status.contains("UNSEEN 0")
            && proj_status.contains("HIGHESTMODSEQ "),
        "expected interleaved STATUS after LIST for Projects, got {proj_status:?}"
    );
    // Virtual \Noselect "[Gmail]" container must NOT have a STATUS line (RFC 5819 §2).
    assert!(
        !ls.iter().any(|l| l.starts_with(r#"* STATUS "[Gmail]""#)),
        "must not emit STATUS for \\Noselect [Gmail], got {ls:?}"
    );

    // RETURN (SPECIAL-USE) and (SPECIAL-USE) selection option.
    let rsu = send_cmd(&mut reader, "LS2", r#"LIST "" "*" RETURN (SPECIAL-USE)"#).await;
    assert!(rsu.last().unwrap().starts_with("LS2 OK"));
    assert!(rsu.iter().any(|l| l.contains(r"\Sent")));

    let ssu = send_cmd(&mut reader, "LS3", r#"LIST (SPECIAL-USE) "" "*""#).await;
    assert!(ssu.last().unwrap().starts_with("LS3 OK"));
    assert!(ssu.iter().any(|l| l.contains(r"\All")));
    assert!(
        !ssu.iter().any(|l| l.contains(r#""Projects""#)),
        "SPECIAL-USE selection must filter out custom folders, got {ssu:?}"
    );

    // SUBSCRIBED selection option & RETURN (SUBSCRIBED).
    assert!(
        send_cmd(&mut reader, "SB1", r#"SUBSCRIBE "Projects""#)
            .await
            .last()
            .unwrap()
            .starts_with("SB1 OK")
    );
    let lsub_ext = send_cmd(&mut reader, "LS4", r#"LIST (SUBSCRIBED) "" "*""#).await;
    assert!(lsub_ext.last().unwrap().starts_with("LS4 OK"));
    let list_lines: Vec<&String> = lsub_ext
        .iter()
        .filter(|l| l.starts_with("* LIST "))
        .collect();
    assert_eq!(
        list_lines.len(),
        1,
        "expected only Projects, got {lsub_ext:?}"
    );
    assert!(list_lines[0].contains(r#""Projects""#));
    assert!(list_lines[0].contains(r"\Subscribed"));

    // Multiple patterns + combined RETURN (SUBSCRIBED STATUS (...)).
    let multi = send_cmd(
        &mut reader,
        "LS5",
        r#"LIST "" ("INBOX" "Projects") RETURN (SUBSCRIBED STATUS (MESSAGES UNSEEN))"#,
    )
    .await;
    assert!(multi.last().unwrap().starts_with("LS5 OK"));
    assert!(multi.iter().any(|l| l.starts_with(r#"* STATUS "INBOX""#)));
    assert!(
        multi
            .iter()
            .any(|l| l.starts_with(r#"* STATUS "Projects""#))
    );

    let _ = send_cmd(&mut reader, "BYE1", "LOGOUT").await;
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_imap_sort_and_thread_rfc5256() {
    use crate::storage::MemoryStore;

    let store = Arc::new(MemoryStore::new("agent@example.com"));
    let cfg = Config {
        user_email: "agent@example.com".to_string(),
        imap_username: Some("agent@example.com".to_string()),
        imap_password: Some("secret-pass".to_string()),
        ..Config::default()
    };
    let state = AppState::with_backends(cfg, store.clone(), Arc::new(DummyResendClient));
    let (addr, shutdown_tx) = spawn_test_imap(state).await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();
    assert!(greeting.contains("SORT"));
    assert!(greeting.contains("THREAD=REFERENCES"));
    assert!(greeting.contains("THREAD=ORDEREDSUBJECT"));

    assert!(
        send_cmd(&mut reader, "L1", "LOGIN agent@example.com secret-pass")
            .await
            .last()
            .unwrap()
            .starts_with("L1 OK")
    );

    // Append 5 messages with distinct From, Subject (with Re:/Fwd:/[blob]), Date, Size,
    // and Message-ID/In-Reply-To/References threading hierarchy.
    let msgs = [
        // UID 1: Thread A root
        (
            "01-Jun-2026 10:00:00 +0000",
            concat!(
                "From: Charlie <charlie@example.com>\r\n",
                "To: team@example.com\r\n",
                "Date: Mon, 01 Jun 2026 10:00:00 +0000\r\n",
                "Subject: Project Alpha\r\n",
                "Message-ID: <a1@example.com>\r\n",
                "\r\n",
                "Root message\r\n"
            )
            .to_string(),
        ),
        // UID 2: Reply to UID 1
        (
            "01-Jun-2026 12:00:00 +0000",
            concat!(
                "From: \"Zoe Display\" <alice@example.com>\r\n",
                "To: charlie@example.com\r\n",
                "Date: Mon, 01 Jun 2026 12:00:00 +0000\r\n",
                "Subject: Re: Project Alpha\r\n",
                "Message-ID: <a2@example.com>\r\n",
                "In-Reply-To: <a1@example.com>\r\n",
                "References: <a1@example.com>\r\n",
                "\r\n",
                "First branch reply\r\n"
            )
            .to_string(),
        ),
        // UID 3: Reply to UID 2
        (
            "01-Jun-2026 14:00:00 +0000",
            concat!(
                "From: Bob <bob@example.com>\r\n",
                "To: alice@example.com\r\n",
                "Date: Mon, 01 Jun 2026 14:00:00 +0000\r\n",
                "Subject: Re: [eng] Re: Project Alpha\r\n",
                "Message-ID: <a3@example.com>\r\n",
                "In-Reply-To: <a2@example.com>\r\n",
                "References: <a1@example.com> <a2@example.com>\r\n",
                "\r\n",
                "Nested reply\r\n"
            )
            .to_string(),
        ),
        // UID 4: Second branch reply directly to UID 1 (earlier than UID 3)
        (
            "01-Jun-2026 13:00:00 +0000",
            concat!(
                "From: Dave <dave@example.com>\r\n",
                "To: charlie@example.com\r\n",
                "Date: Mon, 01 Jun 2026 13:00:00 +0000\r\n",
                "Subject: Fwd: Project Alpha (fwd)\r\n",
                "Message-ID: <a4@example.com>\r\n",
                "In-Reply-To: <a1@example.com>\r\n",
                "References: <a1@example.com>\r\n",
                "\r\n",
                "Second branch\r\n"
            )
            .to_string(),
        ),
        // UID 5: Standalone thread B (largest body, sorts first by SUBJECT)
        (
            "01-Jun-2026 11:00:00 +0000",
            format!(
                concat!(
                    "From: Zoe <zoe@example.com>\r\n",
                    "To: ops@example.com\r\n",
                    "Date: Mon, 01 Jun 2026 11:00:00 +0000\r\n",
                    "Subject: Beta Release\r\n",
                    "Message-ID: <b1@example.com>\r\n",
                    "\r\n",
                    "{}\r\n"
                ),
                "payload ".repeat(100)
            ),
        ),
    ];

    for (idx, (date_str, raw)) in msgs.iter().enumerate() {
        let res = send_cmd(
            &mut reader,
            &format!("AP{idx}"),
            &format!("APPEND INBOX \"{date_str}\" {{{}+}}\r\n{raw}", raw.len()),
        )
        .await;
        assert!(res.last().unwrap().starts_with(&format!("AP{idx} OK")));
    }

    let sel = send_cmd(&mut reader, "S1", "SELECT INBOX").await;
    assert!(sel.iter().any(|l| l.trim() == "* 5 EXISTS"));

    // SORT by FROM (addr-mailbox: alice=2, bob=3, charlie=1, dave=4, zoe=5)
    let s_from = send_cmd(&mut reader, "SO1", "SORT (FROM) UTF-8 ALL").await;
    assert!(
        s_from.iter().any(|l| l.trim() == "* SORT 2 3 1 4 5"),
        "expected * SORT 2 3 1 4 5, got {s_from:?}"
    );

    // UID SORT by REVERSE DATE (14:00=3, 13:00=4, 12:00=2, 11:00=5, 10:00=1)
    let s_date = send_cmd(&mut reader, "SO2", "UID SORT (REVERSE DATE) UTF-8 ALL").await;
    assert!(
        s_date.iter().any(|l| l.trim() == "* SORT 3 4 2 5 1"),
        "expected * SORT 3 4 2 5 1, got {s_date:?}"
    );

    // UID SORT by (SUBJECT DATE): "beta release" (5) then "project alpha" (1, 2, 4, 3)
    let s_subj = send_cmd(&mut reader, "SO3", "UID SORT (SUBJECT DATE) US-ASCII ALL").await;
    assert!(
        s_subj.iter().any(|l| l.trim() == "* SORT 5 1 2 4 3"),
        "expected * SORT 5 1 2 4 3, got {s_subj:?}"
    );

    // SORT by REVERSE SIZE: UID 5 is largest
    let s_size = send_cmd(&mut reader, "SO4", "SORT (REVERSE SIZE) UTF-8 ALL").await;
    let size_line = s_size
        .iter()
        .find(|l| l.starts_with("* SORT "))
        .expect("SORT SIZE line");
    assert!(
        size_line.starts_with("* SORT 5 "),
        "expected largest message (5) first, got {size_line:?}"
    );

    // SORT with search filter (FROM "alice")
    let s_filt = send_cmd(
        &mut reader,
        "SO5",
        r#"UID SORT (ARRIVAL) UTF-8 FROM "alice""#,
    )
    .await;
    assert!(
        s_filt.iter().any(|l| l.trim() == "* SORT 2"),
        "expected * SORT 2, got {s_filt:?}"
    );

    // Unsupported charset rejected with BADCHARSET
    let s_bad_cs = send_cmd(&mut reader, "SO6", "SORT (DATE) KOI8-R ALL").await;
    assert!(
        s_bad_cs.last().unwrap().contains("[BADCHARSET"),
        "expected BADCHARSET, got {s_bad_cs:?}"
    );

    // THREAD REFERENCES: Thread A = (1 (2 3)(4)), Thread B = (5)
    let t_ref = send_cmd(&mut reader, "TH1", "THREAD REFERENCES UTF-8 ALL").await;
    assert!(
        t_ref.iter().any(|l| l.trim() == "* THREAD (1 (2 3)(4))(5)"),
        "expected * THREAD (1 (2 3)(4))(5), got {t_ref:?}"
    );

    // UID THREAD ORDEREDSUBJECT: Thread A = (1 2 4 3) (date order), Thread B = (5)
    let t_os = send_cmd(&mut reader, "TH2", "UID THREAD ORDEREDSUBJECT UTF-8 ALL").await;
    assert!(
        t_os.iter().any(|l| l.trim() == "* THREAD (1 2 4 3)(5)"),
        "expected * THREAD (1 2 4 3)(5), got {t_os:?}"
    );

    // Unsupported THREAD algorithm rejected with BAD
    let t_bad = send_cmd(&mut reader, "TH3", "THREAD UNKNOWN UTF-8 ALL").await;
    assert!(t_bad.last().unwrap().starts_with("TH3 BAD"));

    // RFC 3501 §5.2 snapshot stability: delete message 1 behind the session's back;
    // sequence numbers of remaining messages must NOT shift before NOOP/EXPUNGE!
    let all_inbox = store.imap_list_messages("INBOX").await.unwrap();
    store
        .delete_message(&all_inbox[0].message_id)
        .await
        .unwrap();
    let s_stable = send_cmd(&mut reader, "SO7", "SORT (ARRIVAL) UTF-8 ALL").await;
    assert!(
        s_stable.iter().any(|l| l.trim() == "* SORT 5 2 4 3"),
        "sequence numbers must stay stable per RFC 3501 §5.2, got {s_stable:?}"
    );

    let _ = send_cmd(&mut reader, "BYE1", "LOGOUT").await;
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_imap_esearch_sasl_ir_and_literal_minus() {
    use crate::storage::MemoryStore;

    let store = Arc::new(MemoryStore::new("agent@example.com"));
    let cfg = Config {
        user_email: "agent@example.com".to_string(),
        auth_tokens: vec!["xoauth2-test-token".to_string()],
        imap_username: Some("agent@example.com".to_string()),
        imap_password: Some("secret-pass".to_string()),
        ..Config::default()
    };
    let state = AppState::with_backends(cfg, store.clone(), Arc::new(DummyResendClient));
    let (addr, shutdown_tx) = spawn_test_imap(state).await;

    // Verify single-round-trip AUTHENTICATE XOAUTH2 with SASL-IR on a dedicated connection.
    {
        let xo_stream = TcpStream::connect(addr).await.unwrap();
        let mut xo_reader = BufReader::new(xo_stream);
        let mut xo_greeting = String::new();
        xo_reader.read_line(&mut xo_greeting).await.unwrap();
        assert!(xo_greeting.contains("SASL-IR"));
        assert!(xo_greeting.contains("AUTH=XOAUTH2"));
        let xoauth2_b64 = base64::engine::general_purpose::STANDARD
            .encode("user=agent@example.com\x01auth=Bearer xoauth2-test-token\x01\x01");
        let xo_res = send_cmd(
            &mut xo_reader,
            "XO1",
            &format!("AUTHENTICATE XOAUTH2 {xoauth2_b64}"),
        )
        .await;
        assert!(
            xo_res.last().unwrap().starts_with("XO1 OK"),
            "expected XO1 OK for SASL-IR XOAUTH2, got {xo_res:?}"
        );
        let _ = send_cmd(&mut xo_reader, "XO2", "LOGOUT").await;
    }

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();
    assert!(greeting.contains("ESEARCH"));
    assert!(greeting.contains("SASL-IR"));
    assert!(greeting.contains("LITERAL-"));
    assert!(
        !greeting.contains("LITERAL+"),
        "RFC 7888 server advertising LITERAL- must not also advertise LITERAL+: {greeting}"
    );

    // 1. RFC 4959 SASL-IR empty initial response `=` on PLAIN & XOAUTH2 fails cleanly without `+ ` hang.
    let empty_plain = send_cmd(&mut reader, "A0", "AUTHENTICATE PLAIN =").await;
    assert!(
        empty_plain.last().unwrap().starts_with("A0 BAD"),
        "expected A0 BAD for empty PLAIN SASL-IR '=', got {empty_plain:?}"
    );
    assert!(
        !empty_plain.iter().any(|l| l.starts_with('+')),
        "must not send continuation prompt for SASL-IR '=', got {empty_plain:?}"
    );

    let empty_xoauth = send_cmd(&mut reader, "A1", "AUTHENTICATE XOAUTH2 =").await;
    assert!(
        empty_xoauth.last().unwrap().starts_with("A1 BAD"),
        "expected A1 BAD for empty XOAUTH2 SASL-IR '=', got {empty_xoauth:?}"
    );
    assert!(!empty_xoauth.iter().any(|l| l.starts_with('+')));

    // Valid single-round-trip SASL-IR PLAIN login.
    let sasl = base64::engine::general_purpose::STANDARD.encode("\0agent@example.com\0secret-pass");
    let auth_ok = send_cmd(&mut reader, "A2", &format!("AUTHENTICATE PLAIN {sasl}")).await;
    assert!(
        auth_ok.last().unwrap().starts_with("A2 OK"),
        "expected A2 OK, got {auth_ok:?}"
    );

    // 2. Append 5 messages, flag 2, 3, and 5; verify RFC 4731 ESEARCH.
    for i in 1..=5 {
        let flags = if matches!(i, 2 | 3 | 5) {
            "(\\Flagged)"
        } else {
            "()"
        };
        let raw = format!("From: u{i}@example.com\r\nSubject: Item {i}\r\n\r\nBody {i}\r\n");
        let app = send_cmd(
            &mut reader,
            &format!("AP{i}"),
            &format!("APPEND INBOX {flags} {{{}+}}\r\n{raw}", raw.len()),
        )
        .await;
        assert!(app.last().unwrap().starts_with(&format!("AP{i} OK")));
    }

    let _ = send_cmd(&mut reader, "S1", "SELECT INBOX").await;

    // Sequence-number ESEARCH
    let es1 = send_cmd(
        &mut reader,
        "ES1",
        "SEARCH RETURN (MIN MAX ALL COUNT) FLAGGED",
    )
    .await;
    assert!(
        es1.iter()
            .any(|l| l.trim() == r#"* ESEARCH (TAG "ES1") MIN 2 MAX 5 ALL 2:3,5 COUNT 3"#),
        "unexpected ESEARCH response: {es1:?}"
    );

    // UID ESEARCH
    let es2 = send_cmd(
        &mut reader,
        "ES2",
        "UID SEARCH RETURN (MIN MAX ALL COUNT) FLAGGED",
    )
    .await;
    assert!(
        es2.iter()
            .any(|l| l.trim() == r#"* ESEARCH (TAG "ES2") UID MIN 2 MAX 5 ALL 2:3,5 COUNT 3"#),
        "unexpected UID ESEARCH response: {es2:?}"
    );

    // Empty RETURN () == RETURN (ALL) per RFC 4731 §3.1
    let es3 = send_cmd(&mut reader, "ES3", "UID SEARCH RETURN () FLAGGED").await;
    assert!(
        es3.iter()
            .any(|l| l.trim() == r#"* ESEARCH (TAG "ES3") UID ALL 2:3,5"#),
        "unexpected empty RETURN ESEARCH response: {es3:?}"
    );

    // Empty match set omits MIN/MAX/ALL and still emits COUNT 0 per RFC 4731 §3.1
    let es4 = send_cmd(
        &mut reader,
        "ES4",
        "UID SEARCH RETURN (MIN MAX ALL COUNT) DRAFT",
    )
    .await;
    assert!(
        es4.iter()
            .any(|l| l.trim() == r#"* ESEARCH (TAG "ES4") UID COUNT 0"#),
        "unexpected empty-match ESEARCH response: {es4:?}"
    );

    // 3. RFC 7888 LITERAL-: {4096+} accepted without continuation; synchronizing {5000} accepted;
    //    {4097+} rejected with [TOOBIG].
    let mut exact_4096 = "From: lit@example.com\r\nSubject: Exact4096\r\n\r\n".to_string();
    exact_4096.push_str(&"x".repeat(4096 - exact_4096.len()));
    assert_eq!(exact_4096.len(), 4096);
    let lit_ok = send_cmd(
        &mut reader,
        "LM1",
        &format!("APPEND INBOX {{4096+}}\r\n{exact_4096}"),
    )
    .await;
    assert!(
        lit_ok.last().unwrap().starts_with("LM1 OK [APPENDUID "),
        "4096-byte LITERAL- must succeed, got {lit_ok:?}"
    );

    // Synchronizing literal > 4096 bytes succeeds after `+ Ready`.
    let mut sync_5000 = "From: sync@example.com\r\nSubject: Sync5000\r\n\r\n".to_string();
    sync_5000.push_str(&"y".repeat(5000 - sync_5000.len()));
    assert_eq!(sync_5000.len(), 5000);
    reader
        .get_mut()
        .write_all(b"LM2 APPEND INBOX {5000}\r\n")
        .await
        .unwrap();
    reader.get_mut().flush().await.unwrap();
    let mut cont = String::new();
    reader.read_line(&mut cont).await.unwrap();
    assert!(cont.starts_with('+'), "expected + Ready, got {cont:?}");
    reader
        .get_mut()
        .write_all(format!("{sync_5000}\r\n").as_bytes())
        .await
        .unwrap();
    reader.get_mut().flush().await.unwrap();
    let mut sync_resp = String::new();
    reader.read_line(&mut sync_resp).await.unwrap();
    assert!(
        sync_resp.starts_with("LM2 OK [APPENDUID "),
        "5000-byte sync literal must succeed, got {sync_resp:?}"
    );

    // Non-synchronizing {4097+} exceeds LITERAL- 4096-byte cap ->
    // `<tag> NO [TOOBIG] ...\r\n` + `* BYE [TOOBIG] ...\r\n` + close.
    reader
        .get_mut()
        .write_all(b"LM3 APPEND INBOX {4097+}\r\n")
        .await
        .unwrap();
    reader.get_mut().flush().await.unwrap();
    let mut no_line = String::new();
    reader.read_line(&mut no_line).await.unwrap();
    assert!(
        no_line.starts_with("LM3 NO [TOOBIG] "),
        "expected tagged NO [TOOBIG] for 4097-byte LITERAL-, got {no_line:?}"
    );
    let mut bye_line = String::new();
    reader.read_line(&mut bye_line).await.unwrap();
    assert!(
        bye_line.starts_with("* BYE [TOOBIG] "),
        "expected untagged BYE [TOOBIG] for 4097-byte LITERAL-, got {bye_line:?}"
    );
    let mut eof_line = String::new();
    let eof_bytes = reader.read_line(&mut eof_line).await.unwrap();
    assert_eq!(
        eof_bytes, 0,
        "connection must close after [TOOBIG] BYE, got {eof_line:?}"
    );

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_imap_sort_and_thread_utf8_subjects_and_25000_references() {
    use crate::storage::MemoryStore;

    let store = Arc::new(MemoryStore::new("agent@example.com"));
    let cfg = Config {
        user_email: "agent@example.com".to_string(),
        imap_username: Some("agent@example.com".to_string()),
        imap_password: Some("secret-pass".to_string()),
        ..Config::default()
    };

    // Subjects specifically crafted so byte offsets `len - 5` and `5` land mid-codepoint in UTF-8.
    let utf8_subjects = ["日本語", "ééé", "日本語aaaaa]", "Re: 日本語 (fwd)"];
    for (idx, subj) in utf8_subjects.iter().enumerate() {
        let raw = format!(
            "From: sender{idx}@example.com\r\nTo: agent@example.com\r\nDate: Mon, 0{} Jun 2026 10:00:00 +0000\r\nMessage-ID: <utf8-{idx}@example.com>\r\nSubject: {subj}\r\n\r\nBody {idx}\r\n",
            idx + 1
        )
        .into_bytes();
        let mut input = crate::imap::mime_fmt::parse_raw_to_new_message_input(
            raw,
            vec![LABEL_INBOX.to_string()],
            Some(1_780_000_000_000 + (idx as i64) * 1000),
            "test",
            None,
            None,
            false,
            false,
        );
        input.subject = (*subj).to_string();
        store.insert_message(input).await.unwrap();
    }

    // Hostile message with 25,000 References tokens (must not overflow Tokio worker stack).
    let huge_refs: String = (0..25_000)
        .map(|i| format!("<r{i}@ex>"))
        .collect::<Vec<_>>()
        .join(" ");
    let mut hostile = crate::imap::mime_fmt::parse_raw_to_new_message_input(
        b"From: hostile@example.com\r\nTo: agent@example.com\r\nDate: Fri, 05 Jun 2026 10:00:00 +0000\r\nMessage-ID: <hostile@example.com>\r\nSubject: Deep Ref\r\n\r\nBody\r\n".to_vec(),
        vec![LABEL_INBOX.to_string()],
        Some(1_780_000_010_000),
        "test",
        None,
        None,
        false,
        false,
    );
    hostile.references_header = Some(huge_refs);
    store.insert_message(hostile).await.unwrap();

    let state = AppState::with_backends(cfg, store, Arc::new(DummyResendClient));
    let (addr, shutdown_tx) = spawn_test_imap(state).await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    let login = send_cmd(&mut reader, "L1", "LOGIN agent@example.com secret-pass").await;
    assert!(login.last().unwrap().starts_with("L1 OK"));
    let sel = send_cmd(&mut reader, "S1", "SELECT INBOX").await;
    assert!(sel.iter().any(|l| l.contains("* 5 EXISTS")));

    let sort_resp = send_cmd(&mut reader, "SR1", "UID SORT (SUBJECT) UTF-8 ALL").await;
    assert!(
        sort_resp.iter().any(|l| l.starts_with("* SORT ")),
        "UID SORT (SUBJECT) on multibyte UTF-8 subjects must succeed, got {sort_resp:?}"
    );
    assert!(sort_resp.last().unwrap().starts_with("SR1 OK"));

    let thread_ref_resp = send_cmd(&mut reader, "TH1", "UID THREAD REFERENCES UTF-8 ALL").await;
    assert!(
        thread_ref_resp.iter().any(|l| l.starts_with("* THREAD ")),
        "UID THREAD REFERENCES with 25,000 refs + UTF-8 subjects must succeed, got {thread_ref_resp:?}"
    );
    assert!(thread_ref_resp.last().unwrap().starts_with("TH1 OK"));

    let thread_os_resp = send_cmd(&mut reader, "TH2", "UID THREAD ORDEREDSUBJECT UTF-8 ALL").await;
    assert!(
        thread_os_resp.iter().any(|l| l.starts_with("* THREAD ")),
        "UID THREAD ORDEREDSUBJECT with UTF-8 subjects must succeed, got {thread_os_resp:?}"
    );
    assert!(thread_os_resp.last().unwrap().starts_with("TH2 OK"));

    let _ = send_cmd(&mut reader, "BYE1", "LOGOUT").await;
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_imap_compress_deflate_roundtrip_duplicate_and_zip_bomb() {
    use crate::imap::deflate::{DeflateImapStream, DeflateLimits};
    use crate::storage::MemoryStore;
    use flate2::{Compress, Compression, FlushCompress};

    let store = Arc::new(MemoryStore::new("agent@example.com"));
    let raw = b"From: alice@example.com\r\nTo: agent@example.com\r\nSubject: Compress Test\r\n\r\nHello DEFLATE world!\r\n".to_vec();
    store
        .insert_message(crate::imap::mime_fmt::parse_raw_to_new_message_input(
            raw,
            vec![LABEL_INBOX.to_string(), LABEL_UNREAD.to_string()],
            Some(1_780_000_000_000),
            "test",
            None,
            None,
            false,
            false,
        ))
        .await
        .unwrap();

    let cfg = Config {
        user_email: "agent@example.com".to_string(),
        imap_username: Some("agent@example.com".to_string()),
        imap_password: Some("secret-pass".to_string()),
        ..Config::default()
    };
    let state = AppState::with_backends(cfg, store, Arc::new(DummyResendClient));
    let (addr, shutdown_tx) = spawn_test_imap(state).await;

    // 1. Pre-auth COMPRESS rejected with BAD; COMPRESS=DEFLATE not advertised before auth.
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();
    assert!(
        !greeting.contains("COMPRESS=DEFLATE"),
        "COMPRESS=DEFLATE must not be advertised pre-auth: {greeting}"
    );
    let pre_comp = send_cmd(&mut reader, "C0", "COMPRESS DEFLATE").await;
    assert!(
        pre_comp.last().unwrap().starts_with("C0 BAD"),
        "unauthenticated COMPRESS must return BAD, got {pre_comp:?}"
    );

    // 2. Authenticate and confirm COMPRESS=DEFLATE advertised post-auth.
    let login = send_cmd(&mut reader, "L1", "LOGIN agent@example.com secret-pass").await;
    assert!(login.last().unwrap().contains("COMPRESS=DEFLATE"));

    // Unknown compression mechanism rejected with NO.
    let bad_mech = send_cmd(&mut reader, "C1", "COMPRESS LZ4").await;
    assert!(bad_mech.last().unwrap().starts_with("C1 NO"));

    // 3. Negotiate COMPRESS DEFLATE: response line is uncompressed, then stream switches to raw RFC 1951.
    let comp_ok = send_cmd(&mut reader, "C2", "COMPRESS DEFLATE").await;
    assert_eq!(comp_ok, vec!["C2 OK COMPRESS completed\r\n"]);

    let leftover = reader.buffer().to_vec();
    let tcp = reader.into_inner();
    let client_deflate = DeflateImapStream::new(
        tcp,
        leftover,
        DeflateLimits::for_max_body_bytes(40 * 1024 * 1024),
    );
    let mut comp_reader = BufReader::new(client_deflate);

    async fn send_comp_cmd(
        r: &mut BufReader<DeflateImapStream<TcpStream>>,
        tag: &str,
        cmd: &str,
    ) -> Vec<String> {
        let line = format!("{tag} {cmd}\r\n");
        r.get_mut().write_all(line.as_bytes()).await.unwrap();
        r.get_mut().flush().await.unwrap();
        let mut out = Vec::new();
        loop {
            let mut l = String::new();
            let n = r.read_line(&mut l).await.unwrap();
            assert!(n > 0, "unexpected EOF on compressed IMAP stream");
            let trimmed = l.trim_end_matches(['\r', '\n']).to_string();
            let done = trimmed.starts_with(&format!("{tag} "));
            out.push(trimmed);
            if done {
                break;
            }
        }
        out
    }

    // Compressed round-trip: NOOP, SELECT, FETCH, duplicate COMPRESS -> [COMPRESSIONACTIVE], LOGOUT.
    let noop = send_comp_cmd(&mut comp_reader, "D1", "NOOP").await;
    assert_eq!(noop, vec!["D1 OK NOOP completed"]);

    let sel = send_comp_cmd(&mut comp_reader, "D2", "SELECT INBOX").await;
    assert!(sel.iter().any(|l| l == "* 1 EXISTS"));
    assert!(sel.last().unwrap().starts_with("D2 OK [READ-WRITE]"));

    let fetch = send_comp_cmd(&mut comp_reader, "D3", "FETCH 1 (UID FLAGS RFC822.SIZE)").await;
    assert!(fetch.iter().any(|l| l.contains("FETCH (UID 1")));
    assert!(fetch.last().unwrap().starts_with("D3 OK"));

    let dup_comp = send_comp_cmd(&mut comp_reader, "D4", "COMPRESS DEFLATE").await;
    assert!(
        dup_comp
            .last()
            .unwrap()
            .starts_with("D4 NO [COMPRESSIONACTIVE]"),
        "duplicate COMPRESS must return NO [COMPRESSIONACTIVE], got {dup_comp:?}"
    );

    let bye = send_comp_cmd(&mut comp_reader, "D5", "LOGOUT").await;
    assert!(bye.last().unwrap().starts_with("D5 OK LOGOUT"));

    // 4. Zip-bomb DoS test over live TCP COMPRESS DEFLATE connection.
    let bomb_tcp = TcpStream::connect(addr).await.unwrap();
    let mut bomb_reader = BufReader::new(bomb_tcp);
    let mut g2 = String::new();
    bomb_reader.read_line(&mut g2).await.unwrap();
    let l2 = send_cmd(
        &mut bomb_reader,
        "L2",
        "LOGIN agent@example.com secret-pass",
    )
    .await;
    assert!(l2.last().unwrap().starts_with("L2 OK"));
    let c3 = send_cmd(&mut bomb_reader, "C3", "COMPRESS DEFLATE").await;
    assert_eq!(c3, vec!["C3 OK COMPRESS completed\r\n"]);

    let mut raw_tcp = bomb_reader.into_inner();
    let bomb_plain = vec![b'A'; 512 * 1024];
    let mut compressor = Compress::new(Compression::best(), false);
    let mut bomb_wire = Vec::new();
    let mut offset = 0usize;
    while offset < bomb_plain.len() {
        let before = compressor.total_in();
        bomb_wire.reserve(1024);
        compressor
            .compress_vec(&bomb_plain[offset..], &mut bomb_wire, FlushCompress::None)
            .unwrap();
        offset += (compressor.total_in() - before) as usize;
    }
    bomb_wire.reserve(1024);
    compressor
        .compress_vec(&[], &mut bomb_wire, FlushCompress::Sync)
        .unwrap();
    assert!(bomb_wire.len() < 2048);

    raw_tcp.write_all(&bomb_wire).await.unwrap();
    raw_tcp.flush().await.unwrap();

    // Server must trip the decompression ratio cap and close the connection cleanly.
    let mut resp_bytes = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::io::AsyncReadExt::read_to_end(&mut raw_tcp, &mut resp_bytes),
    )
    .await
    .expect("server must disconnect zip-bomb client promptly")
    .unwrap();

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_imap_utf8_accept_enable_labels_and_append_literal8() {
    use crate::storage::MemoryStore;

    let store = Arc::new(MemoryStore::new("agent@example.com"));
    let cfg = Config {
        user_email: "agent@example.com".to_string(),
        imap_username: Some("agent@example.com".to_string()),
        imap_password: Some("secret-pass".to_string()),
        ..Config::default()
    };
    let state = AppState::with_backends(cfg, store.clone(), Arc::new(DummyResendClient));
    let (addr, shutdown_tx) = spawn_test_imap(state).await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    let login = send_cmd(&mut reader, "L1", "LOGIN agent@example.com secret-pass").await;
    assert!(login.last().unwrap().contains("UTF8=ACCEPT"));

    // APPEND UTF8 (~{N}) before ENABLE UTF8=ACCEPT must fail with BAD.
    let utf8_msg = "From: café@example.com\r\nTo: agent@example.com\r\nSubject: 日本語テスト\r\n\r\nこんにちは世界!\r\n";
    let pre_enable = send_cmd(
        &mut reader,
        "A0",
        &format!("APPEND INBOX UTF8 (~{{{}+}}\r\n{utf8_msg})", utf8_msg.len()),
    )
    .await;
    assert!(
        pre_enable.last().unwrap().starts_with("A0 BAD"),
        "APPEND UTF8 before ENABLE UTF8=ACCEPT must return BAD, got {pre_enable:?}"
    );

    // Enable UTF8=ACCEPT.
    let en = send_cmd(&mut reader, "E1", "ENABLE UTF8=ACCEPT").await;
    assert!(en.iter().any(|l| l.trim() == "* ENABLED UTF8=ACCEPT"));
    assert!(en.last().unwrap().starts_with("E1 OK"));

    // APPEND with synchronizing `UTF8 (~{N}\r\n...)`.
    reader
        .get_mut()
        .write_all(
            format!(
                "A1 APPEND INBOX (\\Seen) \"05-Jan-2026 12:00:00 +0000\" UTF8 (~{{{}}}\r\n",
                utf8_msg.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    reader.get_mut().flush().await.unwrap();
    let mut cont = String::new();
    reader.read_line(&mut cont).await.unwrap();
    assert!(cont.starts_with('+'), "expected + Ready, got {cont:?}");
    reader
        .get_mut()
        .write_all(format!("{utf8_msg})\r\n").as_bytes())
        .await
        .unwrap();
    reader.get_mut().flush().await.unwrap();
    let mut a1_resp = String::new();
    reader.read_line(&mut a1_resp).await.unwrap();
    assert!(
        a1_resp.starts_with("A1 OK [APPENDUID "),
        "APPEND UTF8 (~{{N}}) must succeed, got {a1_resp:?}"
    );

    // APPEND with non-synchronizing `UTF8 (~{N+}\r\n...)`.
    let a2 = send_cmd(
        &mut reader,
        "A2",
        &format!(
            "APPEND INBOX (\\Flagged) UTF8 (~{{{}+}}\r\n{utf8_msg})",
            utf8_msg.len()
        ),
    )
    .await;
    assert!(
        a2.last().unwrap().starts_with("A2 OK [APPENDUID "),
        "APPEND UTF8 (~{{N+}}) must succeed, got {a2:?}"
    );

    // Create UTF-8 mailbox & label containing '&' and verify clean UTF-8 emission under UTF8=ACCEPT.
    let c1 = send_cmd(&mut reader, "CR1", r#"CREATE "Café/重要""#).await;
    assert!(c1.last().unwrap().starts_with("CR1 OK"));
    let c2 = send_cmd(&mut reader, "CR2", r#"CREATE "R&D-Team""#).await;
    assert!(c2.last().unwrap().starts_with("CR2 OK"));

    let list = send_cmd(&mut reader, "LS1", r#"LIST "" "*""#).await;
    assert!(
        list.iter().any(|l| l.contains(r#""Café/重要""#)),
        "LIST under UTF8=ACCEPT must emit UTF-8 quoted mailbox name, got {list:?}"
    );
    assert!(
        list.iter().any(|l| l.contains(r#""R&D-Team""#)),
        "LIST under UTF8=ACCEPT must preserve '&', got {list:?}"
    );

    let sel = send_cmd(&mut reader, "S1", "SELECT INBOX").await;
    assert!(sel.iter().any(|l| l.trim() == "* 2 EXISTS"));

    let store_lbl = send_cmd(
        &mut reader,
        "ST1",
        r#"STORE 1 +X-GM-LABELS ("Café/重要" "R&D-Team")"#,
    )
    .await;
    assert!(
        store_lbl
            .iter()
            .any(|l| l.contains(r#""Café/重要""#) && l.contains(r#""R&D-Team""#)),
        "STORE X-GM-LABELS under UTF8=ACCEPT must emit UTF-8 quoted labels, got {store_lbl:?}"
    );

    let fetch_lbl = send_cmd(&mut reader, "F1", "FETCH 1 (X-GM-LABELS)").await;
    assert!(
        fetch_lbl
            .iter()
            .any(|l| l.contains(r#""Café/重要""#) && l.contains(r#""R&D-Team""#)),
        "FETCH X-GM-LABELS under UTF8=ACCEPT must emit UTF-8 quoted labels, got {fetch_lbl:?}"
    );

    let search_lbl = send_cmd(&mut reader, "SR1", r#"SEARCH X-GM-LABELS "Café/重要""#).await;
    assert!(
        search_lbl.iter().any(|l| l.trim() == "* SEARCH 1"),
        "SEARCH X-GM-LABELS UTF-8 must match message 1, got {search_lbl:?}"
    );

    let _ = send_cmd(&mut reader, "BYE1", "LOGOUT").await;
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_imap_quota_getquotaroot_and_getquota_memory_and_sqlite() {
    use crate::storage::{MemoryStore, SqliteStore};

    let tmp_dir = tempfile::tempdir().unwrap();
    let db_path = tmp_dir.path().join("quota-test.db");

    let stores: Vec<(&str, Arc<dyn MailStore>)> = vec![
        ("memory", Arc::new(MemoryStore::new("agent@example.com"))),
        (
            "sqlite",
            Arc::new(SqliteStore::open(&db_path, "agent@example.com").unwrap()),
        ),
    ];

    for (backend_name, store) in stores {
        let raw = format!(
            "From: sender@example.com\r\nTo: agent@example.com\r\nSubject: Quota {backend_name}\r\n\r\n{}\r\n",
            "x".repeat(3000)
        )
        .into_bytes();
        let expected_size = raw.len() as u64;
        store
            .insert_message(crate::imap::mime_fmt::parse_raw_to_new_message_input(
                raw,
                vec![LABEL_INBOX.to_string()],
                Some(1_780_000_000_000),
                "test",
                None,
                None,
                false,
                false,
            ))
            .await
            .unwrap();

        let quota_bytes: u64 = 100 * 1024 * 1024; // 100 MiB = 102400 KiB
        let cfg = Config {
            user_email: "agent@example.com".to_string(),
            imap_username: Some("agent@example.com".to_string()),
            imap_password: Some("secret-pass".to_string()),
            imap_quota_bytes: quota_bytes,
            ..Config::default()
        };
        let state = AppState::with_backends(cfg, store, Arc::new(DummyResendClient));
        let (addr, shutdown_tx) = spawn_test_imap(state).await;

        let stream = TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut greeting = String::new();
        reader.read_line(&mut greeting).await.unwrap();

        let login = send_cmd(&mut reader, "L1", "LOGIN agent@example.com secret-pass").await;
        assert!(login.last().unwrap().contains("QUOTA"));

        let expected_kb = expected_size.div_ceil(1024);
        let expected_limit_kb = quota_bytes / 1024;

        let qr = send_cmd(&mut reader, "Q1", "GETQUOTAROOT INBOX").await;
        assert!(
            qr.iter().any(|l| l.trim() == r#"* QUOTAROOT "INBOX" """#),
            "[{backend_name}] missing QUOTAROOT line: {qr:?}"
        );
        assert!(
            qr.iter().any(|l| {
                l.trim() == format!(r#"* QUOTA "" (STORAGE {expected_kb} {expected_limit_kb})"#)
            }),
            "[{backend_name}] unexpected QUOTA line: {qr:?}"
        );
        assert!(qr.last().unwrap().starts_with("Q1 OK"));

        let gq = send_cmd(&mut reader, "Q2", r#"GETQUOTA """#).await;
        assert!(
            gq.iter().any(|l| {
                l.trim() == format!(r#"* QUOTA "" (STORAGE {expected_kb} {expected_limit_kb})"#)
            }),
            "[{backend_name}] GETQUOTA mismatch: {gq:?}"
        );
        assert!(gq.last().unwrap().starts_with("Q2 OK"));

        // Unknown quota root and nonexistent mailbox return NO.
        let bad_root = send_cmd(&mut reader, "Q3", r#"GETQUOTA "other""#).await;
        assert!(bad_root.last().unwrap().starts_with("Q3 NO"));
        let bad_mbx = send_cmd(&mut reader, "Q4", r#"GETQUOTAROOT "NoSuchFolder""#).await;
        assert!(bad_mbx.last().unwrap().starts_with("Q4 NO"));

        // Verify STATUS (SIZE) and LIST-STATUS (SIZE) report exact byte total on both backends.
        let st = send_cmd(&mut reader, "ST1", "STATUS INBOX (MESSAGES SIZE)").await;
        assert!(
            st.iter()
                .any(|l| l.trim()
                    == format!(r#"* STATUS "INBOX" (MESSAGES 1 SIZE {expected_size})"#)),
            "[{backend_name}] STATUS SIZE mismatch: {st:?}"
        );
        let ls = send_cmd(
            &mut reader,
            "LS1",
            r#"LIST "" "INBOX" RETURN (STATUS (MESSAGES SIZE))"#,
        )
        .await;
        assert!(
            ls.iter()
                .any(|l| l.trim()
                    == format!(r#"* STATUS "INBOX" (MESSAGES 1 SIZE {expected_size})"#)),
            "[{backend_name}] LIST-STATUS SIZE mismatch: {ls:?}"
        );

        let _ = send_cmd(&mut reader, "BYE1", "LOGOUT").await;
        let _ = shutdown_tx.send(true);
    }
}

#[tokio::test]
async fn test_imap_xlist_and_children_hierarchy() {
    use crate::storage::MemoryStore;

    let store = Arc::new(MemoryStore::new("agent@example.com"));
    store
        .create_label(NewLabelInput {
            name: "Work".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .create_label(NewLabelInput {
            name: "Work/Q4".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .create_label(NewLabelInput {
            name: "Projects/Deep/Leaf".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();

    let cfg = Config {
        user_email: "agent@example.com".to_string(),
        imap_username: Some("agent@example.com".to_string()),
        imap_password: Some("secret-pass".to_string()),
        ..Config::default()
    };
    let state = AppState::with_backends(cfg, store, Arc::new(DummyResendClient));
    let (addr, shutdown_tx) = spawn_test_imap(state).await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    let login = send_cmd(&mut reader, "L1", "LOGIN agent@example.com secret-pass").await;
    let cap_line = login.last().unwrap();
    assert!(cap_line.contains("CHILDREN"));
    assert!(cap_line.contains("XLIST"));

    // LIST "" "*" verifies \HasChildren / \HasNoChildren on [Gmail], Work/Work/Q4, and virtual parents.
    let list = send_cmd(&mut reader, "LS1", r#"LIST "" "*""#).await;
    assert!(
        list.iter()
            .any(|l| l.trim() == r#"* LIST (\Noselect \HasChildren) "/" "[Gmail]""#)
    );
    assert!(
        list.iter()
            .any(|l| l.trim() == r#"* LIST (\HasChildren) "/" "Work""#)
    );
    assert!(
        list.iter()
            .any(|l| l.trim() == r#"* LIST (\HasNoChildren) "/" "Work/Q4""#)
    );
    assert!(
        list.iter()
            .any(|l| l.trim() == r#"* LIST (\Noselect \HasChildren) "/" "Projects""#)
    );
    assert!(
        list.iter()
            .any(|l| l.trim() == r#"* LIST (\Noselect \HasChildren) "/" "Projects/Deep""#)
    );
    assert!(
        list.iter()
            .any(|l| l.trim() == r#"* LIST (\HasNoChildren) "/" "Projects/Deep/Leaf""#)
    );

    // XLIST "" "" returns hierarchy delimiter.
    let xdelim = send_cmd(&mut reader, "X0", r#"XLIST "" """#).await;
    assert!(
        xdelim
            .iter()
            .any(|l| l.trim() == r#"* XLIST (\Noselect) "/" """#)
    );
    assert!(xdelim.last().unwrap().starts_with("X0 OK XLIST"));

    // XLIST "" "*" returns Gmail-compatible attributes.
    let xlist = send_cmd(&mut reader, "X1", r#"XLIST "" "*""#).await;
    assert!(
        xlist
            .iter()
            .any(|l| l.trim() == r#"* XLIST (\HasNoChildren \Inbox) "/" "INBOX""#)
    );
    assert!(
        xlist
            .iter()
            .any(|l| l.trim() == r#"* XLIST (\Noselect \HasChildren) "/" "[Gmail]""#)
    );
    assert!(
        xlist
            .iter()
            .any(|l| l.trim() == r#"* XLIST (\HasNoChildren \AllMail) "/" "[Gmail]/All Mail""#)
    );
    assert!(
        xlist
            .iter()
            .any(|l| l.trim() == r#"* XLIST (\HasNoChildren \Sent) "/" "[Gmail]/Sent Mail""#)
    );
    assert!(
        xlist
            .iter()
            .any(|l| l.trim() == r#"* XLIST (\HasNoChildren \Drafts) "/" "[Gmail]/Drafts""#)
    );
    assert!(
        xlist
            .iter()
            .any(|l| l.trim() == r#"* XLIST (\HasNoChildren \Trash) "/" "[Gmail]/Trash""#)
    );
    assert!(
        xlist
            .iter()
            .any(|l| l.trim() == r#"* XLIST (\HasNoChildren \Spam) "/" "[Gmail]/Spam""#)
    );
    assert!(
        xlist
            .iter()
            .any(|l| l.trim() == r#"* XLIST (\HasNoChildren \Starred) "/" "[Gmail]/Starred""#)
    );
    assert!(
        xlist
            .iter()
            .any(|l| l.trim() == r#"* XLIST (\HasNoChildren \Important) "/" "[Gmail]/Important""#)
    );
    assert!(
        xlist
            .iter()
            .any(|l| l.trim() == r#"* XLIST (\HasChildren) "/" "Work""#)
    );
    assert!(
        xlist
            .iter()
            .any(|l| l.trim() == r#"* XLIST (\HasNoChildren) "/" "Work/Q4""#)
    );
    assert!(xlist.last().unwrap().starts_with("X1 OK XLIST"));

    let _ = send_cmd(&mut reader, "BYE1", "LOGOUT").await;
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_imap_authenticate_oauthbearer_sasl_ir_authzid_challenge_and_tls_gate() {
    use crate::{
        auth::{AuthScope, ScopedTokenConfig},
        imap::build_tls_acceptor,
        storage::MemoryStore,
    };

    let store = Arc::new(MemoryStore::new("agent@example.com"));
    let cfg = Config {
        user_email: "agent@example.com".to_string(),
        mailboxes: vec!["other@example.com".to_string()],
        auth_tokens: vec!["primary-tok".to_string()],
        scoped_tokens: vec![ScopedTokenConfig {
            token: "scoped-agent-tok".to_string(),
            scopes: vec![AuthScope::Read],
            mailbox_id: Some("agent@example.com".to_string()),
            shared_mailboxes: Vec::new(),
            draft_only: None,
            allowed_recipients: None,
            max_send_recipients: None,
        }],
        ..Config::default()
    };
    let state = AppState::with_backends(cfg, store, Arc::new(DummyResendClient));

    // 1. Plaintext listener with TLS configured must hide AUTH=OAUTHBEARER and reject auth.
    let tmp = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_path = tmp.path().join("cert.pem");
    let key_path = tmp.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
    let tls_acceptor = build_tls_acceptor(&cert_path, &key_path).unwrap();

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let (tls_shutdown_tx, tls_shutdown_rx) = watch::channel(false);
    let st_tls = state.clone();
    tokio::spawn(async move {
        let _ =
            serve_plain_listener(tls_listener, st_tls, Some(tls_acceptor), tls_shutdown_rx).await;
    });

    let mut tls_reader = BufReader::new(TcpStream::connect(tls_addr).await.unwrap());
    let mut tls_greeting = String::new();
    tls_reader.read_line(&mut tls_greeting).await.unwrap();
    assert!(tls_greeting.contains("STARTTLS"));
    assert!(tls_greeting.contains("LOGINDISABLED"));
    assert!(!tls_greeting.contains("AUTH=OAUTHBEARER"));
    let denied = send_cmd(&mut tls_reader, "O0", "AUTHENTICATE OAUTHBEARER").await;
    assert!(
        denied
            .last()
            .unwrap()
            .starts_with("O0 NO [PRIVACYREQUIRED]")
    );
    let _ = tls_shutdown_tx.send(true);

    // 2. Plaintext listener without TLS: advertises AUTH=OAUTHBEARER alongside AUTH=XOAUTH2.
    let (addr, shutdown_tx) = spawn_test_imap(state).await;

    // 2a. SASL-IR success with explicit authzid.
    let mut r1 = BufReader::new(TcpStream::connect(addr).await.unwrap());
    let mut g1 = String::new();
    r1.read_line(&mut g1).await.unwrap();
    assert!(g1.contains("AUTH=OAUTHBEARER"));
    assert!(g1.contains("AUTH=XOAUTH2"));

    let ok_payload = base64::engine::general_purpose::STANDARD.encode(
        "n,a=agent@example.com,\x01host=localhost\x01port=1143\x01auth=Bearer primary-tok\x01\x01",
    );
    let auth1 = send_cmd(
        &mut r1,
        "O1",
        &format!("AUTHENTICATE OAUTHBEARER {ok_payload}"),
    )
    .await;
    assert!(
        auth1.last().unwrap().starts_with("O1 OK [CAPABILITY "),
        "OAUTHBEARER SASL-IR must succeed, got {auth1:?}"
    );
    let _ = send_cmd(&mut r1, "B1", "LOGOUT").await;

    // 2b. Continuation flow (without SASL-IR) and omitted authzid (`n,,\x01auth=Bearer ...`).
    let mut r2 = BufReader::new(TcpStream::connect(addr).await.unwrap());
    let mut g2 = String::new();
    r2.read_line(&mut g2).await.unwrap();
    r2.get_mut()
        .write_all(b"O2 AUTHENTICATE OAUTHBEARER\r\n")
        .await
        .unwrap();
    r2.get_mut().flush().await.unwrap();
    let mut cont = String::new();
    r2.read_line(&mut cont).await.unwrap();
    assert_eq!(cont, "+ \r\n");

    let no_authzid_payload = base64::engine::general_purpose::STANDARD
        .encode("n,,\x01auth=Bearer scoped-agent-tok\x01\x01");
    r2.get_mut()
        .write_all(format!("{no_authzid_payload}\r\n").as_bytes())
        .await
        .unwrap();
    r2.get_mut().flush().await.unwrap();
    let mut o2_resp = String::new();
    r2.read_line(&mut o2_resp).await.unwrap();
    assert!(
        o2_resp.starts_with("O2 OK [CAPABILITY "),
        "OAUTHBEARER continuation without authzid must succeed, got {o2_resp:?}"
    );
    let _ = send_cmd(&mut r2, "B2", "LOGOUT").await;

    // 2c. Unauthorized authzid (`other@example.com` using `agent@example.com` scoped token) ->
    // RFC 7628 JSON error challenge -> client ack `AQ==` -> NO [AUTHORIZATIONFAILED].
    let mut r3 = BufReader::new(TcpStream::connect(addr).await.unwrap());
    let mut g3 = String::new();
    r3.read_line(&mut g3).await.unwrap();
    let unauthz_payload = base64::engine::general_purpose::STANDARD
        .encode("n,a=other@example.com,\x01auth=Bearer scoped-agent-tok\x01\x01");
    r3.get_mut()
        .write_all(format!("O3 AUTHENTICATE OAUTHBEARER {unauthz_payload}\r\n").as_bytes())
        .await
        .unwrap();
    r3.get_mut().flush().await.unwrap();

    let mut challenge_line = String::new();
    r3.read_line(&mut challenge_line).await.unwrap();
    assert!(
        challenge_line.starts_with("+ "),
        "expected RFC 7628 JSON challenge, got {challenge_line:?}"
    );
    let challenge_b64 = challenge_line[2..].trim();
    let challenge_json: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(challenge_b64)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(challenge_json["status"], "invalid_token");

    r3.get_mut().write_all(b"AQ==\r\n").await.unwrap();
    r3.get_mut().flush().await.unwrap();
    let mut fail_line = String::new();
    r3.read_line(&mut fail_line).await.unwrap();
    assert!(
        fail_line.starts_with("O3 NO [AUTHORIZATIONFAILED]"),
        "unauthorized authzid must return NO [AUTHORIZATIONFAILED], got {fail_line:?}"
    );

    // 2d. Invalid bearer token -> RFC 7628 JSON challenge -> NO [AUTHENTICATIONFAILED].
    let bad_tok_payload = base64::engine::general_purpose::STANDARD
        .encode("n,a=agent@example.com,\x01auth=Bearer wrong-secret-token\x01\x01");
    r3.get_mut()
        .write_all(format!("O4 AUTHENTICATE OAUTHBEARER {bad_tok_payload}\r\n").as_bytes())
        .await
        .unwrap();
    r3.get_mut().flush().await.unwrap();
    let mut c4 = String::new();
    r3.read_line(&mut c4).await.unwrap();
    assert!(c4.starts_with("+ "));
    assert!(!c4.contains("wrong-secret-token"));
    r3.get_mut().write_all(b"AQ==\r\n").await.unwrap();
    r3.get_mut().flush().await.unwrap();
    let mut f4 = String::new();
    r3.read_line(&mut f4).await.unwrap();
    assert!(f4.starts_with("O4 NO [AUTHENTICATIONFAILED]"));
    assert!(!f4.contains("wrong-secret-token"));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_imap_appendlimit_status_size_and_within_search_sort_thread() {
    use crate::storage::MemoryStore;

    let store = Arc::new(MemoryStore::new("agent@example.com"));
    let now_ms = chrono::Utc::now().timestamp_millis();

    // Message 1: 2 hours old (7200s ago)
    let raw_old = b"From: old@example.com\r\nTo: agent@example.com\r\nSubject: Old Message\r\nMessage-ID: <old-within@example.com>\r\n\r\nOld body\r\n".to_vec();
    store
        .insert_message(crate::imap::mime_fmt::parse_raw_to_new_message_input(
            raw_old.clone(),
            vec![LABEL_INBOX.to_string()],
            Some(now_ms - 7_200_000),
            "test",
            None,
            None,
            false,
            false,
        ))
        .await
        .unwrap();

    // Message 2: 30 seconds old
    let raw_recent = b"From: new@example.com\r\nTo: agent@example.com\r\nSubject: Recent Message\r\nMessage-ID: <new-within@example.com>\r\n\r\nRecent body\r\n".to_vec();
    store
        .insert_message(crate::imap::mime_fmt::parse_raw_to_new_message_input(
            raw_recent.clone(),
            vec![LABEL_INBOX.to_string()],
            Some(now_ms - 30_000),
            "test",
            None,
            None,
            false,
            false,
        ))
        .await
        .unwrap();

    let cfg = Config {
        user_email: "agent@example.com".to_string(),
        imap_username: Some("agent@example.com".to_string()),
        imap_password: Some("secret-pass".to_string()),
        max_body_bytes: 256,
        ..Config::default()
    };
    let state = AppState::with_backends(cfg, store, Arc::new(DummyResendClient));
    let (addr, shutdown_tx) = spawn_test_imap(state).await;

    let mut reader = BufReader::new(TcpStream::connect(addr).await.unwrap());
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    let login = send_cmd(&mut reader, "L1", "LOGIN agent@example.com secret-pass").await;
    let cap_line = login.last().unwrap();
    assert!(cap_line.contains("APPENDLIMIT=256"));
    assert!(cap_line.contains("STATUS=SIZE"));
    assert!(cap_line.contains("WITHIN"));

    // Oversized APPEND (sync literal 300 > 256) returns NO [TOOBIG] without sending + Ready.
    let toobig = send_cmd(&mut reader, "AP1", "APPEND INBOX {300}").await;
    assert!(
        toobig.last().unwrap().starts_with("AP1 NO [TOOBIG]"),
        "APPEND exceeding APPENDLIMIT must return NO [TOOBIG], got {toobig:?}"
    );

    // Oversized quoted APPEND also returns NO [TOOBIG].
    let big_quoted = format!("APPEND INBOX \"{}\"", "a".repeat(260));
    let toobig_q = send_cmd(&mut reader, "AP2", &big_quoted).await;
    assert!(
        toobig_q.last().unwrap().starts_with("AP2 NO [TOOBIG]"),
        "quoted APPEND exceeding APPENDLIMIT must return NO [TOOBIG], got {toobig_q:?}"
    );

    // STATUS INBOX (SIZE) equals raw_old.len() + raw_recent.len().
    let expected_total_size = raw_old.len() + raw_recent.len();
    let st = send_cmd(&mut reader, "ST1", "STATUS INBOX (MESSAGES SIZE)").await;
    assert!(
        st.iter()
            .any(|l| l.trim()
                == format!(r#"* STATUS "INBOX" (MESSAGES 2 SIZE {expected_total_size})"#)),
        "expected STATUS SIZE {expected_total_size}, got {st:?}"
    );

    // Select INBOX and test WITHIN (YOUNGER / OLDER) across SEARCH, UID SEARCH, SORT, THREAD.
    let sel = send_cmd(&mut reader, "S1", "SELECT INBOX").await;
    assert!(sel.iter().any(|l| l.trim() == "* 2 EXISTS"));

    let s_younger = send_cmd(&mut reader, "W1", "SEARCH YOUNGER 600").await;
    assert!(s_younger.iter().any(|l| l.trim() == "* SEARCH 2"));
    assert!(s_younger.last().unwrap().starts_with("W1 OK"));

    let s_older = send_cmd(&mut reader, "W2", "UID SEARCH OLDER 600").await;
    assert!(s_older.iter().any(|l| l.trim() == "* SEARCH 1"));
    assert!(s_older.last().unwrap().starts_with("W2 OK"));

    let sort_younger = send_cmd(&mut reader, "W3", "UID SORT (ARRIVAL) UTF-8 YOUNGER 600").await;
    assert!(sort_younger.iter().any(|l| l.trim() == "* SORT 2"));
    assert!(sort_younger.last().unwrap().starts_with("W3 OK"));

    let thread_older = send_cmd(&mut reader, "W4", "UID THREAD REFERENCES UTF-8 OLDER 600").await;
    assert!(thread_older.iter().any(|l| l.trim() == "* THREAD (1)"));
    assert!(thread_older.last().unwrap().starts_with("W4 OK"));

    // RFC 5032 nz-number validation: 0 must be rejected with BAD.
    let bad_zero = send_cmd(&mut reader, "W5", "SEARCH YOUNGER 0").await;
    assert!(bad_zero.last().unwrap().starts_with("W5 BAD"));
    let bad_older_zero = send_cmd(&mut reader, "W6", "SEARCH OLDER 0").await;
    assert!(bad_older_zero.last().unwrap().starts_with("W6 BAD"));

    let _ = send_cmd(&mut reader, "BYE1", "LOGOUT").await;
    let _ = shutdown_tx.send(true);
}
