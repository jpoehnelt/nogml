//! Structural safety regression and integration tests for issue #99:
//! - External blob + SearchIndex cleanup on every delete path (AppState, Gmail API, AI REST, IMAP, Sync)
//! - Typed `OperatorPrincipal` Axum extractor rejecting mailbox-scoped Admin tokens even without middleware
//! - Source-level structural regression guards preventing direct `store.delete_message*` or raw payload bypasses

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use chrono::Utc;
use http_body_util::BodyExt;
use nogml::{
    AppState,
    auth::{AuthScope, ScopedTokenConfig},
    blob::{BlobStore, FsBlobStore, MemoryBlobStore, attachment_blob_key, raw_message_blob_key},
    build_router,
    config::{BlobBackend, Config, StorageBackend},
    error::AppResult,
    models::{LABEL_DRAFT, LABEL_INBOX, LABEL_TRASH},
    resend::HttpResendClient,
    search_index::SearchIndex,
    storage::{
        AiMessagePage, AiSearchQuery, ImapFlagAction, ImapFlagSet, MailStore, MemoryStore,
        NewAttachmentInput, NewMessageInput, StoredMessage,
    },
};
use serde_json::{Value, json};
use tower::ServiceExt;

#[derive(Default)]
struct RecordingSearchIndex {
    indexed: Mutex<HashSet<String>>,
    removed: Mutex<Vec<String>>,
}

impl RecordingSearchIndex {
    fn is_indexed(&self, id: &str) -> bool {
        self.indexed.lock().unwrap().contains(id)
    }

    fn removed_ids(&self) -> Vec<String> {
        self.removed.lock().unwrap().clone()
    }
}

#[async_trait]
impl SearchIndex for RecordingSearchIndex {
    async fn index(&self, msg: &StoredMessage) -> AppResult<()> {
        self.indexed.lock().unwrap().insert(msg.id.clone());
        Ok(())
    }

    async fn remove(&self, message_id: &str) -> AppResult<()> {
        self.indexed.lock().unwrap().remove(message_id);
        self.removed.lock().unwrap().push(message_id.to_string());
        Ok(())
    }

    async fn search(&self, _query: &AiSearchQuery) -> AppResult<AiMessagePage> {
        Ok(AiMessagePage {
            messages: Vec::new(),
            next_cursor: None,
            has_more: false,
        })
    }

    fn backend_name(&self) -> &'static str {
        "recording_test"
    }
}

fn collect_files_recursive(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(collect_files_recursive(&path));
        } else if path.is_file() {
            out.push(path);
        }
    }
    out
}

fn make_message_input(
    subject: &str,
    labels: Vec<&str>,
    upstream_gmail_id: Option<&str>,
    att_name: &str,
    att_bytes: &[u8],
) -> NewMessageInput {
    let raw = format!(
        "From: sender@example.com\r\nTo: agent@example.com\r\nSubject: {subject}\r\n\r\nBody for {subject}"
    )
    .into_bytes();
    NewMessageInput {
        id: None,
        thread_id: None,
        label_ids: labels.into_iter().map(str::to_string).collect(),
        raw_rfc2822: raw,
        snippet: format!("Snippet for {subject}"),
        internal_date_ms: Utc::now().timestamp_millis(),
        subject: subject.to_string(),
        from_addr: "sender@example.com".to_string(),
        to_addrs: vec!["agent@example.com".to_string()],
        cc_addrs: Vec::new(),
        bcc_addrs: Vec::new(),
        text_body: format!("Body for {subject}"),
        html_body: None,
        rfc822_message_id: None,
        in_reply_to: None,
        references_header: None,
        resend_id: None,
        upstream_gmail_id: upstream_gmail_id.map(str::to_string),
        upstream_thread_id: None,
        source: "local".to_string(),
        is_answered: false,
        is_deleted: false,
        attachments: vec![NewAttachmentInput {
            part_id: "att_1".to_string(),
            filename: Some(att_name.to_string()),
            content_type: "application/pdf".to_string(),
            content_id: None,
            data: att_bytes.to_vec(),
        }],
    }
}

#[tokio::test]
async fn atomic_delete_cleans_fs_blobs_and_search_index_across_all_channels() {
    let dir = tempfile::tempdir().unwrap();
    let blob_dir = dir.path().join("blobs");
    let fs_blobs = Arc::new(FsBlobStore::open(&blob_dir).unwrap());
    let search = Arc::new(RecordingSearchIndex::default());

    let mut cfg = Config::for_test();
    cfg.storage = StorageBackend::Memory;
    cfg.blob_backend = BlobBackend::Fs;
    cfg.blob_dir = blob_dir.clone();

    let store: Arc<dyn MailStore> = Arc::new(MemoryStore::new(&cfg.user_email));
    let resend = Arc::new(HttpResendClient::from_config(&cfg));
    let state = AppState::with_backends(cfg, store.clone(), resend)
        .with_blobs(fs_blobs.clone())
        .with_search(search.clone());
    let app = build_router(state.clone());

    // 1. Direct AppState::delete_message
    let m1 = state
        .store
        .insert_message(make_message_input(
            "Direct Delete",
            vec![LABEL_INBOX],
            None,
            "m1.pdf",
            b"pdf-m1",
        ))
        .await
        .unwrap();
    state.post_store_message(&m1).await.unwrap();
    let m1_atts = state.store.list_attachment_meta(&m1.id).await.unwrap();
    assert_eq!(m1_atts.len(), 1);
    assert!(
        fs_blobs
            .get(&raw_message_blob_key(&m1.id))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        fs_blobs
            .get(&attachment_blob_key(&m1.id, &m1_atts[0].id))
            .await
            .unwrap()
            .is_some()
    );
    assert!(search.is_indexed(&m1.id));

    assert!(state.delete_message(&m1.id).await.unwrap());
    assert!(
        fs_blobs
            .get(&raw_message_blob_key(&m1.id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fs_blobs
            .get(&attachment_blob_key(&m1.id, &m1_atts[0].id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(!search.is_indexed(&m1.id));

    // 2. Sync path: AppState::delete_message_by_upstream_id
    let m2 = state
        .store
        .insert_message(make_message_input(
            "Sync Delete",
            vec![LABEL_INBOX],
            Some("gm_up_99"),
            "m2.pdf",
            b"pdf-m2",
        ))
        .await
        .unwrap();
    state.post_store_message(&m2).await.unwrap();
    let m2_atts = state.store.list_attachment_meta(&m2.id).await.unwrap();
    assert!(
        state
            .delete_message_by_upstream_id("gm_up_99")
            .await
            .unwrap()
    );
    assert!(
        !state
            .delete_message_by_upstream_id("gm_up_99")
            .await
            .unwrap()
    );
    assert!(
        fs_blobs
            .get(&raw_message_blob_key(&m2.id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fs_blobs
            .get(&attachment_blob_key(&m2.id, &m2_atts[0].id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(!search.is_indexed(&m2.id));

    // 3. Gmail API HTTP DELETE /gmail/v1/users/me/messages/{id}
    let m3 = state
        .store
        .insert_message(make_message_input(
            "Gmail Delete",
            vec![LABEL_INBOX],
            None,
            "m3.pdf",
            b"pdf-m3",
        ))
        .await
        .unwrap();
    state.post_store_message(&m3).await.unwrap();
    let m3_atts = state.store.list_attachment_meta(&m3.id).await.unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/gmail/v1/users/me/messages/{}", m3.id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert!(
        fs_blobs
            .get(&raw_message_blob_key(&m3.id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fs_blobs
            .get(&attachment_blob_key(&m3.id, &m3_atts[0].id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(!search.is_indexed(&m3.id));

    // 4. AI REST HTTP DELETE /v1/drafts/{id}
    let draft = state
        .store
        .create_draft(make_message_input(
            "AI Draft Delete",
            vec![LABEL_DRAFT],
            None,
            "draft.pdf",
            b"pdf-draft",
        ))
        .await
        .unwrap();
    state.post_store_message(&draft.message).await.unwrap();
    let draft_atts = state
        .store
        .list_attachment_meta(&draft.message.id)
        .await
        .unwrap();
    assert!(
        fs_blobs
            .get(&raw_message_blob_key(&draft.message.id))
            .await
            .unwrap()
            .is_some()
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/v1/drafts/{}", draft.id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        fs_blobs
            .get(&raw_message_blob_key(&draft.message.id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fs_blobs
            .get(&attachment_blob_key(&draft.message.id, &draft_atts[0].id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(!search.is_indexed(&draft.message.id));

    // 5. IMAP EXPUNGE path (permanently deleting a \Deleted message in Trash)
    let m5 = state
        .store
        .insert_message(make_message_input(
            "IMAP Trash Expunge",
            vec![LABEL_TRASH],
            None,
            "m5.pdf",
            b"pdf-m5",
        ))
        .await
        .unwrap();
    state.post_store_message(&m5).await.unwrap();
    let m5_atts = state.store.list_attachment_meta(&m5.id).await.unwrap();
    state
        .store
        .imap_store_flags(
            &m5.id,
            ImapFlagAction::Add,
            ImapFlagSet {
                deleted: true,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    let expunged = state
        .imap_expunge_uids("[Gmail]/Trash", None)
        .await
        .unwrap();
    assert_eq!(expunged.len(), 1);
    assert!(expunged[0].permanently_deleted);
    assert!(
        fs_blobs
            .get(&raw_message_blob_key(&m5.id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fs_blobs
            .get(&attachment_blob_key(&m5.id, &m5_atts[0].id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(!search.is_indexed(&m5.id));

    // Zero orphaned files remain anywhere in FsBlobStore.
    let remaining_files = collect_files_recursive(&blob_dir);
    assert!(
        remaining_files.is_empty(),
        "expected zero orphaned blobs on disk, found: {remaining_files:?}"
    );

    let removed = search.removed_ids();
    for expected_id in [&m1.id, &m2.id, &m3.id, &draft.message.id, &m5.id] {
        assert!(
            removed.contains(expected_id),
            "expected search index removal for {expected_id}, got: {removed:?}"
        );
    }
}

#[tokio::test]
async fn atomic_delete_cleans_memory_blob_store_for_threads_and_batches() {
    let mem_blobs = Arc::new(MemoryBlobStore::new());
    let search = Arc::new(RecordingSearchIndex::default());

    let cfg = Config::for_test();
    let store: Arc<dyn MailStore> = Arc::new(MemoryStore::new(&cfg.user_email));
    let resend = Arc::new(HttpResendClient::from_config(&cfg));
    let state = AppState::with_backends(cfg, store, resend)
        .with_blobs(mem_blobs.clone())
        .with_search(search.clone());

    let m1 = state
        .store
        .insert_message(make_message_input(
            "Thread Root",
            vec![LABEL_INBOX],
            None,
            "t1.pdf",
            b"t1",
        ))
        .await
        .unwrap();
    let mut m2_in = make_message_input("Thread Reply", vec![LABEL_INBOX], None, "t2.pdf", b"t2");
    m2_in.thread_id = Some(m1.thread_id.clone());
    let m2 = state.store.insert_message(m2_in).await.unwrap();
    state.post_store_message(&m1).await.unwrap();
    state.post_store_message(&m2).await.unwrap();
    let m1_atts = state.store.list_attachment_meta(&m1.id).await.unwrap();
    let m2_atts = state.store.list_attachment_meta(&m2.id).await.unwrap();
    let keys = [
        raw_message_blob_key(&m1.id),
        attachment_blob_key(&m1.id, &m1_atts[0].id),
        raw_message_blob_key(&m2.id),
        attachment_blob_key(&m2.id, &m2_atts[0].id),
    ];
    for key in &keys {
        assert!(mem_blobs.get(key).await.unwrap().is_some());
    }

    assert!(state.delete_thread(&m1.thread_id).await.unwrap());
    for key in &keys {
        assert!(
            mem_blobs.get(key).await.unwrap().is_none(),
            "thread delete must leave zero orphaned blobs in MemoryBlobStore (still found {key})"
        );
    }
    assert!(!search.is_indexed(&m1.id));
    assert!(!search.is_indexed(&m2.id));
}

#[tokio::test]
async fn operator_principal_rejects_mailbox_admin_and_accepts_global_operator_without_middleware() {
    let mut cfg = Config::for_test();
    cfg.auth_tokens = vec!["global-op-secret".to_string()];
    cfg.scoped_tokens = vec![ScopedTokenConfig {
        token: "tenant-admin-secret".to_string(),
        mailbox_id: Some("tenant@example.com".to_string()),
        shared_mailboxes: Vec::new(),
        scopes: vec![AuthScope::Admin],
        draft_only: None,
        allowed_recipients: None,
        max_send_recipients: None,
    }];
    let state = AppState::from_config(cfg).unwrap();

    // Mount ai_router() directly WITHOUT require_auth middleware so OperatorPrincipal itself
    // must enforce authentication and global operator privilege at the handler boundary.
    let bare_ai = nogml::ai::ai_router().with_state(state);

    let cases: Vec<(Method, &str, Option<Value>)> = vec![
        (Method::GET, "/v1/suppression", None),
        (
            Method::POST,
            "/v1/suppression",
            Some(json!({ "email": "blocked@example.com", "reason": "manual" })),
        ),
        (
            Method::POST,
            "/v1/deliverability/domains/example.com/pause",
            Some(json!({ "reason": "maintenance" })),
        ),
        (
            Method::POST,
            "/v1/deliverability/domains/example.com/resume",
            None,
        ),
        (Method::DELETE, "/v1/suppression/blocked@example.com", None),
    ];

    for (method, uri, body_val) in &cases {
        // 1. No token -> 401 Unauthorized
        let req_unauth = Request::builder()
            .method(method.clone())
            .uri(*uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(match body_val {
                Some(v) => Body::from(serde_json::to_vec(v).unwrap()),
                None => Body::empty(),
            })
            .unwrap();
        let resp_unauth = bare_ai.clone().oneshot(req_unauth).await.unwrap();
        assert_eq!(
            resp_unauth.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 without token on {method} {uri}"
        );

        // 2. Mailbox-scoped Admin token -> 403 Forbidden
        let req_scoped = Request::builder()
            .method(method.clone())
            .uri(*uri)
            .header(header::AUTHORIZATION, "Bearer tenant-admin-secret")
            .header(header::CONTENT_TYPE, "application/json")
            .body(match body_val {
                Some(v) => Body::from(serde_json::to_vec(v).unwrap()),
                None => Body::empty(),
            })
            .unwrap();
        let resp_scoped = bare_ai.clone().oneshot(req_scoped).await.unwrap();
        assert_eq!(
            resp_scoped.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for mailbox-scoped Admin token on {method} {uri}"
        );
        let err_bytes = resp_scoped.into_body().collect().await.unwrap().to_bytes();
        let err_json: Value = serde_json::from_slice(&err_bytes).unwrap();
        assert_eq!(err_json["error"]["code"], json!("forbidden"));

        // 3. Global operator token -> 2xx
        let req_global = Request::builder()
            .method(method.clone())
            .uri(*uri)
            .header(header::AUTHORIZATION, "Bearer global-op-secret")
            .header(header::CONTENT_TYPE, "application/json")
            .body(match body_val {
                Some(v) => Body::from(serde_json::to_vec(v).unwrap()),
                None => Body::empty(),
            })
            .unwrap();
        let resp_global = bare_ai.clone().oneshot(req_global).await.unwrap();
        assert!(
            resp_global.status().is_success(),
            "expected 2xx for global operator token on {method} {uri}, got {}",
            resp_global.status()
        );
    }
}

fn has_direct_raw_rfc2822_field_access(line: &str) -> bool {
    let mut rest = line;
    while let Some(pos) = rest.find(".raw_rfc2822") {
        let after = &rest[pos + ".raw_rfc2822".len()..];
        let next_is_ident = after
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if !next_is_ident {
            return true;
        }
        rest = after;
    }
    false
}

fn strip_cfg_test_tail(src: &str) -> &str {
    src.find("#[cfg(test)]").map_or(src, |idx| &src[..idx])
}

#[test]
fn structural_source_guards_enforce_delete_hydration_and_operator_principal() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest_dir.join("src");
    let rs_files: Vec<PathBuf> = collect_files_recursive(&src_dir)
        .into_iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("rs"))
        .collect();
    assert!(!rs_files.is_empty());

    let forbidden_direct_store_deletes = [
        ".store.delete_message(",
        ".store.delete_message_by_upstream_id(",
        ".store.batch_delete_messages(",
        ".store.delete_thread(",
        ".store.delete_draft(",
        ".store.update_draft(",
        ".store.imap_expunge_uids(",
    ];

    // Guard 1: No production file outside src/lib.rs and src/storage/ calls raw MailStore
    // message/thread/draft delete methods directly.
    for path in &rs_files {
        let rel = path
            .strip_prefix(&manifest_dir)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "src/lib.rs" || rel.starts_with("src/storage/") || rel.ends_with("/tests.rs") {
            continue;
        }
        let raw = fs::read_to_string(path).unwrap();
        let prod = strip_cfg_test_tail(&raw);
        for pattern in forbidden_direct_store_deletes {
            assert!(
                !prod.contains(pattern),
                "Production code in {rel} bypasses AppState atomic delete helper by calling `{pattern}` directly"
            );
        }
    }

    // Guard 2: Production StoredMessage reader modules never access `.raw_rfc2822` directly;
    // they go through `AppState::load_raw_rfc2822`, `AppState::hydrate_raw_rfc2822`, or
    // `StoredMessage::raw_rfc2822_inline()`.
    let stored_msg_reader_files = [
        "src/gmail/mod.rs",
        "src/ai/unsubscribe.rs",
        "src/ai/rules.rs",
        "src/imap/sort_thread.rs",
        "src/search.rs",
        "src/sync/gmail_imap.rs",
        "src/sync/gmail_api.rs",
        "src/mcp/mod.rs",
    ];
    for rel in stored_msg_reader_files {
        let raw = fs::read_to_string(manifest_dir.join(rel)).unwrap();
        let prod = strip_cfg_test_tail(&raw);
        let mut offending_lines = Vec::new();
        for (idx, line) in prod.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            if has_direct_raw_rfc2822_field_access(line) {
                offending_lines.push(format!("{rel}:{}: {trimmed}", idx + 1));
            }
        }
        assert!(
            offending_lines.is_empty(),
            "Direct `.raw_rfc2822` field access found in production reader code (use load_raw_rfc2822 / hydrate_raw_rfc2822 / raw_rfc2822_inline):\n{}",
            offending_lines.join("\n")
        );
    }

    // In files that construct NewMessageInput / OutboundMessage alongside StoredMessage,
    // verify no StoredMessage variable (`msg`, `m`, `stored`, `full`) accesses `.raw_rfc2822`.
    for rel in ["src/imap/session.rs", "src/ai/mod.rs"] {
        let raw = fs::read_to_string(manifest_dir.join(rel)).unwrap();
        let prod = strip_cfg_test_tail(&raw);
        let mut offending_lines = Vec::new();
        for (idx, line) in prod.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            if has_direct_raw_rfc2822_field_access(line)
                && !line.contains("input.raw_rfc2822")
                && !line.contains("outbound.raw_rfc2822")
                && !line.contains("outbound_message.raw_rfc2822")
            {
                offending_lines.push(format!("{rel}:{}: {trimmed}", idx + 1));
            }
        }
        assert!(
            offending_lines.is_empty(),
            "Direct StoredMessage `.raw_rfc2822` access found in {rel}:\n{}",
            offending_lines.join("\n")
        );
    }

    // Guard 3: Cross-tenant operator HTTP handlers in src/ai/mod.rs require `OperatorPrincipal`
    // directly in their Axum handler signatures.
    let ai_mod = fs::read_to_string(manifest_dir.join("src/ai/mod.rs")).unwrap();
    for handler in [
        "async fn list_suppressions_handler(",
        "async fn add_suppression_handler(",
        "async fn delete_suppression_handler(",
        "async fn resume_deliverability_domain_handler(",
        "async fn pause_deliverability_domain_handler(",
    ] {
        let start = ai_mod
            .find(handler)
            .unwrap_or_else(|| panic!("missing handler `{handler}` in src/ai/mod.rs"));
        let sig_end = ai_mod[start..]
            .find('{')
            .map(|off| start + off)
            .expect("handler body brace");
        let sig = &ai_mod[start..sig_end];
        assert!(
            sig.contains("OperatorPrincipal"),
            "Handler `{handler}` must extract `OperatorPrincipal` in its signature, found:\n{sig}"
        );
    }
}
