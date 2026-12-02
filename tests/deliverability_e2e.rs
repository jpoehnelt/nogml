//! End-to-end tests for deliverability protection:
//! - AWS SES SNS Bounce (Permanent & Transient) and Complaint webhook ingestion
//! - Resend Svix-verified `email.bounced` and `email.complained` webhook ingestion
//! - Automatic suppression list blocking across to/cc/bcc + manual add/list/delete + auth scopes
//! - Per-domain daily send limits (`daily_send_limit_per_domain`)
//! - Rolling bounce-rate and complaint-rate circuit breaker with `min_samples` and manual pause/resume
//! - Dry-run deliverability checks, Prometheus `/metrics`, and SQLite persistence across restarts

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use base64::{Engine as _, engine::general_purpose};
use chrono::Utc;
use http_body_util::BodyExt;
use nogml::{
    AppState,
    auth::{AuthScope, ScopedTokenConfig},
    config::Config,
    error::AppResult,
    resend::{HttpResendClient, svix::sign_svix_payload},
    server::build_router,
    storage::{MailStore, MemoryStore, SqliteStore},
    transport::{MailTransport, OutboundMessage, SendOutcome, TransportCapabilities},
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

const TEST_RESEND_SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const TEST_SES_SECRET: &str = "ses-deliverability-test-secret";

#[derive(Clone, Default)]
struct RecordingTransport {
    sent: Arc<Mutex<Vec<OutboundMessage>>>,
}

impl RecordingTransport {
    fn count(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
}

#[async_trait]
impl MailTransport for RecordingTransport {
    fn name(&self) -> &'static str {
        "recording_mock"
    }

    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            provider: "recording_mock".to_string(),
            supports_raw_mime: true,
            supports_scheduled_send: false,
            supports_idempotency_key: false,
            supports_inbound_webhooks: false,
            supports_delivery_webhooks: false,
            max_message_bytes: 10 * 1024 * 1024,
        }
    }

    async fn send(
        &self,
        msg: &OutboundMessage,
        _idempotency_key: Option<&str>,
    ) -> AppResult<SendOutcome> {
        let mut guard = self.sent.lock().unwrap();
        let idx = guard.len() + 1;
        guard.push(msg.clone());
        Ok(SendOutcome {
            provider: "recording_mock".to_string(),
            provider_message_id: format!("prov_msg_{idx}"),
            provider_thread_id: None,
        })
    }
}

fn base_config() -> Config {
    let mut cfg = Config::for_test();
    cfg.user_email = "sender@acme.example".to_string();
    cfg.default_domain = "acme.example".to_string();
    cfg.resend_webhook_secret = Some(TEST_RESEND_SECRET.to_string());
    cfg.ses_webhook_secret = Some(TEST_SES_SECRET.to_string());
    cfg.auth_tokens = vec!["tok_admin".to_string()];
    cfg.scoped_tokens = vec![
        ScopedTokenConfig {
            token: "tok_scoped_admin".to_string(),
            mailbox_id: Some("sender@acme.example".to_string()),
            shared_mailboxes: Vec::new(),
            scopes: vec![
                AuthScope::Read,
                AuthScope::Write,
                AuthScope::Send,
                AuthScope::Admin,
            ],
            draft_only: None,
            allowed_recipients: None,
            max_send_recipients: None,
        },
        ScopedTokenConfig {
            token: "tok_read".to_string(),
            mailbox_id: Some("sender@acme.example".to_string()),
            shared_mailboxes: Vec::new(),
            scopes: vec![AuthScope::Read],
            draft_only: None,
            allowed_recipients: None,
            max_send_recipients: None,
        },
        ScopedTokenConfig {
            token: "tok_send".to_string(),
            mailbox_id: Some("sender@acme.example".to_string()),
            shared_mailboxes: Vec::new(),
            scopes: vec![AuthScope::Read, AuthScope::Write, AuthScope::Send],
            draft_only: None,
            allowed_recipients: None,
            max_send_recipients: None,
        },
    ];
    cfg
}

fn build_app_with_store(
    cfg: Config,
    store: Arc<dyn MailStore>,
) -> (Router, AppState, RecordingTransport) {
    let resend = Arc::new(HttpResendClient::new("http://127.0.0.1:9", None));
    let transport = RecordingTransport::default();
    let state =
        AppState::with_backends(cfg, store, resend).with_transport(Arc::new(transport.clone()));
    let app = build_router(state.clone());
    (app, state, transport)
}

async fn send_json(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let req_body = if let Some(val) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(val.to_string())
    } else {
        Body::empty()
    };
    let resp = app
        .clone()
        .oneshot(builder.body(req_body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "_raw": String::from_utf8_lossy(&bytes).to_string() }))
    };
    (status, json)
}

static NEXT_SNS_MESSAGE_ID: AtomicU64 = AtomicU64::new(1);

async fn post_ses_sns_with_message_id(
    app: &Router,
    message_id: &str,
    inner_notification: Value,
) -> (StatusCode, Value) {
    let envelope = json!({
        "Type": "Notification",
        "MessageId": message_id,
        "TopicArn": "arn:aws:sns:us-east-1:123456789012:ses-events",
        "Timestamp": Utc::now().to_rfc3339(),
        "Message": inner_notification.to_string(),
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/webhooks/ses")
                .header("content-type", "application/json")
                .header("x-ses-webhook-secret", TEST_SES_SECRET)
                .body(Body::from(envelope.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn post_ses_sns(app: &Router, inner_notification: Value) -> (StatusCode, Value) {
    let seq = NEXT_SNS_MESSAGE_ID.fetch_add(1, Ordering::Relaxed);
    post_ses_sns_with_message_id(app, &format!("sns-msg-{seq}"), inner_notification).await
}

async fn post_resend_signed(app: &Router, svix_id: &str, payload: Value) -> (StatusCode, Value) {
    let body_str = payload.to_string();
    let ts = Utc::now().timestamp();
    let sig = sign_svix_payload(svix_id, ts, body_str.as_bytes(), TEST_RESEND_SECRET).unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/webhooks/resend")
                .header("content-type", "application/json")
                .header("svix-id", svix_id)
                .header("svix-timestamp", ts.to_string())
                .header("svix-signature", sig)
                .body(Body::from(body_str))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn ses_bounce_and_complaint_webhooks_auto_suppress_and_block_sends() {
    let cfg = base_config();
    let store: Arc<dyn MailStore> = Arc::new(MemoryStore::new(&cfg.user_email));
    let (app, _state, transport) = build_app_with_store(cfg, store);

    // 1. SES Permanent Bounce -> auto-suppresses recipient and records hard_bounce event.
    let (status, bounce_resp) = post_ses_sns(
        &app,
        json!({
            "notificationType": "Bounce",
            "bounce": {
                "bounceType": "Permanent",
                "bounceSubType": "General",
                "bouncedRecipients": [
                    {
                        "emailAddress": "Hard.Bounce@Victim.Example",
                        "status": "5.1.1",
                        "diagnosticCode": "smtp; 550 5.1.1 user unknown"
                    }
                ],
                "timestamp": Utc::now().to_rfc3339()
            },
            "mail": {
                "source": "sender@acme.example",
                "messageId": "ses-msg-bounce-1",
                "destination": ["Hard.Bounce@Victim.Example"]
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bounce_resp["status"], "recorded");
    assert_eq!(
        bounce_resp["suppressed"],
        json!(["hard.bounce@victim.example"])
    );

    // 2. SES Transient Bounce -> records soft_bounce ONLY (does NOT suppress).
    let (status, soft_resp) = post_ses_sns(
        &app,
        json!({
            "notificationType": "Bounce",
            "bounce": {
                "bounceType": "Transient",
                "bounceSubType": "MailboxFull",
                "bouncedRecipients": [
                    { "emailAddress": "soft@victim.example" }
                ],
                "timestamp": Utc::now().to_rfc3339()
            },
            "mail": {
                "source": "sender@acme.example",
                "destination": ["soft@victim.example"]
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(soft_resp["suppressed"], json!([]));

    // 3. SES Complaint -> auto-suppresses recipient with reason=complaint.
    let (status, comp_resp) = post_ses_sns(
        &app,
        json!({
            "notificationType": "Complaint",
            "complaint": {
                "complainedRecipients": [
                    { "emailAddress": "complainer@victim.example" }
                ],
                "complaintFeedbackType": "abuse",
                "timestamp": Utc::now().to_rfc3339()
            },
            "mail": {
                "source": "sender@acme.example",
                "destination": ["complainer@victim.example"]
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        comp_resp["suppressed"],
        json!(["complainer@victim.example"])
    );

    // 4. Outbound send to hard-bounced recipient (via cc) is blocked with 403 + structured details, zero transport calls.
    let (status, deny) = send_json(
        &app,
        "POST",
        "/v1/messages/send",
        Some("tok_send"),
        Some(json!({
            "to": ["ok@victim.example"],
            "cc": ["HARD.BOUNCE@VICTIM.EXAMPLE"],
            "subject": "Should fail",
            "text": "Blocked by suppression list"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(deny["error"]["code"], "recipient_suppressed");
    assert_eq!(
        deny["error"]["details"]["suppressed"],
        json!(["hard.bounce@victim.example"])
    );
    assert_eq!(transport.count(), 0);

    // 5. Dry-run send to complained recipient reports suppression_list failed.
    let (status, dry) = send_json(
        &app,
        "POST",
        "/v1/messages/send",
        Some("tok_send"),
        Some(json!({
            "to": ["complainer@victim.example"],
            "subject": "Dry run check",
            "text": "Preview",
            "dry_run": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dry["would_succeed"], false);
    assert!(
        dry["policy_checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["rule"] == "suppression_list" && c["passed"] == false)
    );

    // 6. Gmail API send to suppressed recipient is ALSO blocked without invoking transport.
    let raw_gmail = "From: sender@acme.example\r\nTo: hard.bounce@victim.example\r\nSubject: Gmail Send\r\n\r\nHi";
    let (status, _gmail_deny) = send_json(
        &app,
        "POST",
        "/gmail/v1/users/me/messages/send",
        Some("tok_send"),
        Some(json!({
            "raw": general_purpose::URL_SAFE_NO_PAD.encode(raw_gmail.as_bytes())
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(transport.count(), 0);

    // 7. Transiently soft-bounced recipient IS still allowed to send.
    let (status, ok_resp) = send_json(
        &app,
        "POST",
        "/v1/messages/send",
        Some("tok_send"),
        Some(json!({
            "to": ["soft@victim.example"],
            "subject": "Soft bounce allowed",
            "text": "Transient bounce is not suppressed"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={ok_resp}");
    assert_eq!(transport.count(), 1);

    // 8. Removing the suppressed address via DELETE /v1/suppression/{email} unblocks sending.
    // Non-admin token must get 403 Forbidden.
    let (status, _) = send_json(
        &app,
        "DELETE",
        "/v1/suppression/hard.bounce@victim.example",
        Some("tok_send"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Admin token succeeds.
    let (status, del_resp) = send_json(
        &app,
        "DELETE",
        "/v1/suppression/hard.bounce@victim.example",
        Some("tok_admin"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(del_resp["deleted"], true);

    let (status, unblocked) = send_json(
        &app,
        "POST",
        "/v1/messages/send",
        Some("tok_send"),
        Some(json!({
            "to": ["hard.bounce@victim.example"],
            "subject": "Now allowed",
            "text": "Removed from suppression list"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={unblocked}");
    assert_eq!(transport.count(), 2);

    // 9. Verify GET /v1/deliverability/stats reports counts accurately with read scope
    // for caller's own domain (omitting global suppression_count), while global admin sees
    // suppression_count.
    let (status, stats) = send_json(
        &app,
        "GET",
        "/v1/deliverability/stats?domain=acme.example",
        Some("tok_read"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dom = &stats["domains"][0];
    assert_eq!(dom["domain"], "acme.example");
    assert_eq!(dom["sent"], 2);
    assert_eq!(dom["hard_bounce"], 1);
    assert_eq!(dom["soft_bounce"], 1);
    assert_eq!(dom["complaint"], 1);
    assert_eq!(dom["circuit_breaker"]["tripped"], false); // below min_samples=20
    assert!(stats.get("suppression_count").is_none());

    let (status, admin_stats) = send_json(
        &app,
        "GET",
        "/v1/deliverability/stats?domain=acme.example",
        Some("tok_admin"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(admin_stats["suppression_count"], 1); // complainer@victim.example still suppressed
}

#[tokio::test]
async fn resend_signed_bounce_and_complaint_webhooks_auto_suppress() {
    let cfg = base_config();
    let store: Arc<dyn MailStore> = Arc::new(MemoryStore::new(&cfg.user_email));
    let (app, _state, transport) = build_app_with_store(cfg, store);

    // 1. Signed Resend `email.bounced` (hard bounce) auto-suppresses recipient.
    let (status, resp) = post_resend_signed(
        &app,
        "svix_bounce_1",
        json!({
            "type": "email.bounced",
            "created_at": Utc::now().to_rfc3339(),
            "data": {
                "email_id": "re_bounce_1",
                "from": "sender@acme.example",
                "to": ["resend.bounced@partner.example"],
                "bounce": {
                    "type": "Permanent",
                    "subType": "Suppressed",
                    "message": "Mailbox does not exist"
                }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp["status"], "recorded");
    assert_eq!(
        resp["suppressed"],
        json!(["resend.bounced@partner.example"])
    );

    // 2. Signed Resend `email.complained` auto-suppresses recipient.
    let (status, resp) = post_resend_signed(
        &app,
        "svix_complaint_1",
        json!({
            "type": "email.complained",
            "created_at": Utc::now().to_rfc3339(),
            "data": {
                "email_id": "re_complaint_1",
                "from": "sender@acme.example",
                "to": ["resend.complainer@partner.example"]
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp["status"], "recorded");
    assert_eq!(
        resp["suppressed"],
        json!(["resend.complainer@partner.example"])
    );

    // 3. Subsequent sends to either address are rejected without calling transport.
    for addr in [
        "resend.bounced@partner.example",
        "resend.complainer@partner.example",
    ] {
        let (status, deny) = send_json(
            &app,
            "POST",
            "/v1/messages/send",
            Some("tok_send"),
            Some(json!({
                "to": [addr],
                "subject": "Blocked",
                "text": "Should be suppressed"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(deny["error"]["code"], "recipient_suppressed");
    }
    assert_eq!(transport.count(), 0);

    // 4. Listing suppressions requires global admin (read and mailbox-scoped admin are blocked).
    for non_global in ["tok_read", "tok_scoped_admin"] {
        let (status, _) = send_json(
            &app,
            "GET",
            "/v1/suppression?source=resend",
            Some(non_global),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, list) = send_json(
        &app,
        "GET",
        "/v1/suppression?source=resend",
        Some("tok_admin"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["count"], 2);
}

#[tokio::test]
async fn daily_send_limit_blocks_excess_sends_per_domain() {
    let mut cfg = base_config();
    cfg.daily_send_limit_per_domain = 2;
    let store: Arc<dyn MailStore> = Arc::new(MemoryStore::new(&cfg.user_email));
    let (app, _state, transport) = build_app_with_store(cfg, store);

    // First 2 sends succeed.
    for i in 1..=2 {
        let (status, resp) = send_json(
            &app,
            "POST",
            "/v1/messages/send",
            Some("tok_send"),
            Some(json!({
                "to": [format!("user{i}@partner.example")],
                "subject": format!("Message {i}"),
                "text": "Within daily quota"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "send {i} failed: {resp}");
    }
    assert_eq!(transport.count(), 2);

    // 3rd send is rejected with 403 daily_send_limit_exceeded without invoking transport.
    let (status, deny) = send_json(
        &app,
        "POST",
        "/v1/messages/send",
        Some("tok_send"),
        Some(json!({
            "to": ["user3@partner.example"],
            "subject": "Message 3",
            "text": "Exceeds daily quota"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(deny["error"]["code"], "daily_send_limit_exceeded");
    assert_eq!(transport.count(), 2);

    // Stats show daily_sent=2, daily_limit=2, daily_remaining=0.
    let (status, stats) = send_json(
        &app,
        "GET",
        "/v1/deliverability/stats?domain=acme.example",
        Some("tok_read"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stats["domains"][0]["daily_sent"], 2);
    assert_eq!(stats["domains"][0]["daily_limit"], 2);
    assert_eq!(stats["domains"][0]["daily_remaining"], 0);
}

#[tokio::test]
async fn circuit_breaker_trips_on_bounce_rate_and_resumes_via_admin_api() {
    let mut cfg = base_config();
    cfg.deliverability_max_bounce_rate = 0.05;
    cfg.deliverability_max_complaint_rate = 0.001;
    cfg.deliverability_min_samples = 20;
    let store: Arc<dyn MailStore> = Arc::new(MemoryStore::new(&cfg.user_email));
    let (app, _state, transport) = build_app_with_store(cfg, store);

    // Send 20 emails (all succeed).
    for i in 1..=20 {
        let (status, resp) = send_json(
            &app,
            "POST",
            "/v1/messages/send",
            Some("tok_send"),
            Some(json!({
                "to": [format!("rcpt{i}@partner.example")],
                "subject": format!("Batch {i}"),
                "text": "Hello"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "send {i} failed: {resp}");
    }
    assert_eq!(transport.count(), 20);

    // 1 hard bounce -> 1/20 = 5.0% (does not exceed 5.0%).
    let (status, _) = post_ses_sns(
        &app,
        json!({
            "notificationType": "Bounce",
            "bounce": {
                "bounceType": "Permanent",
                "bouncedRecipients": [{ "emailAddress": "rcpt1@partner.example" }]
            },
            "mail": { "source": "sender@acme.example" }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 2nd hard bounce -> 2/20 = 10.0% > 5.0% -> trips circuit breaker!
    let (status, _) = post_ses_sns(
        &app,
        json!({
            "notificationType": "Bounce",
            "bounce": {
                "bounceType": "Permanent",
                "bouncedRecipients": [{ "emailAddress": "rcpt2@partner.example" }]
            },
            "mail": { "source": "sender@acme.example" }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Send to a brand-new clean recipient is blocked by circuit breaker!
    let (status, deny) = send_json(
        &app,
        "POST",
        "/v1/messages/send",
        Some("tok_send"),
        Some(json!({
            "to": ["fresh@partner.example"],
            "subject": "Blocked by circuit breaker",
            "text": "Should not dispatch"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(deny["error"]["code"], "deliverability_circuit_open");
    assert_eq!(transport.count(), 20);

    // Stats report open_bounce_rate.
    let (status, stats) = send_json(
        &app,
        "GET",
        "/v1/deliverability/stats?domain=acme.example",
        Some("tok_read"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stats["domains"][0]["circuit_breaker"]["tripped"], true);
    assert_eq!(
        stats["domains"][0]["circuit_breaker"]["state"],
        "open_bounce_rate"
    );

    // Non-admin resume is rejected with 403.
    let (status, _) = send_json(
        &app,
        "POST",
        "/v1/deliverability/domains/acme.example/resume",
        Some("tok_send"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Admin resume resets the circuit breaker cleanly.
    let (status, resumed) = send_json(
        &app,
        "POST",
        "/v1/deliverability/domains/acme.example/resume",
        Some("tok_admin"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resumed["resumed"], true);
    assert_eq!(resumed["stats"]["circuit_breaker"]["tripped"], false);

    // Sending to fresh recipient now succeeds!
    let (status, ok) = send_json(
        &app,
        "POST",
        "/v1/messages/send",
        Some("tok_send"),
        Some(json!({
            "to": ["fresh@partner.example"],
            "subject": "Resumed!",
            "text": "Works again"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={ok}");
    assert_eq!(transport.count(), 21);

    // Manual pause blocks sending immediately, and resume restores it.
    let (status, paused) = send_json(
        &app,
        "POST",
        "/v1/deliverability/domains/acme.example/pause",
        Some("tok_admin"),
        Some(json!({ "reason": "DNS maintenance" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(paused["paused"], true);
    assert_eq!(paused["stats"]["circuit_breaker"]["state"], "paused");

    let (status, deny_paused) = send_json(
        &app,
        "POST",
        "/v1/messages/send",
        Some("tok_send"),
        Some(json!({
            "to": ["fresh2@partner.example"],
            "subject": "Paused",
            "text": "Should fail"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(deny_paused["error"]["code"], "deliverability_circuit_open");
    assert!(
        deny_paused["error"]["message"]
            .as_str()
            .unwrap()
            .contains("DNS maintenance")
    );
    assert_eq!(transport.count(), 21);

    // Verify Prometheus /metrics exports deliverability counters.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .header("authorization", "Bearer tok_read")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_text.contains("nogml_deliverability_events_total{kind=\"sent\"} 21\n"));
    assert!(metrics_text.contains("nogml_deliverability_events_total{kind=\"hard_bounce\"} 2\n"));
    assert!(metrics_text.contains("nogml_deliverability_suppression_added_total 2\n"));
    assert!(
        metrics_text.contains("nogml_deliverability_blocked_total{reason=\"circuit_breaker\"} 2\n")
    );
}

#[tokio::test]
async fn sqlite_persists_suppression_and_manual_pause_across_restart() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("deliverability.db");

    {
        let cfg = base_config();
        let store: Arc<dyn MailStore> =
            Arc::new(SqliteStore::open(&db_path, &cfg.user_email).unwrap());
        let (app, _state, _transport) = build_app_with_store(cfg, store);

        let (status, created) = send_json(
            &app,
            "POST",
            "/v1/suppression",
            Some("tok_admin"),
            Some(json!({
                "email": "Persisted@Example.COM",
                "reason": "manual",
                "detail": "Do not email"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created["suppression"]["email"], "persisted@example.com");

        let (status, _) = send_json(
            &app,
            "POST",
            "/v1/deliverability/domains/acme.example/pause",
            Some("tok_admin"),
            Some(json!({ "reason": "Warmup hold" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    // Reopen fresh SqliteStore and verify both suppression and pause persisted.
    {
        let cfg = base_config();
        let store: Arc<dyn MailStore> =
            Arc::new(SqliteStore::open(&db_path, &cfg.user_email).unwrap());
        let (app, _state, transport) = build_app_with_store(cfg, store);

        let (status, deny) = send_json(
            &app,
            "POST",
            "/v1/messages/send",
            Some("tok_send"),
            Some(json!({
                "to": ["persisted@example.com"],
                "subject": "Blocked after restart",
                "text": "Still suppressed"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(deny["error"]["code"], "recipient_suppressed");

        let (status, stats) = send_json(
            &app,
            "GET",
            "/v1/deliverability/stats?domain=acme.example",
            Some("tok_admin"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(stats["domains"][0]["circuit_breaker"]["state"], "paused");
        assert_eq!(stats["suppression_count"], 1);
        assert_eq!(transport.count(), 0);
    }
}

#[tokio::test]
async fn tenant_scoping_blocks_cross_tenant_deliverability_stats_and_suppression_reads() {
    let mut cfg = base_config();
    cfg.mailboxes = vec!["bob@other.example".to_string()];
    cfg.scoped_tokens.push(ScopedTokenConfig {
        token: "tok_bob_read".to_string(),
        mailbox_id: Some("bob@other.example".to_string()),
        shared_mailboxes: Vec::new(),
        scopes: vec![AuthScope::Read],
        draft_only: None,
        allowed_recipients: None,
        max_send_recipients: None,
    });
    let store: Arc<dyn MailStore> = Arc::new(MemoryStore::new(&cfg.user_email));
    let (app, state, _transport) = build_app_with_store(cfg, store);

    // Seed BYOD custom domains for tenant A (sender@acme.example) and tenant B (bob@other.example).
    state
        .store
        .create_domain(nogml::domains::NewDomainInput {
            id: None,
            domain: "brand-a.example".to_string(),
            mailbox_id: "sender@acme.example".to_string(),
            provider: nogml::domains::DomainProviderKind::Manual,
            provider_domain_id: None,
            status: nogml::domains::DomainStatus::Verified,
            dns_records: Vec::new(),
            dkim_verified: true,
            spf_verified: true,
            dmarc_verified: true,
            mx_verified: true,
            catch_all_mailbox: None,
            last_error: None,
        })
        .await
        .unwrap();
    state
        .store
        .create_domain(nogml::domains::NewDomainInput {
            id: None,
            domain: "brand-b.example".to_string(),
            mailbox_id: "bob@other.example".to_string(),
            provider: nogml::domains::DomainProviderKind::Manual,
            provider_domain_id: None,
            status: nogml::domains::DomainStatus::Verified,
            dns_records: Vec::new(),
            dkim_verified: true,
            spf_verified: true,
            dmarc_verified: true,
            mx_verified: true,
            catch_all_mailbox: None,
            last_error: None,
        })
        .await
        .unwrap();

    // Seed deliverability events across all 4 domains and 1 global suppression entry.
    for domain in [
        "acme.example",
        "brand-a.example",
        "other.example",
        "brand-b.example",
    ] {
        state
            .store
            .record_deliverability_event(nogml::storage::NewDeliverabilityEvent {
                domain: domain.to_string(),
                mailbox_id: None,
                kind: nogml::storage::DeliverabilityEventKind::Sent,
                recipient: Some("rcpt@external.example".to_string()),
                provider: Some("test".to_string()),
                detail: None,
                created_at_ms: None,
            })
            .await
            .unwrap();
    }
    state
        .store
        .upsert_suppression(nogml::storage::NewSuppressionInput {
            email: "secret.bounce@victim.example".to_string(),
            reason: nogml::storage::SuppressionReason::HardBounce,
            source: nogml::storage::SuppressionSource::SesSns,
            detail: Some("tenant-b diagnostic".to_string()),
            created_at_ms: None,
            expires_at_ms: None,
        })
        .await
        .unwrap();

    // Non-global-admin tokens (including mailbox-scoped Admin) are blocked on GET /v1/suppression.
    for tok in ["tok_read", "tok_scoped_admin", "tok_bob_read"] {
        let (status, _) = send_json(&app, "GET", "/v1/suppression", Some(tok), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "expected 403 for {tok}");
    }
    let (status, sup) = send_json(&app, "GET", "/v1/suppression", Some("tok_admin"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sup["count"], 1);

    // Tenant A listing stats without ?domain= sees only acme.example & brand-a.example, no suppression_count.
    let (status, a_stats) = send_json(
        &app,
        "GET",
        "/v1/deliverability/stats",
        Some("tok_read"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(a_stats.get("suppression_count").is_none());
    let mut a_domains: Vec<String> = a_stats["domains"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["domain"].as_str().unwrap().to_string())
        .collect();
    a_domains.sort();
    assert_eq!(a_domains, vec!["acme.example", "brand-a.example"]);

    // Tenant A querying Tenant B's domains via ?domain= gets 403 Forbidden.
    for forbidden_domain in ["other.example", "brand-b.example"] {
        let (status, _) = send_json(
            &app,
            "GET",
            &format!("/v1/deliverability/stats?domain={forbidden_domain}"),
            Some("tok_read"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    // Tenant A querying its own BYOD domain via ?domain= succeeds without suppression_count.
    let (status, own_byod) = send_json(
        &app,
        "GET",
        "/v1/deliverability/stats?domain=brand-a.example",
        Some("tok_read"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(own_byod.get("suppression_count").is_none());
    assert_eq!(own_byod["domains"][0]["domain"], "brand-a.example");

    // Global admin sees all 4 domains and global suppression_count.
    let (status, admin_stats) = send_json(
        &app,
        "GET",
        "/v1/deliverability/stats",
        Some("tok_admin"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(admin_stats["suppression_count"], 1);
    assert_eq!(admin_stats["domains"].as_array().unwrap().len(), 4);
}

#[tokio::test]
async fn lenient_webhook_parsing_handles_unquoted_commas_parens_and_skips_invalid_recipients() {
    let cfg = base_config();
    let store: Arc<dyn MailStore> = Arc::new(MemoryStore::new(&cfg.user_email));
    let (app, _state, _transport) = build_app_with_store(cfg, store);

    // 1. SES bounce with unquoted comma in From + display-name recipient + invalid recipient.
    let (status, ses_resp) = post_ses_sns(
        &app,
        json!({
            "notificationType": "Bounce",
            "bounce": {
                "bounceType": "Permanent",
                "bouncedRecipients": [
                    { "emailAddress": "Recipient, VIP <VIP.Bounce@Victim.Example>" },
                    { "emailAddress": "not-an-email" }
                ]
            },
            "mail": {
                "source": "Acme, Inc. <sender@acme.example>",
                "destination": ["Recipient, VIP <VIP.Bounce@Victim.Example>"]
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={ses_resp}");
    assert_eq!(ses_resp["domain"], "acme.example");
    assert_eq!(ses_resp["suppressed"], json!(["vip.bounce@victim.example"]));
    assert_eq!(ses_resp["events_recorded"], 1);

    // 2. Resend signed bounce with parenthesized display name in From and To + invalid recipient.
    let (status, resend_resp) = post_resend_signed(
        &app,
        "svix_lenient_1",
        json!({
            "type": "email.bounced",
            "created_at": Utc::now().to_rfc3339(),
            "data": {
                "email_id": "re_lenient_1",
                "from": "Support (Billing) <support@acme.example>",
                "to": [
                    "Customer (EU) <eu.bounce@partner.example>",
                    "broken-recipient-no-at"
                ],
                "bounce": { "type": "Permanent", "message": "550 user unknown" }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={resend_resp}");
    assert_eq!(resend_resp["domain"], "acme.example");
    assert_eq!(
        resend_resp["suppressed"],
        json!(["eu.bounce@partner.example"])
    );
    assert_eq!(resend_resp["events_recorded"], 1);

    // Confirm stats recorded exactly 2 hard bounces for acme.example (none for invalid recipients).
    let (status, stats) = send_json(
        &app,
        "GET",
        "/v1/deliverability/stats?domain=acme.example",
        Some("tok_admin"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stats["domains"][0]["hard_bounce"], 2);
    assert_eq!(stats["suppression_count"], 2);
}

#[tokio::test]
async fn ses_sns_duplicate_message_id_deduplicates_bounces_complaints_and_caps_recipients() {
    let mut cfg = base_config();
    cfg.deliverability_max_bounce_rate = 0.05;
    cfg.deliverability_min_samples = 2;
    let store: Arc<dyn MailStore> = Arc::new(MemoryStore::new(&cfg.user_email));
    let (app, state, _transport) = build_app_with_store(cfg, store);

    // Seed 20 sent events so 1 bounce = 5.0% (closed), 2 bounces = 10.0% (open).
    for i in 0..20 {
        state
            .store
            .record_deliverability_event(nogml::storage::NewDeliverabilityEvent {
                domain: "acme.example".to_string(),
                mailbox_id: Some("sender@acme.example".to_string()),
                kind: nogml::storage::DeliverabilityEventKind::Sent,
                recipient: Some(format!("ok{i}@partner.example")),
                provider: Some("ses".to_string()),
                detail: None,
                created_at_ms: None,
            })
            .await
            .unwrap();
    }

    let bounce_payload = json!({
        "notificationType": "Bounce",
        "bounce": {
            "bounceType": "Permanent",
            "bouncedRecipients": [{ "emailAddress": "dup.bounce@partner.example" }]
        },
        "mail": { "source": "sender@acme.example" }
    });

    // First delivery records 1 hard bounce.
    let (st1, r1) =
        post_ses_sns_with_message_id(&app, "sns-retry-bounce-1", bounce_payload.clone()).await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(r1["status"], "recorded");
    assert_eq!(r1["events_recorded"], 1);

    // SNS retry with same MessageId is deduplicated and does NOT double-count or trip breaker.
    let (st2, r2) = post_ses_sns_with_message_id(&app, "sns-retry-bounce-1", bounce_payload).await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(r2["status"], "duplicate");
    assert_eq!(r2["duplicate"], true);

    // Same for Complaint retries.
    let complaint_payload = json!({
        "notificationType": "Complaint",
        "complaint": {
            "complainedRecipients": [{ "emailAddress": "dup.comp@partner.example" }]
        },
        "mail": { "source": "sender@acme.example" }
    });
    let (st3, r3) =
        post_ses_sns_with_message_id(&app, "sns-retry-comp-1", complaint_payload.clone()).await;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(r3["status"], "recorded");
    let (st4, r4) = post_ses_sns_with_message_id(&app, "sns-retry-comp-1", complaint_payload).await;
    assert_eq!(st4, StatusCode::OK);
    assert_eq!(r4["status"], "duplicate");

    let (status, stats) = send_json(
        &app,
        "GET",
        "/v1/deliverability/stats?domain=acme.example",
        Some("tok_admin"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stats["domains"][0]["hard_bounce"], 1);
    assert_eq!(stats["domains"][0]["complaint"], 1);

    // Verify large webhook recipient batch is deduplicated and capped at MAX_WEBHOOK_DELIVERABILITY_RECIPIENTS.
    let mut big_list = Vec::new();
    for i in 0..600 {
        big_list.push(json!({ "emailAddress": format!("bulk{i}@partner.example") }));
        big_list.push(json!({ "emailAddress": format!("BULK{i}@partner.example") }));
    }
    let (st5, r5) = post_ses_sns(
        &app,
        json!({
            "notificationType": "Bounce",
            "bounce": {
                "bounceType": "Permanent",
                "bouncedRecipients": big_list
            },
            "mail": { "source": "sender@acme.example" }
        }),
    )
    .await;
    assert_eq!(st5, StatusCode::OK);
    assert_eq!(
        r5["events_recorded"],
        nogml::deliverability::MAX_WEBHOOK_DELIVERABILITY_RECIPIENTS
    );
    assert_eq!(
        r5["suppressed"].as_array().unwrap().len(),
        nogml::deliverability::MAX_WEBHOOK_DELIVERABILITY_RECIPIENTS
    );
}

#[derive(Clone)]
struct DelayedFailingTransport {
    sent: Arc<Mutex<Vec<OutboundMessage>>>,
    delay_ms: u64,
    fail_next: Arc<AtomicBool>,
}

impl DelayedFailingTransport {
    fn new(delay_ms: u64) -> Self {
        Self {
            sent: Arc::new(Mutex::new(Vec::new())),
            delay_ms,
            fail_next: Arc::new(AtomicBool::new(false)),
        }
    }

    fn count(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
}

#[async_trait]
impl MailTransport for DelayedFailingTransport {
    fn name(&self) -> &'static str {
        "delayed_mock"
    }

    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            provider: "delayed_mock".to_string(),
            supports_raw_mime: true,
            supports_scheduled_send: false,
            supports_idempotency_key: false,
            supports_inbound_webhooks: false,
            supports_delivery_webhooks: false,
            max_message_bytes: 10 * 1024 * 1024,
        }
    }

    async fn send(
        &self,
        msg: &OutboundMessage,
        _idempotency_key: Option<&str>,
    ) -> AppResult<SendOutcome> {
        if self.delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(self.delay_ms)).await;
        }
        if self.fail_next.swap(false, Ordering::SeqCst) {
            return Err(nogml::error::AppError::Internal(
                "simulated transport failure".to_string(),
            ));
        }
        let mut guard = self.sent.lock().unwrap();
        let idx = guard.len() + 1;
        guard.push(msg.clone());
        Ok(SendOutcome {
            provider: "delayed_mock".to_string(),
            provider_message_id: format!("delayed_msg_{idx}"),
            provider_thread_id: None,
        })
    }
}

#[tokio::test]
async fn concurrent_daily_send_quota_race_prevents_overshoot_and_releases_on_transport_error() {
    let mut cfg = base_config();
    cfg.daily_send_limit_per_domain = 2;
    let store: Arc<dyn MailStore> = Arc::new(MemoryStore::new(&cfg.user_email));
    let resend = Arc::new(HttpResendClient::new("http://127.0.0.1:9", None));
    let transport = DelayedFailingTransport::new(60);
    let state =
        AppState::with_backends(cfg, store, resend).with_transport(Arc::new(transport.clone()));
    let app = build_router(state);

    // 1. First send fails on transport -> reservation MUST be released cleanly.
    transport.fail_next.store(true, Ordering::SeqCst);
    let (st_fail, _) = send_json(
        &app,
        "POST",
        "/v1/messages/send",
        Some("tok_send"),
        Some(json!({
            "to": ["retry@partner.example"],
            "subject": "Will fail",
            "text": "Transport error should release quota slot"
        })),
    )
    .await;
    assert_eq!(st_fail, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(transport.count(), 0);

    // 2. Consume 1 of 2 daily slots so daily_sent == limit - 1.
    let (st_first, first_resp) = send_json(
        &app,
        "POST",
        "/v1/messages/send",
        Some("tok_send"),
        Some(json!({
            "to": ["first@partner.example"],
            "subject": "Slot 1",
            "text": "Consumes 1 of 2"
        })),
    )
    .await;
    assert_eq!(st_first, StatusCode::OK, "body={first_resp}");
    assert_eq!(transport.count(), 1);

    // 3. Fire 8 concurrent sends for the single remaining slot.
    let mut join_set = tokio::task::JoinSet::new();
    for i in 0..8 {
        let app_clone = app.clone();
        join_set.spawn(async move {
            send_json(
                &app_clone,
                "POST",
                "/v1/messages/send",
                Some("tok_send"),
                Some(json!({
                    "to": [format!("race{i}@partner.example")],
                    "subject": format!("Race {i}"),
                    "text": "Concurrent send at limit - 1"
                })),
            )
            .await
        });
    }
    let mut results = Vec::new();
    while let Some(res) = join_set.join_next().await {
        results.push(res.unwrap());
    }

    let ok_count = results
        .iter()
        .filter(|(st, _)| *st == StatusCode::OK)
        .count();
    let denied_quota_count = results
        .iter()
        .filter(|(st, body)| {
            *st == StatusCode::FORBIDDEN && body["error"]["code"] == "daily_send_limit_exceeded"
        })
        .count();

    assert_eq!(
        ok_count, 1,
        "expected exactly 1 winner, results={results:?}"
    );
    assert_eq!(
        denied_quota_count, 7,
        "expected 7 quota denials, results={results:?}"
    );
    assert_eq!(transport.count(), 2, "transport must never overshoot limit");
}
