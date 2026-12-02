//! Deliverability protection: persistent suppression lists, per-domain daily send
//! quotas, rolling bounce/complaint circuit breakers, and outbound safety policies.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex as StdMutex},
};

use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;

use crate::{
    ai::safety::{
        OutboundCheck, OutboundDecision, OutboundPolicy, PolicyCheck, extract_email_address,
    },
    config::Config,
    error::{AppError, AppResult},
    storage::{
        MailStore, extract_email_domain, is_valid_bare_addr_spec, normalize_domain_lookup_key,
        normalize_optional_text, parse_strict_single_mailbox,
    },
};

/// Default rolling maximum hard-bounce rate before tripping a domain circuit breaker (5%).
pub const DEFAULT_MAX_BOUNCE_RATE: f64 = 0.05;
/// Default rolling maximum complaint rate before tripping a domain circuit breaker (0.1%).
pub const DEFAULT_MAX_COMPLAINT_RATE: f64 = 0.001;
/// Default minimum sample size before bounce/complaint rates can trip a circuit breaker.
pub const DEFAULT_DELIVERABILITY_MIN_SAMPLES: u64 = 20;
/// Default rolling window (24 hours) for bounce/complaint rate evaluation.
pub const DEFAULT_DELIVERABILITY_WINDOW_SECS: u64 = 86_400;
/// Milliseconds in a UTC day.
pub const MILLIS_PER_DAY: i64 = 86_400_000;
/// Maximum deduplicated recipients processed per inbound bounce/complaint webhook payload.
pub const MAX_WEBHOOK_DELIVERABILITY_RECIPIENTS: usize = 500;

/// Reason an email address was placed on the suppression list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionReason {
    HardBounce,
    Complaint,
    Unsubscribe,
    Manual,
}

impl SuppressionReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HardBounce => "hard_bounce",
            Self::Complaint => "complaint",
            Self::Unsubscribe => "unsubscribe",
            Self::Manual => "manual",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hard_bounce" | "hardbounce" | "bounce" => Some(Self::HardBounce),
            "complaint" | "complained" | "spam" => Some(Self::Complaint),
            "unsubscribe" | "unsubscribed" => Some(Self::Unsubscribe),
            "manual" => Some(Self::Manual),
            _ => None,
        }
    }
}

impl std::fmt::Display for SuppressionReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Origin system that added a suppression entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionSource {
    SesSns,
    Resend,
    Manual,
}

impl SuppressionSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SesSns => "ses_sns",
            Self::Resend => "resend",
            Self::Manual => "manual",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ses_sns" | "ses" | "sns" => Some(Self::SesSns),
            "resend" => Some(Self::Resend),
            "manual" => Some(Self::Manual),
            _ => None,
        }
    }
}

impl std::fmt::Display for SuppressionSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persistent suppression record blocking outbound delivery to `email`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionEntry {
    pub email: String,
    pub reason: SuppressionReason,
    pub source: SuppressionSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub created_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
}

impl SuppressionEntry {
    /// Returns `true` when this suppression entry is active at `now_ms`.
    pub fn is_active(&self, now_ms: i64) -> bool {
        self.expires_at_ms.is_none_or(|exp| exp > now_ms)
    }
}

/// Input used to insert or update a suppression entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSuppressionInput {
    pub email: String,
    pub reason: SuppressionReason,
    pub source: SuppressionSource,
    pub detail: Option<String>,
    pub created_at_ms: Option<i64>,
    pub expires_at_ms: Option<i64>,
}

/// Filter parameters for [`MailStore::list_suppressions`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuppressionQuery {
    pub q: Option<String>,
    pub reason: Option<SuppressionReason>,
    pub source: Option<SuppressionSource>,
    pub include_expired: bool,
    pub limit: usize,
}

/// Category of deliverability telemetry event recorded per sender domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliverabilityEventKind {
    Sent,
    HardBounce,
    SoftBounce,
    Complaint,
}

impl DeliverabilityEventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::HardBounce => "hard_bounce",
            Self::SoftBounce => "soft_bounce",
            Self::Complaint => "complaint",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sent" => Some(Self::Sent),
            "hard_bounce" => Some(Self::HardBounce),
            "soft_bounce" => Some(Self::SoftBounce),
            "complaint" => Some(Self::Complaint),
            _ => None,
        }
    }
}

impl std::fmt::Display for DeliverabilityEventKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persistent deliverability telemetry event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliverabilityEvent {
    pub id: String,
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox_id: Option<String>,
    pub kind: DeliverabilityEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub created_at_ms: i64,
}

/// Input used to record a new [`DeliverabilityEvent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDeliverabilityEvent {
    pub domain: String,
    pub mailbox_id: Option<String>,
    pub kind: DeliverabilityEventKind,
    pub recipient: Option<String>,
    pub provider: Option<String>,
    pub detail: Option<String>,
    pub created_at_ms: Option<i64>,
}

/// Aggregated deliverability event counts for a sender domain over a time window.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliverabilityCounts {
    pub domain: String,
    pub sent: u64,
    pub hard_bounce: u64,
    pub soft_bounce: u64,
    pub complaint: u64,
}

/// Persisted manual pause/resume override state for a sender domain's circuit breaker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainDeliverabilityState {
    pub domain: String,
    pub manually_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed_at_ms: Option<i64>,
    pub updated_at_ms: i64,
}

/// Evaluated state of a sender domain's outbound circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitBreakerState {
    Closed,
    OpenBounceRate,
    OpenComplaintRate,
    Paused,
}

/// Detailed circuit breaker evaluation for a sender domain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CircuitBreakerStatus {
    pub state: CircuitBreakerState,
    pub tripped: bool,
    pub manually_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed_at_ms: Option<i64>,
}

/// Active deliverability threshold settings used for circuit breaking and quotas.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DeliverabilityThresholds {
    pub daily_send_limit_per_domain: u64,
    pub max_bounce_rate: f64,
    pub max_complaint_rate: f64,
    pub min_samples: u64,
    pub window_secs: u64,
}

impl Default for DeliverabilityThresholds {
    fn default() -> Self {
        Self {
            daily_send_limit_per_domain: 0,
            max_bounce_rate: DEFAULT_MAX_BOUNCE_RATE,
            max_complaint_rate: DEFAULT_MAX_COMPLAINT_RATE,
            min_samples: DEFAULT_DELIVERABILITY_MIN_SAMPLES,
            window_secs: DEFAULT_DELIVERABILITY_WINDOW_SECS,
        }
    }
}

impl DeliverabilityThresholds {
    pub fn from_config(config: &Config) -> Self {
        Self {
            daily_send_limit_per_domain: config.daily_send_limit_per_domain,
            max_bounce_rate: config.deliverability_max_bounce_rate,
            max_complaint_rate: config.deliverability_max_complaint_rate,
            min_samples: config.deliverability_min_samples,
            window_secs: config.deliverability_window_secs,
        }
    }

    pub fn window_ms(&self) -> i64 {
        (self.window_secs.saturating_mul(1000)).min(i64::MAX as u64) as i64
    }
}

/// Computed deliverability statistics and circuit-breaker status for a single sender domain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainDeliverabilityStats {
    pub domain: String,
    pub sent: u64,
    pub hard_bounce: u64,
    pub soft_bounce: u64,
    pub complaint: u64,
    pub bounce_rate: f64,
    pub complaint_rate: f64,
    pub daily_sent: u64,
    pub daily_limit: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_remaining: Option<u64>,
    pub circuit_breaker: CircuitBreakerStatus,
}

/// Response body returned by `GET /v1/deliverability/stats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeliverabilityStatsResponse {
    pub config: DeliverabilityThresholds,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppression_count: Option<u64>,
    pub domains: Vec<DomainDeliverabilityStats>,
}

/// Normalize and validate an email address for suppression list storage.
pub fn validate_and_normalize_suppression_email(raw: &str) -> AppResult<String> {
    let (email, _) = crate::storage::validate_and_normalize_contact_email(raw).map_err(|_| {
        AppError::validation(
            format!("Invalid email address for suppression list: '{raw}'"),
            Some("Provide a valid bare email address such as user@example.com.".to_string()),
        )
    })?;
    Ok(email)
}

/// Normalize a domain key for deliverability counters and overrides.
pub fn normalize_deliverability_domain(raw: &str) -> String {
    normalize_domain_lookup_key(raw)
}

/// Validate and normalize a sender domain path/query parameter.
pub fn validate_deliverability_domain(raw: &str) -> AppResult<String> {
    let norm = normalize_deliverability_domain(raw);
    if norm.is_empty()
        || norm.len() > 255
        || norm.starts_with('.')
        || norm.ends_with('.')
        || norm.contains("..")
        || !norm
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err(AppError::validation(
            format!("Invalid sender domain '{raw}'"),
            Some("Provide a valid DNS domain name such as example.com.".to_string()),
        ));
    }
    Ok(norm)
}

fn strip_parenthesized_comments(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut depth: usize = 0;
    let mut escaped = false;
    for ch in raw.chars() {
        if depth > 0 {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
            }
        } else if ch == '(' {
            depth = 1;
        } else if ch == ')' {
            return None;
        } else {
            out.push(ch);
        }
    }
    if depth != 0 || escaped {
        return None;
    }
    Some(out)
}

/// Leniently extract a validated, lowercase bare email address from real-world webhook
/// `From:` or recipient strings (including unquoted commas, parentheses, or RFC 5322 comments
/// such as `Acme, Inc. <sender@example.com>` or `Support (Billing) <support@example.com>`).
///
/// Returns `None` if no valid bare `local@domain` address can be extracted.
pub fn extract_lenient_email_address(raw: &str) -> Option<String> {
    if raw.contains('\r') || raw.contains('\n') || raw.contains('\0') {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return None;
    }

    if let Ok(parsed) = parse_strict_single_mailbox(trimmed) {
        return Some(parsed.email.to_ascii_lowercase());
    }

    if let Some(lt) = trimmed.rfind('<')
        && let Some(rel_gt) = trimmed[lt + 1..].find('>')
    {
        let gt = lt + 1 + rel_gt;
        let inner = trimmed[lt + 1..gt].trim();
        let trailing = &trimmed[gt + 1..];
        let trailing_ok = trailing.trim().is_empty()
            || strip_parenthesized_comments(trailing)
                .is_some_and(|stripped| stripped.trim().is_empty());
        if trailing_ok && is_valid_bare_addr_spec(inner) {
            return Some(inner.to_ascii_lowercase());
        }
    }

    if let Some(stripped) = strip_parenthesized_comments(trimmed) {
        let candidate = stripped.trim();
        if is_valid_bare_addr_spec(candidate) {
            return Some(candidate.to_ascii_lowercase());
        }
    }

    None
}

/// Leniently extract and validate a webhook recipient email address before suppression and
/// deliverability event recording.
pub fn validate_lenient_webhook_recipient(raw: &str) -> Option<String> {
    let extracted = extract_lenient_email_address(raw)?;
    validate_and_normalize_suppression_email(&extracted).ok()
}

/// Extract normalized sender domain from a raw `From:` value, falling back to `default_domain`.
///
/// Extracts `<addr>` leniently (handling unquoted commas, parentheses, and comments) and
/// validates the resulting DNS domain before returning it so malformed webhook `From:` headers
/// never trigger validation errors.
pub fn resolve_sender_domain(from: &str, default_domain: &str) -> String {
    if let Some(email) = extract_lenient_email_address(from) {
        let from_domain = normalize_deliverability_domain(&extract_email_domain(&email));
        if validate_deliverability_domain(&from_domain).is_ok() {
            return from_domain;
        }
    }
    let fallback = normalize_deliverability_domain(default_domain);
    if validate_deliverability_domain(&fallback).is_ok() {
        fallback
    } else {
        String::new()
    }
}

/// Return Unix epoch milliseconds for the start of the UTC calendar day containing `now_ms`.
pub fn utc_day_start_ms(now_ms: i64) -> i64 {
    now_ms - now_ms.rem_euclid(MILLIS_PER_DAY)
}

/// Evaluate bounce/complaint rates and circuit-breaker status from rolling counts, daily sent
/// count, manual state override, and configured thresholds.
pub fn evaluate_domain_stats(
    domain: &str,
    rolling: &DeliverabilityCounts,
    daily_sent: u64,
    override_state: Option<&DomainDeliverabilityState>,
    thresholds: DeliverabilityThresholds,
) -> DomainDeliverabilityStats {
    let denominator = rolling
        .sent
        .max(rolling.hard_bounce.saturating_add(rolling.complaint));
    let bounce_rate = if denominator > 0 {
        rolling.hard_bounce as f64 / denominator as f64
    } else {
        0.0
    };
    let complaint_rate = if denominator > 0 {
        rolling.complaint as f64 / denominator as f64
    } else {
        0.0
    };

    let manually_paused = override_state.is_some_and(|s| s.manually_paused);
    let resumed_at_ms = override_state.and_then(|s| s.resumed_at_ms);

    let circuit_breaker = if manually_paused {
        let reason = override_state
            .and_then(|s| normalize_optional_text(s.pause_reason.as_deref()))
            .unwrap_or_else(|| {
                format!("Sending from domain '{domain}' is manually paused by an administrator")
            });
        CircuitBreakerStatus {
            state: CircuitBreakerState::Paused,
            tripped: true,
            manually_paused: true,
            reason: Some(reason),
            resumed_at_ms,
        }
    } else if thresholds.max_complaint_rate > 0.0
        && denominator >= thresholds.min_samples
        && complaint_rate > thresholds.max_complaint_rate
    {
        CircuitBreakerStatus {
            state: CircuitBreakerState::OpenComplaintRate,
            tripped: true,
            manually_paused: false,
            reason: Some(format!(
                "Domain '{domain}' complaint rate {:.2}% ({}/{}) exceeds max_complaint_rate {:.2}%",
                complaint_rate * 100.0,
                rolling.complaint,
                denominator,
                thresholds.max_complaint_rate * 100.0
            )),
            resumed_at_ms,
        }
    } else if thresholds.max_bounce_rate > 0.0
        && denominator >= thresholds.min_samples
        && bounce_rate > thresholds.max_bounce_rate
    {
        CircuitBreakerStatus {
            state: CircuitBreakerState::OpenBounceRate,
            tripped: true,
            manually_paused: false,
            reason: Some(format!(
                "Domain '{domain}' hard bounce rate {:.2}% ({}/{}) exceeds max_bounce_rate {:.2}%",
                bounce_rate * 100.0,
                rolling.hard_bounce,
                denominator,
                thresholds.max_bounce_rate * 100.0
            )),
            resumed_at_ms,
        }
    } else {
        CircuitBreakerStatus {
            state: CircuitBreakerState::Closed,
            tripped: false,
            manually_paused: false,
            reason: None,
            resumed_at_ms,
        }
    };

    let daily_remaining = (thresholds.daily_send_limit_per_domain > 0).then(|| {
        thresholds
            .daily_send_limit_per_domain
            .saturating_sub(daily_sent)
    });

    DomainDeliverabilityStats {
        domain: domain.to_string(),
        sent: rolling.sent,
        hard_bounce: rolling.hard_bounce,
        soft_bounce: rolling.soft_bounce,
        complaint: rolling.complaint,
        bounce_rate,
        complaint_rate,
        daily_sent,
        daily_limit: thresholds.daily_send_limit_per_domain,
        daily_remaining,
        circuit_breaker,
    }
}

/// Compute live [`DomainDeliverabilityStats`] for `domain` from `store` at `now_ms`.
pub async fn compute_domain_stats(
    store: &dyn MailStore,
    domain: &str,
    thresholds: DeliverabilityThresholds,
    now_ms: i64,
) -> AppResult<DomainDeliverabilityStats> {
    let norm_domain = normalize_deliverability_domain(domain);
    let override_state = store.get_domain_deliverability_state(&norm_domain).await?;
    let window_start = now_ms.saturating_sub(thresholds.window_ms());
    let effective_since = override_state
        .as_ref()
        .and_then(|s| s.resumed_at_ms)
        .map_or(window_start, |resumed| window_start.max(resumed));

    let rolling = store
        .count_deliverability_events(&norm_domain, effective_since)
        .await?;
    let daily = store
        .count_deliverability_events(&norm_domain, utc_day_start_ms(now_ms))
        .await?;

    Ok(evaluate_domain_stats(
        &norm_domain,
        &rolling,
        daily.sent,
        override_state.as_ref(),
        thresholds,
    ))
}

// ============================================================================
// Outbound Deliverability Policies
// ============================================================================

/// Outbound policy rejecting sends to any recipient (`to`, `cc`, `bcc`) currently active on
/// `suppression_list`.
#[derive(Clone)]
pub struct SuppressionListPolicy {
    store: Arc<dyn MailStore>,
}

impl SuppressionListPolicy {
    pub fn new(store: Arc<dyn MailStore>) -> Self {
        Self { store }
    }

    /// Return all active suppressed recipients across `recipients` (normalized, deduplicated).
    pub async fn find_suppressed(
        store: &dyn MailStore,
        recipients: &[String],
        now_ms: i64,
    ) -> AppResult<Vec<SuppressionEntry>> {
        let mut normalized = Vec::new();
        let mut seen = HashSet::new();
        for raw in recipients {
            let email = extract_email_address(raw);
            if !email.is_empty() && seen.insert(email.clone()) {
                normalized.push(email);
            }
        }
        if normalized.is_empty() {
            return Ok(Vec::new());
        }
        store.find_suppressed_emails(&normalized, now_ms).await
    }
}

#[async_trait]
impl OutboundPolicy for SuppressionListPolicy {
    async fn evaluate(&self, check: &OutboundCheck) -> AppResult<OutboundDecision> {
        let now_ms = Utc::now().timestamp_millis();
        let all = check.all_recipients();
        let suppressed = Self::find_suppressed(self.store.as_ref(), &all, now_ms).await?;
        if suppressed.is_empty() {
            return Ok(OutboundDecision::Allow);
        }

        let emails: Vec<String> = suppressed.iter().map(|e| e.email.clone()).collect();
        Ok(OutboundDecision::Deny {
            code: "recipient_suppressed".to_string(),
            reason: format!(
                "Outbound send blocked: suppressed recipient(s): {}",
                emails.join(", ")
            ),
            hint: Some(
                "Remove suppressed recipient(s) from to/cc/bcc or delete them via DELETE /v1/suppression/{email} before retrying."
                    .to_string(),
            ),
        })
    }

    fn policy_checks(&self, _check: &OutboundCheck) -> Vec<PolicyCheck> {
        vec![PolicyCheck {
            rule: "suppression_list".to_string(),
            passed: true,
            detail: "Suppression list guard is active; suppressed recipients are blocked before transport delivery".to_string(),
        }]
    }

    fn backend_name(&self) -> &'static str {
        "suppression_list"
    }
}

#[derive(Debug, Default)]
struct DomainReservationState {
    day_start_ms: i64,
    in_flight: u64,
}

#[derive(Debug, Default)]
struct DomainQuotaSlot {
    /// Serializes per-domain quota check + in-flight reservation so concurrent sends
    /// cannot observe the same persisted DB count before one increments `in_flight`.
    check_lock: AsyncMutex<()>,
    /// Synchronous reservation state so RAII [`DomainQuotaGuard`] can release on `Drop`
    /// even on transport errors, early `?` returns, or task cancellation.
    state: StdMutex<DomainReservationState>,
}

/// In-process per-domain daily send quota reservation tracker.
#[derive(Debug, Default)]
struct DomainQuotaTracker {
    slots: StdMutex<HashMap<String, Arc<DomainQuotaSlot>>>,
}

impl DomainQuotaTracker {
    fn slot(&self, domain: &str) -> Arc<DomainQuotaSlot> {
        let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(domain.to_string())
                .or_insert_with(|| Arc::new(DomainQuotaSlot::default())),
        )
    }

    fn in_flight(&self, domain: &str, day_start_ms: i64) -> u64 {
        let slot = {
            let map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            map.get(domain).cloned()
        };
        let Some(slot) = slot else {
            return 0;
        };
        let state = slot.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.day_start_ms == day_start_ms {
            state.in_flight
        } else {
            0
        }
    }
}

/// RAII reservation guard holding one daily send quota slot for a sender domain while an
/// outbound transport send and `record_outbound_sent` are in flight.
///
/// Dropping this guard releases the in-flight reservation cleanly (whether after
/// `record_outbound_sent` persisted the `sent` event or after a transport error/cancellation).
#[derive(Debug)]
pub struct DomainQuotaGuard {
    slot: Arc<DomainQuotaSlot>,
    day_start_ms: i64,
    released: bool,
}

impl DomainQuotaGuard {
    fn new(slot: Arc<DomainQuotaSlot>, day_start_ms: i64) -> Self {
        Self {
            slot,
            day_start_ms,
            released: false,
        }
    }

    /// Explicitly release this reservation now.
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let mut state = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.day_start_ms == self.day_start_ms {
            state.in_flight = state.in_flight.saturating_sub(1);
        }
    }
}

impl Drop for DomainQuotaGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}

fn quota_denied_decision(domain: &str, effective_sent: u64, limit: u64) -> OutboundDecision {
    OutboundDecision::Deny {
        code: "daily_send_limit_exceeded".to_string(),
        reason: format!(
            "Outbound send blocked: domain '{domain}' reached daily send limit ({effective_sent}/{limit})"
        ),
        hint: Some(
            "Wait until the next UTC day or increase NOGML_DAILY_SEND_LIMIT_PER_DOMAIN."
                .to_string(),
        ),
    }
}

fn circuit_breaker_denied_decision(
    domain: &str,
    status: &CircuitBreakerStatus,
) -> OutboundDecision {
    let reason = status.reason.clone().unwrap_or_else(|| {
        format!("Outbound send blocked: circuit breaker is open for domain '{domain}'")
    });
    OutboundDecision::Deny {
        code: "deliverability_circuit_open".to_string(),
        reason: format!("Outbound send blocked: {reason}"),
        hint: Some(format!(
            "Inspect GET /v1/deliverability/stats and resume via POST /v1/deliverability/domains/{domain}/resume once remediated."
        )),
    }
}

/// Outbound policy enforcing a per-domain daily send cap (`daily_send_limit_per_domain`).
///
/// Disabled when `daily_send_limit_per_domain == 0`.
#[derive(Clone)]
pub struct DomainQuotaPolicy {
    store: Arc<dyn MailStore>,
    default_domain: String,
    daily_send_limit_per_domain: u64,
    tracker: Arc<DomainQuotaTracker>,
}

impl DomainQuotaPolicy {
    pub fn new(
        store: Arc<dyn MailStore>,
        default_domain: impl Into<String>,
        daily_send_limit_per_domain: u64,
    ) -> Self {
        Self {
            store,
            default_domain: normalize_deliverability_domain(&default_domain.into()),
            daily_send_limit_per_domain,
            tracker: Arc::new(DomainQuotaTracker::default()),
        }
    }

    pub fn from_config(config: &Config, store: Arc<dyn MailStore>) -> Self {
        Self::new(
            store,
            config.default_domain.clone(),
            config.daily_send_limit_per_domain,
        )
    }

    fn in_flight_for_domain(&self, domain: &str, now_ms: i64) -> u64 {
        self.tracker.in_flight(domain, utc_day_start_ms(now_ms))
    }

    /// Evaluate quota using an already-computed `daily_sent` count (read-only, no reservation).
    fn evaluate_with_daily_sent(
        &self,
        domain: &str,
        daily_sent: u64,
        now_ms: i64,
    ) -> OutboundDecision {
        if self.daily_send_limit_per_domain == 0 || domain.is_empty() {
            return OutboundDecision::Allow;
        }
        let effective_sent = daily_sent.saturating_add(self.in_flight_for_domain(domain, now_ms));
        if effective_sent >= self.daily_send_limit_per_domain {
            quota_denied_decision(domain, effective_sent, self.daily_send_limit_per_domain)
        } else {
            OutboundDecision::Allow
        }
    }
}

#[async_trait]
impl OutboundPolicy for DomainQuotaPolicy {
    async fn evaluate(&self, check: &OutboundCheck) -> AppResult<OutboundDecision> {
        if self.daily_send_limit_per_domain == 0 {
            return Ok(OutboundDecision::Allow);
        }

        let domain = resolve_sender_domain(&check.from, &self.default_domain);
        if domain.is_empty() {
            return Ok(OutboundDecision::Allow);
        }

        let now_ms = Utc::now().timestamp_millis();
        let counts = self
            .store
            .count_deliverability_events(&domain, utc_day_start_ms(now_ms))
            .await?;

        Ok(self.evaluate_with_daily_sent(&domain, counts.sent, now_ms))
    }

    fn policy_checks(&self, _check: &OutboundCheck) -> Vec<PolicyCheck> {
        if self.daily_send_limit_per_domain == 0 {
            return Vec::new();
        }
        vec![PolicyCheck {
            rule: "domain_daily_send_limit".to_string(),
            passed: true,
            detail: format!(
                "Per-domain daily send limit is configured ({} messages/day)",
                self.daily_send_limit_per_domain
            ),
        }]
    }

    fn backend_name(&self) -> &'static str {
        "domain_quota"
    }
}

/// Outbound policy enforcing rolling bounce-rate / complaint-rate circuit breaking and
/// manual pause/resume overrides per sender domain.
#[derive(Clone)]
pub struct DeliverabilityCircuitBreakerPolicy {
    store: Arc<dyn MailStore>,
    default_domain: String,
    thresholds: DeliverabilityThresholds,
}

impl DeliverabilityCircuitBreakerPolicy {
    pub fn new(
        store: Arc<dyn MailStore>,
        default_domain: impl Into<String>,
        thresholds: DeliverabilityThresholds,
    ) -> Self {
        Self {
            store,
            default_domain: normalize_deliverability_domain(&default_domain.into()),
            thresholds,
        }
    }

    pub fn from_config(config: &Config, store: Arc<dyn MailStore>) -> Self {
        Self::new(
            store,
            config.default_domain.clone(),
            DeliverabilityThresholds::from_config(config),
        )
    }
}

#[async_trait]
impl OutboundPolicy for DeliverabilityCircuitBreakerPolicy {
    async fn evaluate(&self, check: &OutboundCheck) -> AppResult<OutboundDecision> {
        let domain = resolve_sender_domain(&check.from, &self.default_domain);
        if domain.is_empty() {
            return Ok(OutboundDecision::Allow);
        }

        let now_ms = Utc::now().timestamp_millis();
        let stats =
            compute_domain_stats(self.store.as_ref(), &domain, self.thresholds, now_ms).await?;

        if stats.circuit_breaker.tripped {
            return Ok(circuit_breaker_denied_decision(
                &domain,
                &stats.circuit_breaker,
            ));
        }

        Ok(OutboundDecision::Allow)
    }

    fn policy_checks(&self, _check: &OutboundCheck) -> Vec<PolicyCheck> {
        vec![PolicyCheck {
            rule: "deliverability_circuit_breaker".to_string(),
            passed: true,
            detail: format!(
                "Circuit breaker active (max_bounce_rate={:.2}%, max_complaint_rate={:.2}%, min_samples={})",
                self.thresholds.max_bounce_rate * 100.0,
                self.thresholds.max_complaint_rate * 100.0,
                self.thresholds.min_samples
            ),
        }]
    }

    fn backend_name(&self) -> &'static str {
        "deliverability_circuit_breaker"
    }
}

/// Composite deliverability protection policy running:
/// 1. [`SuppressionListPolicy`]
/// 2. [`DeliverabilityCircuitBreakerPolicy`]
/// 3. [`DomainQuotaPolicy`]
#[derive(Clone)]
pub struct DeliverabilityPolicy {
    suppression: SuppressionListPolicy,
    circuit_breaker: DeliverabilityCircuitBreakerPolicy,
    quota: DomainQuotaPolicy,
}

impl DeliverabilityPolicy {
    pub fn from_config(config: &Config, store: Arc<dyn MailStore>) -> Self {
        Self {
            suppression: SuppressionListPolicy::new(store.clone()),
            circuit_breaker: DeliverabilityCircuitBreakerPolicy::from_config(config, store.clone()),
            quota: DomainQuotaPolicy::from_config(config, store),
        }
    }

    /// Evaluate suppression, circuit breaker, and daily send quota, atomically reserving one
    /// per-domain daily quota slot when `daily_send_limit_per_domain > 0` and the send is allowed.
    ///
    /// Keep the returned [`DomainQuotaGuard`] alive until `record_outbound_sent` has persisted
    /// the `sent` event (or drop it on transport failure to immediately release the slot).
    pub async fn evaluate_and_reserve(
        &self,
        check: &OutboundCheck,
    ) -> AppResult<(OutboundDecision, Option<DomainQuotaGuard>)> {
        let d = self.suppression.evaluate(check).await?;
        if matches!(d, OutboundDecision::Deny { .. }) {
            return Ok((d, None));
        }

        let domain = resolve_sender_domain(&check.from, &self.circuit_breaker.default_domain);
        if domain.is_empty() {
            return Ok((OutboundDecision::Allow, None));
        }

        let limit = self.quota.daily_send_limit_per_domain;
        if limit == 0 {
            let now_ms = Utc::now().timestamp_millis();
            let stats = compute_domain_stats(
                self.circuit_breaker.store.as_ref(),
                &domain,
                self.circuit_breaker.thresholds,
                now_ms,
            )
            .await?;
            if stats.circuit_breaker.tripped {
                return Ok((
                    circuit_breaker_denied_decision(&domain, &stats.circuit_breaker),
                    None,
                ));
            }
            return Ok((OutboundDecision::Allow, None));
        }

        let slot = self.quota.tracker.slot(&domain);
        let _check_guard = slot.check_lock.lock().await;

        let now_ms = Utc::now().timestamp_millis();
        let day_start = utc_day_start_ms(now_ms);
        let stats = compute_domain_stats(
            self.circuit_breaker.store.as_ref(),
            &domain,
            self.circuit_breaker.thresholds,
            now_ms,
        )
        .await?;
        if stats.circuit_breaker.tripped {
            return Ok((
                circuit_breaker_denied_decision(&domain, &stats.circuit_breaker),
                None,
            ));
        }

        let mut state = slot.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.day_start_ms != day_start {
            state.day_start_ms = day_start;
            state.in_flight = 0;
        }
        let effective_sent = stats.daily_sent.saturating_add(state.in_flight);
        if effective_sent >= limit {
            return Ok((quota_denied_decision(&domain, effective_sent, limit), None));
        }
        state.in_flight = state.in_flight.saturating_add(1);
        drop(state);
        drop(_check_guard);

        Ok((
            OutboundDecision::Allow,
            Some(DomainQuotaGuard::new(slot, day_start)),
        ))
    }

    /// Evaluate live async dry-run checks against suppression list, circuit breaker, and daily quota.
    pub async fn evaluate_dry_run_checks(
        &self,
        check: &OutboundCheck,
        now_ms: i64,
    ) -> AppResult<Vec<PolicyCheck>> {
        let mut checks = Vec::new();
        let all = check.all_recipients();

        // 1. Suppression list check
        let suppressed =
            SuppressionListPolicy::find_suppressed(self.suppression.store.as_ref(), &all, now_ms)
                .await?;
        if suppressed.is_empty() {
            checks.push(PolicyCheck {
                rule: "suppression_list".to_string(),
                passed: true,
                detail: "No recipients are on the suppression list".to_string(),
            });
        } else {
            let list: Vec<String> = suppressed.iter().map(|s| s.email.clone()).collect();
            checks.push(PolicyCheck {
                rule: "suppression_list".to_string(),
                passed: false,
                detail: format!("Suppressed recipient(s): {}", list.join(", ")),
            });
        }

        // 2. Circuit breaker + daily send limit checks for sender domain
        let domain = resolve_sender_domain(&check.from, &self.circuit_breaker.default_domain);
        if !domain.is_empty() {
            let stats = compute_domain_stats(
                self.circuit_breaker.store.as_ref(),
                &domain,
                self.circuit_breaker.thresholds,
                now_ms,
            )
            .await?;

            checks.push(PolicyCheck {
                rule: "deliverability_circuit_breaker".to_string(),
                passed: !stats.circuit_breaker.tripped,
                detail: if stats.circuit_breaker.tripped {
                    stats.circuit_breaker.reason.unwrap_or_else(|| {
                        format!("Circuit breaker is open for domain '{domain}'")
                    })
                } else {
                    format!(
                        "Domain '{domain}' circuit breaker is closed (bounce_rate={:.2}%, complaint_rate={:.2}%)",
                        stats.bounce_rate * 100.0,
                        stats.complaint_rate * 100.0
                    )
                },
            });

            if self.quota.daily_send_limit_per_domain > 0 {
                let effective_sent = stats
                    .daily_sent
                    .saturating_add(self.quota.in_flight_for_domain(&domain, now_ms));
                let within_quota = effective_sent < self.quota.daily_send_limit_per_domain;
                checks.push(PolicyCheck {
                    rule: "domain_daily_send_limit".to_string(),
                    passed: within_quota,
                    detail: if within_quota {
                        format!(
                            "Domain '{domain}' daily send usage {}/{}",
                            effective_sent, self.quota.daily_send_limit_per_domain
                        )
                    } else {
                        format!(
                            "Domain '{domain}' reached daily send limit ({}/{})",
                            effective_sent, self.quota.daily_send_limit_per_domain
                        )
                    },
                });
            }
        }

        Ok(checks)
    }
}

#[async_trait]
impl OutboundPolicy for DeliverabilityPolicy {
    async fn evaluate(&self, check: &OutboundCheck) -> AppResult<OutboundDecision> {
        let d = self.suppression.evaluate(check).await?;
        if matches!(d, OutboundDecision::Deny { .. }) {
            return Ok(d);
        }

        let domain = resolve_sender_domain(&check.from, &self.circuit_breaker.default_domain);
        if domain.is_empty() {
            return Ok(OutboundDecision::Allow);
        }

        let now_ms = Utc::now().timestamp_millis();
        let stats = compute_domain_stats(
            self.circuit_breaker.store.as_ref(),
            &domain,
            self.circuit_breaker.thresholds,
            now_ms,
        )
        .await?;

        if stats.circuit_breaker.tripped {
            return Ok(circuit_breaker_denied_decision(
                &domain,
                &stats.circuit_breaker,
            ));
        }

        Ok(self
            .quota
            .evaluate_with_daily_sent(&domain, stats.daily_sent, now_ms))
    }

    fn policy_checks(&self, check: &OutboundCheck) -> Vec<PolicyCheck> {
        let mut out = self.suppression.policy_checks(check);
        out.extend(self.circuit_breaker.policy_checks(check));
        out.extend(self.quota.policy_checks(check));
        out
    }

    fn backend_name(&self) -> &'static str {
        "deliverability"
    }
}

/// Extract the comma-separated suppressed email list from a `recipient_suppressed` denial reason
/// so REST/MCP error envelopes can populate `error.details.suppressed`.
pub fn extract_suppressed_from_reason(reason: &str) -> Vec<String> {
    const PREFIX: &str = "suppressed recipient(s):";
    let Some(pos) = reason.find(PREFIX) else {
        return Vec::new();
    };
    reason[pos + PREFIX.len()..]
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_day_start_rounds_down_to_midnight() {
        let ts = 1_732_650_123_456i64;
        let start = utc_day_start_ms(ts);
        assert_eq!(start % MILLIS_PER_DAY, 0);
        assert!(start <= ts);
        assert!(ts - start < MILLIS_PER_DAY);
    }

    #[test]
    fn circuit_breaker_respects_min_samples_and_thresholds() {
        let thresholds = DeliverabilityThresholds {
            daily_send_limit_per_domain: 100,
            max_bounce_rate: 0.05,
            max_complaint_rate: 0.001,
            min_samples: 20,
            window_secs: 86_400,
        };

        // Single test bounce below min_samples does NOT trip.
        let small = DeliverabilityCounts {
            domain: "example.com".into(),
            sent: 1,
            hard_bounce: 1,
            soft_bounce: 0,
            complaint: 0,
        };
        let stats = evaluate_domain_stats("example.com", &small, 1, None, thresholds);
        assert!(!stats.circuit_breaker.tripped);
        assert_eq!(stats.circuit_breaker.state, CircuitBreakerState::Closed);

        // 2 bounces out of 20 sends (10% > 5%) trips bounce circuit breaker.
        let high_bounce = DeliverabilityCounts {
            domain: "example.com".into(),
            sent: 20,
            hard_bounce: 2,
            soft_bounce: 3,
            complaint: 0,
        };
        let stats = evaluate_domain_stats("example.com", &high_bounce, 20, None, thresholds);
        assert!(stats.circuit_breaker.tripped);
        assert_eq!(
            stats.circuit_breaker.state,
            CircuitBreakerState::OpenBounceRate
        );
        assert_eq!(stats.daily_remaining, Some(80));

        // 1 complaint out of 20 sends (5% > 0.1%) trips complaint circuit breaker.
        let high_complaint = DeliverabilityCounts {
            domain: "example.com".into(),
            sent: 20,
            hard_bounce: 0,
            soft_bounce: 0,
            complaint: 1,
        };
        let stats = evaluate_domain_stats("example.com", &high_complaint, 20, None, thresholds);
        assert!(stats.circuit_breaker.tripped);
        assert_eq!(
            stats.circuit_breaker.state,
            CircuitBreakerState::OpenComplaintRate
        );

        // Manual pause overrides closed state even with zero events.
        let paused = DomainDeliverabilityState {
            domain: "example.com".into(),
            manually_paused: true,
            pause_reason: Some("investigating DNS".into()),
            resumed_at_ms: None,
            updated_at_ms: 1000,
        };
        let stats = evaluate_domain_stats(
            "example.com",
            &DeliverabilityCounts::default(),
            0,
            Some(&paused),
            thresholds,
        );
        assert!(stats.circuit_breaker.tripped);
        assert!(stats.circuit_breaker.manually_paused);
        assert_eq!(stats.circuit_breaker.state, CircuitBreakerState::Paused);
        assert_eq!(
            stats.circuit_breaker.reason.as_deref(),
            Some("investigating DNS")
        );
    }

    #[test]
    fn extract_suppressed_from_reason_parses_addresses() {
        let list = extract_suppressed_from_reason(
            "Outbound send blocked: suppressed recipient(s): a@example.com, B@example.com",
        );
        assert_eq!(list, vec!["a@example.com", "b@example.com"]);
    }

    #[test]
    fn lenient_webhook_address_parsing_handles_commas_parens_comments_and_fallback() {
        assert_eq!(
            extract_lenient_email_address("Acme, Inc. <Sender@Example.COM>").as_deref(),
            Some("sender@example.com")
        );
        assert_eq!(
            extract_lenient_email_address("Support (Billing) <support@example.com>").as_deref(),
            Some("support@example.com")
        );
        assert_eq!(
            extract_lenient_email_address("Support <support@example.com> (Billing Team)")
                .as_deref(),
            Some("support@example.com")
        );
        assert_eq!(
            extract_lenient_email_address("sender@example.com (Acme, Inc.)").as_deref(),
            Some("sender@example.com")
        );
        assert_eq!(
            extract_lenient_email_address("A -> B <sender@example.com>").as_deref(),
            Some("sender@example.com")
        );
        // Rejects malformed / non-email / trailing garbage
        assert_eq!(extract_lenient_email_address("not-an-email"), None);
        assert_eq!(extract_lenient_email_address("<>"), None);
        assert_eq!(extract_lenient_email_address("user@example.com>"), None);
        assert_eq!(
            extract_lenient_email_address("Acme <user@example.com>>"),
            None
        );
        assert_eq!(
            validate_lenient_webhook_recipient("Acme, Inc. <Bounced@Example.com>").as_deref(),
            Some("bounced@example.com")
        );
        assert_eq!(validate_lenient_webhook_recipient("not-an-email"), None);

        // resolve_sender_domain never produces invalid domains with trailing `>`
        assert_eq!(
            resolve_sender_domain("Acme, Inc. <sender@acme.example>", "fallback.example"),
            "acme.example"
        );
        assert_eq!(
            resolve_sender_domain(
                "Support (Billing) <support@acme.example>",
                "fallback.example"
            ),
            "acme.example"
        );
        assert_eq!(
            resolve_sender_domain("broken@invalid_domain>", "fallback.example"),
            "fallback.example"
        );
        assert_eq!(
            resolve_sender_domain("not-an-email", "fallback.example"),
            "fallback.example"
        );
    }

    #[tokio::test]
    async fn deliverability_policy_evaluate_and_reserve_releases_on_drop_and_prevents_overshoot() {
        let mut cfg = Config::for_test();
        cfg.default_domain = "acme.example".to_string();
        cfg.daily_send_limit_per_domain = 2;

        let store: Arc<dyn MailStore> =
            Arc::new(crate::storage::MemoryStore::new("sender@acme.example"));
        // Seed 1 persisted sent event today (daily_sent == limit - 1).
        store
            .record_deliverability_event(NewDeliverabilityEvent {
                domain: "acme.example".to_string(),
                mailbox_id: Some("sender@acme.example".to_string()),
                kind: DeliverabilityEventKind::Sent,
                recipient: Some("first@partner.example".to_string()),
                provider: Some("test".to_string()),
                detail: None,
                created_at_ms: None,
            })
            .await
            .unwrap();

        let policy = DeliverabilityPolicy::from_config(&cfg, store);
        let check = OutboundCheck {
            from: "sender@acme.example".to_string(),
            to: vec!["ok@partner.example".to_string()],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: "Quota test".to_string(),
            text: Some("hi".to_string()),
            html: None,
            attachment_filenames: Vec::new(),
            thread_id: None,
            mailbox_id: Some("sender@acme.example".to_string()),
            is_draft_send: false,
            agent_policy: None,
        };

        // First reservation acquires the last remaining slot (1 persisted + 1 in-flight == 2).
        let (d1, guard1) = policy.evaluate_and_reserve(&check).await.unwrap();
        assert!(matches!(d1, OutboundDecision::Allow));
        assert!(guard1.is_some());

        // Second concurrent reservation while guard1 is held is denied!
        let (d2, guard2) = policy.evaluate_and_reserve(&check).await.unwrap();
        assert!(matches!(
            d2,
            OutboundDecision::Deny { ref code, .. } if code == "daily_send_limit_exceeded"
        ));
        assert!(guard2.is_none());

        // Dropping guard1 (simulating transport failure) frees the slot immediately.
        drop(guard1);
        let (d3, guard3) = policy.evaluate_and_reserve(&check).await.unwrap();
        assert!(matches!(d3, OutboundDecision::Allow));
        assert!(guard3.is_some());
    }
}
