//! Trigger rules — "if this filter matches more than N calls in the
//! last W minutes, fire".
//!
//! A rule is written in the **same query-string language as the CDR
//! list** (`sip_code=4,sip_code=5&loss_min=2`), so a trigger reuses the
//! whole filter engine: the rule's WHERE clause is built by the very
//! same [`crate::cdr::NormalizedFilters::to_where`] the list, the CSV
//! export, the batch download and the dashboard charts use. There is no
//! second, hand-written flavour of "which CDRs are in scope".
//!
//! A firing is logged and kept in memory for the dashboard. Nothing
//! leaves the box — no webhook, no mail — by design: the app talks to
//! MySQL and to the pcap spool, and nothing else.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use sqlx::MySqlPool;

use crate::cdr::CdrFilters;
use crate::db::{IpColumnShape, ReasonSchema};
use crate::state::AppState;

/// How many firings are kept for the dashboard.
const MAX_EVENTS: usize = 200;

fn default_window_minutes() -> u32 {
    15
}

/// One configured rule.
#[derive(Debug, Clone, Deserialize)]
pub struct TriggerRule {
    /// Shown in the dashboard and in the log line.
    pub name: String,
    /// The filter, in the CDR list's query-string syntax
    /// (`sip_code=4,5&loss_min=2`).
    pub query: String,
    /// How far back the rule looks, in minutes.
    #[serde(default = "default_window_minutes")]
    pub window_minutes: u32,
    /// Fire when at least this many calls match.
    pub threshold: i64,
}

/// One firing.
#[derive(Debug, Clone)]
pub struct TriggerEvent {
    pub at: DateTime<Utc>,
    pub rule: String,
    pub count: i64,
    pub threshold: i64,
    pub window_minutes: u32,
}

/// A rule as the dashboard shows it.
#[derive(Debug, Clone)]
pub struct TriggerRuleView {
    pub name: String,
    pub query: String,
    pub window_minutes: u32,
    pub threshold: i64,
    /// The count seen at the last evaluation, when the rule has run.
    pub last_count: Option<i64>,
    /// Whether the rule is currently over its threshold.
    pub over: bool,
}

/// A firing as the dashboard shows it.
#[derive(Debug, Clone)]
pub struct TriggerEventView {
    pub at: String,
    pub rule: String,
    pub count: i64,
    pub threshold: i64,
    pub window_minutes: u32,
}

/// The trigger state shared by the evaluator and the dashboard.
///
/// In-memory on purpose: the events are a log of what happened in this
/// process, and a restart clears them. A rule that is still over its
/// threshold after a restart fires again — which is the safe
/// direction: an alert that repeats is better than one that silently
/// forgets.
#[derive(Debug, Default)]
pub struct TriggerState {
    rules: Vec<TriggerRule>,
    /// Rule name -> the count seen at the last evaluation.
    last: std::collections::HashMap<String, i64>,
    /// Rule name -> whether it was over its threshold at the last
    /// evaluation. A rule fires on the *rising edge* only, so a
    /// condition that stays true does not fire every minute.
    over: std::collections::HashMap<String, bool>,
    /// Newest first.
    events: Vec<TriggerEvent>,
}

impl TriggerState {
    pub fn set_rules(&mut self, rules: Vec<TriggerRule>) {
        self.rules = rules;
    }

    pub fn last_count(&self, name: &str) -> Option<i64> {
        self.last.get(name).copied()
    }

    pub fn is_over(&self, name: &str) -> bool {
        self.over.get(name).copied().unwrap_or(false)
    }

    pub fn set_status(&mut self, name: &str, count: i64, over: bool) {
        self.last.insert(name.to_string(), count);
        self.over.insert(name.to_string(), over);
    }

    pub fn record(&mut self, event: TriggerEvent) {
        self.events.insert(0, event);
        self.events.truncate(MAX_EVENTS);
    }

    /// The rules as the dashboard renders them.
    pub fn rule_views(&self) -> Vec<TriggerRuleView> {
        self.rules
            .iter()
            .map(|r| TriggerRuleView {
                name: r.name.clone(),
                query: r.query.clone(),
                window_minutes: r.window_minutes,
                threshold: r.threshold,
                last_count: self.last_count(&r.name),
                over: self.is_over(&r.name),
            })
            .collect()
    }

    /// The firings as the dashboard renders them.
    ///
    /// The timestamp is in the operator's timezone — the same zone as
    /// every other time on the dashboard. A firing that was recorded in
    /// UTC and shown in UTC sits next to a chart in local time and
    /// reads as a different moment.
    pub fn event_views(&self, tz: &chrono::FixedOffset) -> Vec<TriggerEventView> {
        self.events
            .iter()
            .map(|e| TriggerEventView {
                at: e
                    .at
                    .with_timezone(tz)
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string(),
                rule: e.rule.clone(),
                count: e.count,
                threshold: e.threshold,
                window_minutes: e.window_minutes,
            })
            .collect()
    }
}

/// A poisoned mutex must not take the whole app down — the trigger
/// state is a cache, not a source of truth.
fn lock(state: &Mutex<TriggerState>) -> MutexGuard<'_, TriggerState> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

/// Read the rules from the JSON file.
///
/// The file is an array of rules:
///
/// ```json
/// [
///   {"name": "Failed calls", "query": "sip_code=4,sip_code=5",
///    "window_minutes": 15, "threshold": 20}
/// ]
/// ```
///
/// A missing file means "no rules" — the dashboard says so instead of
/// erroring, and the app boots fine on an install that never uses
/// triggers.
pub fn load_rules(path: &Path) -> Vec<TriggerRule> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            // A missing file is not an error here — the caller decides
            // how loudly to say so. Logging on every read would put
            // the same line in the journal once a minute, forever.
            tracing::debug!(path = %path.display(), error = %e, "no trigger rules file");
            return Vec::new();
        }
    };
    match serde_json::from_str::<Vec<TriggerRule>>(&text) {
        Ok(rules) => {
            tracing::info!(path = %path.display(), count = rules.len(), "trigger rules loaded");
            rules
        }
        Err(e) => {
            tracing::error!(
                path = %path.display(),
                error = %e,
                "trigger rules file is not a valid JSON array of rules"
            );
            Vec::new()
        }
    }
}

/// Build the filter a rule counts with: the rule's own query, with
/// the window forced onto it.
pub fn rule_filters(
    rule: &TriggerRule,
    tz: chrono::FixedOffset,
    now: DateTime<Utc>,
) -> CdrFilters {
    let (mut filters, _params) = crate::routes::cdr::filters_from_query(&rule.query);
    let local = now.with_timezone(&tz).naive_local();
    filters.from = Some(local - Duration::minutes(rule.window_minutes as i64));
    filters.to = Some(local);
    filters
}

/// Evaluate every rule once and fire the ones that crossed their
/// threshold.
pub async fn evaluate(
    pool: &MySqlPool,
    rules: &[TriggerRule],
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
    tz: chrono::FixedOffset,
    state: &Arc<Mutex<TriggerState>>,
) {
    let now = Utc::now();
    for rule in rules {
        let filters = rule_filters(rule, tz, now);
        let normalized = filters.normalized(tz);
        let count = crate::stats::count_matching(
            pool,
            &normalized,
            ip_shape,
            op_tz_secs,
            db_tz_secs,
            reason_schema,
        )
        .await;
        match count {
            Ok(count) => {
                let over = count >= rule.threshold;
                let was_over = lock(state).is_over(&rule.name);
                if over && !was_over {
                    tracing::warn!(
                        rule = %rule.name,
                        count,
                        threshold = rule.threshold,
                        window_minutes = rule.window_minutes,
                        "trigger fired"
                    );
                    let event = TriggerEvent {
                        at: now,
                        rule: rule.name.clone(),
                        count,
                        threshold: rule.threshold,
                        window_minutes: rule.window_minutes,
                    };
                    lock(state).record(event);
                }
                lock(state).set_status(&rule.name, count, over);
            }
            Err(e) => {
                tracing::warn!(rule = %rule.name, error = ?e, "trigger evaluation failed");
            }
        }
    }
}

/// The evaluation loop.
///
/// The rules file is re-read on every tick, so the operator can edit
/// it and see the change picked up without restarting the app.
pub async fn run(state: AppState, path: PathBuf, interval_secs: u64) {
    let secs = interval_secs.max(5);
    tracing::info!(
        path = %path.display(),
        every_secs = secs,
        "trigger evaluation started"
    );
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(secs));
    // Warn once per "the file is missing" episode, not once a minute.
    let mut warned_missing = false;
    loop {
        ticker.tick().await;
        let exists = path.exists();
        if !exists && !warned_missing {
            tracing::warn!(
                path = %path.display(),
                "trigger rules file not found — no rules are active until it appears"
            );
            warned_missing = true;
        } else if exists {
            warned_missing = false;
        }
        let rules = load_rules(&path);
        lock(&state.triggers).set_rules(rules.clone());
        if rules.is_empty() {
            continue;
        }
        evaluate(
            &state.pool,
            &rules,
            *state.ip_shape,
            state.config.tz().local_minus_utc(),
            state.config.db_tz_offset_secs,
            &state.reason_schema,
            state.config.tz(),
            &state.triggers,
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_defaults_to_a_fifteen_minute_window() {
        let rule: TriggerRule = serde_json::from_str(
            r#"{"name":"x","query":"sip_code=486","threshold":3}"#,
        )
        .unwrap();
        assert_eq!(rule.window_minutes, 15);
        assert_eq!(rule.threshold, 3);
    }

    #[test]
    fn the_window_is_forced_onto_the_rule_filter() {
        let rule = TriggerRule {
            name: "failed".into(),
            query: "sip_code=4,5".into(),
            window_minutes: 15,
            threshold: 2,
        };
        let tz = chrono::FixedOffset::east_opt(0).unwrap();
        let now = DateTime::parse_from_rfc3339("2026-09-25T14:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let filters = rule_filters(&rule, tz, now);
        // The rule's own filter survived …
        assert_eq!(filters.sip_code.as_deref(), Some("4,5"));
        // … and the window replaced whatever the query said.
        let from = filters.from.expect("the window sets the lower bound");
        assert_eq!(from.to_string(), "2026-09-25 14:15:00");
        assert_eq!(filters.to.expect("the window sets the upper bound").to_string(), "2026-09-25 14:30:00");
    }

    #[test]
    fn a_rule_fires_on_the_rising_edge_only() {
        let mut state = TriggerState::default();
        // Below the threshold — nothing yet.
        state.set_status("r", 2, false);
        assert!(!state.is_over("r"));
        assert_eq!(state.last_count("r"), Some(2));
        // Over it — the evaluator sees the rising edge.
        state.set_status("r", 9, true);
        assert!(state.is_over("r"));
    }

    #[test]
    fn the_events_are_kept_newest_first() {
        let mut state = TriggerState::default();
        let at = DateTime::parse_from_rfc3339("2026-09-25T14:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        state.record(TriggerEvent {
            at,
            rule: "first".into(),
            count: 1,
            threshold: 1,
            window_minutes: 5,
        });
        state.record(TriggerEvent {
            at,
            rule: "second".into(),
            count: 2,
            threshold: 1,
            window_minutes: 5,
        });
        let utc = chrono::FixedOffset::east_opt(0).unwrap();
        let views = state.event_views(&utc);
        assert_eq!(views.len(), 2);
        assert_eq!(views[0].rule, "second");
        assert_eq!(views[1].rule, "first");
    }

    /// A firing is recorded in UTC, but the dashboard shows it in the
    /// operator's zone — the same zone as every other time on the
    /// page. A firing shown in UTC next to a chart in local time reads
    /// as a different moment.
    #[test]
    fn a_firing_is_shown_in_the_operators_timezone() {
        let mut state = TriggerState::default();
        let at = DateTime::parse_from_rfc3339("2026-09-25T14:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        state.record(TriggerEvent {
            at,
            rule: "r".into(),
            count: 1,
            threshold: 1,
            window_minutes: 5,
        });
        let utc = chrono::FixedOffset::east_opt(0).unwrap();
        assert_eq!(state.event_views(&utc)[0].at, "2026-09-25 14:30:00");
        let moscow = chrono::FixedOffset::east_opt(3 * 3600).unwrap();
        assert_eq!(state.event_views(&moscow)[0].at, "2026-09-25 17:30:00");
        let ist = chrono::FixedOffset::east_opt(19800).unwrap();
        assert_eq!(state.event_views(&ist)[0].at, "2026-09-25 20:00:00");
    }

    #[test]
    fn a_missing_rules_file_means_no_rules() {
        let rules = load_rules(Path::new(r"C:\does\not\exist\triggers.json"));
        assert!(rules.is_empty());
    }
}
