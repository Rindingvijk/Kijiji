//! Tier-1 Atomic Member ACL & Active WebSocket Subscription Registry (`ADR-0004` §4.2 #1, `SEC-EXP-01`, `SEC-P4S1-04`, `SEC-P4S1-05`, `SEC-P4S1-09`, `NEG-13`).
//!
//! Coordinates BOTH `member_acl_cache` AND active live WebSocket subscriptions inside **ONE single
//! Mutex critical section** with bounded `mpsc::Sender<String>` channels and per-subscription
//! generation tokens (`sub_gen`), providing three mathematical security invariants:
//! 1. **Race-Free `CLOSED`-Before-`EVENT` (`SEC-P4S1-05`):** Updating a member's ACL synchronously
//!    re-evaluates EVERY active subscription of that member (closing all subs on ban/empty roles,
//!    all newly unauthorized scoped subs, and all wildcard subs on any role/cohort downgrade), emits
//!    `["CLOSED","<sub_id>","restricted: RELAY_CHANNEL_ACL_DENIED"]`, and removes them BEFORE any
//!    subsequent backfill or broadcast `EVENT` can enqueue!
//! 2. **Backfill Generation Guard (`SEC-P4S1-05`):** Every backfill send passes `sub_gen`; if the
//!    subscription was concurrently revoked while SQLite queried, zero post-`CLOSED` frames emit!
//! 3. **`kind:1059` Recipient Isolation & Bounded Channels (`SEC-P4S1-04`, `SEC-P4S1-09`):** Broadcast
//!    evaluates `can_read_event_for_pubkey` inside the same lock, stores exact `Vec<String>` scopes
//!    (never widening multi-scope REQs to wildcard), caps active subs per connection (`<= 20`), and
//!    uses bounded `try_send` so slow consumers cannot OOM `$5/mo` BYOR nodes!

use core_protocol_engine::channel_acl::{
    can_read_channel, can_read_classroom_event_at, ChannelAclPolicy, ClassroomCoursePublishAcl,
};
use core_types::{CommunityRole, DomainError, ErrorCode, NostrEventEnvelope};
use std::collections::BTreeMap;
use std::sync::Mutex;
use tokio::sync::mpsc::Sender;

/// Hard ceiling on simultaneous active subscriptions per WebSocket connection (`SEC-P4S1-09`).
pub const MAX_SUBSCRIPTIONS_PER_CONNECTION: usize = 20;

#[derive(Debug, Clone)]
pub struct ActiveSubscription {
    pub conn_id: u64,
    pub sub_id: String,
    pub generation: u64,
    /// Empty vec = wildcard `REQ {}`; non-empty = explicit channel scopes requested.
    pub requested_scopes: Vec<String>,
    /// Optional NIP-01 `kinds` filter enforced on live broadcasts too.
    pub kinds: Option<Vec<u16>>,
    pub tx: Sender<String>,
}

#[derive(Default)]
struct RegistryInner {
    next_generation: u64,
    member_acls: BTreeMap<String, (Vec<CommunityRole>, ChannelAclPolicy)>,
    by_member: BTreeMap<(String, String), Vec<ActiveSubscription>>,
}

/// Thread-safe unified ACL & live subscription registry eliminating all `CLOSED`-before-`EVENT` races.
#[derive(Default)]
pub struct LiveSubscriptionRegistry {
    inner: Mutex<RegistryInner>,
}

impl LiveSubscriptionRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Atomically updates one member's cached ACL (`None` = banned/removed) and immediately closes
    /// EVERY active live subscription that is no longer authorized (or wildcard on any downgrade).
    /// Returns the exact count of `CLOSED` frames emitted synchronously.
    pub fn apply_member_acl_update(
        &self,
        tenant_id: &str,
        pubkey: &str,
        new_acl: Option<(Vec<CommunityRole>, ChannelAclPolicy)>,
        explicit_revoked_scope: Option<&str>,
    ) -> usize {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let previous_acl = guard.member_acls.get(pubkey).cloned();
        match &new_acl {
            Some((roles, policy)) if !roles.is_empty() => {
                guard
                    .member_acls
                    .insert(pubkey.to_string(), (roles.clone(), policy.clone()));
            }
            _ => {
                guard.member_acls.remove(pubkey);
            }
        }

        // Determine if any role or cohort was removed compared to previous state (triggers wildcard sub teardown)
        let had_downgrade = match (&previous_acl, &new_acl) {
            (_, None) => true,
            (Some((old_roles, old_pol)), Some((new_roles, new_pol))) => {
                old_roles.iter().any(|r| !new_roles.contains(r))
                    || old_pol
                        .enrolled_cohort_channels
                        .iter()
                        .any(|c| !new_pol.enrolled_cohort_channels.contains(c))
            }
            (None, Some(_)) => false,
        };

        let mut closed_count = 0usize;
        let key = (tenant_id.to_string(), pubkey.to_string());
        if let Some(list) = guard.by_member.get_mut(&key) {
            let mut kept = Vec::new();
            for sub in list.drain(..) {
                let must_close = match &new_acl {
                    None => true,
                    Some((roles, policy)) if roles.is_empty() => {
                        let _ = policy;
                        true
                    }
                    Some((roles, policy)) => {
                        let explicit_hit = explicit_revoked_scope.is_some_and(|target| {
                            let norm = target.trim_start_matches('#');
                            sub.requested_scopes.is_empty()
                                || sub
                                    .requested_scopes
                                    .iter()
                                    .any(|s| s.trim_start_matches('#') == norm)
                        });
                        let wildcard_downgrade = sub.requested_scopes.is_empty() && had_downgrade;
                        let scope_denied = sub
                            .requested_scopes
                            .iter()
                            .any(|s| !can_read_channel(s, roles, policy));
                        explicit_hit || wildcard_downgrade || scope_denied
                    }
                };
                if must_close {
                    let frame = serde_json::json!([
                        "CLOSED",
                        sub.sub_id,
                        format!("restricted: {}", ErrorCode::RelayChannelAclDenied.as_str())
                    ])
                    .to_string();
                    let _ = sub.tx.try_send(frame);
                    closed_count += 1;
                } else {
                    kept.push(sub);
                }
            }
            if kept.is_empty() {
                guard.by_member.remove(&key);
            } else {
                *list = kept;
            }
        }
        closed_count
    }

    /// Reads the live cached ACL for a member (`None` if banned or not admitted).
    #[must_use]
    pub fn get_member_acl(&self, pubkey: &str) -> Option<(Vec<CommunityRole>, ChannelAclPolicy)> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.member_acls.get(pubkey).cloned())
    }

    /// Atomically verifies current member ACL + per-connection sub cap (`<= 20`) and registers a live
    /// subscription returning `(generation, roles, policy)` for generation-guarded backfill!
    #[allow(clippy::too_many_arguments)]
    pub fn try_register_subscription(
        &self,
        tenant_id: &str,
        pubkey: &str,
        conn_id: u64,
        sub_id: String,
        requested_scopes: Vec<String>,
        kinds: Option<Vec<u16>>,
        tx: Sender<String>,
        trace_id: &str,
    ) -> Result<(u64, Vec<CommunityRole>, ChannelAclPolicy), DomainError> {
        let mut guard = self.inner.lock().map_err(|_| {
            DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "relay-server::live_revocation",
                trace_id,
            )
        })?;

        let Some((roles, policy)) = guard.member_acls.get(pubkey).cloned() else {
            return Err(DomainError::new(
                ErrorCode::RelayMembershipDenied,
                "relay-server::live_revocation",
                trace_id,
            ));
        };

        for sc in &requested_scopes {
            if !can_read_channel(sc, &roles, &policy) {
                return Err(DomainError::new(
                    ErrorCode::RelayChannelAclDenied,
                    "relay-server::live_revocation",
                    trace_id,
                ));
            }
        }

        let key = (tenant_id.to_string(), pubkey.to_string());
        let existing_for_conn = guard
            .by_member
            .get(&key)
            .map(|list| {
                list.iter()
                    .filter(|s| s.conn_id == conn_id && s.sub_id != sub_id)
                    .count()
            })
            .unwrap_or(0);
        if existing_for_conn >= MAX_SUBSCRIPTIONS_PER_CONNECTION {
            return Err(DomainError::new(
                ErrorCode::RelayRateLimited,
                "relay-server::live_revocation",
                trace_id,
            )
            .with_detail("MAX_SUBSCRIPTIONS_PER_CONNECTION exceeded"));
        }

        guard.next_generation = guard.next_generation.saturating_add(1);
        let gen = guard.next_generation;
        let entry = guard.by_member.entry(key).or_default();
        entry.retain(|s| !(s.conn_id == conn_id && s.sub_id == sub_id));
        entry.push(ActiveSubscription {
            conn_id,
            sub_id,
            generation: gen,
            requested_scopes,
            kinds,
            tx,
        });

        Ok((gen, roles, policy))
    }

    /// Sends a backfill `EVENT` or `EOSE` frame ONLY while holding the lock and confirming `sub_gen`
    /// is still alive & authorized — enforcing event tags, dynamic `status`/`publish_at_unix` +
    /// per-course `kind:30023` Classroom ACLs (`FA1`, `FB1`, `SEC-FB-03`), AND inherited
    /// `effective_channel_scope` (`SEC-P4S1-05`, `SEC-P4S5-01`)!
    #[allow(clippy::too_many_arguments)]
    pub fn send_backfill_frame_if_alive_with_classroom_acl(
        &self,
        tenant_id: &str,
        pubkey: &str,
        conn_id: u64,
        sub_id: &str,
        expected_gen: u64,
        event_opt: Option<&NostrEventEnvelope>,
        effective_channel_scope: Option<&str>,
        lesson_course_acls: Option<&[ClassroomCoursePublishAcl]>,
        now_unix: i64,
        frame: String,
    ) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        let Some((roles, policy)) = guard.member_acls.get(pubkey) else {
            return false;
        };
        if let Some(ev) = event_opt {
            if !can_read_classroom_event_at(
                ev,
                pubkey,
                roles,
                policy,
                lesson_course_acls,
                now_unix,
            ) {
                return false;
            }
        }
        if let Some(scope) = effective_channel_scope {
            if !can_read_channel(scope, roles, policy) {
                return false;
            }
        }
        let key = (tenant_id.to_string(), pubkey.to_string());
        let Some(list) = guard.by_member.get(&key) else {
            return false;
        };
        let Some(sub) = list
            .iter()
            .find(|s| s.conn_id == conn_id && s.sub_id == sub_id && s.generation == expected_gen)
        else {
            return false;
        };
        sub.tx.try_send(frame).is_ok()
    }

    /// Sends a backfill `EVENT` or `EOSE` frame ONLY while holding the lock and confirming `sub_gen`
    /// is still alive & authorized — enforcing BOTH event tags AND inherited `effective_channel_scope`
    /// (e.g., `kind: 9735` targeting `#program-mothers` — `SEC-P4S1-05`, `SEC-P4S5-01`)!
    #[allow(clippy::too_many_arguments)]
    pub fn send_backfill_frame_if_alive(
        &self,
        tenant_id: &str,
        pubkey: &str,
        conn_id: u64,
        sub_id: &str,
        expected_gen: u64,
        event_opt: Option<&NostrEventEnvelope>,
        effective_channel_scope: Option<&str>,
        frame: String,
    ) -> bool {
        self.send_backfill_frame_if_alive_with_classroom_acl(
            tenant_id,
            pubkey,
            conn_id,
            sub_id,
            expected_gen,
            event_opt,
            effective_channel_scope,
            None,
            i64::MIN,
            frame,
        )
    }

    /// Unregisters a single `CLOSE`d subscription.
    pub fn unregister_subscription(&self, tenant_id: &str, pubkey: &str, conn_id: u64, sub_id: &str) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (tenant_id.to_string(), pubkey.to_string());
        if let Some(list) = guard.by_member.get_mut(&key) {
            list.retain(|s| !(s.conn_id == conn_id && s.sub_id == sub_id));
            if list.is_empty() {
                guard.by_member.remove(&key);
            }
        }
    }

    /// Cleans up all subscriptions owned by a closed or aborted WebSocket connection.
    pub fn unregister_connection(&self, tenant_id: &str, pubkey: &str, conn_id: u64) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (tenant_id.to_string(), pubkey.to_string());
        if let Some(list) = guard.by_member.get_mut(&key) {
            list.retain(|s| s.conn_id != conn_id);
            if list.is_empty() {
                guard.by_member.remove(&key);
            }
        }
    }

    /// Broadcasts a newly accepted event atomically inside the SAME lock that owns `member_acls`
    /// and `by_member`, enforcing `can_read_classroom_event_at` (`kind:1059` recipient isolation +
    /// dynamic `status`/`publish_at_unix` + per-course `kind:30023` ACLs + `h`/`d`/`cohort` ACLs)
    /// AND inherited `effective_channel_scope` (`FA1`, `FB1`, `SEC-FB-03`, `SEC-P4S1-04`, `SEC-P4S1-05`, `SEC-P4S5-01`).
    pub fn broadcast_authorized_event_with_classroom_acl(
        &self,
        tenant_id: &str,
        event: &NostrEventEnvelope,
        effective_channel_scope: Option<&str>,
        lesson_course_acls: Option<&[ClassroomCoursePublishAcl]>,
        now_unix: i64,
    ) -> usize {
        let mut delivered = 0usize;
        let mut event_scopes =
            core_protocol_engine::channel_acl::extract_event_channel_scopes(event);
        if let Some(eff) = effective_channel_scope {
            let norm = eff.trim_start_matches('#');
            if !norm.is_empty() && !event_scopes.contains(&norm) {
                event_scopes.push(norm);
            }
        }
        let Ok(guard) = self.inner.lock() else {
            return 0;
        };

        for ((tid, pubkey), subs) in &guard.by_member {
            if tid != tenant_id {
                continue;
            }
            let Some((roles, policy)) = guard.member_acls.get(pubkey) else {
                continue;
            };
            if !can_read_classroom_event_at(
                event,
                pubkey,
                roles,
                policy,
                lesson_course_acls,
                now_unix,
            ) {
                continue;
            }
            if let Some(scope) = effective_channel_scope {
                if !can_read_channel(scope, roles, policy) {
                    continue;
                }
            }
            for sub in subs {
                if let Some(ref kinds) = sub.kinds {
                    if !kinds.contains(&event.kind) {
                        continue;
                    }
                }
                let scope_matches = if sub.requested_scopes.is_empty() {
                    true
                } else {
                    sub.requested_scopes
                        .iter()
                        .any(|s| event_scopes.contains(&s.trim_start_matches('#')))
                };
                if scope_matches {
                    let frame = serde_json::json!(["EVENT", sub.sub_id, event]).to_string();
                    if sub.tx.try_send(frame).is_ok() {
                        delivered += 1;
                    }
                }
            }
        }
        delivered
    }

    /// Broadcasts a newly accepted event atomically inside the SAME lock that owns `member_acls`
    /// and `by_member`, enforcing `can_read_event_for_pubkey` (`kind:1059` recipient isolation +
    /// `h`/`d`/`cohort` ACLs) AND inherited `effective_channel_scope` (e.g., `kind: 9735` targeting
    /// `#program-mothers` — `SEC-P4S1-04`, `SEC-P4S1-05`, `SEC-P4S1-09`, `SEC-P4S5-01`).
    pub fn broadcast_authorized_event(
        &self,
        tenant_id: &str,
        event: &NostrEventEnvelope,
        effective_channel_scope: Option<&str>,
    ) -> usize {
        self.broadcast_authorized_event_with_classroom_acl(
            tenant_id,
            event,
            effective_channel_scope,
            None,
            i64::MIN,
        )
    }

    /// Returns total active subscriptions currently registered.
    #[must_use]
    pub fn active_subscription_count(&self) -> usize {
        self.inner
            .lock()
            .map(|g| g.by_member.values().map(Vec::len).sum())
            .unwrap_or(0)
    }
}
