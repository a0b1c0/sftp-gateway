use crate::db::models::IpBanRecord;
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

pub const FAIL_THRESHOLD: i64 = 5;
const FAIL_WINDOW_MS: i64 = 3_600_000; // 1 hour
const MAX_TRACKED_IPS: usize = 50_000;
const PRUNE_INTERVAL_MS: i64 = 30_000; // Run full retain scan at most once every 30s
const IDLE_PRUNE_MS: i64 = 30 * 86_400_000; // 30 days
const LOCAL_BAN_GRACE_MS: i64 = 15_000; // Protect fresh local bans from racing with async DB upsert

#[derive(Debug, Clone)]
pub struct BanTrigger {
    pub strike_level: i64,
    pub fail_count: i64,
    pub banned_until: i64,
    pub duration_secs: i64,
}

#[derive(Debug, Clone, Default)]
struct IpEntry {
    consecutive_fails: i64,
    total_fails: i64,
    strike_level: i64,
    banned_until: i64, // -1 = permanent, 0 = not banned, >0 = epoch ms
    last_fail_at: i64,
    local_ban_grace_until: i64,
}

impl IpEntry {
    fn is_active_at(&self, now_ms: i64) -> bool {
        self.banned_until == -1 || self.banned_until > now_ms
    }
}

#[derive(Default)]
struct GuardState {
    entries: HashMap<IpAddr, IpEntry>,
    last_prune_ms: i64,
}

#[derive(Clone, Default)]
pub struct IpBanGuard {
    state: Arc<RwLock<GuardState>>,
}

pub fn ban_duration_secs_for_strike(strike_level: i64) -> i64 {
    match strike_level {
        ..=1 => 600,    // 10 minutes
        2 => 3_600,     // 1 hour
        3 => 86_400,    // 24 hours
        4 => 604_800,   // 7 days
        _ => 2_592_000, // 30 days cap
    }
}

impl IpBanGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.is_banned_at(ip, Utc::now().timestamp_millis())
    }

    pub fn active_ban_count(&self) -> usize {
        let now_ms = Utc::now().timestamp_millis();
        let Ok(state) = self.state.read() else {
            return 0;
        };
        state
            .entries
            .values()
            .filter(|e| e.is_active_at(now_ms))
            .count()
    }

    fn is_banned_at(&self, ip: IpAddr, now_ms: i64) -> bool {
        let Ok(state) = self.state.read() else {
            return false;
        };
        state
            .entries
            .get(&ip)
            .map(|e| e.is_active_at(now_ms))
            .unwrap_or(false)
    }

    pub fn record_failure(&self, ip: IpAddr) -> Option<BanTrigger> {
        self.record_failure_at(ip, Utc::now().timestamp_millis())
    }

    fn record_failure_at(&self, ip: IpAddr, now_ms: i64) -> Option<BanTrigger> {
        let Ok(mut state) = self.state.write() else {
            return None;
        };

        if state.entries.len() >= MAX_TRACKED_IPS && !state.entries.contains_key(&ip) {
            if state.last_prune_ms == 0
                || now_ms.saturating_sub(state.last_prune_ms) >= PRUNE_INTERVAL_MS
            {
                state.last_prune_ms = now_ms;
                state.entries.retain(|_, e| {
                    e.is_active_at(now_ms) || now_ms.saturating_sub(e.last_fail_at) < FAIL_WINDOW_MS
                });
            }

            // Still at capacity after rate-limited prune: drop tracking this new 1-strike IP
            // in O(1) so distributed scans cannot cause unbounded memory or O(N^2) lock storms.
            if state.entries.len() >= MAX_TRACKED_IPS {
                return None;
            }
        }

        let entry = state.entries.entry(ip).or_default();
        if entry.is_active_at(now_ms) {
            return None;
        }

        if entry.last_fail_at > 0 && now_ms - entry.last_fail_at > FAIL_WINDOW_MS {
            entry.consecutive_fails = 0;
        }

        entry.consecutive_fails += 1;
        entry.total_fails += 1;
        entry.last_fail_at = now_ms;

        if entry.consecutive_fails >= FAIL_THRESHOLD {
            entry.consecutive_fails = 0;
            entry.strike_level = (entry.strike_level + 1).min(5);
            let duration_secs = ban_duration_secs_for_strike(entry.strike_level);
            entry.banned_until = now_ms + duration_secs * 1000;
            entry.local_ban_grace_until = now_ms + LOCAL_BAN_GRACE_MS;
            return Some(BanTrigger {
                strike_level: entry.strike_level,
                fail_count: entry.total_fails,
                banned_until: entry.banned_until,
                duration_secs,
            });
        }

        None
    }

    pub fn record_success(&self, ip: IpAddr) {
        if let Ok(mut state) = self.state.write() {
            state.entries.remove(&ip);
        }
    }

    /// Synchronize active bans from XSQLD into memory.
    /// - New/updated DB bans take effect immediately.
    /// - Entries that were supposed to still be active in memory but are absent from DB
    ///   were manually unbanned by an admin, so they are removed completely.
    /// - Entries whose ban expired naturally keep their `strike_level` for future escalation.
    pub fn sync_from_db(&self, records: Vec<IpBanRecord>) {
        self.sync_from_db_at(records, Utc::now().timestamp_millis());
    }

    fn sync_from_db_at(&self, records: Vec<IpBanRecord>, now_ms: i64) {
        let Ok(mut state) = self.state.write() else {
            return;
        };

        let mut active_ips = HashSet::with_capacity(records.len());
        for rec in records {
            let Ok(ip) = rec.ip.trim().parse::<IpAddr>() else {
                continue;
            };
            if rec.banned_until != -1 && rec.banned_until <= now_ms {
                continue;
            }
            active_ips.insert(ip);
            let entry = state.entries.entry(ip).or_default();
            entry.banned_until = rec.banned_until;
            entry.strike_level = entry.strike_level.max(rec.strike_level);
            entry.total_fails = entry.total_fails.max(rec.fail_count);
            entry.local_ban_grace_until = 0;
        }

        state.entries.retain(|ip, entry| {
            if active_ips.contains(ip) {
                return true;
            }
            // Protect a freshly triggered local auto-ban whose async DB upsert may still be in-flight
            if entry.is_active_at(now_ms) && entry.local_ban_grace_until > now_ms {
                return true;
            }
            // Was still actively banned in memory, yet removed from DB -> manual unban!
            if entry.is_active_at(now_ms) {
                return false;
            }
            // Expired naturally: clear banned_until, prune if idle > 30 days
            entry.banned_until = 0;
            entry.local_ban_grace_until = 0;
            entry.last_fail_at > 0 && now_ms - entry.last_fail_at < IDLE_PRUNE_MS
        });
    }

    #[cfg(test)]
    fn tracked_len(&self) -> usize {
        self.state.read().map(|s| s.entries.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_escalating_ban_ladder_and_cap() {
        let guard = IpBanGuard::new();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let mut t = 1_700_000_000_000_i64;

        let expected_durations = [600, 3_600, 86_400, 604_800, 2_592_000, 2_592_000];
        for (idx, expected_secs) in expected_durations.iter().enumerate() {
            for _ in 0..4 {
                assert!(guard.record_failure_at(ip, t).is_none());
                assert!(!guard.is_banned_at(ip, t));
                t += 1_000;
            }
            let trig = guard
                .record_failure_at(ip, t)
                .expect("5th failure should trigger ban");
            assert_eq!(trig.duration_secs, *expected_secs, "strike {}", idx + 1);
            assert!(guard.is_banned_at(ip, t));
            assert!(guard.is_banned_at(ip, trig.banned_until - 1));
            // Advance past expiry
            t = trig.banned_until + 1_000;
            assert!(!guard.is_banned_at(ip, t));
        }
    }

    #[test]
    fn test_manual_ban_and_unban_sync() {
        let guard = IpBanGuard::new();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
        let now = 1_700_000_000_000_i64;

        // Manual permanent ban synced from DB
        guard.sync_from_db_at(
            vec![IpBanRecord {
                ip: ip.to_string(),
                fail_count: 0,
                strike_level: 0,
                banned_until: -1,
            }],
            now,
        );
        assert!(guard.is_banned_at(ip, now));
        assert!(guard.is_banned_at(ip, now + 999_999_999));

        // Admin deletes ban -> empty sync unbans immediately
        guard.sync_from_db_at(vec![], now + 15_000);
        assert!(!guard.is_banned_at(ip, now + 15_000));
    }

    #[test]
    fn test_success_resets_failures_and_strikes() {
        let guard = IpBanGuard::new();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5));
        let mut t = 1_700_000_000_000_i64;

        for _ in 0..5 {
            guard.record_failure_at(ip, t);
            t += 1_000;
        }
        assert!(guard.is_banned_at(ip, t));

        // After ban expires, legitimate login resets strike level back to 0
        t += 700_000;
        guard.record_success(ip);

        for _ in 0..4 {
            assert!(guard.record_failure_at(ip, t).is_none());
            t += 1_000;
        }
        let trig = guard.record_failure_at(ip, t).unwrap();
        assert_eq!(trig.strike_level, 1);
        assert_eq!(trig.duration_secs, 600);
    }

    #[test]
    fn test_local_ban_grace_window_prevents_sync_race() {
        let guard = IpBanGuard::new();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let t = 1_700_000_000_000_i64;

        for i in 0..5 {
            guard.record_failure_at(ip, t + i * 100);
        }
        assert!(guard.is_banned_at(ip, t + 500));

        // Immediate reload before async DB upsert lands must NOT clear the fresh local ban
        guard.sync_from_db_at(vec![], t + 1_000);
        assert!(guard.is_banned_at(ip, t + 1_000));

        // After grace window expires, an empty DB sync treats it as manually unbanned
        guard.sync_from_db_at(vec![], t + LOCAL_BAN_GRACE_MS + 1_000);
        assert!(!guard.is_banned_at(ip, t + LOCAL_BAN_GRACE_MS + 1_000));
    }

    #[test]
    fn test_bounded_tracked_ips_under_distributed_flood() {
        let guard = IpBanGuard::new();
        let base_t = 1_700_000_000_000_i64;
        let total_distinct = (MAX_TRACKED_IPS + 5_000) as u32;

        // Simulate >50,000 distinct IPs failing within 1 hour (10ms apart = 550s total)
        for i in 0..total_distinct {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0A00_0000_u32 + i));
            guard.record_failure_at(ip, base_t + (i as i64) * 10);
        }

        assert_eq!(guard.tracked_len(), MAX_TRACKED_IPS);

        // An already-tracked IP still escalates to a ban even while at capacity
        let first_ip = IpAddr::V4(Ipv4Addr::from(0x0A00_0000_u32));
        let now = base_t + (total_distinct as i64) * 10;
        for step in 0..3 {
            assert!(guard
                .record_failure_at(first_ip, now + step * 100)
                .is_none());
        }
        let trig = guard
            .record_failure_at(first_ip, now + 400)
            .expect("existing tracked IP must still trigger ban at threshold");
        assert_eq!(trig.strike_level, 1);
        assert!(guard.is_banned_at(first_ip, now + 400));

        // After FAIL_WINDOW_MS passes, stale 1-strike entries are pruned on next overflow,
        // freeing room for new IPs while preserving active/recent entries.
        let later = now + FAIL_WINDOW_MS + PRUNE_INTERVAL_MS + 1_000;
        let fresh_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200));
        assert!(guard.record_failure_at(fresh_ip, later).is_none());
        assert!(guard.tracked_len() <= 2);
    }
}
