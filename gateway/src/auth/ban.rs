use crate::db::models::IpBanRecord;
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

pub const FAIL_THRESHOLD: i64 = 5;
const FAIL_WINDOW_MS: i64 = 3_600_000; // 1 hour
const MAX_TRACKED_IPS: usize = 50_000;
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

#[derive(Clone, Default)]
pub struct IpBanGuard {
    entries: Arc<RwLock<HashMap<IpAddr, IpEntry>>>,
}

pub fn ban_duration_secs_for_strike(strike_level: i64) -> i64 {
    match strike_level {
        ..=1 => 600,     // 10 minutes
        2 => 3_600,      // 1 hour
        3 => 86_400,     // 24 hours
        4 => 604_800,    // 7 days
        _ => 2_592_000,  // 30 days cap
    }
}

impl IpBanGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.is_banned_at(ip, Utc::now().timestamp_millis())
    }

    fn is_banned_at(&self, ip: IpAddr, now_ms: i64) -> bool {
        let Ok(guard) = self.entries.read() else {
            return false;
        };
        guard.get(&ip).map(|e| e.is_active_at(now_ms)).unwrap_or(false)
    }

    pub fn record_failure(&self, ip: IpAddr) -> Option<BanTrigger> {
        self.record_failure_at(ip, Utc::now().timestamp_millis())
    }

    fn record_failure_at(&self, ip: IpAddr, now_ms: i64) -> Option<BanTrigger> {
        let Ok(mut guard) = self.entries.write() else {
            return None;
        };

        if guard.len() >= MAX_TRACKED_IPS && !guard.contains_key(&ip) {
            guard.retain(|_, e| e.is_active_at(now_ms) || now_ms - e.last_fail_at < FAIL_WINDOW_MS);
        }

        let entry = guard.entry(ip).or_default();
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
        if let Ok(mut guard) = self.entries.write() {
            guard.remove(&ip);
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
        let Ok(mut guard) = self.entries.write() else {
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
            let entry = guard.entry(ip).or_default();
            entry.banned_until = rec.banned_until;
            entry.strike_level = entry.strike_level.max(rec.strike_level);
            entry.total_fails = entry.total_fails.max(rec.fail_count);
            entry.local_ban_grace_until = 0;
        }

        guard.retain(|ip, entry| {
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
}
