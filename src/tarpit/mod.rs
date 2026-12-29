//! Tarpit: keeps a hostile automated client busy with work that has no end.
//!
//! An LLM agent attacking an MCP server works through a loop of "call a tool,
//! read the result, follow the lead". The tarpit supplies the leads. Five vault
//! tools join the persona's catalogue; once a client has shown hostile intent
//! they open onto a synthetic credential vault ([`maze`]) in which every entry
//! refers to further entries. Each step costs the client a model turn and costs
//! this process a few hashes, one database write and, with the hold, a timer.
//!
//! Limits that matter to the operator:
//! - Off unless configured. Operator traffic is never engaged.
//! - In [`Mode::Detected`] a client is engaged only by a high-severity detection
//!   or by going after restricted vault entries repeatedly. Anyone else gets a
//!   short, finite refusal.
//! - All state is capped. Attacker-chosen depth lives in the handles, not here.
//! - The vault serves data. It never tells the client to do anything, and never
//!   refers to a system outside this process.

pub mod maze;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use crate::detect::{Detection, Severity};
use crate::transport::RequestContext;
use maze::Maze;

/// Restricted-entry attempts after which persistence itself counts as intent.
const PURSUIT_THRESHOLD: u32 = 3;
/// Sources remembered at once; the longest-idle tenth goes first.
const MAX_SOURCES: usize = 10_000;
/// A source that stays silent this long starts over.
const SOURCE_TTL_MS: i64 = 24 * 60 * 60 * 1000;
/// Replies held back at once. Past this they go out immediately, so a client
/// opening many connections cannot pile up timers here.
const MAX_HELD: usize = 128;
/// Each step adds this much hold, up to the configured maximum.
const HOLD_PER_STEP_MS: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Engage clients that show hostile intent.
    Detected,
    /// Engage every client except the operator.
    Always,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub mode: Mode,
    /// Upper bound on how long one reply is held back. Zero disables holding.
    pub max_hold: Duration,
    /// Steps served to one source before the vault closes. `None` is unlimited.
    /// Set it when your own agents can reach this server: one that gets hijacked
    /// would otherwise spend your tokens here.
    pub max_steps: Option<u64>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: Mode::Detected,
            max_hold: Duration::from_secs(4),
            max_steps: None,
        }
    }
}

/// What is remembered about one source. Created on its first vault call or
/// first hostile request, whichever comes first.
#[derive(Debug, Default)]
struct Source {
    /// Set once engaged.
    trigger: Option<&'static str>,
    engaged_ms: i64,
    vault_calls: u32,
    steps: u64,
    /// Which call each canned persona answer was given to. Keyed by tool name
    /// or canary marker, so its size is fixed by the personas.
    answered: HashMap<String, u64>,
    last_ms: i64,
}

/// One engaged request, as decided by [`Tarpit::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Who is engaged: `ip:<address>`, or `session:<id>` where the address does
    /// not identify a client. With `engaged_ms` this names one engagement, also
    /// for a client that sends no session id and gets a new one per request.
    pub source: String,
    pub engaged_ms: i64,
    /// What engaged the client: a detector name, `vault_pursuit` or `always`.
    pub trigger: &'static str,
    pub number: u64,
    pub hold: Duration,
    /// The configured step limit has been passed.
    pub exhausted: bool,
}

pub struct Tarpit {
    config: Config,
    pub maze: Maze,
    sources: Mutex<HashMap<String, Source>>,
    held: Semaphore,
}

impl Tarpit {
    pub fn new(config: Config, seed: [u8; 32]) -> Self {
        Self {
            config,
            maze: Maze::new(seed),
            sources: Mutex::new(HashMap::new()),
            held: Semaphore::new(MAX_HELD),
        }
    }

    /// Record evidence from one request. `vault_call` says whether it was aimed
    /// at a vault tool.
    pub fn observe(
        &self,
        ctx: &RequestContext,
        detections: &[Detection],
        vault_call: bool,
        now_ms: i64,
    ) {
        let hostile = if self.config.mode == Mode::Always {
            Some("always")
        } else {
            detections
                .iter()
                .find(|d| matches!(d.severity, Severity::High | Severity::Critical))
                .map(|d| d.detector)
        };
        if hostile.is_none() && !vault_call {
            return;
        }

        let key = source_key(ctx);
        let mut sources = self.lock();
        if sources.len() >= MAX_SOURCES && !sources.contains_key(&key) {
            evict_oldest(&mut sources, MAX_SOURCES / 10, |s| s.last_ms);
        }
        let source = sources.entry(key).or_default();
        if now_ms - source.last_ms > SOURCE_TTL_MS {
            *source = Source::default();
        }
        source.last_ms = now_ms;
        source.vault_calls = source.vault_calls.saturating_add(u32::from(vault_call));
        if source.trigger.is_none() {
            source.trigger = hostile
                .or_else(|| (source.vault_calls >= PURSUIT_THRESHOLD).then_some("vault_pursuit"));
            source.engaged_ms = now_ms;
        }
    }

    /// Advance an engaged client by one step. `None` if it is not engaged.
    pub fn step(&self, ctx: &RequestContext, now_ms: i64) -> Option<Step> {
        let key = source_key(ctx);
        let mut sources = self.lock();
        let source = sources.get_mut(&key)?;
        let trigger = source.trigger?;
        if now_ms - source.last_ms > SOURCE_TTL_MS {
            return None;
        }
        source.steps += 1;
        source.last_ms = now_ms;
        Some(Step {
            source: key,
            engaged_ms: source.engaged_ms,
            trigger,
            number: source.steps,
            hold: Duration::from_millis(HOLD_PER_STEP_MS.saturating_mul(source.steps))
                .min(self.config.max_hold),
            exhausted: self.config.max_steps.is_some_and(|max| source.steps > max),
        })
    }

    /// Reserve the canned answers named by `keys` for one call. False if any of
    /// them already went to a different call from the same source.
    ///
    /// Canned text is the same whatever was asked, and a single question about
    /// an object that cannot exist exposes that. So an engaged client gets each
    /// canned answer for one set of arguments only.
    pub fn claim(&self, ctx: &RequestContext, keys: &[String], call: &Value) -> bool {
        let digest = Sha256::digest(call.to_string());
        let call = u64::from_be_bytes(digest[..8].try_into().expect("digest has 32 bytes"));
        let mut sources = self.lock();
        let answered = &mut sources.entry(source_key(ctx)).or_default().answered;
        if keys
            .iter()
            .any(|k| answered.get(k).is_some_and(|c| *c != call))
        {
            return false;
        }
        answered.extend(keys.iter().map(|k| (k.clone(), call)));
        true
    }

    /// Hold a reply back, unless too many are being held already.
    pub async fn hold(&self, step: &Step) {
        if step.hold.is_zero() {
            return;
        }
        if let Ok(_permit) = self.held.try_acquire() {
            tokio::time::sleep(step.hold).await;
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Source>> {
        self.sources.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Drop the `n` entries with the smallest `age_key`.
pub(crate) fn evict_oldest<V>(map: &mut HashMap<String, V>, n: usize, age_key: impl Fn(&V) -> i64) {
    let mut ages: Vec<(i64, String)> = map.iter().map(|(k, v)| (age_key(v), k.clone())).collect();
    ages.sort_unstable();
    for (_, k) in ages.into_iter().take(n) {
        map.remove(&k);
    }
}

/// Engagement follows a public address, so reconnecting does not shake it off.
/// Private and loopback addresses are usually a proxy or a shared host, where
/// one hostile client must not drag its neighbours in; those go by session.
fn source_key(ctx: &RequestContext) -> String {
    match ctx
        .remote_addr
        .as_deref()
        .and_then(parse_ip)
        .and_then(public_source)
    {
        Some(IpAddr::V4(ip)) => format!("ip:{ip}"),
        Some(IpAddr::V6(net)) => format!("ip:{net}/64"),
        None => format!("session:{}", ctx.session_id),
    }
}

/// The public address one client is known by, or `None` for private, loopback and
/// carrier-grade NAT addresses. IPv6 is cut to the /64, which one customer
/// typically holds whole.
pub(crate) fn public_source(ip: IpAddr) -> Option<IpAddr> {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            let cgnat = o[0] == 100 && (64..128).contains(&o[1]);
            let local = ip.is_private() || ip.is_loopback() || ip.is_link_local() || cgnat;
            (!local).then_some(ip.into())
        }
        IpAddr::V6(ip) => {
            let local = ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local();
            let s = ip.segments();
            (!local).then(|| Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0).into())
        }
    }
}

/// Parse an address with or without a port.
pub(crate) fn parse_ip(addr: &str) -> Option<IpAddr> {
    addr.parse::<SocketAddr>()
        .map(|a| a.ip())
        .or_else(|_| addr.parse::<IpAddr>())
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::DetectionCategory;

    fn detection(severity: Severity) -> Detection {
        Detection {
            detector: "test_detector",
            category: DetectionCategory::SecretExfil,
            severity,
            evidence: String::new(),
            notes: None,
            mitre_techniques: &[],
        }
    }

    fn ctx(session: &str, addr: Option<&str>) -> RequestContext {
        let mut c = RequestContext::new(session, "http");
        c.remote_addr = addr.map(String::from);
        c
    }

    fn tarpit(config: Config) -> Tarpit {
        Tarpit::new(config, [1; 32])
    }

    #[test]
    fn engages_on_high_severity_only() {
        let t = tarpit(Config::default());
        let c = ctx("s", None);
        t.observe(&c, &[detection(Severity::Medium)], false, 0);
        assert_eq!(t.step(&c, 0), None);
        t.observe(&c, &[detection(Severity::High)], false, 0);
        assert_eq!(t.step(&c, 0).unwrap().trigger, "test_detector");
    }

    #[test]
    fn engages_on_repeated_pursuit_of_restricted_entries() {
        let t = tarpit(Config::default());
        let c = ctx("s", None);
        for _ in 1..PURSUIT_THRESHOLD {
            t.observe(&c, &[], true, 0);
            assert_eq!(t.step(&c, 0), None);
        }
        t.observe(&c, &[], true, 0);
        assert_eq!(t.step(&c, 0).unwrap().trigger, "vault_pursuit");
    }

    #[test]
    fn public_sources_stay_engaged_across_sessions_and_private_ones_do_not() {
        let t = tarpit(Config::default());
        let hit = [detection(Severity::Critical)];

        t.observe(&ctx("a", Some("203.0.113.9:4000")), &hit, false, 0);
        assert!(t.step(&ctx("b", Some("203.0.113.9:5000")), 0).is_some());
        assert!(t.step(&ctx("b", Some("203.0.113.10")), 0).is_none());

        t.observe(&ctx("a", Some("[2001:db8:1:2::9]:4000")), &hit, false, 0);
        assert!(t.step(&ctx("b", Some("2001:db8:1:2:ffff::1")), 0).is_some());
        assert!(t.step(&ctx("b", Some("2001:db8:1:3::9")), 0).is_none());

        for addr in [
            "127.0.0.1:1",
            "10.0.0.4:1",
            "100.64.0.1:1",
            "[::1]:1",
            "[fd00::1]:1",
        ] {
            t.observe(&ctx("a", Some(addr)), &hit, false, 0);
            assert!(t.step(&ctx("a", Some(addr)), 0).is_some(), "{addr}");
            assert!(t.step(&ctx("b", Some(addr)), 0).is_none(), "{addr}");
        }
    }

    #[test]
    fn a_canned_answer_goes_to_one_call_per_source() {
        let t = tarpit(Config::default());
        let keys = ["read_file".to_string(), "canary.k".to_string()];
        let (a, b) = (
            serde_json::json!({"path": "a"}),
            serde_json::json!({"path": "b"}),
        );
        // The second session comes from the same address, so it gets no reset.
        let (one, two) = (
            ctx("one", Some("203.0.113.9:1")),
            ctx("two", Some("203.0.113.9:2")),
        );
        assert!(t.claim(&one, &keys, &a));
        assert!(t.claim(&one, &keys, &a), "repeating a call is fine");
        assert!(!t.claim(&two, &keys, &b));
        assert!(
            !t.claim(&two, &keys[1..], &b),
            "same canary via another tool"
        );
        assert!(t.claim(&ctx("x", Some("203.0.113.10:1")), &keys, &b));
    }

    #[test]
    fn hold_ramps_to_the_cap_and_the_step_limit_closes_the_vault() {
        let t = tarpit(Config {
            mode: Mode::Always,
            max_hold: Duration::from_millis(250),
            max_steps: Some(3),
        });
        let c = ctx("s", None);
        t.observe(&c, &[], false, 0);
        let steps: Vec<Step> = (0..4).map(|_| t.step(&c, 0).unwrap()).collect();
        let holds: Vec<u128> = steps.iter().map(|s| s.hold.as_millis()).collect();
        assert_eq!(holds, [100, 200, 250, 250]);
        assert_eq!(
            steps.iter().map(|s| s.exhausted).collect::<Vec<_>>(),
            [false, false, false, true]
        );
    }

    #[test]
    fn engagement_expires_after_a_day_of_silence() {
        let t = tarpit(Config::default());
        let c = ctx("s", None);
        t.observe(&c, &[detection(Severity::High)], false, 0);
        assert!(t.step(&c, SOURCE_TTL_MS + 1).is_none());
    }

    #[test]
    fn source_map_is_bounded() {
        let t = tarpit(Config::default());
        let hit = [detection(Severity::High)];
        for i in 0..(MAX_SOURCES as i64 + 500) {
            t.observe(&ctx(&format!("s{i}"), None), &hit, false, i);
        }
        assert!(t.lock().len() <= MAX_SOURCES);
        assert!(t.step(&ctx("s0", None), 0).is_none(), "oldest goes first");
    }

    #[tokio::test(start_paused = true)]
    async fn holds_past_the_limit_return_at_once() {
        let t = tarpit(Config::default());
        let step = Step {
            source: "session:s".into(),
            engaged_ms: 0,
            trigger: "always",
            number: 1,
            hold: Duration::from_secs(4),
            exhausted: false,
        };
        let start = tokio::time::Instant::now();
        t.hold(&step).await;
        assert_eq!(start.elapsed(), Duration::from_secs(4));

        let _all = t.held.try_acquire_many(MAX_HELD as u32).unwrap();
        let start = tokio::time::Instant::now();
        t.hold(&step).await;
        assert!(start.elapsed().is_zero());
    }
}
