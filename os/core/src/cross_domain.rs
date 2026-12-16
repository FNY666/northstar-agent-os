//! Task 33: protocol shared by the real cross-domain processes (`rw_witness`, `rw_executor`,
//! `rw_controller`). Each process runs in its own namespaces with its own storage. This file
//! holds the wire format, MACs, sealed state files, and crash-injection hooks.
//!
//! Trust model (see the README Task 33 section for the full statement):
//! - The witness holds the receipt MAC key and the executor MAC key. Controllers and the
//!   executor hold no witness key, so they cannot mint receipts.
//! - The executor holds only the executor key. It must ask the witness to consume a grant.
//! - Every state file is sealed with a SHA-256 checksum. A checksum failure, a truncation or a
//!   missing file on a non-init start is a refusal. Nothing silently resets.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Logical ticks a takeover waits after the owner's last heartbeat.
pub const LEASE: u64 = 2;

pub type Key = [u8; 32];

pub fn hmac(key: &Key, msg: &str) -> [u8; 32] {
    let mut m = HmacSha256::new_from_slice(key).expect("any key length");
    m.update(msg.as_bytes());
    m.finalize().into_bytes().into()
}

pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            // Writing to a String cannot fail.
            let _ = write!(s, "{x:02x}");
            s
        })
}

pub fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

pub fn sha_hex(s: &str) -> String {
    hex(Sha256::digest(s.as_bytes()).as_slice())
}

/// The authority fields a receipt, grant, and execution are bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fields {
    pub task: u64,
    pub attempt: u64,
    pub gen: u64,
    pub rev: u64,
    pub owner: u64,
    pub baseline: [u8; 32],
    pub policy: u64,
    pub verifier: u64,
}

impl Fields {
    pub fn wire(&self) -> String {
        format!(
            "{} {} {} {} {} {} {} {}",
            self.task,
            self.attempt,
            self.gen,
            self.rev,
            self.owner,
            hex(&self.baseline),
            self.policy,
            self.verifier
        )
    }

    pub fn parse(t: &[&str]) -> Option<Fields> {
        if t.len() != 8 {
            return None;
        }
        Some(Fields {
            task: t[0].parse().ok()?,
            attempt: t[1].parse().ok()?,
            gen: t[2].parse().ok()?,
            rev: t[3].parse().ok()?,
            owner: t[4].parse().ok()?,
            baseline: unhex32(t[5])?,
            policy: t[6].parse().ok()?,
            verifier: t[7].parse().ok()?,
        })
    }
}

pub fn receipt_mac(k: &Key, f: &Fields) -> [u8; 32] {
    hmac(k, &format!("H|{}", f.wire()))
}

pub fn grant_mac(k: &Key, effect: u64, f: &Fields) -> [u8; 32] {
    hmac(k, &format!("G|{}|{}", effect, f.wire()))
}

/// Executor-keyed authentication for CONSUME and DONE.
pub fn exec_mac(k: &Key, msg: &str) -> [u8; 32] {
    hmac(k, &format!("X|{msg}"))
}

pub fn digest_of(effect: u64, f: &Fields) -> String {
    sha_hex(&format!("{}|{}|{}|{}", effect, f.task, f.attempt, f.gen))
}

// ---------------------------------------------------------------------------
// Sealed state files.

/// Write `text` atomically: temp file, fsync, rename, fsync of the directory.
pub fn save_atomic(path: &Path, text: &str) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Split a sealed file into its body. The last line must be `sum <sha256 of body>`.
pub fn unseal(text: &str) -> Result<&str, String> {
    // An empty body is a single `sum` line, which has no preceding newline.
    let (body, last) = match text.trim_end_matches('\n').rfind('\n') {
        Some(idx) => text.split_at(idx + 1),
        None => ("", text),
    };
    let sum = last
        .trim()
        .strip_prefix("sum ")
        .ok_or("missing checksum line")?;
    if sha_hex(body) != sum {
        return Err("checksum mismatch".into());
    }
    Ok(body)
}

pub fn seal(body: &str) -> String {
    format!("{body}sum {}\n", sha_hex(body))
}

// ---------------------------------------------------------------------------
// Witness state.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffState {
    Granted,
    Consumed,
    Done([u8; 32]),
}

#[derive(Clone, Debug)]
pub struct Domain {
    pub f: Fields,
    pub beat: u64,
}

#[derive(Clone, Debug)]
pub struct Effect {
    pub f: Fields,
    pub grant: [u8; 32],
    pub state: EffState,
}

#[derive(Clone, Debug, Default)]
pub struct WState {
    pub now: u64,
    pub domains: BTreeMap<u64, Domain>,
    pub effects: BTreeMap<u64, Effect>,
}

impl WState {
    pub fn encode(&self) -> String {
        let mut body = format!("now {}\n", self.now);
        for d in self.domains.values() {
            body += &format!("dom {} {}\n", d.f.wire(), d.beat);
        }
        for (e, x) in &self.effects {
            let st = match &x.state {
                EffState::Granted => "G".to_string(),
                EffState::Consumed => "C".to_string(),
                EffState::Done(d) => format!("D{}", hex(d)),
            };
            body += &format!("eff {} {} {} {}\n", e, x.f.wire(), hex(&x.grant), st);
        }
        seal(&body)
    }

    pub fn decode(text: &str) -> Result<WState, String> {
        let body = unseal(text)?;
        let mut st = WState::default();
        let mut saw_now = false;
        for line in body.lines() {
            let t: Vec<&str> = line.split_whitespace().collect();
            match t.first().copied() {
                Some("now") => {
                    st.now = t.get(1).and_then(|v| v.parse().ok()).ok_or("bad now")?;
                    saw_now = true;
                }
                Some("dom") if t.len() == 10 => {
                    let f = Fields::parse(&t[1..9]).ok_or("bad dom fields")?;
                    let beat = t[9].parse().map_err(|_| "bad beat")?;
                    st.domains.insert(f.task, Domain { f, beat });
                }
                Some("eff") if t.len() == 12 => {
                    let effect: u64 = t[1].parse().map_err(|_| "bad effect")?;
                    let f = Fields::parse(&t[2..10]).ok_or("bad eff fields")?;
                    let grant = unhex32(t[10]).ok_or("bad grant")?;
                    let state = match t[11] {
                        "G" => EffState::Granted,
                        "C" => EffState::Consumed,
                        s if s.starts_with('D') => {
                            EffState::Done(unhex32(&s[1..]).ok_or("bad digest")?)
                        }
                        _ => return Err("bad effect state".into()),
                    };
                    st.effects.insert(effect, Effect { f, grant, state });
                }
                _ => return Err(format!("unrecognized state line: {line}")),
            }
        }
        if !saw_now {
            return Err("missing now".into());
        }
        Ok(st)
    }
}

pub struct Keys {
    pub witness: Key,
    pub executor: Key,
}

fn parse_u64(s: Option<&&str>) -> Option<u64> {
    s?.parse().ok()
}

/// Apply one request to the witness state. Returns (response line, whether state changed).
pub fn witness_handle(st: &mut WState, k: &Keys, req: &[&str]) -> (String, bool) {
    let err = || ("ERR malformed".to_string(), false);
    match req.first().copied() {
        Some("TICK") => {
            st.now += 1;
            (format!("OK {}", st.now), true)
        }
        Some("HEAD") => {
            let Some(task) = parse_u64(req.get(1)) else {
                return err();
            };
            match st.domains.get(&task) {
                None => (format!("NONE {}", st.now), false),
                Some(d) => (
                    format!(
                        "HEAD {} {} {} {}",
                        st.now,
                        d.beat,
                        d.f.wire(),
                        hex(&receipt_mac(&k.witness, &d.f))
                    ),
                    false,
                ),
            }
        }
        // CLAIM task attempt owner expected_rev baseline policy verifier
        Some("CLAIM") if req.len() == 8 => {
            let (Some(task), Some(attempt), Some(owner), Some(expected)) = (
                parse_u64(req.get(1)),
                parse_u64(req.get(2)),
                parse_u64(req.get(3)),
                parse_u64(req.get(4)),
            ) else {
                return err();
            };
            let (Some(baseline), Some(policy), Some(verifier)) = (
                req.get(5).and_then(|s| unhex32(s)),
                parse_u64(req.get(6)),
                parse_u64(req.get(7)),
            ) else {
                return err();
            };
            let cur = st.domains.get(&task).cloned();
            let cur_rev = cur.as_ref().map_or(0, |d| d.f.rev);
            if expected != cur_rev {
                return (format!("CONFLICT {cur_rev}"), false);
            }
            if let Some(d) = &cur {
                if d.f.owner == owner {
                    return ("DENY self_owned".into(), false);
                }
                if st.now < d.beat + LEASE {
                    return ("DENY lease_live".into(), false);
                }
            }
            let gen = cur.as_ref().map_or(0, |d| d.f.gen) + 1;
            let f = Fields {
                task,
                attempt,
                gen,
                rev: cur_rev + 1,
                owner,
                baseline,
                policy,
                verifier,
            };
            let mac = receipt_mac(&k.witness, &f);
            st.domains.insert(
                task,
                Domain {
                    f: f.clone(),
                    beat: st.now,
                },
            );
            (format!("OK {} {} {}", st.now, f.wire(), hex(&mac)), true)
        }
        // BEAT task owner gen rev
        Some("BEAT") if req.len() == 5 => {
            let (Some(task), Some(owner), Some(gen), Some(rev)) = (
                parse_u64(req.get(1)),
                parse_u64(req.get(2)),
                parse_u64(req.get(3)),
                parse_u64(req.get(4)),
            ) else {
                return err();
            };
            let now = st.now;
            match st.domains.get_mut(&task) {
                Some(d) if d.f.owner == owner && d.f.gen == gen && d.f.rev == rev => {
                    d.beat = now;
                    ("OK".into(), true)
                }
                _ => ("DENY not_current".into(), false),
            }
        }
        // GRANT effect <8 fields> receipt_mac
        Some("GRANT") if req.len() == 11 => {
            let (Some(effect), Some(f), Some(mac)) = (
                parse_u64(req.get(1)),
                Fields::parse(&req[2..10]),
                req.get(10).and_then(|s| unhex32(s)),
            ) else {
                return err();
            };
            if receipt_mac(&k.witness, &f) != mac {
                return ("DENY forged_receipt".into(), false);
            }
            let current = st.domains.get(&f.task).map(|d| d.f.clone());
            if current.as_ref() != Some(&f) {
                return ("DENY stale_authority".into(), false);
            }
            if let Some(e) = st.effects.get(&effect) {
                if e.f == f && e.state == EffState::Granted {
                    return (format!("OK {}", hex(&e.grant)), false);
                }
                return ("DENY effect_exists".into(), false);
            }
            let g = grant_mac(&k.witness, effect, &f);
            st.effects.insert(
                effect,
                Effect {
                    f,
                    grant: g,
                    state: EffState::Granted,
                },
            );
            (format!("OK {}", hex(&g)), true)
        }
        // CONSUME effect <8 fields> grant exec_mac  (executor only)
        Some("CONSUME") if req.len() == 12 => {
            let (Some(effect), Some(f), Some(grant), Some(xmac)) = (
                parse_u64(req.get(1)),
                Fields::parse(&req[2..10]),
                req.get(10).and_then(|s| unhex32(s)),
                req.get(11).and_then(|s| unhex32(s)),
            ) else {
                return err();
            };
            let msg = format!("CONSUME|{}|{}|{}", effect, f.wire(), hex(&grant));
            if exec_mac(&k.executor, &msg) != xmac {
                return ("DENY forged_executor".into(), false);
            }
            let Some(e) = st.effects.get(&effect) else {
                return ("DENY no_grant".into(), false);
            };
            if e.f != f || e.grant != grant {
                return ("DENY grant_mismatch".into(), false);
            }
            if e.state != EffState::Granted {
                return ("DENY already_consumed".into(), false);
            }
            let head = st.domains.get(&f.task).map(|d| d.f.clone());
            if head.as_ref() != Some(&f) {
                return ("DENY stale_authority".into(), false);
            }
            st.effects.get_mut(&effect).expect("present").state = EffState::Consumed;
            ("OK".into(), true)
        }
        // DONE effect digest exec_mac  (executor only)
        Some("DONE") if req.len() == 4 => {
            let (Some(effect), Some(digest), Some(xmac)) = (
                parse_u64(req.get(1)),
                req.get(2).and_then(|s| unhex32(s)),
                req.get(3).and_then(|s| unhex32(s)),
            ) else {
                return err();
            };
            let msg = format!("DONE|{}|{}", effect, hex(&digest));
            if exec_mac(&k.executor, &msg) != xmac {
                return ("DENY forged_executor".into(), false);
            }
            match st.effects.get_mut(&effect) {
                None => ("DENY no_grant".into(), false),
                Some(e) => match e.state {
                    EffState::Consumed => {
                        e.state = EffState::Done(digest);
                        ("OK".into(), true)
                    }
                    EffState::Done(d) if d == digest => ("OK".into(), false),
                    EffState::Done(_) => ("DENY digest_conflict".into(), false),
                    EffState::Granted => ("DENY not_consumed".into(), false),
                },
            }
        }
        // STATUS effect
        Some("STATUS") if req.len() == 2 => {
            let Some(effect) = parse_u64(req.get(1)) else {
                return err();
            };
            let line = match st.effects.get(&effect) {
                None => "STATUS NONE".to_string(),
                Some(e) => match &e.state {
                    EffState::Granted => format!("STATUS G {} {}", hex(&e.grant), e.f.wire()),
                    EffState::Consumed => format!("STATUS C {}", e.f.wire()),
                    EffState::Done(d) => format!("STATUS D {} {}", hex(d), e.f.wire()),
                },
            };
            (line, false)
        }
        _ => err(),
    }
}

// ---------------------------------------------------------------------------
// Client side.

/// Send one request line to a Unix socket and read the one-line reply.
/// A connect failure is reported as `UNREACHABLE` and nothing was delivered.
pub fn call(path: &str, line: &str) -> Result<String, String> {
    let mut s = UnixStream::connect(path).map_err(|e| format!("UNREACHABLE {e}"))?;
    s.write_all(format!("{line}\n").as_bytes())
        .map_err(|e| format!("LOST {e}"))?;
    let mut resp = String::new();
    BufReader::new(s)
        .read_line(&mut resp)
        .map_err(|e| format!("LOST {e}"))?;
    if resp.is_empty() {
        return Err("LOST empty reply".into());
    }
    Ok(resp.trim_end().to_string())
}

/// Read one request line on a server connection.
pub fn read_request(stream: &UnixStream) -> io::Result<String> {
    let mut line = String::new();
    BufReader::new(stream.try_clone()?).read_line(&mut line)?;
    Ok(line.trim_end().to_string())
}

/// Crash-injection hook. `NS_CRASH_AT=<point>` makes the process abort at that point, so the
/// crash is a real process death (SIGABRT), not an error return.
pub fn crash_at(point: &str) {
    if std::env::var("NS_CRASH_AT").ok().as_deref() == Some(point) {
        std::process::abort();
    }
}

/// Namespace identity line, used to prove the process is in its own namespaces.
pub fn ns_line(role: &str) -> String {
    let get = |n: &str| {
        fs::read_link(format!("/proc/self/ns/{n}"))
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "?".into())
    };
    format!(
        "ID role={} pid={} pidns={} netns={} userns={} mntns={}",
        role,
        std::process::id(),
        get("pid"),
        get("net"),
        get("user"),
        get("mnt")
    )
}

/// Read a reader to end (used by the executor and controller on a connection).
pub fn read_all(mut r: impl Read) -> io::Result<String> {
    let mut s = String::new();
    r.read_to_string(&mut s)?;
    Ok(s)
}
