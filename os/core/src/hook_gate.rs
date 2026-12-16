//! PreToolUse hook gate with fail-closed verdicts (task 24).
//!
//! The only way to ALLOW a tool call is for the hook to return a well-formed,
//! fresh verdict that echoes this request's digest, nonce and timestamps, and that
//! carries every required evidence kind with the digest the gate computed. Every
//! other outcome is a BLOCK, and a BLOCK never reaches the tool. A hook that panics,
//! hangs, returns nothing, returns garbage, replays an old verdict, or returns
//! partial evidence is converted into an explicit [`BlockReason`]. The gate never
//! propagates a hook error, and no default value in this module means ALLOW.
//!
//! The hook runs on its own thread. A panic disconnects the result channel, which
//! is a BLOCK. A hang hits the gate's timeout, which is also a BLOCK. The gate
//! reads no time except from the injected [`Clock`], and it uses no randomness: the
//! nonce is derived from a seed and a counter.
//!
//! The gate guards against faulty hooks: a hook that crashes, hangs, or misbehaves
//! in ways the wire format can express. It cannot stop a hook that is itself
//! malicious and that holds a valid evidence digest and signs nothing. That case is
//! explicitly out of scope; see the README.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        mpsc::{self, RecvTimeoutError},
        Arc,
    },
    thread,
    time::Duration,
};

use sha2::{Digest, Sha256};

use crate::revocation::Clock;

pub type Hash = [u8; 32];
pub type Nonce = [u8; 16];

const VERDICT_MAGIC: &[u8; 6] = b"NSHV1\0";
const REQUEST_DOMAIN: &[u8] = b"Northstar hook request v1\0";
const NONCE_DOMAIN: &[u8] = b"Northstar hook nonce v1\0";
const DECISION_ALLOW: u8 = 1;
const DECISION_BLOCK: u8 = 2;

/// Evidence the gate requires before it may allow anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceKind {
    Policy,
    Scope,
    Budget,
}

impl EvidenceKind {
    pub const ALL: [EvidenceKind; 3] = [Self::Policy, Self::Scope, Self::Budget];

    fn to_byte(self) -> u8 {
        match self {
            Self::Policy => 1,
            Self::Scope => 2,
            Self::Budget => 3,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Policy),
            2 => Some(Self::Scope),
            3 => Some(Self::Budget),
            _ => None,
        }
    }
}

/// The evidence the trusted side holds for one request, as digests.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Evidence(BTreeMap<EvidenceKind, Hash>);

impl Evidence {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, kind: EvidenceKind, digest: Hash) -> Self {
        self.0.insert(kind, digest);
        self
    }

    /// Complete means every required kind is present.
    pub fn is_complete(&self) -> bool {
        EvidenceKind::ALL.iter().all(|k| self.0.contains_key(k))
    }

    pub fn get(&self, kind: EvidenceKind) -> Option<&Hash> {
        self.0.get(&kind)
    }
}

/// One tool call awaiting a verdict. The hook receives it by value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub tool: String,
    pub args: Vec<u8>,
    pub evidence: Evidence,
    pub nonce: Nonce,
    pub issued_at: u64,
    pub digest: Hash,
}

impl Request {
    fn build(tool: &str, args: &[u8], evidence: &Evidence, nonce: Nonce, issued_at: u64) -> Self {
        let digest = request_digest(tool, args, evidence, &nonce, issued_at);
        Self {
            tool: tool.to_owned(),
            args: args.to_vec(),
            evidence: evidence.clone(),
            nonce,
            issued_at,
            digest,
        }
    }
}

fn request_digest(
    tool: &str,
    args: &[u8],
    evidence: &Evidence,
    nonce: &Nonce,
    issued_at: u64,
) -> Hash {
    let mut h = Sha256::new();
    h.update(REQUEST_DOMAIN);
    h.update((tool.len() as u64).to_be_bytes());
    h.update(tool.as_bytes());
    h.update((args.len() as u64).to_be_bytes());
    h.update(args);
    h.update((evidence.0.len() as u64).to_be_bytes());
    for (kind, digest) in &evidence.0 {
        h.update([kind.to_byte()]);
        h.update(digest);
    }
    h.update(nonce);
    h.update(issued_at.to_be_bytes());
    h.finalize().into()
}

/// A decoded verdict. Public so a hook (or a test) can build one and encode it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub request_digest: Hash,
    pub nonce: Nonce,
    pub request_at: u64,
    pub verdict_at: u64,
    pub decision: VerdictDecision,
    pub evidence: Vec<(EvidenceKind, Hash)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictDecision {
    Allow,
    Block { code: u8 },
}

impl Verdict {
    /// A complete ALLOW for `request`, judged at `now`, with the gate's evidence.
    pub fn allow_for(request: &Request, now: u64) -> Self {
        Self {
            request_digest: request.digest,
            nonce: request.nonce,
            request_at: request.issued_at,
            verdict_at: now,
            decision: VerdictDecision::Allow,
            evidence: EvidenceKind::ALL
                .iter()
                .map(|k| (*k, *request.evidence.get(*k).expect("complete evidence")))
                .collect(),
        }
    }

    /// The canonical wire encoding. The gate accepts only exactly this shape.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(VERDICT_MAGIC);
        out.extend_from_slice(&self.request_digest);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.request_at.to_be_bytes());
        out.extend_from_slice(&self.verdict_at.to_be_bytes());
        match self.decision {
            VerdictDecision::Allow => {
                out.push(DECISION_ALLOW);
                out.push(0);
            }
            VerdictDecision::Block { code } => {
                out.push(DECISION_BLOCK);
                out.push(code);
            }
        }
        out.push(self.evidence.len() as u8);
        for (kind, digest) in &self.evidence {
            out.push(kind.to_byte());
            out.extend_from_slice(digest);
        }
        out
    }
}

/// Why a verdict could not be read. Each is a distinct variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MalformedKind {
    Truncated,
    BadMagic,
    BadDecision,
    BlockCodeOnAllow,
    TooManyEvidence,
    UnknownEvidenceKind,
    DuplicateEvidence,
    TrailingBytes,
}

/// The only outcomes the gate can return besides ALLOW. Each one is explicit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReason {
    /// The trusted side's evidence is incomplete. The hook never ran.
    IncompleteEvidence,
    HookPanicked,
    HookTimedOut,
    /// The hook's thread could not be started. The hook never ran.
    HookUnavailable,
    /// The hook returned no bytes.
    EmptyVerdict,
    Malformed(MalformedKind),
    /// The verdict names a request digest or nonce that is not this request.
    BindingMismatch,
    /// The verdict's nonce belongs to a request that was already decided.
    Replayed,
    /// The verdict is older than the freshness window, or older than the request.
    Stale,
    /// The verdict claims to have been made after the gate's current time.
    ClockSkew,
    /// The verdict's evidence does not contain every required kind.
    IncompleteVerdictEvidence,
    /// The verdict's evidence digest differs from the gate's.
    EvidenceMismatch,
    /// The hook decided BLOCK with its own code.
    HookBlocked {
        code: u8,
    },
    /// The gate cannot issue another nonce.
    Unavailable,
}

/// The ALLOW grant. It has no public constructor, so only [`HookGate`] can make one.
#[derive(Debug)]
pub struct Allowed {
    tool: String,
    request_digest: Hash,
    nonce: Nonce,
}

impl Allowed {
    pub fn tool(&self) -> &str {
        &self.tool
    }
    pub fn request_digest(&self) -> &Hash {
        &self.request_digest
    }
    pub fn nonce(&self) -> &Nonce {
        &self.nonce
    }
}

#[derive(Debug)]
pub enum Decision {
    Allow(Allowed),
    Block(BlockReason),
}

impl Decision {
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow(_))
    }
}

/// The gate. Holds the nonce counter, the consumed-nonce set and the freshness
/// parameters. The clock is injected, so the gate is deterministic under test.
pub struct HookGate {
    seed: Hash,
    counter: u64,
    clock: Arc<dyn Clock>,
    max_age_millis: u64,
    timeout: Duration,
    stack_bytes: usize,
    consumed: BTreeSet<Nonce>,
}

const DEFAULT_STACK_BYTES: usize = 2 * 1024 * 1024;

impl HookGate {
    pub fn new(seed: Hash, clock: Arc<dyn Clock>, max_age_millis: u64, timeout: Duration) -> Self {
        Self {
            seed,
            counter: 0,
            clock,
            max_age_millis,
            timeout,
            stack_bytes: DEFAULT_STACK_BYTES,
            consumed: BTreeSet::new(),
        }
    }

    /// The stack size for the hook thread. A size the OS refuses makes the hook
    /// unavailable, which is a BLOCK. Tests use this to inject that fault.
    pub fn with_thread_stack(mut self, bytes: usize) -> Self {
        self.stack_bytes = bytes;
        self
    }

    /// Number of nonces that have been decided. Each request consumes one.
    pub fn consumed_count(&self) -> usize {
        self.consumed.len()
    }

    /// Gate one tool call. The hook is run with the request. Its return value is
    /// checked. Nothing returned by the hook is ever trusted without these checks.
    pub fn check<F>(&mut self, tool: &str, args: &[u8], evidence: &Evidence, hook: F) -> Decision
    where
        F: FnOnce(Request) -> Vec<u8> + Send + 'static,
    {
        if !evidence.is_complete() {
            return Decision::Block(BlockReason::IncompleteEvidence);
        }
        let Some(next) = self.counter.checked_add(1) else {
            return Decision::Block(BlockReason::Unavailable);
        };
        self.counter = next;
        let now = self.clock.now_millis();
        let nonce = self.nonce_for(next);
        let request = Request::build(tool, args, evidence, nonce, now);
        // Consumed before the hook runs, so a verdict for this request can only be
        // answered once.
        self.consumed.insert(nonce);

        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        let payload = request.clone();
        let spawned = thread::Builder::new()
            .stack_size(self.stack_bytes)
            .spawn(move || {
                let bytes = hook(payload);
                // If the hook panicked, `tx` is dropped during unwinding and the gate
                // sees a disconnect, not a verdict.
                let _ = tx.send(bytes);
            });
        if spawned.is_err() {
            return Decision::Block(BlockReason::HookUnavailable);
        }
        match rx.recv_timeout(self.timeout) {
            // Judged at the time of the answer, not the time of the request. The
            // verdict must lie between the two and must not be older than the window.
            Ok(bytes) => {
                let judged_at = self.clock.now_millis();
                judge(
                    &bytes,
                    &request,
                    evidence,
                    judged_at,
                    self.max_age_millis,
                    &self.consumed,
                )
            }
            Err(RecvTimeoutError::Timeout) => Decision::Block(BlockReason::HookTimedOut),
            Err(RecvTimeoutError::Disconnected) => Decision::Block(BlockReason::HookPanicked),
        }
    }

    fn nonce_for(&self, counter: u64) -> Nonce {
        let mut h = Sha256::new();
        h.update(NONCE_DOMAIN);
        h.update(self.seed);
        h.update(counter.to_be_bytes());
        let digest: Hash = h.finalize().into();
        digest[..16]
            .try_into()
            .expect("16 bytes of a 32-byte digest")
    }
}

/// Run a tool only on ALLOW. The tool receives an [`Allowed`] grant and nothing else.
/// On BLOCK the closure is dropped unrun and the reason is returned.
pub fn guard<T, F>(
    gate: &mut HookGate,
    tool: &str,
    args: &[u8],
    evidence: &Evidence,
    hook: F,
    run: impl FnOnce(&Allowed) -> T,
) -> Result<T, BlockReason>
where
    F: FnOnce(Request) -> Vec<u8> + Send + 'static,
{
    match gate.check(tool, args, evidence, hook) {
        Decision::Allow(allowed) => Ok(run(&allowed)),
        Decision::Block(reason) => Err(reason),
    }
}

/// Decide what a returned byte string means for this request. Every check fails
/// closed, and each one has its own reason.
fn judge(
    bytes: &[u8],
    request: &Request,
    gate_evidence: &Evidence,
    now: u64,
    max_age: u64,
    consumed: &BTreeSet<Nonce>,
) -> Decision {
    if bytes.is_empty() {
        return Decision::Block(BlockReason::EmptyVerdict);
    }
    let verdict = match decode(bytes) {
        Ok(v) => v,
        Err(kind) => return Decision::Block(BlockReason::Malformed(kind)),
    };
    if verdict.nonce != request.nonce {
        // A nonce this gate already decided is a replay. Any other nonce is a
        // verdict for a request this gate never issued.
        return Decision::Block(if consumed.contains(&verdict.nonce) {
            BlockReason::Replayed
        } else {
            BlockReason::BindingMismatch
        });
    }
    if verdict.request_digest != request.digest || verdict.request_at != request.issued_at {
        return Decision::Block(BlockReason::BindingMismatch);
    }
    if verdict.verdict_at > now {
        return Decision::Block(BlockReason::ClockSkew);
    }
    if verdict.verdict_at < request.issued_at || now - verdict.verdict_at > max_age {
        return Decision::Block(BlockReason::Stale);
    }
    match verdict.decision {
        VerdictDecision::Block { code } => Decision::Block(BlockReason::HookBlocked { code }),
        VerdictDecision::Allow => {
            for kind in EvidenceKind::ALL {
                let Some((_, digest)) = verdict.evidence.iter().find(|(k, _)| *k == kind) else {
                    return Decision::Block(BlockReason::IncompleteVerdictEvidence);
                };
                if Some(digest) != gate_evidence.get(kind) {
                    return Decision::Block(BlockReason::EvidenceMismatch);
                }
            }
            Decision::Allow(Allowed {
                tool: request.tool.clone(),
                request_digest: request.digest,
                nonce: request.nonce,
            })
        }
    }
}

/// Decode a verdict. Exactly one canonical shape is accepted.
pub fn decode(bytes: &[u8]) -> Result<Verdict, MalformedKind> {
    let mut r = Reader { bytes, pos: 0 };
    if r.take(VERDICT_MAGIC.len())? != VERDICT_MAGIC {
        return Err(MalformedKind::BadMagic);
    }
    let request_digest = r.array::<32>()?;
    let nonce = r.array::<16>()?;
    let request_at = u64::from_be_bytes(r.array::<8>()?);
    let verdict_at = u64::from_be_bytes(r.array::<8>()?);
    let decision_byte = r.byte()?;
    let code = r.byte()?;
    let decision = match decision_byte {
        DECISION_ALLOW => {
            if code != 0 {
                return Err(MalformedKind::BlockCodeOnAllow);
            }
            VerdictDecision::Allow
        }
        DECISION_BLOCK => VerdictDecision::Block { code },
        _ => return Err(MalformedKind::BadDecision),
    };
    let count = r.byte()? as usize;
    if count > EvidenceKind::ALL.len() {
        return Err(MalformedKind::TooManyEvidence);
    }
    let mut evidence = Vec::with_capacity(count);
    let mut seen = BTreeSet::new();
    for _ in 0..count {
        let kind = EvidenceKind::from_byte(r.byte()?).ok_or(MalformedKind::UnknownEvidenceKind)?;
        if !seen.insert(kind) {
            return Err(MalformedKind::DuplicateEvidence);
        }
        evidence.push((kind, r.array::<32>()?));
    }
    if r.pos != bytes.len() {
        return Err(MalformedKind::TrailingBytes);
    }
    Ok(Verdict {
        request_digest,
        nonce,
        request_at,
        verdict_at,
        decision,
        evidence,
    })
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], MalformedKind> {
        let end = self.pos.checked_add(n).ok_or(MalformedKind::Truncated)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(MalformedKind::Truncated)?;
        self.pos = end;
        Ok(slice)
    }
    fn byte(&mut self) -> Result<u8, MalformedKind> {
        Ok(self.take(1)?[0])
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], MalformedKind> {
        Ok(self.take(N)?.try_into().expect("take returned N bytes"))
    }
}
