//! External witness and anti-rollback fencing (task 30). OFFLINE MODEL ONLY.
//!
//! Status: `MODEL_PASS / EXTERNAL_WITNESS_BLOCKED`. The witness here is an in-memory
//! object that the local rollback simulation (the test harness) can only reach through
//! the API. A real witness in a separate trust domain (remote service, hardware counter,
//! independent host) is not available offline, so this module does not claim it. It is
//! not wired into the host, scheduler or RCP authority path.
//!
//! The protocol:
//! - The witness keeps one head record per authority domain: generation, owner,
//!   revision, and a hash chain (`previous`, `commitment`). Its receipts are MACed
//!   with a witness-held key.
//! - A claim is a compare-and-swap on the revision. Two contenders with the same
//!   expected revision cannot both win, so a generation has at most one owner.
//! - The local store is only a cache of what the witness confirmed. Authority
//!   is granted only when the local receipt equals the witness head *now*, and every
//!   effect re-checks the cached token against the witness at the write boundary.
//! - Local state is sealed with SHA-256. That detects damage only. The receipt MAC
//!   is what makes a copied or forged local record fail.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::PathBuf,
};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;
pub type Digest32 = [u8; 32];

/// Status label for this module. It must not be read as an external guarantee.
pub const MODEL_STATUS: &str = "MODEL_PASS / EXTERNAL_WITNESS_BLOCKED";

/// What the protocol does not guarantee. A rollback of the witness and of the local
/// store together, to a consistent older pair, is accepted and cannot be detected
/// without a second independent witness.
pub const ROLLBACK_GUARANTEE: &str = "NOT_GUARANTEED_WHEN_WITNESS_AND_LOCAL_ROLLED_BACK_TOGETHER";

pub const AUTHORITY_KEY: &str = "authority";
pub const INTENT_KEY: &str = "intent";
pub const LEDGER_KEY: &str = "ledger";

const RECORD_LEN: usize = 96;
pub const RECEIPT_LEN: usize = RECORD_LEN + 32;

/// One witness head: an authority domain's generation, owner and revision, chained
/// to the previous head by hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    pub domain: u64,
    pub generation: u64,
    pub owner: u64,
    pub revision: u64,
    pub previous: Digest32,
    pub commitment: Digest32,
}

fn commitment_of(
    domain: u64,
    generation: u64,
    owner: u64,
    revision: u64,
    previous: &Digest32,
) -> Digest32 {
    let mut h = Sha256::new();
    h.update(b"NSW1-commit\0");
    h.update(domain.to_be_bytes());
    h.update(generation.to_be_bytes());
    h.update(owner.to_be_bytes());
    h.update(revision.to_be_bytes());
    h.update(previous);
    h.finalize().into()
}

impl Record {
    fn encode(&self) -> [u8; RECORD_LEN] {
        let mut out = [0u8; RECORD_LEN];
        out[0..8].copy_from_slice(&self.domain.to_be_bytes());
        out[8..16].copy_from_slice(&self.generation.to_be_bytes());
        out[16..24].copy_from_slice(&self.owner.to_be_bytes());
        out[24..32].copy_from_slice(&self.revision.to_be_bytes());
        out[32..64].copy_from_slice(&self.previous);
        out[64..96].copy_from_slice(&self.commitment);
        out
    }

    fn decode(bytes: &[u8]) -> Record {
        let word = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
        Record {
            domain: word(0),
            generation: word(8),
            owner: word(16),
            revision: word(24),
            previous: bytes[32..64].try_into().expect("32 bytes"),
            commitment: bytes[64..96].try_into().expect("32 bytes"),
        }
    }

    /// True when the stored commitment matches the record's own fields.
    pub fn commitment_holds(&self) -> bool {
        commitment_of(
            self.domain,
            self.generation,
            self.owner,
            self.revision,
            &self.previous,
        ) == self.commitment
    }
}

/// A witness-signed head. Possession of one does not prove it is current; the
/// instance compares it with the witness head at the time it matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    pub record: Record,
    pub mac: Digest32,
}

impl Receipt {
    fn encode(&self) -> [u8; RECEIPT_LEN] {
        let mut out = [0u8; RECEIPT_LEN];
        out[..RECORD_LEN].copy_from_slice(&self.record.encode());
        out[RECORD_LEN..].copy_from_slice(&self.mac);
        out
    }

    fn decode(bytes: &[u8]) -> Receipt {
        Receipt {
            record: Record::decode(&bytes[..RECORD_LEN]),
            mac: bytes[RECORD_LEN..].try_into().expect("32 bytes"),
        }
    }
}

/// The verification key. It is handed to instances; it is not stored in any local
/// store, so it is not part of the local rollback domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessKey(Digest32);

fn mac_over(key: &Digest32, record: &Record) -> Digest32 {
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(b"NSW1-receipt\0");
    m.update(&record.encode());
    m.finalize().into_bytes().into()
}

/// A receipt is authentic when its MAC verifies under the witness key and its
/// commitment is internally consistent. Anything else is refused.
pub fn authentic(key: &WitnessKey, receipt: &Receipt) -> bool {
    if !receipt.record.commitment_holds() {
        return false;
    }
    let mut m = HmacSha256::new_from_slice(&key.0).expect("HMAC accepts any key length");
    m.update(b"NSW1-receipt\0");
    m.update(&receipt.record.encode());
    m.verify_slice(&receipt.mac).is_ok()
}

/// Refusals from the witness itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessError {
    /// The witness cannot be reached. Every operation fails closed.
    Unreachable,
    /// The expected revision is not the current one. Another contender won.
    Conflict { expected: u64, current: u64 },
}

/// The witness model. Its state is separate from every local store.
#[derive(Debug, Clone)]
pub struct SimWitness {
    key: Digest32,
    reachable: bool,
    heads: BTreeMap<u64, Receipt>,
}

impl SimWitness {
    /// A witness with the given key. Tests pass a fixed key, so runs are repeatable.
    pub fn new(key: Digest32) -> Self {
        Self {
            key,
            reachable: true,
            heads: BTreeMap::new(),
        }
    }

    pub fn verifier(&self) -> WitnessKey {
        WitnessKey(self.key)
    }

    pub fn set_reachable(&mut self, reachable: bool) {
        self.reachable = reachable;
    }

    fn check_reachable(&self) -> Result<(), WitnessError> {
        if self.reachable {
            Ok(())
        } else {
            Err(WitnessError::Unreachable)
        }
    }

    /// The current head for a domain, if any.
    pub fn head(&self, domain: u64) -> Result<Option<Receipt>, WitnessError> {
        self.check_reachable()?;
        Ok(self.heads.get(&domain).copied())
    }

    /// Conditional append. Succeeds only if the current revision equals
    /// `expected_revision` (0 when the domain has no head yet). The witness assigns
    /// the next generation and revision, so one generation has at most one winner.
    pub fn append(
        &mut self,
        domain: u64,
        expected_revision: u64,
        owner: u64,
    ) -> Result<Receipt, WitnessError> {
        self.check_reachable()?;
        let (generation, previous, current) = match self.heads.get(&domain) {
            Some(r) => (r.record.generation, r.record.commitment, r.record.revision),
            None => (0, [0u8; 32], 0),
        };
        if expected_revision != current {
            return Err(WitnessError::Conflict {
                expected: expected_revision,
                current,
            });
        }
        let revision = current + 1;
        let generation = generation + 1;
        let record = Record {
            domain,
            generation,
            owner,
            revision,
            previous,
            commitment: commitment_of(domain, generation, owner, revision, &previous),
        };
        let receipt = Receipt {
            record,
            mac: mac_over(&self.key, &record),
        };
        self.heads.insert(domain, receipt);
        Ok(receipt)
    }
}

/// Refusals from the local store. An error on `put` never changes the local view.
pub trait LocalStore {
    fn get(&self, key: &str) -> io::Result<Option<Vec<u8>>>;
    fn put(&mut self, key: &str, bytes: &[u8]) -> io::Result<()>;
}

/// An in-memory local store. `limit_puts` injects a crash: after `n` more writes,
/// every write fails.
#[derive(Debug, Clone, Default)]
pub struct MemStore {
    items: BTreeMap<String, Vec<u8>>,
    puts_left: Option<u32>,
}

impl MemStore {
    pub fn limit_puts(&mut self, n: u32) {
        self.puts_left = Some(n);
    }

    pub fn unlimit(&mut self) {
        self.puts_left = None;
    }

    /// Read a value directly, for tests that copy a store's bytes elsewhere.
    pub fn raw(&self, key: &str) -> Option<Vec<u8>> {
        self.items.get(key).cloned()
    }

    /// Write a value directly, bypassing the injected failures. Tests use it to
    /// model a tampered or copied file.
    pub fn set_raw(&mut self, key: &str, bytes: Vec<u8>) {
        self.items.insert(key.to_string(), bytes);
    }
}

impl LocalStore for MemStore {
    fn get(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        Ok(self.items.get(key).cloned())
    }

    fn put(&mut self, key: &str, bytes: &[u8]) -> io::Result<()> {
        if let Some(left) = self.puts_left.as_mut() {
            if *left == 0 {
                return Err(io::Error::other("injected local write failure"));
            }
            *left -= 1;
        }
        self.items.insert(key.to_string(), bytes.to_vec());
        Ok(())
    }
}

/// A file-backed store. Each key is one file, replaced atomically with fsync.
#[derive(Debug, Clone)]
pub struct FileStore {
    dir: PathBuf,
}

impl FileStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }
}

impl LocalStore for FileStore {
    fn get(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        match fs::read(self.dir.join(key)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn put(&mut self, key: &str, bytes: &[u8]) -> io::Result<()> {
        let temp = self.dir.join(format!("{key}.tmp"));
        {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        fs::rename(&temp, self.dir.join(key))?;
        fs::File::open(&self.dir)?.sync_all()
    }
}

/// Seal a body with a SHA-256 checksum. This detects damage, not forgery.
pub fn seal(body: &[u8]) -> Vec<u8> {
    let mut out = body.to_vec();
    out.extend_from_slice(&Sha256::digest(body));
    out
}

/// Return the body of a sealed value, or `None` when the checksum fails.
pub fn unseal(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 32 {
        return None;
    }
    let (body, sum) = bytes.split_at(bytes.len() - 32);
    (Sha256::digest(body).as_slice() == sum).then_some(body)
}

/// Why an instance refuses. Every variant means nothing was granted or executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The witness cannot be reached.
    Unreachable,
    /// A contender won the revision. The claim was not applied.
    Conflict { expected: u64, current: u64 },
    /// The witness has a head for this domain, but the local state is absent and no
    /// in-flight claim explains it. Refused, never initialized as trusted.
    LocalStateMissing,
    /// A sealed local record failed its checksum or its layout.
    CorruptLocal,
    /// The ledger failed its checksum or its layout.
    CorruptLedger,
    /// The local record belongs to another instance.
    WrongInstance { found: u64 },
    /// The local record is for another authority domain.
    WrongDomain,
    /// A receipt failed its MAC or commitment check.
    ForgedReceipt,
    /// A receipt is authentic but is not the current witness head: an old receipt.
    ReceiptNotCurrent,
    /// No authority is held by this instance.
    NoAuthority,
    /// The witness names this instance as owner, but the local side does not hold
    /// that receipt. It must reconcile from the witness. It must not claim again.
    NeedsReconcile,
    /// The local state is pending. It has not been confirmed against the witness.
    PendingUnconfirmed,
    /// Confirm was asked for, but nothing is pending.
    NotPending,
    /// The instance already holds the current authority.
    AlreadyHolding,
    /// The witness head moved on. This authority is superseded.
    Superseded {
        witness_generation: u64,
        held_generation: u64,
    },
    /// A local write failed. The local view is unchanged.
    LocalStoreFailed,
    /// This effect id is already in the ledger, in flight or unknown. It is never
    /// sent again automatically.
    DuplicateEffect,
    /// No in-flight effect with this id exists in this session.
    EffectNotInFlight,
}

impl From<WitnessError> for Refusal {
    fn from(error: WitnessError) -> Self {
        match error {
            WitnessError::Unreachable => Refusal::Unreachable,
            WitnessError::Conflict { expected, current } => Refusal::Conflict { expected, current },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Pending,
    Active,
}

/// The local cache of one instance's confirmed authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Local {
    pub instance: u64,
    pub domain: u64,
    pub phase: Phase,
    pub receipt: Receipt,
}

/// A cached proof of authority. It is valid only while the witness head equals its
/// receipt, and every use re-checks that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authorized {
    instance: u64,
    receipt: Receipt,
}

impl Authorized {
    pub fn generation(&self) -> u64 {
        self.receipt.record.generation
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EffectState {
    /// Recorded before the external effect. In this session it can be completed.
    Intent,
    Done,
    /// Loaded after a restart. It can never be completed or sent again.
    Unknown,
}

fn encode_local(l: &Local) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 8 + 1 + RECEIPT_LEN);
    out.extend_from_slice(&l.instance.to_be_bytes());
    out.extend_from_slice(&l.domain.to_be_bytes());
    out.push(match l.phase {
        Phase::Pending => 1,
        Phase::Active => 2,
    });
    out.extend_from_slice(&l.receipt.encode());
    out
}

fn decode_local(body: &[u8]) -> Option<Local> {
    if body.len() != 8 + 8 + 1 + RECEIPT_LEN {
        return None;
    }
    let phase = match body[16] {
        1 => Phase::Pending,
        2 => Phase::Active,
        _ => return None,
    };
    Some(Local {
        instance: u64::from_be_bytes(body[0..8].try_into().ok()?),
        domain: u64::from_be_bytes(body[8..16].try_into().ok()?),
        phase,
        receipt: Receipt::decode(&body[17..]),
    })
}

/// One instance: its id, its local store, and its cached view of the authority.
pub struct Instance<S: LocalStore> {
    id: u64,
    domain: u64,
    verifier: WitnessKey,
    store: S,
    local: Option<Local>,
    reconcile_needed: bool,
    ledger: BTreeMap<u64, EffectState>,
}

impl<S: LocalStore> Instance<S> {
    /// Open an instance over `store`, checking the local state against the witness.
    ///
    /// No local state with a witness head present is refused as `LocalStateMissing`,
    /// unless an in-flight claim intent says the witness moved for this instance. In
    /// that case the instance must reconcile before it can do anything.
    pub fn open(
        id: u64,
        domain: u64,
        verifier: WitnessKey,
        store: S,
        witness: &SimWitness,
    ) -> Result<Self, Refusal> {
        let head = witness.head(domain)?;
        let mut reconcile_needed = false;
        let local = match store
            .get(AUTHORITY_KEY)
            .map_err(|_| Refusal::LocalStoreFailed)?
        {
            Some(bytes) => {
                let body = unseal(&bytes).ok_or(Refusal::CorruptLocal)?;
                let l = decode_local(body).ok_or(Refusal::CorruptLocal)?;
                if l.instance != id {
                    return Err(Refusal::WrongInstance { found: l.instance });
                }
                if l.domain != domain {
                    return Err(Refusal::WrongDomain);
                }
                if l.receipt.record.owner != id {
                    // A receipt signed for another owner, re-sealed under this id.
                    return Err(Refusal::WrongInstance {
                        found: l.receipt.record.owner,
                    });
                }
                if !authentic(&verifier, &l.receipt) {
                    return Err(Refusal::ForgedReceipt);
                }
                Some(l)
            }
            None => match head {
                None => None,
                Some(rec) => {
                    let intent = read_intent(&store)?;
                    match intent {
                        Some((d, expected, who))
                            if d == domain
                                && who == id
                                && rec.record.owner == id
                                && rec.record.revision == expected + 1 =>
                        {
                            reconcile_needed = true;
                            None
                        }
                        // Local state is gone, but the witness says this instance owns the
                        // head. Refusing here stops a deleted directory from auto-initializing.
                        _ if rec.record.owner == id => return Err(Refusal::LocalStateMissing),
                        // Another instance owns the head. This one may open unbound and
                        // contend through the witness CAS. It gains nothing without a claim.
                        _ => None,
                    }
                }
            },
        };
        let ledger = read_ledger(&store)?;
        Ok(Self {
            id,
            domain,
            verifier,
            store,
            local,
            reconcile_needed,
            ledger,
        })
    }

    pub fn local(&self) -> Option<Local> {
        self.local
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn into_store(self) -> S {
        self.store
    }

    fn commit_local(&mut self, next: Local) -> Result<(), Refusal> {
        self.store
            .put(AUTHORITY_KEY, &seal(&encode_local(&next)))
            .map_err(|_| Refusal::LocalStoreFailed)?;
        self.local = Some(next);
        Ok(())
    }

    fn write_intent(&mut self, expected: Option<u64>) -> Result<(), Refusal> {
        let body = match expected {
            Some(e) => {
                let mut b = vec![1u8];
                b.extend_from_slice(&self.domain.to_be_bytes());
                b.extend_from_slice(&e.to_be_bytes());
                b.extend_from_slice(&self.id.to_be_bytes());
                b
            }
            None => vec![0u8],
        };
        self.store
            .put(INTENT_KEY, &seal(&body))
            .map_err(|_| Refusal::LocalStoreFailed)
    }

    /// Claim the next generation. The intent is persisted before the witness is
    /// asked, so a crash in between is recognizable on reopen.
    pub fn claim(&mut self, w: &mut SimWitness) -> Result<Receipt, Refusal> {
        if self.reconcile_needed {
            return Err(Refusal::NeedsReconcile);
        }
        if let Some(l) = self.local {
            if l.phase == Phase::Pending {
                return Err(Refusal::PendingUnconfirmed);
            }
        }
        let head = w.head(self.domain)?;
        if let Some(h) = head {
            if h.record.owner == self.id {
                return match self.local {
                    Some(l) if l.receipt == h => Err(Refusal::AlreadyHolding),
                    _ => Err(Refusal::NeedsReconcile),
                };
            }
        }
        let expected = head.map_or(0, |h| h.record.revision);
        self.write_intent(Some(expected))?;
        match w.append(self.domain, expected, self.id) {
            Ok(receipt) => {
                let next = Local {
                    instance: self.id,
                    domain: self.domain,
                    phase: Phase::Pending,
                    receipt,
                };
                if self.commit_local(next).is_err() {
                    // The witness moved, the local side did not. Do not retry.
                    self.reconcile_needed = true;
                    return Err(Refusal::LocalStoreFailed);
                }
                self.write_intent(None)?;
                self.reconcile_needed = false;
                Ok(receipt)
            }
            Err(error) => {
                self.write_intent(None)?;
                Err(error.into())
            }
        }
    }

    /// Accept a receipt from the witness. It must be authentic, owned by this
    /// instance, and equal to the current witness head. An old receipt, a replayed
    /// receipt, or a tampered one is refused.
    pub fn import_receipt(&mut self, w: &SimWitness, receipt: Receipt) -> Result<Receipt, Refusal> {
        if !authentic(&self.verifier, &receipt) {
            return Err(Refusal::ForgedReceipt);
        }
        let head = w.head(self.domain)?;
        if head != Some(receipt) {
            return Err(Refusal::ReceiptNotCurrent);
        }
        if receipt.record.owner != self.id {
            return Err(Refusal::NoAuthority);
        }
        if let Some(l) = self.local {
            if l.receipt == receipt && l.phase == Phase::Active {
                return Err(Refusal::AlreadyHolding);
            }
            if l.receipt == receipt {
                self.reconcile_needed = false;
                return Ok(receipt);
            }
        }
        self.commit_local(Local {
            instance: self.id,
            domain: self.domain,
            phase: Phase::Pending,
            receipt,
        })?;
        self.reconcile_needed = false;
        Ok(receipt)
    }

    /// Reconcile from the witness: import its current receipt, if this instance owns it.
    pub fn reconcile(&mut self, w: &SimWitness) -> Result<Receipt, Refusal> {
        let head = w.head(self.domain)?.ok_or(Refusal::NoAuthority)?;
        self.import_receipt(w, head)
    }

    /// Confirm a pending receipt. It becomes active only if the witness head still
    /// equals it.
    pub fn confirm(&mut self, w: &SimWitness) -> Result<Receipt, Refusal> {
        let l = match self.local {
            Some(l) if l.phase == Phase::Pending => l,
            _ => return Err(Refusal::NotPending),
        };
        let head = w.head(self.domain)?;
        if head != Some(l.receipt) {
            return Err(Refusal::Superseded {
                witness_generation: head.map_or(0, |h| h.record.generation),
                held_generation: l.receipt.record.generation,
            });
        }
        self.commit_local(Local {
            phase: Phase::Active,
            ..l
        })?;
        Ok(l.receipt)
    }

    /// Ask for a fresh proof of authority. Read-only.
    pub fn authorize(&self, w: &SimWitness) -> Result<Authorized, Refusal> {
        let l = match self.local {
            Some(l) => l,
            None if self.reconcile_needed => return Err(Refusal::NeedsReconcile),
            None => return Err(Refusal::NoAuthority),
        };
        if l.phase != Phase::Active {
            return Err(Refusal::PendingUnconfirmed);
        }
        if l.receipt.record.owner != self.id {
            return Err(Refusal::NoAuthority);
        }
        let head = w.head(self.domain)?;
        match head {
            Some(h) if h == l.receipt => Ok(Authorized {
                instance: self.id,
                receipt: l.receipt,
            }),
            _ => Err(Refusal::Superseded {
                witness_generation: head.map_or(0, |h| h.record.generation),
                held_generation: l.receipt.record.generation,
            }),
        }
    }

    /// Check a cached proof at the write boundary. It is valid only if the witness
    /// head still equals its receipt, now.
    pub fn verify_token(&self, token: &Authorized, w: &SimWitness) -> Result<(), Refusal> {
        if !authentic(&self.verifier, &token.receipt) {
            return Err(Refusal::ForgedReceipt);
        }
        if token.instance != self.id || token.receipt.record.owner != self.id {
            return Err(Refusal::NoAuthority);
        }
        let head = w.head(self.domain)?;
        match head {
            Some(h) if h == token.receipt => Ok(()),
            _ => Err(Refusal::Superseded {
                witness_generation: head.map_or(0, |h| h.record.generation),
                held_generation: token.receipt.record.generation,
            }),
        }
    }

    /// Record an effect as in flight before it may run. An id that is already in the
    /// ledger, in any state, is refused. It is never sent again.
    pub fn begin_effect(
        &mut self,
        token: &Authorized,
        w: &SimWitness,
        id: u64,
    ) -> Result<(), Refusal> {
        self.verify_token(token, w)?;
        if self.ledger.contains_key(&id) {
            return Err(Refusal::DuplicateEffect);
        }
        let mut next = self.ledger.clone();
        next.insert(id, EffectState::Intent);
        self.commit_ledger(next)
    }

    /// Mark an in-flight effect as completed. Only effects begun in this session can be
    /// completed. An effect that came back from a restart is unknown, and stays unknown.
    pub fn complete_effect(&mut self, id: u64) -> Result<(), Refusal> {
        match self.ledger.get(&id) {
            Some(EffectState::Intent) => {
                let mut next = self.ledger.clone();
                next.insert(id, EffectState::Done);
                self.commit_ledger(next)
            }
            _ => Err(Refusal::EffectNotInFlight),
        }
    }

    /// The state of an effect id, for reporting only.
    pub fn effect_is_unknown(&self, id: u64) -> bool {
        self.ledger.get(&id) == Some(&EffectState::Unknown)
    }

    fn commit_ledger(&mut self, next: BTreeMap<u64, EffectState>) -> Result<(), Refusal> {
        let mut body = (next.len() as u64).to_be_bytes().to_vec();
        for (id, state) in &next {
            body.extend_from_slice(&id.to_be_bytes());
            body.push(match state {
                EffectState::Intent | EffectState::Unknown => 1,
                EffectState::Done => 2,
            });
        }
        self.store
            .put(LEDGER_KEY, &seal(&body))
            .map_err(|_| Refusal::LocalStoreFailed)?;
        self.ledger = next;
        Ok(())
    }
}

fn read_intent<S: LocalStore>(store: &S) -> Result<Option<(u64, u64, u64)>, Refusal> {
    let Some(bytes) = store
        .get(INTENT_KEY)
        .map_err(|_| Refusal::LocalStoreFailed)?
    else {
        return Ok(None);
    };
    let body = unseal(&bytes).ok_or(Refusal::CorruptLocal)?;
    match body {
        [1, rest @ ..] if rest.len() == 24 => {
            let word = |at: usize| u64::from_be_bytes(rest[at..at + 8].try_into().expect("8"));
            Ok(Some((word(0), word(8), word(16))))
        }
        [0] => Ok(None),
        _ => Err(Refusal::CorruptLocal),
    }
}

fn read_ledger<S: LocalStore>(store: &S) -> Result<BTreeMap<u64, EffectState>, Refusal> {
    let Some(bytes) = store
        .get(LEDGER_KEY)
        .map_err(|_| Refusal::LocalStoreFailed)?
    else {
        return Ok(BTreeMap::new());
    };
    let body = unseal(&bytes).ok_or(Refusal::CorruptLedger)?;
    if body.len() < 8 {
        return Err(Refusal::CorruptLedger);
    }
    let count = u64::from_be_bytes(body[0..8].try_into().expect("8")) as usize;
    if body.len() != 8 + count * 9 {
        return Err(Refusal::CorruptLedger);
    }
    let mut out = BTreeMap::new();
    for i in 0..count {
        let at = 8 + i * 9;
        let id = u64::from_be_bytes(body[at..at + 8].try_into().expect("8"));
        let state = match body[at + 8] {
            // Anything in flight at restart is unknown: the reply may or may not have come.
            1 => EffectState::Unknown,
            2 => EffectState::Done,
            _ => return Err(Refusal::CorruptLedger),
        };
        out.insert(id, state);
    }
    Ok(out)
}
