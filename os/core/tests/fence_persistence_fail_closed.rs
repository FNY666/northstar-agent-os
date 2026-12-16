//! Task 29: fence tokens that survive a restart, and fail closed on damage.
//!
//! A "restart" drops the resource and reopens the same directory, possibly with a new
//! clock that starts from a different instant. Every test is deterministic: time is a
//! [`ManualClock`] the test moves, faults are scripted, and the concurrency test fixes
//! the clock for each round before its threads start, so every outcome is fixed no
//! matter how the threads interleave. No sleeping, no retries.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
};

use northstar_os_core::{
    fence_journal::{self, CorruptKind, Expect, FileJournal, OpenError},
    lease_fence::{Fence, FenceError, FenceJournal, FenceState, FencedResource, HolderId, Lease},
    revocation::{Clock, ManualClock},
};
use sha2::{Digest, Sha256};

const A: HolderId = HolderId(1);
const B: HolderId = HolderId(2);
const TTL: u64 = 10;
const STATE_FILE: &str = "fence.state";
const STATE_LEN: usize = 79;

/// A unique directory that is removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "northstar-task29-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
    fn state_path(&self) -> PathBuf {
        self.0.join(STATE_FILE)
    }
    fn state_bytes(&self) -> Vec<u8> {
        fs::read(self.state_path()).unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn clock_at(millis: u64) -> Arc<ManualClock> {
    Arc::new(ManualClock::new(millis))
}

fn open_existing(dir: &TempDir, clock: Arc<dyn Clock>) -> FencedResource {
    fence_journal::open(dir.path(), clock, Expect::Existing).unwrap()
}

fn state_of(dir: &TempDir) -> FenceState {
    fence_journal::decode(&dir.state_bytes()).unwrap()
}

// ---------------------------------------------------------------------------
// Fault-injecting journal. It wraps the real file journal and records every event.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    Healthy,
    /// Fail before anything reaches the disk.
    FailBeforeWrite,
    /// Write the state to disk, then report failure. This is the crash window in
    /// which a token is persisted but never handed out.
    FailAfterWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    Persisted(u64),
    FailedBeforeWrite(u64),
    FailedAfterWrite(u64),
    Handed(u64),
}

type Log = Arc<Mutex<Vec<Event>>>;

struct Faulty {
    inner: FileJournal,
    fault: Arc<Mutex<Fault>>,
    log: Log,
}

impl FenceJournal for Faulty {
    fn persist(&mut self, state: &FenceState) -> Result<(), FenceError> {
        let token = state.issued;
        let fault = *self.fault.lock().unwrap();
        match fault {
            Fault::FailBeforeWrite => {
                self.log
                    .lock()
                    .unwrap()
                    .push(Event::FailedBeforeWrite(token));
                Err(FenceError::Persist)
            }
            Fault::FailAfterWrite => {
                self.inner.persist(state)?;
                self.log
                    .lock()
                    .unwrap()
                    .push(Event::FailedAfterWrite(token));
                Err(FenceError::Persist)
            }
            Fault::Healthy => {
                self.inner.persist(state)?;
                self.log.lock().unwrap().push(Event::Persisted(token));
                Ok(())
            }
        }
    }
}

fn faulty_open(
    dir: &TempDir,
    clock: Arc<dyn Clock>,
    fault: Arc<Mutex<Fault>>,
    log: Log,
) -> FencedResource {
    let state = state_of(dir);
    FencedResource::restore(
        clock,
        state,
        Box::new(Faulty {
            inner: FileJournal::new(dir.path()),
            fault,
            log,
        }),
    )
    .unwrap()
}

// ---------------------------------------------------------------------------
// 1. Restart: a stale writer from before the restart is refused.

#[test]
fn a_pre_restart_stale_writer_is_superseded_after_the_restart() {
    let dir = TempDir::new("stale");
    let mut r = fence_journal::open(dir.path(), clock_at(0), Expect::Fresh).unwrap();
    let a = r.acquire(A, TTL).unwrap();
    assert_eq!(a.token, Fence(1));
    assert_eq!(r.write(&a, b"before-restart"), Ok(1));
    drop(r);

    // The process restarts. The new clock reads past A's deadline.
    let mut r = open_existing(&dir, clock_at(TTL));
    let b = r.acquire(B, TTL).unwrap();
    assert_eq!(b.token, Fence(2), "a restart must not reissue token 1");
    assert_eq!(
        r.write(&a, b"stale-after-restart"),
        Err(FenceError::Superseded {
            presented: Fence(1),
            current: Fence(2)
        })
    );
    assert_eq!(r.write(&b, b"new"), Ok(1));
}

#[test]
fn tokens_never_repeat_across_many_restarts() {
    let dir = TempDir::new("many");
    let mut issued = Vec::new();
    for round in 0..5u64 {
        let mut r = if round == 0 {
            fence_journal::open(dir.path(), clock_at(round * TTL), Expect::Fresh).unwrap()
        } else {
            open_existing(&dir, clock_at(round * TTL))
        };
        let lease = r.acquire(A, TTL).unwrap();
        issued.push(lease.token.0);
        drop(r);
    }
    assert_eq!(issued, vec![1, 2, 3, 4, 5]);
}

#[test]
fn a_live_lease_survives_a_restart_and_still_writes() {
    let dir = TempDir::new("live");
    let mut r = fence_journal::open(dir.path(), clock_at(0), Expect::Fresh).unwrap();
    let a = r.acquire(A, TTL).unwrap();
    drop(r);

    let mut r = open_existing(&dir, clock_at(5));
    assert_eq!(r.current(), Some(a));
    assert_eq!(r.write(&a, b"still-a"), Ok(1));
    assert_eq!(
        r.acquire(B, TTL),
        Err(FenceError::Held {
            holder: A,
            expires_at: TTL
        })
    );
}

#[test]
fn a_restart_does_not_reset_the_clock_high_water_mark() {
    let dir = TempDir::new("clock");
    let mut r = fence_journal::open(dir.path(), clock_at(7), Expect::Fresh).unwrap();
    let a = r.acquire(A, 100).unwrap();
    r.write(&a, b"at-7").unwrap();
    drop(r);
    // The restarted clock reads 3, earlier than the persisted reading 7.
    let mut r = open_existing(&dir, clock_at(3));
    assert_eq!(
        r.write(&a, b"at-3"),
        Err(FenceError::ClockRegressed { last: 7, now: 3 })
    );
    assert_eq!(r.accepted().len(), 0);
}

#[test]
fn a_lease_that_expired_before_the_restart_stays_expired() {
    let dir = TempDir::new("expired");
    let mut r = fence_journal::open(dir.path(), clock_at(0), Expect::Fresh).unwrap();
    let a = r.acquire(A, TTL).unwrap();
    drop(r);
    let mut r = open_existing(&dir, clock_at(12));
    assert_eq!(
        r.write(&a, b"late"),
        Err(FenceError::Expired {
            expires_at: TTL,
            now: 12
        })
    );
}

#[test]
fn a_token_superseded_before_the_restart_stays_superseded_after_it() {
    let dir = TempDir::new("superseded");
    let mut r = fence_journal::open(dir.path(), clock_at(0), Expect::Fresh).unwrap();
    let a = r.acquire(A, TTL).unwrap();
    drop(r);
    let mut r = open_existing(&dir, clock_at(TTL));
    let b = r.acquire(B, TTL).unwrap();
    drop(r);

    let mut r = open_existing(&dir, clock_at(TTL + 1));
    assert_eq!(
        r.write(&a, b"replay"),
        Err(FenceError::Superseded {
            presented: a.token,
            current: b.token
        })
    );
    assert_eq!(r.write(&b, b"b"), Ok(1));
}

#[test]
fn fresh_open_over_an_existing_state_loads_it_and_never_resets() {
    let dir = TempDir::new("fresh-over");
    let mut r = fence_journal::open(dir.path(), clock_at(0), Expect::Fresh).unwrap();
    r.acquire(A, TTL).unwrap();
    drop(r);
    // A caller that wrongly expects no state must still get the stored counter.
    let mut r = fence_journal::open(dir.path(), clock_at(TTL), Expect::Fresh).unwrap();
    let next = r.acquire(B, TTL).unwrap();
    assert_eq!(next.token, Fence(2));
}

// ---------------------------------------------------------------------------
// 2. Corruption fails closed. A refused open never rewrites the file.

#[test]
fn every_truncation_of_the_state_is_refused_for_both_expectations_and_not_rewritten() {
    let dir = TempDir::new("truncate");
    let mut r = fence_journal::open(dir.path(), clock_at(0), Expect::Fresh).unwrap();
    r.acquire(A, TTL).unwrap();
    drop(r);
    let full = dir.state_bytes();
    assert_eq!(full.len(), STATE_LEN);

    for cut in 0..STATE_LEN {
        let torn = full[..cut].to_vec();
        fs::write(dir.state_path(), &torn).unwrap();
        for expect in [Expect::Existing, Expect::Fresh] {
            let got = fence_journal::open(dir.path(), clock_at(0), expect);
            assert!(
                matches!(got, Err(OpenError::Corrupt(CorruptKind::Truncated))),
                "cut {cut} {expect:?}: {:?}",
                got.err()
            );
        }
        assert_eq!(dir.state_bytes(), torn, "cut {cut} was rewritten");
    }
    let mut longer = full.clone();
    longer.push(0);
    fs::write(dir.state_path(), &longer).unwrap();
    assert!(matches!(
        fence_journal::open(dir.path(), clock_at(0), Expect::Existing),
        Err(OpenError::Corrupt(CorruptKind::TooLong))
    ));
}

#[test]
fn every_single_byte_flip_is_refused_and_the_magic_flips_are_classified_separately() {
    let dir = TempDir::new("flip");
    let mut r = fence_journal::open(dir.path(), clock_at(0), Expect::Fresh).unwrap();
    r.acquire(A, TTL).unwrap();
    drop(r);
    let full = dir.state_bytes();
    for at in 0..STATE_LEN {
        let mut bad = full.clone();
        bad[at] ^= 0x01;
        fs::write(dir.state_path(), &bad).unwrap();
        let want = if at < 6 {
            CorruptKind::BadMagic
        } else {
            CorruptKind::BadChecksum
        };
        for expect in [Expect::Existing, Expect::Fresh] {
            let got = fence_journal::open(dir.path(), clock_at(0), expect);
            assert!(
                matches!(got, Err(OpenError::Corrupt(k)) if k == want),
                "flip {at} {expect:?}: {:?}",
                got.err()
            );
        }
        assert_eq!(dir.state_bytes(), bad, "flip {at} was rewritten");
    }
}

#[test]
fn a_missing_state_is_refused_when_one_is_expected() {
    let dir = TempDir::new("missing");
    assert_eq!(
        fence_journal::open(dir.path(), clock_at(0), Expect::Existing).err(),
        Some(OpenError::StateMissing)
    );
    assert!(!dir.state_path().exists(), "a refused open created a state");
}

#[test]
fn a_fresh_open_with_no_state_starts_at_zero_and_persists_it_at_once() {
    let dir = TempDir::new("fresh-zero");
    let r = fence_journal::open(dir.path(), clock_at(4), Expect::Fresh).unwrap();
    assert_eq!(r.current(), None);
    let state = state_of(&dir);
    assert_eq!(state.issued, 0);
    assert_eq!(state.last_at, 4);
    drop(r);
    // Once persisted, the state is expected. Deleting it is then detected.
    fs::remove_file(dir.state_path()).unwrap();
    assert_eq!(
        fence_journal::open(dir.path(), clock_at(4), Expect::Existing).err(),
        Some(OpenError::StateMissing)
    );
}

/// Build a record with a valid checksum around the given fields, so that only the
/// semantic check can refuse it.
fn craft(issued: u64, flag: u8, holder: u64, token: u64, expires: u64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(b"NSFT1\0");
    body.extend_from_slice(&issued.to_be_bytes());
    body.extend_from_slice(&0u64.to_be_bytes());
    body.push(flag);
    body.extend_from_slice(&holder.to_be_bytes());
    body.extend_from_slice(&token.to_be_bytes());
    body.extend_from_slice(&expires.to_be_bytes());
    let sum = Sha256::digest(&body);
    body.extend_from_slice(&sum);
    assert_eq!(body.len(), STATE_LEN);
    body
}

#[test]
fn a_checksum_valid_record_that_violates_the_fence_invariants_is_refused() {
    let dir = TempDir::new("invariant");
    // A grant exists but nothing was issued.
    fs::write(dir.state_path(), craft(0, 1, A.0, 1, TTL)).unwrap();
    assert_eq!(
        fence_journal::open(dir.path(), clock_at(0), Expect::Existing).err(),
        Some(OpenError::Fence(FenceError::InvalidState))
    );
    // Tokens were issued but no grant is recorded.
    fs::write(dir.state_path(), craft(3, 0, 0, 0, 0)).unwrap();
    assert_eq!(
        fence_journal::open(dir.path(), clock_at(0), Expect::Existing).err(),
        Some(OpenError::Fence(FenceError::InvalidState))
    );
    // The grant's token is not the highest issued token.
    fs::write(dir.state_path(), craft(3, 1, A.0, 2, TTL)).unwrap();
    assert_eq!(
        fence_journal::open(dir.path(), clock_at(0), Expect::Existing).err(),
        Some(OpenError::Fence(FenceError::InvalidState))
    );
}

#[test]
fn a_non_canonical_record_is_refused_even_with_a_valid_checksum() {
    let dir = TempDir::new("canon");
    // No lease is held, but a holder field is set.
    fs::write(dir.state_path(), craft(0, 0, 9, 0, 0)).unwrap();
    assert!(matches!(
        fence_journal::open(dir.path(), clock_at(0), Expect::Existing),
        Err(OpenError::Corrupt(CorruptKind::NonCanonical))
    ));
    // An unknown lease flag.
    fs::write(dir.state_path(), craft(0, 2, 0, 0, 0)).unwrap();
    assert!(matches!(
        fence_journal::open(dir.path(), clock_at(0), Expect::Existing),
        Err(OpenError::Corrupt(CorruptKind::NonCanonical))
    ));
}

#[test]
fn a_leftover_temp_file_from_a_crash_mid_write_is_ignored() {
    let dir = TempDir::new("temp");
    let mut r = fence_journal::open(dir.path(), clock_at(0), Expect::Fresh).unwrap();
    let a = r.acquire(A, TTL).unwrap();
    drop(r);
    // A crash between writing the temp file and the rename leaves this behind.
    fs::write(dir.path().join("fence.state.tmp"), b"half-written garbage").unwrap();
    let mut r = open_existing(&dir, clock_at(1));
    assert_eq!(r.current(), Some(a));
    assert_eq!(r.write(&a, b"ok"), Ok(1));
}

// ---------------------------------------------------------------------------
// 3. Persistence failures and crash windows.

#[test]
fn a_failed_persist_on_acquire_hands_out_nothing_and_poisons_the_resource() {
    let dir = TempDir::new("fail-acq");
    let log: Log = Arc::default();
    let fault = Arc::new(Mutex::new(Fault::Healthy));
    let r = fence_journal::open(dir.path(), clock_at(0), Expect::Fresh).unwrap();
    drop(r);
    let mut r = faulty_open(&dir, clock_at(0), fault.clone(), log.clone());
    let before = r.state();

    *fault.lock().unwrap() = Fault::FailBeforeWrite;
    assert_eq!(r.acquire(A, TTL), Err(FenceError::Persist));
    assert_eq!(r.state(), before, "a failed persist changed memory");

    // Poisoned: even a healthy journal is not used again.
    *fault.lock().unwrap() = Fault::Healthy;
    assert_eq!(r.acquire(A, TTL), Err(FenceError::Poisoned));
    assert_eq!(
        r.write(
            &Lease {
                holder: A,
                token: Fence(1),
                expires_at: TTL,
            },
            b"x"
        ),
        Err(FenceError::Poisoned)
    );
    assert_eq!(state_of(&dir).issued, 0, "nothing reached the disk");
}

#[test]
fn a_failed_write_persist_accepts_nothing_and_poisons_the_resource() {
    let dir = TempDir::new("fail-write");
    let log: Log = Arc::default();
    let fault = Arc::new(Mutex::new(Fault::Healthy));
    let clock = clock_at(0);
    let mut r = fence_journal::open(dir.path(), clock.clone(), Expect::Fresh).unwrap();
    let a = r.acquire(A, TTL).unwrap();
    drop(r);

    let mut r = faulty_open(&dir, clock.clone(), fault.clone(), log);
    *fault.lock().unwrap() = Fault::FailBeforeWrite;
    clock.set(3);
    assert_eq!(r.write(&a, b"lost"), Err(FenceError::Persist));
    assert_eq!(r.accepted().len(), 0, "an unpersisted write was accepted");
    assert_eq!(r.write(&a, b"again"), Err(FenceError::Poisoned));
    // The disk still records the clock as it was before the failed write.
    assert_eq!(state_of(&dir).last_at, 0);
}

#[test]
fn a_poisoned_resource_refuses_everything_even_after_time_passes() {
    let dir = TempDir::new("poison-time");
    let log: Log = Arc::default();
    let fault = Arc::new(Mutex::new(Fault::FailBeforeWrite));
    let clock = clock_at(0);
    let r = fence_journal::open(dir.path(), clock.clone(), Expect::Fresh).unwrap();
    drop(r);
    let mut r = faulty_open(&dir, clock.clone(), fault, log);
    assert_eq!(r.acquire(A, TTL), Err(FenceError::Persist));
    clock.set(10_000);
    assert_eq!(r.acquire(A, TTL), Err(FenceError::Poisoned));
}

#[test]
fn after_a_persist_that_failed_before_writing_a_reopen_reissues_the_token() {
    // Nothing reached the disk and nothing was handed out, so token 1 may be used.
    let dir = TempDir::new("nowrite-reopen");
    let log: Log = Arc::default();
    let fault = Arc::new(Mutex::new(Fault::FailBeforeWrite));
    let r = fence_journal::open(dir.path(), clock_at(0), Expect::Fresh).unwrap();
    drop(r);
    let mut r = faulty_open(&dir, clock_at(0), fault, log);
    assert_eq!(r.acquire(A, TTL), Err(FenceError::Persist));
    drop(r);
    let mut r = open_existing(&dir, clock_at(0));
    assert_eq!(r.acquire(A, TTL).unwrap().token, Fence(1));
}

#[test]
fn a_token_persisted_then_failed_is_skipped_after_reopen() {
    // The state reached the disk, but the caller saw a failure. Token 1 may not be
    // handed out now, and the next grant must be token 2.
    let dir = TempDir::new("skip");
    let log: Log = Arc::default();
    let fault = Arc::new(Mutex::new(Fault::FailAfterWrite));
    let r = fence_journal::open(dir.path(), clock_at(0), Expect::Fresh).unwrap();
    drop(r);
    let mut r = faulty_open(&dir, clock_at(0), fault, log.clone());
    assert_eq!(r.acquire(A, TTL), Err(FenceError::Persist));
    drop(r);
    assert_eq!(state_of(&dir).issued, 1, "the token did reach the disk");

    // The orphaned lease for token 1 is live on disk until its deadline, so the
    // reopened resource refuses a grant before then, and grants token 2 after it.
    let r = open_existing(&dir, clock_at(0));
    assert_eq!(r.current().map(|l| l.token), Some(Fence(1)));
    drop(r);
    let mut r = open_existing(&dir, clock_at(TTL));
    let next = r.acquire(B, TTL).unwrap();
    assert_eq!(next.token, Fence(2), "token 1 was not skipped");
    assert_eq!(
        log.lock().unwrap().as_slice(),
        &[Event::FailedAfterWrite(1)]
    );
}

#[test]
fn every_handed_out_token_was_persisted_first_across_a_mixed_run() {
    // Healthy operations interleaved with failed persists, all recorded in order.
    let dir = TempDir::new("ordering");
    let log: Log = Arc::default();
    let fault = Arc::new(Mutex::new(Fault::Healthy));
    let clock = clock_at(0);
    let r = fence_journal::open(dir.path(), clock.clone(), Expect::Fresh).unwrap();
    drop(r);

    let script = [
        Fault::Healthy,
        Fault::FailAfterWrite,
        Fault::FailBeforeWrite,
        Fault::Healthy,
        Fault::Healthy,
    ];
    let mut handed = Vec::new();
    for (round, step) in script.iter().enumerate() {
        clock.set(round as u64 * TTL);
        let mut r = faulty_open(&dir, clock.clone(), fault.clone(), log.clone());
        *fault.lock().unwrap() = *step;
        match r.acquire(A, TTL) {
            Ok(lease) => {
                log.lock().unwrap().push(Event::Handed(lease.token.0));
                handed.push(lease.token.0);
            }
            Err(error) => assert_eq!(error, FenceError::Persist, "round {round}"),
        }
        drop(r);
    }

    let events = log.lock().unwrap().clone();
    // Every handout is preceded by its own successful persist.
    for (at, event) in events.iter().enumerate() {
        if let Event::Handed(token) = event {
            assert!(
                events[..at].contains(&Event::Persisted(*token)),
                "token {token} was handed out before it was persisted: {events:?}"
            );
        }
    }
    // A token that failed after writing was never handed out.
    assert!(!handed.contains(&2));
    assert_eq!(handed, vec![1, 3, 4]);
}

// ---------------------------------------------------------------------------
// 4. Concurrent issuance stays unique and monotonic.

#[test]
fn concurrent_acquires_issue_exactly_one_unique_monotonic_token_per_round() {
    const ROUNDS: u64 = 5;
    const THREADS: u64 = 8;
    let dir = TempDir::new("concurrent");
    let clock = clock_at(0);
    let shared = Arc::new(Mutex::new(
        fence_journal::open(dir.path(), clock.clone(), Expect::Fresh).unwrap(),
    ));
    let mut winners = Vec::new();
    for round in 0..ROUNDS {
        // Fix the clock before the threads start. Every thread in this round sees
        // the same instant, so the outcome does not depend on scheduling.
        clock.set(round * TTL);
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let shared = shared.clone();
                thread::spawn(move || shared.lock().unwrap().acquire(HolderId(t + 1), TTL))
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let granted: Vec<Lease> = results
            .iter()
            .filter_map(|r| r.as_ref().ok().copied())
            .collect();
        assert_eq!(granted.len(), 1, "round {round}: {} grants", granted.len());
        for refusal in results.iter().filter_map(|r| r.as_ref().err()) {
            assert!(
                matches!(refusal, FenceError::Held { .. }),
                "round {round}: {refusal:?}"
            );
        }
        winners.push(granted[0].token.0);
    }
    assert_eq!(winners, (1..=ROUNDS).collect::<Vec<_>>());
    drop(shared);

    // After a restart the counter continues above every issued token.
    let mut r = open_existing(&dir, clock_at(ROUNDS * TTL));
    assert_eq!(r.acquire(A, TTL).unwrap().token, Fence(ROUNDS + 1));
}

#[test]
fn concurrent_writers_are_refused_unless_they_hold_the_current_grant() {
    let dir = TempDir::new("concurrent-write");
    let clock = clock_at(0);
    let mut r = fence_journal::open(dir.path(), clock.clone(), Expect::Fresh).unwrap();
    let old = r.acquire(A, TTL).unwrap();
    clock.set(TTL);
    let current = r.acquire(B, TTL).unwrap();
    let shared = Arc::new(Mutex::new(r));

    let handles: Vec<_> = (0..8)
        .map(|i| {
            let shared = shared.clone();
            let lease = if i % 2 == 0 { old } else { current };
            thread::spawn(move || shared.lock().unwrap().write(&lease, b"x"))
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let accepted = results.iter().filter(|r| r.is_ok()).count();
    // Four attempts carry the current grant and are accepted one after another.
    assert_eq!(accepted, 4);
    for r in results.iter().filter(|r| r.is_err()) {
        assert!(matches!(r, Err(FenceError::Superseded { .. })), "{r:?}");
    }
}
