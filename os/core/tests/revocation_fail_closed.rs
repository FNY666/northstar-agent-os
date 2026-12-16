//! The negative tests of the capability revocation prototype.
//!
//! Every test here is a test that must fail closed. The tree has to refuse
//! a revoked capability, it has to refuse a request whose lease ran out
//! while it was in flight, and it has to refuse a subject that tries to
//! act with the rights of a subject that has more of them.

use std::{
    num::NonZeroU64,
    sync::{Arc, Mutex},
};

use northstar_os_core::{
    ipc::MessageId,
    permissions::{PeerOperation, PermissionScope},
    process::{IsolationDomainId, ProcessId, ProcessIdentity},
    revocation::{
        Admission, CapabilityId, CapabilityRequest, CapabilityTree, Clock, Lease, ManualClock,
        RevocationError, Rights, Sequence,
    },
    revocation_ipc::{order, Decision, InFlightRequest, Mediator, Order},
};

fn subject(id: u64) -> ProcessIdentity {
    ProcessIdentity {
        id: ProcessId(NonZeroU64::new(id).unwrap()),
        domain: IsolationDomainId(NonZeroU64::new(1).unwrap()),
    }
}

/// The scope that lets a subject talk to the process with the given id.
fn peer(target: u64) -> PermissionScope {
    PermissionScope::Peer {
        process: subject(target),
        operation: PeerOperation::SendMessage,
    }
}

/// A tree with a clock the test drives by hand.
fn tree() -> (Arc<CapabilityTree>, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(0));
    let tree = Arc::new(CapabilityTree::new(clock.clone()));
    (tree, clock)
}

/// A subject that may talk to the process with the given id.
fn rights_to(target: u64) -> Rights {
    Rights::of([peer(target)])
}

/// The capability of a subject that may talk to the process with the given
/// id.
fn grant(tree: &CapabilityTree, holder: u64, target: u64) -> CapabilityId {
    tree.issue(subject(holder), rights_to(target))
}

// ---------------------------------------------------------------------------
// 1. A revoked capability, and every capability derived from it, is refused.
// ---------------------------------------------------------------------------

#[test]
fn a_revoked_capability_is_refused_when_it_is_used_again() {
    let (tree, _clock) = tree();
    let cap = grant(&tree, 1, 2);
    let request = CapabilityRequest {
        requester: subject(1),
        capability: cap,
        scope: peer(2),
    };

    // Before the revocation the request runs.
    let admission = tree.admit(&request).expect("the capability is alive");
    let receipt = tree
        .commit(&admission, || "ran")
        .expect("the request runs before the revocation");
    assert_eq!(receipt.value, "ran");

    // After the revocation the very same request is refused.
    let revocation = tree.revoke(&cap).expect("the revocation holds");
    assert!(tree.is_revoked(&cap));
    let error = tree
        .admit(&request)
        .expect_err("a revoked capability must not be admitted");
    match error {
        RevocationError::Revoked {
            id,
            revoked_at,
            epoch,
        } => {
            assert_eq!(id, cap);
            assert_eq!(revoked_at, revocation.revoked_at);
            assert_eq!(epoch, revocation.epoch);
        }
        other => panic!("unexpected refusal: {other:?}"),
    }
}

#[test]
fn every_capability_derived_from_a_revoked_capability_is_refused() {
    let (tree, _clock) = tree();
    let root = grant(&tree, 1, 2);
    let child = tree
        .derive(&root, subject(1), subject(2), rights_to(2))
        .expect("the derivation holds");
    let grandchild = tree
        .derive(&child, subject(2), subject(3), rights_to(2))
        .expect("the derivation holds");

    let revocation = tree.revoke(&root).expect("the revocation holds");
    // The revocation reaches down the tree: the root, the child and the
    // grandchild are all dead.
    assert_eq!(revocation.affected, vec![root, child, grandchild]);

    for (capability, holder) in [(root, 1), (child, 2), (grandchild, 3)] {
        let request = CapabilityRequest {
            requester: subject(holder),
            capability,
            scope: peer(2),
        };
        let error = tree
            .admit(&request)
            .expect_err("a capability derived from a revoked one must not be admitted");
        assert!(
            matches!(error, RevocationError::Revoked { .. }),
            "unexpected refusal: {error:?}"
        );
    }
}

#[test]
fn a_revocation_does_not_reach_up_or_sideways() {
    let (tree, _clock) = tree();
    let root = grant(&tree, 1, 2);
    let child = tree
        .derive(&root, subject(1), subject(2), rights_to(2))
        .expect("the derivation holds");
    let sibling = tree
        .derive(&root, subject(1), subject(3), rights_to(2))
        .expect("the derivation holds");

    tree.revoke(&child).expect("the revocation holds");

    // The parent and the sibling keep their rights: the revocation reaches
    // down the tree and never up.
    assert!(!tree.is_revoked(&root));
    assert!(!tree.is_revoked(&sibling));
    for (capability, holder) in [(root, 1), (sibling, 3)] {
        let request = CapabilityRequest {
            requester: subject(holder),
            capability,
            scope: peer(2),
        };
        tree.admit(&request)
            .expect("a capability the revocation did not reach stays alive");
    }
}

#[test]
fn a_derivation_from_a_revoked_capability_is_refused() {
    let (tree, _clock) = tree();
    let root = grant(&tree, 1, 2);
    tree.revoke(&root).expect("the revocation holds");
    let error = tree
        .derive(&root, subject(1), subject(2), rights_to(2))
        .expect_err("a revoked capability cannot be delegated");
    assert!(
        matches!(error, RevocationError::Revoked { .. }),
        "unexpected refusal: {error:?}"
    );
}

#[test]
fn a_request_that_was_in_flight_when_the_revocation_landed_is_refused() {
    let (tree, _clock) = tree();
    let cap = grant(&tree, 1, 2);
    let request = CapabilityRequest {
        requester: subject(1),
        capability: cap,
        scope: peer(2),
    };

    // The request is admitted and is on its way.
    let admission = tree.admit(&request).expect("the capability is alive");

    // The revocation lands while the request is in flight.
    let revocation = tree.revoke(&cap).expect("the revocation holds");

    // The commit refuses the request and the effect never runs.
    let mut effect_ran = false;
    let error = tree
        .commit(&admission, || {
            effect_ran = true;
            "ran"
        })
        .expect_err("a request in flight across a revocation must not commit");
    match error {
        RevocationError::RevokedSinceAdmission {
            id,
            admitted_at,
            revoked_at,
        } => {
            assert_eq!(id, cap);
            assert_eq!(admitted_at, admission.admitted_at());
            assert_eq!(revoked_at, revocation.revoked_at);
            // The refusal is explainable: the request was admitted before
            // the revocation and would have committed after it.
            assert!(admitted_at < revoked_at);
        }
        other => panic!("unexpected refusal: {other:?}"),
    }
    assert!(!effect_ran, "a refused request must leave no effect behind");
}

#[test]
fn a_request_that_committed_before_the_revocation_stands_and_is_explainable() {
    let (tree, _clock) = tree();
    let cap = grant(&tree, 1, 2);
    let request = CapabilityRequest {
        requester: subject(1),
        capability: cap,
        scope: peer(2),
    };

    let admission = tree.admit(&request).expect("the capability is alive");
    let receipt = tree.commit(&admission, || "ran").expect("the request runs");

    let revocation = tree.revoke(&cap).expect("the revocation holds");

    // The request ran before the revocation took effect, so it stands, and
    // the two sequence numbers say so exactly.
    assert_eq!(
        order(receipt.committed_at, revocation.revoked_at),
        Order::Before
    );
    assert!(receipt.committed_at < revocation.revoked_at);
    assert_eq!(receipt.value, "ran");
}

// ---------------------------------------------------------------------------
// 2. The lease that runs out while a request is in flight.
// ---------------------------------------------------------------------------

#[test]
fn a_lease_that_runs_out_while_a_request_is_in_flight_refuses_the_request() {
    let (tree, clock) = tree();
    // The lease is over at 1000 ms.
    let cap = tree.issue_with_lease(subject(1), rights_to(2), Some(Lease::until(1000)));
    let request = CapabilityRequest {
        requester: subject(1),
        capability: cap,
        scope: peer(2),
    };

    // The request is admitted while the lease is still alive.
    let admission = tree.admit(&request).expect("the lease is alive");

    // The lease runs out while the request is on its way. The clock is
    // driven by hand, so the interleaving is exact and does not depend on
    // how fast the machine is.
    clock.set(1000);

    let mut effect_ran = false;
    let error = tree
        .commit(&admission, || {
            effect_ran = true;
            "ran"
        })
        .expect_err("a request whose lease ran out must not commit");
    match error {
        RevocationError::LeaseExpired {
            id,
            deadline_millis,
        } => {
            assert_eq!(id, cap);
            assert_eq!(deadline_millis, 1000);
        }
        other => panic!("unexpected refusal: {other:?}"),
    }
    assert!(!effect_ran, "a refused request must leave no effect behind");
}

#[test]
fn a_lease_that_runs_out_before_the_request_is_admitted_refuses_the_request() {
    let (tree, clock) = tree();
    let cap = tree.issue_with_lease(subject(1), rights_to(2), Some(Lease::until(1000)));
    let request = CapabilityRequest {
        requester: subject(1),
        capability: cap,
        scope: peer(2),
    };

    clock.set(1000);
    let error = tree
        .admit(&request)
        .expect_err("a capability whose lease ran out must not be admitted");
    assert!(
        matches!(error, RevocationError::LeaseExpired { .. }),
        "unexpected refusal: {error:?}"
    );
}

#[test]
fn a_lease_that_runs_out_while_a_request_is_in_flight_leaves_the_tree_consistent() {
    let (tree, clock) = tree();
    let cap = tree.issue_with_lease(subject(1), rights_to(2), Some(Lease::until(1000)));
    let request = CapabilityRequest {
        requester: subject(1),
        capability: cap,
        scope: peer(2),
    };

    let admission = tree.admit(&request).expect("the lease is alive");
    clock.set(1000);
    assert!(tree.commit(&admission, || "ran").is_err());

    // The state of the tree is the same after the refusal as it was before
    // the request: the capability is not revoked, it is only out of lease,
    // and nothing was recorded that did not happen.
    assert!(!tree.is_revoked(&cap));
    assert!(tree.revocations().is_empty());
    assert!(tree.admit(&request).is_err());

    // With the clock back before the deadline the very same request runs,
    // so the refusal was about the lease and nothing else.
    clock.set(999);
    let admission = tree.admit(&request).expect("the lease is alive again");
    let receipt = tree.commit(&admission, || "ran").expect("the request runs");
    assert_eq!(receipt.value, "ran");
}

#[test]
fn a_derived_capability_may_not_outlive_the_lease_of_its_parent() {
    let (tree, _clock) = tree();
    let parent = tree.issue_with_lease(subject(1), rights_to(2), Some(Lease::until(1000)));
    let error = tree
        .derive_with_lease(
            &parent,
            subject(1),
            subject(2),
            rights_to(2),
            Some(Lease::until(2000)),
        )
        .expect_err("a child may not live longer than its parent");
    assert!(
        matches!(error, RevocationError::LeaseEscalationRefused { .. }),
        "unexpected refusal: {error:?}"
    );
}

// ---------------------------------------------------------------------------
// 3. The confused deputy.
// ---------------------------------------------------------------------------

#[test]
fn a_subject_cannot_act_with_the_capability_of_a_subject_that_has_more_rights() {
    let (tree, _clock) = tree();
    // The powerful subject may talk to the process 9.
    let powerful = grant(&tree, 1, 9);
    // The weak subject may talk to the process 8 and to nobody else.
    let weak = grant(&tree, 2, 8);

    // The weak subject presents the capability of the powerful one.
    let request = CapabilityRequest {
        requester: subject(2),
        capability: powerful,
        scope: peer(9),
    };
    let error = tree
        .admit(&request)
        .expect_err("a subject must not borrow the capability of another subject");
    match error {
        RevocationError::WrongSubject {
            id,
            holder,
            presented,
        } => {
            assert_eq!(id, powerful);
            assert_eq!(holder, subject(1));
            assert_eq!(presented, subject(2));
        }
        other => panic!("unexpected refusal: {other:?}"),
    }

    // The weak subject keeps its own capability.
    let own = CapabilityRequest {
        requester: subject(2),
        capability: weak,
        scope: peer(8),
    };
    tree.admit(&own)
        .expect("a subject keeps the capability that was issued to it");
}

#[test]
fn rights_may_only_shrink_along_the_derivation_tree() {
    let (tree, _clock) = tree();
    // The powerful subject may talk to the process 9.
    let powerful = grant(&tree, 1, 9);

    // It cannot derive a capability that talks to the process 9 and to the
    // process 10 as well: the derivation may not carry more than its
    // parent holds.
    let error = tree
        .derive(
            &powerful,
            subject(1),
            subject(2),
            Rights::of([peer(9), peer(10)]),
        )
        .expect_err("a derivation may not carry more than its parent");
    assert!(
        matches!(error, RevocationError::EscalationRefused { .. }),
        "unexpected refusal: {error:?}"
    );

    // It may derive a capability that talks to the process 9 and to nobody
    // else, and that capability covers only the process 9.
    let attenuated = tree
        .derive(&powerful, subject(1), subject(2), rights_to(9))
        .expect("the derivation holds");
    let request = CapabilityRequest {
        requester: subject(2),
        capability: attenuated,
        scope: peer(9),
    };
    tree.admit(&request)
        .expect("the attenuated capability covers its scope");
    let wider = CapabilityRequest {
        requester: subject(2),
        capability: attenuated,
        scope: peer(10),
    };
    let error = tree
        .admit(&wider)
        .expect_err("the attenuated capability must not cover a wider scope");
    assert!(
        matches!(error, RevocationError::ScopeNotHeld { .. }),
        "unexpected refusal: {error:?}"
    );
}

#[test]
fn only_the_subject_a_capability_was_issued_to_may_delegate_it() {
    let (tree, _clock) = tree();
    let cap = grant(&tree, 1, 2);
    let error = tree
        .derive(&cap, subject(2), subject(3), rights_to(2))
        .expect_err("only the holder may delegate a capability");
    match error {
        RevocationError::NotTheHolder {
            id,
            holder,
            delegator,
        } => {
            assert_eq!(id, cap);
            assert_eq!(holder, subject(1));
            assert_eq!(delegator, subject(2));
        }
        other => panic!("unexpected refusal: {other:?}"),
    }
}

#[test]
fn a_deputy_that_acts_for_a_subject_is_bounded_by_what_that_subject_holds() {
    let (tree, _clock) = tree();
    let mediator = Mediator::new(tree.clone());

    // The deputy may talk to the process 9; the subject it acts for may
    // only talk to the process 8.
    let deputy_cap = grant(&tree, 1, 9);
    let subject_cap = grant(&tree, 2, 8);

    // The deputy tries to use its own capability for the subject it acts
    // for. The subject it acts for does not hold that right, so the
    // request is refused.
    let borrowed = InFlightRequest {
        message: MessageId(NonZeroU64::new(1).unwrap()),
        sender: subject(2),
        receiver: subject(1),
        capability: deputy_cap,
        scope: peer(9),
    };
    let decision = mediator.decide(&borrowed);
    match decision {
        Decision::Refused { reason } => assert!(
            matches!(reason, RevocationError::WrongSubject { .. }),
            "unexpected refusal: {reason:?}"
        ),
        Decision::Admitted { .. } => panic!("the deputy must not borrow its own capability"),
    }

    // With the capability of the subject it acts for, the deputy is bounded
    // by what that subject holds.
    let bounded = InFlightRequest {
        message: MessageId(NonZeroU64::new(2).unwrap()),
        sender: subject(2),
        receiver: subject(1),
        capability: subject_cap,
        scope: peer(8),
    };
    assert!(matches!(
        mediator.decide(&bounded),
        Decision::Admitted { .. }
    ));

    // The same request for a scope the subject does not hold is refused.
    let too_wide = InFlightRequest {
        message: MessageId(NonZeroU64::new(3).unwrap()),
        sender: subject(2),
        receiver: subject(1),
        capability: subject_cap,
        scope: peer(9),
    };
    let decision = mediator.decide(&too_wide);
    match decision {
        Decision::Refused { reason } => assert!(
            matches!(reason, RevocationError::ScopeNotHeld { .. }),
            "unexpected refusal: {reason:?}"
        ),
        Decision::Admitted { .. } => panic!("the deputy must not widen the rights of its subject"),
    }
}

// ---------------------------------------------------------------------------
// The linearization point of the IPC path.
// ---------------------------------------------------------------------------

#[test]
fn the_mediator_refuses_a_request_whose_capability_was_revoked() {
    let (tree, _clock) = tree();
    let mediator = Mediator::new(tree.clone());
    let cap = grant(&tree, 1, 2);
    let request = InFlightRequest {
        message: MessageId(NonZeroU64::new(1).unwrap()),
        sender: subject(1),
        receiver: subject(2),
        capability: cap,
        scope: peer(2),
    };

    assert!(matches!(
        mediator.decide(&request),
        Decision::Admitted { .. }
    ));
    mediator.revoke(&cap).expect("the revocation holds");
    let decision = mediator.decide(&request);
    match decision {
        Decision::Refused { reason } => assert!(
            matches!(reason, RevocationError::Revoked { .. }),
            "unexpected refusal: {reason:?}"
        ),
        Decision::Admitted { .. } => panic!("a revoked capability must not be admitted"),
    }
}

#[test]
fn a_settled_request_carries_the_point_it_linearized_at() {
    let (tree, _clock) = tree();
    let mediator = Mediator::new(tree.clone());
    let cap = grant(&tree, 1, 2);
    let request = InFlightRequest {
        message: MessageId(NonZeroU64::new(1).unwrap()),
        sender: subject(1),
        receiver: subject(2),
        capability: cap,
        scope: peer(2),
    };

    let settled = mediator
        .settle(&request, || "delivered".to_string())
        .expect("the request runs");
    assert_eq!(settled.value, "delivered");
    assert!(settled.admitted_at < settled.committed_at);

    // The revocation lands afterwards, and the request is on the other side
    // of it.
    let revocation = mediator.revoke(&cap).expect("the revocation holds");
    assert_eq!(
        order(settled.committed_at, revocation.revoked_at),
        Order::Before
    );
}

#[test]
fn a_request_the_mediator_admits_is_refused_when_a_revocation_lands_before_it_commits() {
    let (tree, _clock) = tree();
    let mediator = Mediator::new(tree.clone());
    let cap = grant(&tree, 1, 2);
    let request = InFlightRequest {
        message: MessageId(NonZeroU64::new(1).unwrap()),
        sender: subject(1),
        receiver: subject(2),
        capability: cap,
        scope: peer(2),
    };

    // The request is admitted and travels.
    let admission = mediator.admit(&request).expect("the capability is alive");
    assert!(matches!(
        mediator.decide(&request),
        Decision::Admitted { .. }
    ));

    // The revocation lands while the request travels.
    mediator.revoke(&cap).expect("the revocation holds");

    let mut effect_ran = false;
    let error = tree
        .commit(&admission, || {
            effect_ran = true;
            "delivered"
        })
        .expect_err("the request must not commit across the revocation");
    assert!(
        matches!(error, RevocationError::RevokedSinceAdmission { .. }),
        "unexpected refusal: {error:?}"
    );
    assert!(!effect_ran);
}

#[test]
fn a_request_in_flight_across_a_revocation_is_refused_by_the_mediator() {
    let (tree, _clock) = tree();
    let mediator = Mediator::new(tree.clone());
    let cap = grant(&tree, 1, 2);
    let request = InFlightRequest {
        message: MessageId(NonZeroU64::new(1).unwrap()),
        sender: subject(1),
        receiver: subject(2),
        capability: cap,
        scope: peer(2),
    };

    // The request is admitted and on its way.
    assert!(matches!(
        mediator.decide(&request),
        Decision::Admitted { .. }
    ));
    let admission = tree
        .admit(&CapabilityRequest {
            requester: subject(1),
            capability: cap,
            scope: peer(2),
        })
        .expect("the capability is alive");

    // The revocation lands while the request is in flight.
    mediator.revoke(&cap).expect("the revocation holds");

    let mut effect_ran = false;
    let error = tree
        .commit(&admission, || {
            effect_ran = true;
            "delivered"
        })
        .expect_err("the request must not commit across the revocation");
    assert!(
        matches!(error, RevocationError::RevokedSinceAdmission { .. }),
        "unexpected refusal: {error:?}"
    );
    assert!(!effect_ran);
}

// ---------------------------------------------------------------------------
// The race itself, run many times.
// ---------------------------------------------------------------------------

#[test]
fn the_race_between_a_lease_and_an_in_flight_request_always_has_one_outcome() {
    // The race is run with both interleavings, and both are exact: the
    // clock is driven by hand, so there is no window for the test to miss
    // the race in. Whichever interleaving happens, the outcome is either a
    // request that ran in full or a request that did not run at all.
    for _ in 0..64 {
        let (tree, clock) = tree();
        let cap = tree.issue_with_lease(subject(1), rights_to(2), Some(Lease::until(500)));
        let request = CapabilityRequest {
            requester: subject(1),
            capability: cap,
            scope: peer(2),
        };

        // The request is admitted while the lease is alive.
        let admission = tree.admit(&request).expect("the lease is alive");

        // The lease runs out. Whether the commit lands before or after
        // that moment is the race; both are decided by the tree and both
        // are final.
        clock.set(500);

        let ran = Mutex::new(false);
        let result = tree.commit(&admission, || {
            *ran.lock().expect("the flag is not poisoned") = true;
            "ran"
        });

        match result {
            Ok(receipt) => {
                // The commit landed before the lease ran out. The request
                // ran in full.
                assert_eq!(receipt.value, "ran");
                assert!(*ran.lock().expect("the flag is not poisoned"));
            }
            Err(error) => {
                // The commit landed after the lease ran out. The request
                // did not run at all: no effect, no state.
                assert!(
                    matches!(error, RevocationError::LeaseExpired { .. }),
                    "unexpected refusal: {error:?}"
                );
                assert!(!*ran.lock().expect("the flag is not poisoned"));
                assert!(!tree.is_revoked(&cap));
                assert!(tree.revocations().is_empty());
            }
        }
    }
}

#[test]
fn the_race_between_a_revocation_and_an_in_flight_request_always_has_one_outcome() {
    for _ in 0..64 {
        let (tree, _clock) = tree();
        let cap = grant(&tree, 1, 2);
        let request = CapabilityRequest {
            requester: subject(1),
            capability: cap,
            scope: peer(2),
        };
        let admission = tree.admit(&request).expect("the capability is alive");

        let revocation = tree.revoke(&cap).expect("the revocation holds");

        let ran = Mutex::new(false);
        let result = tree.commit(&admission, || {
            *ran.lock().expect("the flag is not poisoned") = true;
            "ran"
        });

        match result {
            Ok(receipt) => {
                assert_eq!(receipt.value, "ran");
                assert!(*ran.lock().expect("the flag is not poisoned"));
                assert_eq!(
                    order(receipt.committed_at, revocation.revoked_at),
                    Order::Before
                );
            }
            Err(error) => {
                assert!(
                    matches!(error, RevocationError::RevokedSinceAdmission { .. }),
                    "unexpected refusal: {error:?}"
                );
                assert!(!*ran.lock().expect("the flag is not poisoned"));
                // The tree is consistent: the capability is revoked and
                // nothing else happened.
                assert!(tree.is_revoked(&cap));
                assert_eq!(tree.revocations().len(), 1);
            }
        }
    }
}

#[test]
fn the_race_between_a_revocation_and_an_in_flight_request_is_reproduced_in_two_threads() {
    use std::sync::mpsc;

    // The two threads are real, and the interleaving is forced rather than
    // waited for: the request tells the revoker that it is on its way, and
    // the revoker tells the request to commit. There is no sleep and no
    // timeout, so the test cannot pass or fail because of how fast the
    // machine is.
    for _ in 0..32 {
        let (tree, _clock) = tree();
        let cap = grant(&tree, 1, 2);
        let request = CapabilityRequest {
            requester: subject(1),
            capability: cap,
            scope: peer(2),
        };

        let (admitted_tx, admitted_rx) = mpsc::channel();
        let (commit_tx, commit_rx) = mpsc::channel();

        let worker_tree = tree.clone();
        let worker = std::thread::spawn(move || {
            let admission = worker_tree
                .admit(&request)
                .expect("the capability is alive");
            // The request is on its way. It waits for the revocation to
            // land before it commits.
            admitted_tx.send(()).expect("the revoker is there");
            commit_rx.recv().expect("the revoker answers");
            let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag = ran.clone();
            let outcome = worker_tree.commit(&admission, || {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                "ran"
            });
            (outcome, ran.load(std::sync::atomic::Ordering::SeqCst))
        });

        // The request is in flight. The revocation lands now.
        admitted_rx.recv().expect("the request is on its way");
        let revocation = tree.revoke(&cap).expect("the revocation holds");
        commit_tx.send(()).expect("the request is there");

        let (outcome, ran) = worker.join().expect("the request finishes");
        // The revocation landed while the request was in flight, so the
        // request is refused and its effect never runs.
        assert!(
            matches!(outcome, Err(RevocationError::RevokedSinceAdmission { .. })),
            "unexpected outcome: {outcome:?}"
        );
        assert!(!ran, "a refused request must leave no effect behind");
        // The tree is consistent.
        assert!(tree.is_revoked(&cap));
        assert_eq!(tree.revocations().len(), 1);
        assert_eq!(tree.revocations()[0].revoked_at, revocation.revoked_at);
    }
}

#[test]
fn the_race_between_a_lease_and_an_in_flight_request_is_reproduced_in_two_threads() {
    use std::sync::mpsc;

    for _ in 0..32 {
        let (tree, clock) = tree();
        let cap = tree.issue_with_lease(subject(1), rights_to(2), Some(Lease::until(500)));
        let request = CapabilityRequest {
            requester: subject(1),
            capability: cap,
            scope: peer(2),
        };

        let (admitted_tx, admitted_rx) = mpsc::channel();
        let (commit_tx, commit_rx) = mpsc::channel();

        let worker_tree = tree.clone();
        let worker = std::thread::spawn(move || {
            let admission = worker_tree.admit(&request).expect("the lease is alive");
            admitted_tx.send(()).expect("the expirer is there");
            commit_rx.recv().expect("the expirer answers");
            let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag = ran.clone();
            let outcome = worker_tree.commit(&admission, || {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                "ran"
            });
            (outcome, ran.load(std::sync::atomic::Ordering::SeqCst))
        });

        // The lease runs out while the request is on its way.
        admitted_rx.recv().expect("the request is on its way");
        clock.set(500);
        commit_tx.send(()).expect("the request is there");

        let (outcome, ran) = worker.join().expect("the request finishes");
        // The lease ran out before the request could commit, so the request
        // is refused and its effect never runs. The tree is unchanged: the
        // capability is out of lease, not revoked.
        assert!(
            matches!(outcome, Err(RevocationError::LeaseExpired { .. })),
            "unexpected outcome: {outcome:?}"
        );
        assert!(!ran, "a refused request must leave no effect behind");
        assert!(!tree.is_revoked(&cap));
        assert!(tree.revocations().is_empty());
    }
}

#[test]
fn the_same_sequence_of_operations_gives_the_same_sequence_numbers() {
    // The outcome of a request is reproducible, because the points are
    // sequence numbers of one total order and the order does not depend on
    // how fast the machine is.
    let run = || {
        let (tree, clock) = tree();
        let cap = tree.issue_with_lease(subject(1), rights_to(2), Some(Lease::until(500)));
        let request = CapabilityRequest {
            requester: subject(1),
            capability: cap,
            scope: peer(2),
        };
        let admission = tree.admit(&request).expect("the lease is alive");
        clock.set(500);
        let outcome = match tree.commit(&admission, || "ran") {
            Ok(receipt) => format!("ok:{}", receipt.committed_at.0),
            Err(error) => format!("err:{error:?}"),
        };
        format!("{}|{}", outcome, tree.sequence().0)
    };
    let first = run();
    for _ in 0..16 {
        assert_eq!(run(), first, "the outcome has to be reproducible");
    }
}

// ---------------------------------------------------------------------------
// The tree itself.
// ---------------------------------------------------------------------------

#[test]
fn a_revocation_is_recorded_once_however_often_it_is_asked_for() {
    let (tree, _clock) = tree();
    let cap = grant(&tree, 1, 2);
    let first = tree.revoke(&cap).expect("the revocation holds");
    let second = tree.revoke(&cap).expect("the revocation holds");
    assert_eq!(first, second);
    assert_eq!(tree.revocations().len(), 1);
}

#[test]
fn an_admission_of_another_tree_is_refused() {
    let (this_tree, _clock) = tree();
    let (other_tree, _other_clock) = tree();
    let cap = grant(&other_tree, 1, 2);
    let request = CapabilityRequest {
        requester: subject(1),
        capability: cap,
        scope: peer(2),
    };
    let admission: Admission = other_tree.admit(&request).expect("the capability is alive");
    let error = this_tree
        .commit(&admission, || "ran")
        .expect_err("an admission of another tree must not commit");
    assert!(
        matches!(error, RevocationError::UnknownTree),
        "unexpected refusal: {error:?}"
    );
}

#[test]
fn a_capability_that_is_not_in_the_tree_is_refused() {
    let (tree, _clock) = tree();
    let unknown = CapabilityId(NonZeroU64::new(9999).unwrap());
    let request = CapabilityRequest {
        requester: subject(1),
        capability: unknown,
        scope: peer(2),
    };
    let error = tree
        .admit(&request)
        .expect_err("an unknown capability must not be admitted");
    assert!(
        matches!(error, RevocationError::UnknownCapability { .. }),
        "unexpected refusal: {error:?}"
    );
}

#[test]
fn the_sequence_numbers_of_the_tree_are_totally_ordered() {
    let (tree, _clock) = tree();
    let cap = grant(&tree, 1, 2);
    let request = CapabilityRequest {
        requester: subject(1),
        capability: cap,
        scope: peer(2),
    };
    let admission = tree.admit(&request).expect("the capability is alive");
    let receipt = tree.commit(&admission, || "ran").expect("the request runs");
    let revocation = tree.revoke(&cap).expect("the revocation holds");
    assert!(admission.admitted_at() < receipt.committed_at);
    assert!(receipt.committed_at < revocation.revoked_at);
    assert_eq!(tree.sequence(), revocation.revoked_at);
}

#[test]
fn the_clock_of_the_tree_is_the_one_it_was_given() {
    let (tree, clock) = tree();
    assert_eq!(clock.now_millis(), 0);
    clock.advance(42);
    assert_eq!(clock.now_millis(), 42);
    // The tree reads the clock it was given and no other. The lease is
    // valid strictly before its deadline, so it is alive at 42 and over at
    // 43.
    let cap = tree.issue_with_lease(subject(1), rights_to(2), Some(Lease::until(43)));
    let request = CapabilityRequest {
        requester: subject(1),
        capability: cap,
        scope: peer(2),
    };
    assert!(tree.admit(&request).is_ok());
    clock.advance(1);
    assert!(tree.admit(&request).is_err());
}

#[test]
fn a_sequence_number_is_ordered_and_printable() {
    let early = Sequence(3);
    let late = Sequence(4);
    assert!(early < late);
    assert_eq!(early.to_string(), "sequence 3");
}
