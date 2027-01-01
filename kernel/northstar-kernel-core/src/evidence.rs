#![deny(unsafe_code)]

pub const MAX_EVIDENCE_RECORDS: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActionClass {
    Reversible,
    Irreversible,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct ConfirmationToken(u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceError {
    Capacity,
    AlreadyPending,
    ConfirmationRequired,
    InvalidConfirmation,
    ConfirmationReplay,
    ChainCorrupted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvidenceRecord {
    pub sequence: u64,
    pub action: ActionClass,
    pub action_digest: u64,
    pub pre_state_digest: u64,
    pub confirmation_digest: u64,
    pub previous_digest: u64,
    pub digest: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingConfirmation {
    token: ConfirmationToken,
    action_digest: u64,
    pre_state_digest: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvidenceChain {
    records: [Option<EvidenceRecord>; MAX_EVIDENCE_RECORDS],
    count: usize,
    next_sequence: u64,
    last_digest: u64,
    pending: Option<PendingConfirmation>,
}

impl EvidenceChain {
    pub const fn new() -> Self {
        Self {
            records: [None; MAX_EVIDENCE_RECORDS],
            count: 0,
            next_sequence: 1,
            last_digest: 0,
            pending: None,
        }
    }

    pub const fn digest(&self) -> u64 {
        self.last_digest
    }

    pub const fn len(&self) -> usize {
        self.count
    }

    pub fn reserve_irreversible(
        &mut self,
        action_digest: u64,
        pre_state_digest: u64,
    ) -> Result<ConfirmationToken, EvidenceError> {
        if self.pending.is_some() {
            return Err(EvidenceError::AlreadyPending);
        }
        let token = ConfirmationToken(mix(action_digest ^ 0xc0de_cafe, pre_state_digest));
        self.pending = Some(PendingConfirmation {
            token,
            action_digest,
            pre_state_digest,
        });
        Ok(token)
    }

    pub fn append_reversible(
        &mut self,
        action_digest: u64,
        pre_state_digest: u64,
    ) -> Result<EvidenceRecord, EvidenceError> {
        self.append(
            ActionClass::Reversible,
            action_digest,
            pre_state_digest,
            0,
        )
    }

    /// Commit only the evidence reservation. This deliberately does not execute
    /// an irreversible operation; an executor must be added behind a later
    /// reviewed capability boundary.
    pub fn commit_irreversible(
        &mut self,
        action_digest: u64,
        pre_state_digest: u64,
        token: ConfirmationToken,
    ) -> Result<EvidenceRecord, EvidenceError> {
        let Some(pending) = self.pending else {
            return Err(EvidenceError::ConfirmationRequired);
        };
        if pending.token != token {
            return Err(EvidenceError::InvalidConfirmation);
        }
        if pending.action_digest != action_digest
            || pending.pre_state_digest != pre_state_digest
        {
            return Err(EvidenceError::InvalidConfirmation);
        }
        let record = self.append(
            ActionClass::Irreversible,
            action_digest,
            pre_state_digest,
            token.0,
        )?;
        self.pending = None;
        Ok(record)
    }

    pub fn verify(&self) -> bool {
        let mut previous = 0;
        for index in 0..self.count {
            let Some(record) = self.records[index] else {
                return false;
            };
            if record.previous_digest != previous
                || record.digest
                    != record_digest(
                        record.sequence,
                        record.action,
                        record.action_digest,
                        record.pre_state_digest,
                        record.confirmation_digest,
                        previous,
                    )
            {
                return false;
            }
            previous = record.digest;
        }
        previous == self.last_digest
    }

    fn append(
        &mut self,
        action: ActionClass,
        action_digest: u64,
        pre_state_digest: u64,
        confirmation_digest: u64,
    ) -> Result<EvidenceRecord, EvidenceError> {
        if !self.verify() {
            return Err(EvidenceError::ChainCorrupted);
        }
        if self.count == MAX_EVIDENCE_RECORDS {
            return Err(EvidenceError::Capacity);
        }
        let record = EvidenceRecord {
            sequence: self.next_sequence,
            action,
            action_digest,
            pre_state_digest,
            confirmation_digest,
            previous_digest: self.last_digest,
            digest: record_digest(
                self.next_sequence,
                action,
                action_digest,
                pre_state_digest,
                confirmation_digest,
                self.last_digest,
            ),
        };
        self.records[self.count] = Some(record);
        self.count += 1;
        self.next_sequence += 1;
        self.last_digest = record.digest;
        Ok(record)
    }
}

impl Default for EvidenceChain {
    fn default() -> Self {
        Self::new()
    }
}

/// Architecture-neutral negative contract for the guarded irreversible gate.
/// No irreversible executor exists here; this function validates only the
/// evidence reservation and one-shot confirmation state machine.
pub fn minimal_evidence_gate_closed_loop() -> bool {
    let mut chain = EvidenceChain::new();
    if chain.commit_irreversible(10, 20, ConfirmationToken(7)).is_ok() {
        return false;
    }
    let token = match chain.reserve_irreversible(10, 20) {
        Ok(token) => token,
        Err(_) => return false,
    };
    let before = chain.digest();
    if chain.commit_irreversible(11, 20, token).is_ok() || chain.digest() != before {
        return false;
    }
    let record = match chain.commit_irreversible(10, 20, token) {
        Ok(record) => record,
        Err(_) => return false,
    };
    let after = chain.digest();
    if chain.commit_irreversible(10, 20, token).is_ok() || chain.digest() != after {
        return false;
    }
    chain.records[0].as_mut().unwrap().action_digest ^= record.action_digest;
    !chain.verify() && chain.digest() == after
}

fn mix(mut state: u64, value: u64) -> u64 {
    state ^= value;
    state = state.wrapping_mul(0x1000_0000_01b3);
    state.rotate_left(13)
}

fn record_digest(
    sequence: u64,
    action: ActionClass,
    action_digest: u64,
    pre_state_digest: u64,
    confirmation_digest: u64,
    previous_digest: u64,
) -> u64 {
    let class = match action {
        ActionClass::Reversible => 1,
        ActionClass::Irreversible => 2,
    };
    let mut state = mix(0xcbf2_9ce4_8422_2325, sequence);
    state = mix(state, class);
    state = mix(state, action_digest);
    state = mix(state, pre_state_digest);
    state = mix(state, confirmation_digest);
    mix(state, previous_digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimum_evidence_gate_is_fail_closed() {
        assert!(minimal_evidence_gate_closed_loop());
    }

    #[test]
    fn reversible_actions_bind_parameters_and_pre_state() {
        let mut chain = EvidenceChain::new();
        let before = chain.digest();
        assert!(chain.append_reversible(11, 22).is_ok());
        assert_ne!(chain.digest(), before);
        assert!(chain.verify());
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn confirmation_is_required_single_use_and_toctou_bound() {
        let mut chain = EvidenceChain::new();
        assert_eq!(
            chain.commit_irreversible(11, 22, ConfirmationToken(1)),
            Err(EvidenceError::ConfirmationRequired)
        );
        let token = chain.reserve_irreversible(11, 22).unwrap();
        let before = chain.digest();
        assert_eq!(
            chain.commit_irreversible(12, 22, token),
            Err(EvidenceError::InvalidConfirmation)
        );
        assert_eq!(chain.digest(), before);
        let record = chain.commit_irreversible(11, 22, token).unwrap();
        assert_eq!(record.action, ActionClass::Irreversible);
        let after = chain.digest();
        assert_eq!(
            chain.commit_irreversible(11, 22, token),
            Err(EvidenceError::ConfirmationRequired)
        );
        assert_eq!(chain.digest(), after);
        assert!(chain.verify());
    }

    #[test]
    fn tampered_chain_is_rejected_without_append() {
        let mut chain = EvidenceChain::new();
        chain.append_reversible(1, 2).unwrap();
        let before = chain.digest();
        chain.records[0].as_mut().unwrap().action_digest = 99;
        assert_eq!(
            chain.append_reversible(3, 4),
            Err(EvidenceError::ChainCorrupted)
        );
        assert_eq!(chain.digest(), before);
        assert!(!chain.verify());
    }
}
