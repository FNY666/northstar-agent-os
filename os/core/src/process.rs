//! A local, synchronous state machine for one logical agent instance.

use std::{error::Error, fmt, num::NonZeroU64, sync::Arc};

use crate::{
    permissions::{Capability, GrantAuthority, GrantId, GrantMetadata, IssuerId, PermissionScope},
    resources::{ResourceLimitExceeded, ResourceLimits, ResourceUsage},
};

/// A logical identity, not a host PID. Use the process table to allocate one.
/// A numeric ID by itself is not a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessId(pub NonZeroU64);

/// Logical domain marker, not a sandbox or a host namespace handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IsolationDomainId(pub NonZeroU64);

/// Audit/address metadata, not proof of a caller's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessIdentity {
    pub id: ProcessId,
    pub domain: IsolationDomainId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessState {
    New,
    Spawned,
    Running,
    Suspended,
    Stopping,
    Killed,
}

/// Dispatch preference, never a resource reservation or bypass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    Low,
    #[default]
    Normal,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessCommand {
    Spawn,
    Run,
    Suspend,
    Resume,
    Kill,
    ConfirmStopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTransition {
    pub process: ProcessIdentity,
    pub from: ProcessState,
    pub command: ProcessCommand,
}

impl fmt::Display for InvalidTransition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "process {:?} cannot {:?} from {:?}",
            self.process, self.command, self.from
        )
    }
}

impl Error for InvalidTransition {}

/// Audit record for a logical transition, not an executor acknowledgment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionRecord {
    pub process: ProcessIdentity,
    pub from: ProcessState,
    pub command: ProcessCommand,
    pub to: ProcessState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialReason {
    MissingCapability,
    WrongProcessInstance,
    ScopeMismatch,
    NotRunning(ProcessState),
    ResourceLimit(ResourceLimitExceeded),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessDenied {
    pub process: ProcessIdentity,
    pub presented_grant: Option<GrantId>,
    pub reason: DenialReason,
}

impl fmt::Display for AccessDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "access denied for {:?}: {:?}", self.process, self.reason)
    }
}

impl Error for AccessDenied {}

/// A process starts without rights. Even a previously granted capability
/// must be explicitly presented for each check; scope IDs carry no authority.
#[derive(Debug)]
pub struct Process {
    identity: ProcessIdentity,
    state: ProcessState,
    priority: Priority,
    limits: ResourceLimits,
    grant_binding: Arc<()>,
}

impl Process {
    /// Trusted host bootstrap. Keep the grant authority out of the agent boundary.
    /// Constructing another descriptor with the same IDs cannot mint for this one.
    pub(crate) fn new(
        identity: ProcessIdentity,
        limits: ResourceLimits,
        issuer: IssuerId,
    ) -> (Self, GrantAuthority) {
        let grant_binding = Arc::new(());
        let authority = GrantAuthority::new(issuer, identity, Arc::clone(&grant_binding));
        (
            Self {
                identity,
                state: ProcessState::New,
                priority: Priority::Normal,
                limits,
                grant_binding,
            },
            authority,
        )
    }

    pub fn identity(&self) -> ProcessIdentity {
        self.identity
    }

    pub fn state(&self) -> ProcessState {
        self.state
    }

    pub fn priority(&self) -> Priority {
        self.priority
    }

    pub(crate) fn replace_priority(&mut self, next: Priority) -> Priority {
        std::mem::replace(&mut self.priority, next)
    }

    pub fn limits(&self) -> &ResourceLimits {
        &self.limits
    }

    /// Fail closed unless the trusted broker presents the exact, instance-bound
    /// capability for this operation and projected usage is within budget.
    /// Success yields only audit metadata; this method performs no side effect.
    pub fn admit_access(
        &self,
        capability: Option<&Capability>,
        request: PermissionScope,
        projected: &ResourceUsage,
    ) -> Result<GrantMetadata, AccessDenied> {
        let grant = self.authorize_access(capability, request)?;
        self.limits.admit(projected).map_err(|error| AccessDenied {
            process: self.identity,
            presented_grant: Some(grant.id),
            reason: DenialReason::ResourceLimit(error),
        })?;
        Ok(grant)
    }

    /// Scope and instance check for trusted brokers that enforce their own
    /// counters separately. This is not a reservation or an execution API.
    pub fn authorize_access(
        &self,
        capability: Option<&Capability>,
        request: PermissionScope,
    ) -> Result<GrantMetadata, AccessDenied> {
        let metadata = capability.map(Capability::metadata);
        let denied = |reason| AccessDenied {
            process: self.identity,
            presented_grant: metadata.map(|grant| grant.id),
            reason,
        };
        let proof = capability.ok_or_else(|| denied(DenialReason::MissingCapability))?;
        if !proof.belongs_to(&self.grant_binding) {
            return Err(denied(DenialReason::WrongProcessInstance));
        }
        let grant = proof.metadata();
        if grant.scope != request {
            return Err(denied(DenialReason::ScopeMismatch));
        }
        if self.state != ProcessState::Running {
            return Err(denied(DenialReason::NotRunning(self.state)));
        }
        Ok(grant)
    }

    /// Rejects invalid transitions without mutation. The caller must authorize
    /// the command separately; a successful transition is not an execution receipt.
    pub(crate) fn transition(
        &mut self,
        command: ProcessCommand,
    ) -> Result<TransitionRecord, InvalidTransition> {
        use ProcessCommand as Command;
        use ProcessState as State;

        let from = self.state;
        let next = match (from, command) {
            (State::New, Command::Spawn) => State::Spawned,
            (State::Spawned, Command::Run) | (State::Suspended, Command::Resume) => State::Running,
            (State::Running, Command::Suspend) => State::Suspended,
            (State::Spawned | State::Running | State::Suspended, Command::Kill) => State::Stopping,
            (State::Stopping, Command::ConfirmStopped) => State::Killed,
            (from, command) => {
                return Err(InvalidTransition {
                    process: self.identity,
                    from,
                    command,
                })
            }
        };
        self.state = next;
        Ok(TransitionRecord {
            process: self.identity,
            from,
            command,
            to: next,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use ProcessCommand as Cmd;
    use ProcessState as State;

    fn process() -> (Process, GrantAuthority) {
        Process::new(
            ProcessIdentity {
                id: ProcessId(NonZeroU64::new(1).unwrap()),
                domain: IsolationDomainId(NonZeroU64::new(2).unwrap()),
            },
            ResourceLimits {
                context_tokens: 512,
                tool_calls: 2,
                wall_time: Duration::from_secs(30),
            },
            IssuerId(NonZeroU64::new(3).unwrap()),
        )
    }

    #[test]
    fn lifecycle_preserves_identity_across_suspend_resume_and_kill() {
        let (mut p, _) = process();
        let id = p.identity();
        for (cmd, expected) in [
            (Cmd::Spawn, State::Spawned),
            (Cmd::Run, State::Running),
            (Cmd::Suspend, State::Suspended),
            (Cmd::Resume, State::Running),
            (Cmd::Kill, State::Stopping),
            (Cmd::ConfirmStopped, State::Killed),
        ] {
            let from = p.state();
            assert_eq!(
                p.transition(cmd),
                Ok(TransitionRecord {
                    process: id,
                    from,
                    command: cmd,
                    to: expected
                })
            );
            assert_eq!(p.state(), expected);
            assert_eq!(p.identity(), id);
        }
    }

    #[test]
    fn transition_table_rejects_every_other_command_without_mutation() {
        use State::{Killed, Running, Spawned, Stopping, Suspended};
        let commands = [
            Cmd::Spawn,
            Cmd::Run,
            Cmd::Suspend,
            Cmd::Resume,
            Cmd::Kill,
            Cmd::ConfirmStopped,
        ];
        type Row = (State, &'static [Cmd], [Option<State>; 6]);
        let rows: [Row; 6] = [
            (
                State::New,
                &[],
                [Some(Spawned), None, None, None, None, None],
            ),
            (
                Spawned,
                &[Cmd::Spawn],
                [None, Some(Running), None, None, Some(Stopping), None],
            ),
            (
                Running,
                &[Cmd::Spawn, Cmd::Run],
                [None, None, Some(Suspended), None, Some(Stopping), None],
            ),
            (
                Suspended,
                &[Cmd::Spawn, Cmd::Run, Cmd::Suspend],
                [None, None, None, Some(Running), Some(Stopping), None],
            ),
            (
                Stopping,
                &[Cmd::Spawn, Cmd::Kill],
                [None, None, None, None, None, Some(Killed)],
            ),
            (
                Killed,
                &[Cmd::Spawn, Cmd::Kill, Cmd::ConfirmStopped],
                [None; 6],
            ),
        ];
        for (from, path, expected_row) in rows {
            for (command, expected) in commands.into_iter().zip(expected_row) {
                let (mut p, _) = process();
                for &step in path {
                    p.transition(step).unwrap();
                }
                assert_eq!(p.state(), from);
                let id = p.identity();
                let expected_result = expected
                    .map(|to| TransitionRecord {
                        process: id,
                        from,
                        command,
                        to,
                    })
                    .ok_or(InvalidTransition {
                        process: id,
                        from,
                        command,
                    });
                assert_eq!(p.transition(command), expected_result);
                assert_eq!(p.state(), expected.unwrap_or(from));
            }
        }
    }

    fn start(p: &mut Process) {
        p.transition(Cmd::Spawn).unwrap();
        p.transition(Cmd::Run).unwrap();
    }

    #[test]
    fn default_denial_and_exact_file_network_and_peer_grants() {
        use crate::permissions::{FileObjectId, FileOperation, PeerOperation, Transport};
        use std::num::NonZeroU16;

        let (mut p, authority) = process();
        start(&mut p);
        let projected = ResourceUsage::default();
        let file = PermissionScope::File {
            object: FileObjectId(NonZeroU64::new(20).unwrap()),
            operation: FileOperation::Read,
        };
        let network = PermissionScope::Network {
            address: std::net::Ipv4Addr::LOCALHOST.into(),
            port: NonZeroU16::new(8000).unwrap(),
            transport: Transport::Tcp,
        };
        let peer = PermissionScope::Peer {
            process: ProcessIdentity {
                id: ProcessId(NonZeroU64::new(30).unwrap()),
                domain: IsolationDomainId(NonZeroU64::new(4).unwrap()),
            },
            operation: PeerOperation::SendMessage,
        };
        for (idx, scope) in [file, network, peer].into_iter().enumerate() {
            let denied = p.admit_access(None, scope, &projected).unwrap_err();
            assert_eq!(denied.reason, DenialReason::MissingCapability);
            assert_eq!(denied.presented_grant, None);
            let cap = authority.grant(GrantId(NonZeroU64::new(idx as u64 + 1).unwrap()), scope);
            let receipt = p.admit_access(Some(&cap), scope, &projected).unwrap();
            assert_eq!(receipt.subject, p.identity());
            assert_eq!(receipt.issuer, IssuerId(NonZeroU64::new(3).unwrap()));
            assert_eq!(receipt.scope, scope);
            for other in [file, network, peer].into_iter().filter(|r| *r != scope) {
                assert_eq!(
                    p.admit_access(Some(&cap), other, &projected)
                        .unwrap_err()
                        .reason,
                    DenialReason::ScopeMismatch
                );
            }
        }
        let cap = authority.grant(GrantId(NonZeroU64::new(50).unwrap()), file);
        let write = PermissionScope::File {
            object: FileObjectId(NonZeroU64::new(20).unwrap()),
            operation: FileOperation::Write,
        };
        assert_eq!(
            p.admit_access(Some(&cap), write, &projected)
                .unwrap_err()
                .reason,
            DenialReason::ScopeMismatch
        );
    }

    #[test]
    fn grants_cannot_cross_instances_or_authorize_stopped_processes() {
        use crate::permissions::PeerOperation;

        let (mut p, authority) = process();
        let (mut other, _) = process();
        let projected = ResourceUsage::default();
        assert_eq!(p.identity(), other.identity()); // Even a recycled identity does not confer rights.
        let scope = PermissionScope::Peer {
            process: p.identity(),
            operation: PeerOperation::SendMessage,
        };
        let cap = authority.grant(GrantId(NonZeroU64::new(1).unwrap()), scope);
        start(&mut other);
        assert_eq!(
            other
                .admit_access(Some(&cap), scope, &projected)
                .unwrap_err()
                .reason,
            DenialReason::WrongProcessInstance
        );
        assert_eq!(
            p.admit_access(Some(&cap), scope, &projected)
                .unwrap_err()
                .reason,
            DenialReason::NotRunning(State::New)
        );
        start(&mut p);
        p.transition(Cmd::Suspend).unwrap();
        assert_eq!(
            p.admit_access(Some(&cap), scope, &projected)
                .unwrap_err()
                .reason,
            DenialReason::NotRunning(State::Suspended)
        );
        p.transition(Cmd::Kill).unwrap();
        assert_eq!(
            p.admit_access(Some(&cap), scope, &projected)
                .unwrap_err()
                .reason,
            DenialReason::NotRunning(State::Stopping)
        );
        p.transition(Cmd::ConfirmStopped).unwrap();
        assert_eq!(
            p.admit_access(Some(&cap), scope, &projected)
                .unwrap_err()
                .reason,
            DenialReason::NotRunning(State::Killed)
        );
    }

    #[test]
    fn valid_capability_does_not_bypass_any_resource_limit() {
        use crate::{permissions::PeerOperation, resources::LimitStatus};

        let (mut p, authority) = process();
        start(&mut p);
        let scope = PermissionScope::Peer {
            process: p.identity(),
            operation: PeerOperation::SendMessage,
        };
        let cap = authority.grant(GrantId(NonZeroU64::new(1).unwrap()), scope);
        let at_cap = ResourceUsage {
            context_tokens: 512,
            tool_calls: 2,
            wall_time: Duration::from_secs(30),
        };
        assert!(p.admit_access(Some(&cap), scope, &at_cap).is_ok());
        for (idx, projected) in [
            ResourceUsage {
                context_tokens: 513,
                ..at_cap
            },
            ResourceUsage {
                tool_calls: 3,
                ..at_cap
            },
            ResourceUsage {
                wall_time: Duration::from_secs(31),
                ..at_cap
            },
        ]
        .into_iter()
        .enumerate()
        {
            let denial = p.admit_access(Some(&cap), scope, &projected).unwrap_err();
            let DenialReason::ResourceLimit(error) = denial.reason else {
                panic!("wrong denial: {denial:?}")
            };
            let status = error.status;
            let mut expected = [LimitStatus::AtLimit; 3];
            expected[idx] = LimitStatus::Exceeded;
            assert_eq!(
                [status.context_tokens, status.tool_calls, status.wall_time],
                expected
            );
        }
    }
}
