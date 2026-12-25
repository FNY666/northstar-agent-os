//! Versioned, business-neutral Northstar/Hex control-plane envelope.
//!
//! This is a typed boundary around the existing kernel dispatch types. It does
//! not add a syscall, choose policy, or execute a request. JSON/transport
//! adapters outside the kernel must preserve these fields and codes.

use super::{KernelError, KernelReply, Operation, TaskId};

/// Wire contract version. The numeric value is stable once published.
pub const HEX_CONTRACT_VERSION: u16 = 1;
pub const HEX_CONTRACT_NAME: &str = "northstar.kernel.hex.v1";

/// Request fields shared by Rust kernel adapters and Northstar/Hex.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HexRequest {
    pub version: u16,
    pub request_id: u64,
    pub caller_task: TaskId,
    pub operation: Operation,
    /// Opaque canonical-payload digest. The kernel does not interpret it.
    pub payload_digest: u64,
}

/// Stable transport/error taxonomy. These are wire categories, not business decisions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum HexErrorCode {
    InvalidRequest = 1,
    VersionMismatch = 2,
    InvalidCaller = 10,
    PermissionDenied = 11,
    NotFound = 12,
    InvalidState = 13,
    RootProtected = 14,
    CapacityExceeded = 15,
    IdentifierExhausted = 16,
    QueueFull = 17,
    InvalidCapability = 18,
    BudgetExceeded = 19,
    Killed = 30,
    TimedOut = 31,
    CorruptResponse = 32,
}

/// Response fields shared by Rust kernel adapters and Northstar/Hex.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HexResponse {
    pub version: u16,
    pub request_id: u64,
    pub ok: bool,
    /// Stable result tag for an adapter; zero means no result payload.
    pub result_tag: u64,
    pub error: Option<HexErrorCode>,
}

impl HexRequest {
    pub const fn new(request_id: u64, caller_task: TaskId, operation: Operation, payload_digest: u64) -> Self {
        Self {
            version: HEX_CONTRACT_VERSION,
            request_id,
            caller_task,
            operation,
            payload_digest,
        }
    }

    pub const fn version_valid(self) -> bool {
        self.version == HEX_CONTRACT_VERSION
    }
}

impl HexResponse {
    pub const fn success(request_id: u64, result_tag: u64) -> Self {
        Self {
            version: HEX_CONTRACT_VERSION,
            request_id,
            ok: true,
            result_tag,
            error: None,
        }
    }

    pub const fn failure(request_id: u64, error: HexErrorCode) -> Self {
        Self {
            version: HEX_CONTRACT_VERSION,
            request_id,
            ok: false,
            result_tag: 0,
            error: Some(error),
        }
    }

    pub const fn from_kernel_result(request_id: u64, result: Result<KernelReply, KernelError>) -> Self {
        match result {
            Ok(_) => Self::success(request_id, 1),
            Err(error) => Self::failure(request_id, HexErrorCode::from_kernel_error(error)),
        }
    }
}

impl HexErrorCode {
    pub const fn from_kernel_error(error: KernelError) -> Self {
        match error {
            KernelError::InvalidCaller => Self::InvalidCaller,
            KernelError::PermissionDenied => Self::PermissionDenied,
            KernelError::TaskNotFound
            | KernelError::NamespaceNotFound
            | KernelError::CapabilityNotFound => Self::NotFound,
            KernelError::InvalidTaskState => Self::InvalidState,
            KernelError::RootProtected => Self::RootProtected,
            KernelError::TaskTableFull
            | KernelError::PrincipalTableFull
            | KernelError::AuditFull
            | KernelError::NamespaceTableFull
            | KernelError::CapabilityTableFull => Self::CapacityExceeded,
            KernelError::IdentifierExhausted => Self::IdentifierExhausted,
            KernelError::IpcQueueFull => Self::QueueFull,
            KernelError::InvalidCapability => Self::InvalidCapability,
            KernelError::BudgetExceeded => Self::BudgetExceeded,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Operation, ROOT_TASK_ID};

    #[test]
    fn request_and_response_are_versioned_and_correlated() {
        let request = HexRequest::new(7, ROOT_TASK_ID, Operation::QueryContract, 0x55);
        assert!(request.version_valid());
        let response = HexResponse::success(request.request_id, 1);
        assert_eq!(response.version, HEX_CONTRACT_VERSION);
        assert_eq!(response.request_id, request.request_id);
        assert!(response.ok);
        assert_eq!(response.error, None);
    }

    #[test]
    fn kernel_errors_have_stable_wire_categories() {
        assert_eq!(HexErrorCode::from_kernel_error(KernelError::PermissionDenied), HexErrorCode::PermissionDenied);
        assert_eq!(HexErrorCode::from_kernel_error(KernelError::CapabilityNotFound), HexErrorCode::NotFound);
        assert_eq!(HexErrorCode::from_kernel_error(KernelError::AuditFull), HexErrorCode::CapacityExceeded);
        assert_eq!(HexErrorCode::from_kernel_error(KernelError::BudgetExceeded), HexErrorCode::BudgetExceeded);
    }

    #[test]
    fn failed_response_is_fail_closed() {
        let response = HexResponse::failure(9, HexErrorCode::TimedOut);
        assert!(!response.ok);
        assert_eq!(response.result_tag, 0);
        assert_eq!(response.error, Some(HexErrorCode::TimedOut));
    }
}
