//! Fixed, size-checked worker protocol. Both ends validate every frame.
use std::io::{self, Read, Write};

pub(crate) const VERSION: u8 = 1;
pub(crate) const MAX_MODULE: usize = 64 * 1024;
pub(crate) const MAX_FUEL: u64 = 1_000_000;
pub(crate) const MAX_PATH: usize = 512;
pub(crate) const MAX_IO: usize = 64 * 1024;
const MAX_FRAME: usize = MAX_IO + MAX_PATH + 64;

pub(crate) const READY: u8 = 1;
pub(crate) const RUN: u8 = 2;
pub(crate) const CALL: u8 = 3;
pub(crate) const REPLY: u8 = 4;
pub(crate) const RESULT: u8 = 5;
/// The worker could not establish the isolation the host asked for. The
/// payload carries the reason; the workload never ran.
pub(crate) const FAIL: u8 = 6;

/// The kind of failure a FAIL frame carries, followed by the errno and the
/// reason text.
pub(crate) const FAIL_LANDLOCK: u8 = 1;
pub(crate) const FAIL_SECCOMP_UNSUPPORTED: u8 = 2;
pub(crate) const FAIL_SECCOMP_INSTALL: u8 = 3;
pub(crate) const FAIL_NAMESPACE_UNSUPPORTED: u8 = 4;
pub(crate) const FAIL_NAMESPACE_UNSHARE: u8 = 5;
pub(crate) const FAIL_NAMESPACE_MAPPING: u8 = 6;
pub(crate) const FAIL_NAMESPACE_MOUNT: u8 = 7;
pub(crate) const FAIL_NAMESPACE_SELFCHECK: u8 = 8;
/// The requested set of namespaces cannot be satisfied as asked.
pub(crate) const FAIL_NAMESPACE_REQUEST: u8 = 9;
/// The worker could not drop the privileges it held, or the kernel does not
/// report that it did. The workload never ran.
pub(crate) const FAIL_CAPABILITY: u8 = 10;

/// The worker reports in its ready frame whether a Landlock ruleset is in
/// force. The host requires the worker to prove the isolation it asked for.
pub(crate) const LANDLOCK_APPLIED: u8 = 1;
pub(crate) const LANDLOCK_DISABLED: u8 = 0;

/// The worker reports in the ready frame whether a seccomp filter is in
/// force. The host requires the worker to prove the isolation it asked for.
pub(crate) const SECCOMP_APPLIED: u8 = 1;
pub(crate) const SECCOMP_DISABLED: u8 = 0;

/// The worker reports in the ready frame whether it is inside the requested
/// namespaces.
pub(crate) const NAMESPACE_APPLIED: u8 = 1;
pub(crate) const NAMESPACE_DISABLED: u8 = 0;

/// The length of the ready frame: the frame itself, the version, the
/// Landlock state, the seccomp state, the namespace state, the exact set of
/// namespaces that are in force and the measured capability state of the
/// worker. The set is a bitmap, so the host can check the whole set and not
/// a single flag. The capability state is evidence, not a promise: the host
/// compares it with the state the kernel reports for the worker itself.
pub(crate) const READY_FRAME: usize = 47;
/// The offset of the capability masks in the ready frame.
pub(crate) const READY_CAPABILITY_OFFSET: usize = 6;
/// The number of capability masks in the ready frame: the inheritable, the
/// permitted, the effective, the ambient and the bounding set.
pub(crate) const READY_CAPABILITY_MASKS: usize = 5;
/// The offset of the `PR_SET_NO_NEW_PRIVS` flag in the ready frame.
pub(crate) const READY_NO_NEW_PRIVS_OFFSET: usize =
    READY_CAPABILITY_OFFSET + READY_CAPABILITY_MASKS * 8;

/// The worker created its user namespace and asks the host to write the id
/// maps of its own user namespace. The host answers with [`GO`].
pub(crate) const SETUP: u8 = 7;
/// The host wrote the id maps; the worker may continue.
pub(crate) const GO: u8 = 8;

/// Exit code of a worker that could not establish the requested isolation.
/// The workload did not run.
pub(crate) const ISOLATION_FAILED: u8 = 126;

pub(crate) const OK: u8 = 0;
pub(crate) const INVALID_MODULE: u8 = 1;
pub(crate) const LINK_DENIED: u8 = 2;
pub(crate) const START_DENIED: u8 = 3;
pub(crate) const ENTRYPOINT: u8 = 4;
pub(crate) const OUT_OF_FUEL: u8 = 5;
pub(crate) const GUEST_TRAP: u8 = 6;

pub(crate) const OP_READ: u8 = 1;
pub(crate) const OP_WRITE: u8 = 2;
pub(crate) const OP_NET: u8 = 3;
pub(crate) const CALL_OK: u8 = 0;
pub(crate) const CALL_BUFFER: u8 = 1;
pub(crate) const CALL_FUEL: u8 = 2;

pub(crate) fn frame(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header) as usize;
    if !(1..=MAX_FRAME).contains(&len) {
        return Err(invalid());
    }
    let mut data = vec![0; len];
    reader.read_exact(&mut data)?;
    Ok(data)
}

pub(crate) fn send(writer: &mut impl Write, data: &[u8]) -> io::Result<()> {
    if !(1..=MAX_FRAME).contains(&data.len()) {
        return Err(invalid());
    }
    writer.write_all(&(data.len() as u32).to_be_bytes())?;
    writer.write_all(data)?;
    writer.flush()
}

pub(crate) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid WASM worker protocol")
}
pub(crate) fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    let (a, b) = bytes.split_at_checked(N)?;
    *bytes = b;
    a.try_into().ok()
}
