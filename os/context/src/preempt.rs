//! Linux x86-64 signal-frame preemption of the closed native compute region.
use std::{
    arch::global_asm,
    cell::UnsafeCell,
    io, mem, ptr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use crate::linux_x86_64::Registers;

// Only sigaction installation/removal is serialized, not native execution.
static ACTION: Mutex<Option<(usize, libc::sigaction)>> = Mutex::new(None);
struct ActionLease;
impl ActionLease {
    fn acquire() -> io::Result<Self> {
        let mut state = ACTION.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((users, _)) = &mut *state {
            *users += 1;
        } else {
            // SAFETY: process-wide signal reservation serialized by ACTION.
            unsafe {
                let mut previous = mem::zeroed::<libc::sigaction>();
                check(libc::sigaction(signal(), ptr::null(), &mut previous).into())?;
                if previous.sa_sigaction != libc::SIG_DFL {
                    return Err(io::Error::other("reserved timer signal has a handler"));
                }
                let mut action = mem::zeroed::<libc::sigaction>();
                libc::sigemptyset(&mut action.sa_mask);
                action.sa_sigaction = northstar_slice_handler as *const () as usize;
                action.sa_flags = libc::SA_SIGINFO;
                check(libc::sigaction(signal(), &action, ptr::null_mut()).into())?;
                *state = Some((1, previous));
            }
        }
        Ok(Self)
    }
}
impl Drop for ActionLease {
    fn drop(&mut self) {
        let mut state = ACTION.lock().unwrap_or_else(|e| e.into_inner());
        let (users, previous) = state.as_mut().expect("signal action leased");
        *users -= 1;
        if *users == 0 {
            // SAFETY: last user has already removed/drained its timer.
            if unsafe { libc::sigaction(signal(), previous, ptr::null_mut()) } != 0 {
                std::process::abort();
            }
            *state = None;
        }
    }
}

#[repr(C)]
pub(super) struct Slot {
    pub task: *mut Registers,
    pub host: *mut Registers,
    pub tid: libc::pid_t,
    pub fired: u8,
    pub cleanup: u8,
}

impl Default for Slot {
    fn default() -> Self {
        Self {
            task: ptr::null_mut(),
            host: ptr::null_mut(),
            tid: 0,
            fired: 0,
            cleanup: 0,
        }
    }
}

/// A closed native job: no task-provided code runs with the timer signal unblocked.
#[derive(Debug, Clone, Copy)]
pub enum NativeOp {
    Compute(std::num::NonZeroU64),
    Spin,
    Yield,
    Block,
}

/// Read-only progress. The hot loop never reads this observer.
#[derive(Clone, Default)]
pub struct ComputeProbe(Arc<Progress>);
#[derive(Default)]
struct Progress {
    iterations: Arc<AtomicU64>,
    drops: AtomicU64,
}
/// Read-only progress for a trusted event publisher on another OS thread.
#[derive(Clone)]
pub struct ComputeProgress(Arc<AtomicU64>);
impl ComputeProgress {
    pub fn iterations(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}
pub(super) struct WorkGuard(pub ComputeProbe);
impl Drop for WorkGuard {
    fn drop(&mut self) {
        self.0 .0.drops.fetch_add(1, Ordering::Relaxed);
    }
}
impl ComputeProbe {
    pub fn iterations(&self) -> u64 {
        self.0.iterations.load(Ordering::Relaxed)
    }
    pub fn progress(&self) -> ComputeProgress {
        ComputeProgress(Arc::clone(&self.0.iterations))
    }
    pub fn guard_drops(&self) -> u64 {
        self.0.drops.load(Ordering::Relaxed)
    }
}

/// The same kernel clock used by the one-shot timer. No wall time or other threads.
pub(super) fn thread_cpu() -> Duration {
    // SAFETY: initialized, aligned output for a Linux current-thread CPU clock.
    let mut now: libc::timespec = unsafe { mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut now) } != 0 {
        std::process::abort(); // cannot continue a governed run without accounting
    }
    Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
}

pub(super) fn signal_bit() -> u64 {
    1u64 << (signal() - 1)
}
fn signal() -> libc::c_int {
    libc::SIGRTMIN() + 5
}

extern "C" {
    fn northstar_native_compute(probe: *mut u64, iterations: u64, signal_bit: *const u64) -> u64;
    fn northstar_slice_handler();
    fn northstar_swap_signal_slot(slot: *mut Slot) -> *mut Slot;
}

// An ELF initial-exec TLS slot is read directly through FS (no libc/Rust TLS
// initializer or lock in the handler). Validate it before dereferencing si_value.
// The signal frame stays on the interrupted fiber's stack. The handler saves
// its own continuation, switches to the host, and later returns through the
// kernel rt_sigreturn restorer (all interrupted GPR/flags/XSAVE state).
// The only cancellation rewrite targets an epilogue with a known fixed RSP.
global_asm!(
    ".pushsection .tbss,\"awT\",@nobits",
    ".p2align 3",
    ".Lns_active_signal_slot: .zero 8",
    ".popsection",
    ".text",
    ".globl northstar_swap_signal_slot",
    ".hidden northstar_swap_signal_slot",
    ".type northstar_swap_signal_slot,@function",
    "northstar_swap_signal_slot:",
    "endbr64",
    "mov rcx, qword ptr [rip + .Lns_active_signal_slot@GOTTPOFF]",
    "mov rax, qword ptr fs:[rcx]",
    "mov qword ptr fs:[rcx], rdi",
    "ret",
    ".size northstar_swap_signal_slot,.-northstar_swap_signal_slot",
    ".hidden northstar_slice_handler",
    ".type northstar_slice_handler,@function",
    "northstar_slice_handler:",
    "endbr64",
    "cmp dword ptr [rsi+8], -2", // SI_TIMER
    "jne 3f",
    "mov r8, [rsi+24]", // x86-64 siginfo._timer.si_sigval
    "test r8, r8",
    "jz 3f",
    "mov rcx, qword ptr [rip + .Lns_active_signal_slot@GOTTPOFF]",
    "cmp r8, qword ptr fs:[rcx]",
    "jne 3f",
    "mov eax, {gettid}",
    "syscall",
    "cmp eax, [r8 + {tid}]",
    "jne 3f",
    // Even with the mask invariant, do not switch from outside the closed ABI.
    "mov rax, [rdx + {rip_offset}]",
    "lea rcx, [rip + .Lns_native_unmasked]",
    "cmp rax, rcx",
    "jb 3f",
    "lea rcx, [rip + .Lns_native_masked]",
    "cmp rax, rcx",
    "jae 3f",
    "mov rcx, [rdx + {rsp_offset}]",
    "cmp qword ptr [rcx], 0x514a3210",
    "jne 9f",
    "push r12",
    "push r13",
    "sub rsp, 8",
    "mov r12, r8",
    "mov r13, rdx",
    "mov byte ptr [r12 + {fired}], 1",
    "mov rdi, [r12 + {task}]",
    "mov rsi, [r12 + {host}]",
    "call northstar_os_switch_context_v1",
    "cmp byte ptr [r12 + {cleanup}], 0",
    "je 2f",
    "lea rax, [rip + .Lns_native_finish]",
    "mov [r13 + {rip_offset}], rax",
    "2:",
    "add rsp, 8",
    "pop r13",
    "pop r12",
    "3:",
    "ret",
    "9:",
    "ud2", // ABI damage; never resume through a corrupt stack
    ".size northstar_slice_handler,.-northstar_slice_handler",
    ".hidden northstar_native_compute",
    ".type northstar_native_compute,@function",
    "northstar_native_compute:",
    "endbr64",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "push 0x514a3210",
    "mov r13, rdi",
    "mov r14, rsi",
    "mov r12, rdx",
    "xor ebx, ebx",
    "mov r15, [r13]",
    "pxor xmm0, xmm0",
    "mov eax, 1",
    "movq xmm1, rax",
    "mov rsi, r12",
    "mov edi, 1", // Linux SIG_UNBLOCK
    "xor edx, edx",
    "mov r10d, 8", // Linux kernel sigset size, not libc size
    "mov eax, {sigmask}",
    "syscall",
    ".Lns_native_unmasked:",
    "test eax, eax",
    "jnz 9f",
    "4:",
    "inc rbx",
    "paddq xmm0, xmm1",
    "lea rax, [r15 + rbx]",
    "mov [r13], rax",
    "test r14, r14",
    "jz 4b",
    "cmp rbx, r14",
    "jne 4b",
    ".Lns_native_finish:",
    "mov rsi, r12",
    "xor edi, edi", // Linux SIG_BLOCK
    "xor edx, edx",
    "mov r10d, 8",
    "mov eax, {sigmask}",
    "syscall",
    ".Lns_native_masked:",
    "test eax, eax",
    "jnz 9f",
    "movq rax, xmm0",
    "cmp rax, rbx",
    "sete al",
    "cmp qword ptr [rsp], 0x514a3210",
    "sete dl",
    "and al, dl",
    "movzx eax, al",
    "add rsp, 8",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "ret",
    "9:",
    "ud2", // cannot safely return if the signal mask syscall fails
    ".size northstar_native_compute,.-northstar_native_compute",
    task = const mem::offset_of!(Slot, task), host = const mem::offset_of!(Slot, host),
    tid = const mem::offset_of!(Slot, tid), fired = const mem::offset_of!(Slot, fired),
    cleanup = const mem::offset_of!(Slot, cleanup),
    rip_offset = const mem::offset_of!(libc::ucontext_t, uc_mcontext) + mem::offset_of!(libc::mcontext_t, gregs) + libc::REG_RIP as usize * mem::size_of::<libc::greg_t>(),
    rsp_offset = const mem::offset_of!(libc::ucontext_t, uc_mcontext) + mem::offset_of!(libc::mcontext_t, gregs) + libc::REG_RSP as usize * mem::size_of::<libc::greg_t>(),
    gettid = const libc::SYS_gettid, sigmask = const libc::SYS_rt_sigprocmask,
);

pub(super) fn compute(probe: &ComputeProbe, iterations: u64) -> bool {
    let mask = signal_bit();
    // SAFETY: callers are the closed native Fiber entry with the scoped signal
    // session active. No Rust instruction runs between unmask and reblock.
    // The assembly uses single aligned x86-64 MOV loads/stores to the AtomicU64
    // buffer, matching relaxed atomic accesses for concurrent observers.
    (unsafe { northstar_native_compute(probe.0.iterations.as_ptr(), iterations, &mask) }) == 1
}

/// A fresh trusted request latch for one native dispatch. A notifier may
/// shorten the private CPU timer, but never handles a stack or sends a signal.
#[derive(Clone, Default)]
pub struct WakeInterrupt(Arc<Mutex<InterruptState>>);

#[derive(Default)]
struct InterruptState {
    installed_once: bool,
    timer: Option<libc::c_int>,
    requested: bool,
    shortened: bool,
}

impl WakeInterrupt {
    pub fn request(&self) -> io::Result<()> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.requested = true;
        state.shorten()
    }
    pub fn was_shortened(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).shortened
    }
    fn install(&self, timer: libc::c_int) -> io::Result<()> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.installed_once {
            return Err(io::Error::other("wake latch is single-dispatch"));
        }
        state.installed_once = true;
        state.timer = Some(timer);
        if state.requested {
            if let Err(error) = state.shorten() {
                state.timer = None;
                return Err(error);
            }
        }
        Ok(())
    }
    fn uninstall(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).timer = None;
    }
}
impl InterruptState {
    fn shorten(&mut self) -> io::Result<()> {
        let Some(timer) = self.timer.filter(|_| !self.shortened) else {
            return Ok(());
        };
        // SAFETY: the shared lock excludes uninstall/delete. Linux timer IDs
        // belong to this process; delivery is still directed to the driver TID.
        unsafe {
            let mut remaining = mem::zeroed::<libc::itimerspec>();
            check(libc::syscall(
                libc::SYS_timer_gettime,
                timer,
                &mut remaining,
            ))?;
            if remaining.it_value.tv_sec == 0 && remaining.it_value.tv_nsec <= 1 {
                return Ok(());
            }
            let spec = libc::itimerspec {
                it_interval: mem::zeroed(),
                it_value: libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 1,
                },
            };
            check(libc::syscall(
                libc::SYS_timer_settime,
                timer,
                0,
                &spec,
                ptr::null_mut::<libc::itimerspec>(),
            ))?;
        }
        self.shortened = true;
        Ok(())
    }
}

pub(super) struct Session {
    mask: libc::sigset_t,
    previous_mask: u64,
    action: Option<ActionLease>,
    installed_slot: bool,
    timer: Option<libc::c_int>,
    wake: Option<WakeInterrupt>,
}

fn check(result: libc::c_long) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

impl Session {
    pub(super) fn start(
        storage: &UnsafeCell<Slot>,
        task: *mut Registers,
        host: *mut Registers,
        slice: Option<Duration>,
        cleanup: bool,
        wake: Option<&WakeInterrupt>,
    ) -> io::Result<Self> {
        // SAFETY: all Linux structs are initialized before syscalls; timer and
        // mask belong to the dispatch thread. Drop rolls back partial setup.
        unsafe {
            let mut mask = mem::zeroed();
            let mut previous_mask = 0u64;
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, signal());
            // Do not allow a different application handler to nest in the
            // native region: its stack/RIP would not have our epilogue ABI.
            let all = u64::MAX;
            check(libc::syscall(
                libc::SYS_rt_sigprocmask,
                libc::SIG_SETMASK,
                &all,
                &mut previous_mask,
                8usize,
            ))?;
            let mut session = Self {
                mask,
                previous_mask,
                action: None,
                installed_slot: false,
                timer: None,
                wake: None,
            };
            let mut pending = mem::zeroed();
            check(libc::sigpending(&mut pending).into())?;
            if libc::sigismember(&pending, signal()) != 0 {
                return Err(io::Error::other("reserved timer signal already pending"));
            }
            session.action = Some(ActionLease::acquire()?);
            let tid = libc::syscall(libc::SYS_gettid) as libc::pid_t;
            storage.get().write(Slot {
                task,
                host,
                tid,
                fired: 0,
                cleanup: u8::from(cleanup),
            });
            let prior = northstar_swap_signal_slot(storage.get());
            if !prior.is_null() {
                northstar_swap_signal_slot(prior);
                return Err(io::Error::other("nested native dispatch on one thread"));
            }
            session.installed_slot = true;
            if let Some(slice) = slice {
                if slice.is_zero() || slice.as_secs() > i64::MAX as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid time slice",
                    ));
                }
                let mut event = mem::zeroed::<libc::sigevent>();
                event.sigev_value.sival_ptr = storage.get().cast();
                event.sigev_signo = signal();
                event.sigev_notify = libc::SIGEV_THREAD_ID;
                event.sigev_notify_thread_id = tid;
                let mut timer: libc::c_int = 0;
                check(libc::syscall(
                    libc::SYS_timer_create,
                    libc::CLOCK_THREAD_CPUTIME_ID,
                    &event,
                    &mut timer,
                ))?;
                session.timer = Some(timer);
                let spec = libc::itimerspec {
                    it_interval: mem::zeroed(),
                    it_value: libc::timespec {
                        tv_sec: slice.as_secs() as _,
                        tv_nsec: slice.subsec_nanos().into(),
                    },
                };
                check(libc::syscall(
                    libc::SYS_timer_settime,
                    timer,
                    0,
                    &spec,
                    ptr::null_mut::<libc::itimerspec>(),
                ))?;
                if let Some(wake) = wake {
                    // Register cleanup only once this session claims the latch.
                    wake.install(timer)?;
                    session.wake = Some(wake.clone());
                }
            }
            Ok(session)
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(wake) = &self.wake {
            wake.uninstall();
        }
        // SAFETY: the reserved signal is blocked on the driver stack. Delete
        // the timer and drain any queued delivery before restoring disposition.
        unsafe {
            if let Some(timer) = self.timer {
                if libc::syscall(libc::SYS_timer_delete, timer) != 0 {
                    std::process::abort();
                }
                let zero: libc::timespec = mem::zeroed();
                loop {
                    if libc::sigtimedwait(&self.mask, ptr::null_mut(), &zero) >= 0 {
                        continue;
                    }
                    match io::Error::last_os_error().raw_os_error() {
                        Some(libc::EAGAIN) => break,
                        Some(libc::EINTR) => continue,
                        _ => std::process::abort(),
                    }
                }
            }
            if self.installed_slot {
                northstar_swap_signal_slot(ptr::null_mut());
            }
            drop(self.action.take());
            if libc::syscall(
                libc::SYS_rt_sigprocmask,
                libc::SIG_SETMASK,
                &self.previous_mask,
                ptr::null_mut::<u64>(),
                8usize,
            ) != 0
            {
                std::process::abort();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Fiber, Outcome, TaskExit};

    #[test]
    fn blocked_timer_signal_and_driver_mask_are_restored_after_preemption_and_cleanup() {
        fn mask() -> u64 {
            let mut value = 0_u64;
            // SAFETY: null set only queries the current thread's kernel mask.
            unsafe {
                assert_eq!(
                    libc::syscall(
                        libc::SYS_rt_sigprocmask,
                        libc::SIG_SETMASK,
                        ptr::null::<u64>(),
                        &mut value,
                        8usize
                    ),
                    0
                );
            }
            value
        }
        let original = mask();
        let desired = original | signal_bit() | (1u64 << (libc::SIGUSR1 - 1));
        // SAFETY: set a temporary current-thread mask and restore it at the end.
        unsafe {
            assert_eq!(
                libc::syscall(
                    libc::SYS_rt_sigprocmask,
                    libc::SIG_SETMASK,
                    &desired,
                    ptr::null_mut::<u64>(),
                    8usize
                ),
                0
            );
        }
        let probe = ComputeProbe::default();
        let mut fiber = Fiber::native(vec![NativeOp::Spin], probe.clone()).unwrap();
        assert_eq!(
            fiber.resume_sliced(Duration::from_micros(100)).unwrap(),
            Outcome::Preempted
        );
        assert!(probe.iterations() > 0);
        assert_eq!(mask(), desired);
        fiber.request_cancel().unwrap();
        assert_eq!(
            fiber.resume_cancelled().unwrap(),
            Outcome::Exited(TaskExit::Cancelled)
        );
        assert_eq!(mask(), desired);
        // SAFETY: restore the mask captured on this same test thread.
        unsafe {
            assert_eq!(
                libc::syscall(
                    libc::SYS_rt_sigprocmask,
                    libc::SIG_SETMASK,
                    &original,
                    ptr::null_mut::<u64>(),
                    8usize
                ),
                0
            );
        }
    }
}
