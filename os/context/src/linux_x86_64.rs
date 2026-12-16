use std::{
    arch::global_asm,
    cell::{Cell, UnsafeCell},
    error::Error,
    ffi::{c_int, c_long, c_void},
    fmt, io,
    marker::PhantomData,
    mem,
    panic::{self, AssertUnwindSafe},
    ptr::{self, NonNull},
    rc::Rc,
    time::Duration,
};

use crate::preempt::{self, ComputeProbe, NativeOp, Session, Slot, WakeInterrupt, WorkGuard};

// SysV callee-saved integer registers, stack continuation, and floating-point
// controls. Caller-saved integer registers and XMM data need not survive a call.
#[derive(Default)]
#[repr(C)]
pub(super) struct Registers {
    rsp: usize,
    rbx: usize,
    rbp: usize,
    r12: usize,
    r13: usize,
    r14: usize,
    r15: usize,
    mxcsr: u32,
    x87_cw: u16,
}

global_asm!(
    ".text",
    ".p2align 4",
    ".globl northstar_os_switch_context_v1",
    ".hidden northstar_os_switch_context_v1",
    ".type northstar_os_switch_context_v1,@function",
    "northstar_os_switch_context_v1:",
    "endbr64",
    "mov [rdi + {rsp}], rsp",
    "mov [rdi + {rbx}], rbx",
    "mov [rdi + {rbp}], rbp",
    "mov [rdi + {r12}], r12",
    "mov [rdi + {r13}], r13",
    "mov [rdi + {r14}], r14",
    "mov [rdi + {r15}], r15",
    "stmxcsr [rdi + {mxcsr}]",
    "fnstcw [rdi + {x87_cw}]",
    "mov rbx, [rsi + {rbx}]",
    "mov rbp, [rsi + {rbp}]",
    "mov r12, [rsi + {r12}]",
    "mov r13, [rsi + {r13}]",
    "mov r14, [rsi + {r14}]",
    "mov r15, [rsi + {r15}]",
    "ldmxcsr [rsi + {mxcsr}]",
    "fnclex",
    "fldcw [rsi + {x87_cw}]",
    "mov rsp, [rsi + {rsp}]",
    "ret",
    ".size northstar_os_switch_context_v1, .-northstar_os_switch_context_v1",
    ".p2align 4",
    ".globl northstar_os_first_entry_v1",
    ".hidden northstar_os_first_entry_v1",
    ".type northstar_os_first_entry_v1,@function",
    "northstar_os_first_entry_v1:",
    "endbr64",
    "mov rdi, r12",
    "jmp {bootstrap}",
    ".size northstar_os_first_entry_v1, .-northstar_os_first_entry_v1",
    rsp = const mem::offset_of!(Registers, rsp), rbx = const mem::offset_of!(Registers, rbx),
    rbp = const mem::offset_of!(Registers, rbp), r12 = const mem::offset_of!(Registers, r12),
    r13 = const mem::offset_of!(Registers, r13), r14 = const mem::offset_of!(Registers, r14),
    r15 = const mem::offset_of!(Registers, r15), mxcsr = const mem::offset_of!(Registers, mxcsr),
    x87_cw = const mem::offset_of!(Registers, x87_cw), bootstrap = sym bootstrap,
);

extern "C" {
    fn northstar_os_switch_context_v1(save: *mut Registers, load: *const Registers);
    fn northstar_os_first_entry_v1();
    fn getpagesize() -> c_int;
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn mprotect(addr: *mut c_void, length: usize, prot: c_int) -> c_int;
    fn munmap(addr: *mut c_void, length: usize) -> c_int;
    fn syscall(number: c_long, ...) -> c_long;
}

const USABLE_STACK_BYTES: usize = 512 * 1024;
const PROT_NONE: c_int = 0;
const PROT_READ_WRITE: c_int = 1 | 2;
const MAP_PRIVATE_ANONYMOUS: c_int = 0x02 | 0x20;
const SYS_ARCH_PRCTL: c_long = 158;
const ARCH_SHSTK_STATUS: c_long = 0x5005;

#[derive(Debug)]
pub enum ContextError {
    CancellationPending,
    CancellationNotRequested,
    CancellationNeedsUnwind,
    HostUnwinding,
    Preemption(io::Error),
    ShadowStackEnabled,
    ShadowStackStatus(io::Error),
    Stack(io::Error),
}

impl fmt::Display for ContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CancellationPending => {
                f.write_str("cancelling fiber requires cleanup-only resume")
            }
            Self::CancellationNotRequested => {
                f.write_str("cleanup resume requires pending cancellation")
            }
            Self::CancellationNeedsUnwind => {
                f.write_str("cooperative cancellation requires panic=unwind")
            }
            Self::Preemption(error) => write!(f, "cannot establish native time slice: {error}"),
            Self::HostUnwinding => f.write_str("cannot resume a fiber during host unwind"),
            Self::ShadowStackEnabled => f.write_str("x86 CET shadow stacks are unsupported"),
            Self::ShadowStackStatus(error) => {
                write!(f, "cannot establish CET shadow stack status: {error}")
            }
            Self::Stack(error) => write!(f, "cannot create guarded task stack: {error}"),
        }
    }
}

impl Error for ContextError {}

fn check_shadow_stack() -> Result<(), ContextError> {
    let mut flags = 0 as c_long;
    // SAFETY: Linux x86-64 arch_prctl writes one machine word to this writable pointer.
    let rc = unsafe { syscall(SYS_ARCH_PRCTL, ARCH_SHSTK_STATUS, &mut flags as *mut c_long) };
    if rc == 0 {
        return if flags & 1 == 0 {
            Ok(())
        } else {
            Err(ContextError::ShadowStackEnabled)
        };
    }
    let error = io::Error::last_os_error();
    // EINVAL/ENOSYS indicate a kernel without this operation.
    if matches!(error.raw_os_error(), Some(22 | 38)) {
        Ok(())
    } else {
        Err(ContextError::ShadowStackStatus(error))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackState {
    Mapped,
    Unmapped,
    RetainedLiveFrames,
    UnmapFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackReport {
    pub state: StackState,
    pub unmap_attempts: u8,
}

/// Read-only observation of this allocation's actual release or retention.
#[derive(Clone)]
pub struct StackProbe(Rc<Cell<StackReport>>);

impl StackProbe {
    pub fn report(&self) -> StackReport {
        self.0.get()
    }
}

struct Stack {
    base: NonNull<u8>,
    mapped: usize,
    page: usize,
    probe: StackProbe,
}

impl Stack {
    fn new() -> Result<Self, ContextError> {
        // SAFETY: getpagesize requires no arguments and does not borrow Rust data.
        let page = unsafe { getpagesize() } as usize;
        if !(16..=USABLE_STACK_BYTES).contains(&page) || !page.is_power_of_two() {
            return Err(ContextError::Stack(io::Error::other(
                "unsupported page size",
            )));
        }
        let mapped = USABLE_STACK_BYTES + 2 * page;
        // SAFETY: the kernel selects the address for a new anonymous mapping.
        let raw = unsafe {
            mmap(
                ptr::null_mut(),
                mapped,
                PROT_NONE,
                MAP_PRIVATE_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw as usize == usize::MAX {
            return Err(ContextError::Stack(io::Error::last_os_error()));
        }
        let Some(base) = NonNull::new(raw.cast()) else {
            // SAFETY: this unexpected success still owns precisely this mapping.
            unsafe { munmap(raw, mapped) };
            return Err(ContextError::Stack(io::Error::other("null stack mapping")));
        };
        let stack = Self {
            base,
            mapped,
            page,
            probe: StackProbe(Rc::new(Cell::new(StackReport {
                state: StackState::Mapped,
                unmap_attempts: 0,
            }))),
        };
        // SAFETY: only the middle pages of this owned, page-aligned mapping are made writable.
        if unsafe {
            mprotect(
                stack.base.as_ptr().add(page).cast(),
                USABLE_STACK_BYTES,
                PROT_READ_WRITE,
            )
        } != 0
        {
            return Err(ContextError::Stack(io::Error::last_os_error()));
        }
        Ok(stack)
    }

    fn initial_registers(&self, frame: *const Frame) -> Registers {
        // SAFETY: the top two words lie in the owned read/write middle pages.
        // The first ret pops the trampoline and leaves RSP == 8 (mod 16) at entry.
        let rsp = unsafe {
            self.base
                .as_ptr()
                .add(self.page + USABLE_STACK_BYTES - 16)
                .cast::<usize>()
        };
        unsafe {
            rsp.write(northstar_os_first_entry_v1 as *const () as usize);
            rsp.add(1).write(0);
        }
        Registers {
            rsp: rsp.expose_provenance(),
            r12: frame.expose_provenance(),
            mxcsr: 0x1f80,
            x87_cw: 0x037f,
            ..Registers::default()
        }
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        // SAFETY: Fiber drops this mapping only before entry or after the entry
        // and all its frames returned/unwound and control is on the host stack.
        let released = unsafe { munmap(self.base.as_ptr().cast(), self.mapped) } == 0;
        self.probe.0.set(StackReport {
            state: if released {
                StackState::Unmapped
            } else {
                StackState::UnmapFailed
            },
            unmap_attempts: self.probe.report().unmap_attempts.saturating_add(1),
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskExit {
    Cancelled,
    Returned,
    Panicked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Preempted,
    Yielded,
    Blocked,
    Exited(TaskExit),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    New,
    Running,
    Parked(Outcome),
    Done(TaskExit),
}

type Entry = Box<dyn FnOnce(&Yielder<'_>)>;

struct Frame {
    host: UnsafeCell<Registers>,
    task: UnsafeCell<Registers>,
    state: Cell<State>,
    entry: Cell<Option<Entry>>,
    cancellation: Cell<bool>,
    timer_slot: UnsafeCell<Slot>,
    stack: Stack,
}

/// The scoped handle a task uses to return to its current host continuation.
/// It cannot be moved to another thread or outlive the entry invocation.
pub struct Yielder<'a>(&'a Frame);

struct CancelUnwind;

fn cancellation_checkpoint(frame: &Frame) {
    if frame.cancellation.get() {
        // Resume an unwind without firing the application panic hook. The
        // bootstrap catches this private signal on the task's own stack.
        panic::resume_unwind(Box::new(CancelUnwind));
    }
}

impl Yielder<'_> {
    pub fn yield_now(&self) {
        self.park(Outcome::Yielded);
    }
    pub fn block(&self) {
        self.park(Outcome::Blocked);
    }

    fn park(&self, reason: Outcome) {
        // The thread's Rust unwinding state must not be suspended across fibers.
        if std::thread::panicking() {
            std::process::abort();
        }
        let frame = self.0;
        cancellation_checkpoint(frame);
        frame.state.set(State::Parked(reason));
        // SAFETY: Fiber::resume saved a live host continuation before entering
        // this task. Both register records are stable and behind UnsafeCell.
        unsafe { northstar_os_switch_context_v1(frame.task.get(), frame.host.get()) };
        // The saved continuation lands here before any user code after yield/block.
        cancellation_checkpoint(frame);
    }
}

/// Same-thread task stack. Not Send/Sync; no concurrent or cross-thread resume.
/// This is not a sandbox. A suspended fiber is not safe to forcibly destroy.
pub struct Fiber {
    frame: NonNull<Frame>,
    _thread_affine: PhantomData<Rc<()>>,
    native: bool,
    last_cpu: Duration,
}

impl Fiber {
    pub fn new(entry: impl FnOnce(&Yielder<'_>) + 'static) -> Result<Self, ContextError> {
        check_shadow_stack()?;
        let frame = Box::leak(Box::new(Frame {
            task: UnsafeCell::new(Registers::default()),
            host: UnsafeCell::new(Registers::default()),
            state: Cell::new(State::New),
            entry: Cell::new(Some(Box::new(entry))),
            cancellation: Cell::new(false),
            timer_slot: UnsafeCell::new(Slot::default()),
            stack: Stack::new()?,
        }));
        let frame = NonNull::from(frame);
        // SAFETY: we exclusively own this allocation until bootstrap starts.
        let storage = unsafe { frame.as_ref() };
        let registers = storage.stack.initial_registers(frame.as_ptr());
        // SAFETY: the frame is not executing and nobody else can access its registers yet.
        unsafe { storage.task.get().write(registers) };
        Ok(Self {
            frame,
            _thread_affine: PhantomData,
            native: false,
            last_cpu: Duration::ZERO,
        })
    }

    pub fn native(program: Vec<NativeOp>, probe: ComputeProbe) -> Result<Self, ContextError> {
        let mut fiber = Self::new(move |y| {
            let _guard = WorkGuard(probe.clone());
            for op in program {
                cancellation_checkpoint(y.0);
                let iterations = match op {
                    NativeOp::Compute(n) => n.get(),
                    NativeOp::Spin => 0,
                    NativeOp::Yield => {
                        y.yield_now();
                        continue;
                    }
                    NativeOp::Block => {
                        y.block();
                        continue;
                    }
                };
                let intact = preempt::compute(&probe, iterations);
                cancellation_checkpoint(y.0);
                assert!(intact, "native register or stack canary corrupted");
            }
        })?;
        fiber.native = true;
        Ok(fiber)
    }

    pub fn resume_sliced(&mut self, slice: Duration) -> Result<Outcome, ContextError> {
        self.resume_sliced_with_wake(slice, None)
    }

    pub fn resume_sliced_with_wake(
        &mut self,
        slice: Duration,
        wake: Option<&WakeInterrupt>,
    ) -> Result<Outcome, ContextError> {
        if !self.native {
            return Err(ContextError::Preemption(io::Error::new(
                io::ErrorKind::InvalidInput,
                "arbitrary Rust fibers cannot be signal-preempted",
            )));
        }
        self.drive(false, Some(slice), wake)
    }

    pub fn last_cpu(&self) -> Duration {
        self.last_cpu
    }

    pub fn stack_probe(&self) -> StackProbe {
        // SAFETY: this stable frame is owned until Drop.
        unsafe { self.frame.as_ref() }.stack.probe.clone()
    }

    /// Local backend flag only. The scheduler authenticates the request before
    /// reaching this method. Never drive an agent with a raw Fiber handle.
    pub fn request_cancel(&mut self) -> Result<bool, ContextError> {
        if !cfg!(panic = "unwind") {
            return Err(ContextError::CancellationNeedsUnwind);
        }
        // SAFETY: the owned frame allocation is stable until Drop.
        let frame = unsafe { self.frame.as_ref() };
        if matches!(frame.state.get(), State::Done(_)) {
            return Ok(false);
        }
        Ok(!frame.cancellation.replace(true))
    }

    /// Resume until a cooperative boundary. A completed task stays completed.
    pub fn resume(&mut self) -> Result<Outcome, ContextError> {
        self.drive(false, None, None)
    }

    /// Enter only the armed cancellation checkpoint, not ordinary dispatch.
    pub fn resume_cancelled(&mut self) -> Result<Outcome, ContextError> {
        self.drive(true, None, None)
    }

    fn drive(
        &mut self,
        cleanup: bool,
        slice: Option<Duration>,
        wake: Option<&WakeInterrupt>,
    ) -> Result<Outcome, ContextError> {
        // SAFETY: the owned frame allocation is stable until Drop.
        let frame = unsafe { self.frame.as_ref() };
        if let State::Done(exit) = frame.state.get() {
            return Ok(Outcome::Exited(exit));
        }
        match (frame.cancellation.get(), cleanup) {
            (true, false) => return Err(ContextError::CancellationPending),
            (false, true) => return Err(ContextError::CancellationNotRequested),
            _ => {}
        }
        // Do not switch from inside a destructor during the host's unwind.
        if std::thread::panicking() {
            return Err(ContextError::HostUnwinding);
        }
        // CET can be enabled after construction, so fail closed at each entry.
        check_shadow_stack()?;
        let session = if self.native {
            Some(
                Session::start(
                    &frame.timer_slot,
                    frame.task.get(),
                    frame.host.get(),
                    slice,
                    cleanup,
                    wake,
                )
                .map_err(ContextError::Preemption)?,
            )
        } else {
            None
        };
        let start = slice.map(|_| preempt::thread_cpu());
        frame.state.set(State::Running);
        // SAFETY: `&mut self` excludes reentry, and the thread-affine frame and
        // both stacks are live. The saved address is either the initial
        // trampoline or a continuation from Yielder::park on this stack.
        unsafe { northstar_os_switch_context_v1(frame.host.get(), frame.task.get()) };
        self.last_cpu = start.map_or(Duration::ZERO, |mark| {
            preempt::thread_cpu().saturating_sub(mark)
        });
        if session.is_some() && unsafe { (*frame.timer_slot.get()).fired != 0 } {
            frame.state.set(State::Parked(Outcome::Preempted));
        }
        drop(session);
        match frame.state.get() {
            State::Parked(reason) => Ok(reason),
            State::Done(exit) => Ok(Outcome::Exited(exit)),
            _ => std::process::abort(),
        }
    }
}

impl Drop for Fiber {
    fn drop(&mut self) {
        // SAFETY: the original Box allocation is owned by this Fiber. Only
        // reclaim it when no task user frames remain or none have ever run.
        let state = unsafe { self.frame.as_ref().state.get() };
        if matches!(state, State::New | State::Done(_)) {
            // SAFETY: this is the original leaked allocation, reclaimed once.
            drop(unsafe { Box::from_raw(self.frame.as_ptr()) });
        } else {
            // SAFETY: as above; this branch deliberately never reclaims the Box.
            let frame = unsafe { self.frame.as_ref() };
            frame.stack.probe.0.set(StackReport {
                state: StackState::RetainedLiveFrames,
                unmap_attempts: 0,
            });
            // Live destructors or scoped borrows may remain. A logical stop
            // or external exit receipt is not proof this local stack unwound.
        }
    }
}

extern "C" fn bootstrap(raw: *const Frame) -> ! {
    // SAFETY: the trampoline receives its own stable live Frame in r12 and
    // this back-reference only uses shared access with interior mutability.
    let frame = unsafe { &*raw };
    let entry = frame.entry.take().unwrap_or_else(|| std::process::abort());
    let caught = panic::catch_unwind(AssertUnwindSafe(|| {
        cancellation_checkpoint(frame);
        entry(&Yielder(frame));
    }));
    let exit = match &caught {
        Ok(()) if frame.cancellation.get() => TaskExit::Cancelled,
        Ok(()) => TaskExit::Returned,
        Err(payload) if frame.cancellation.get() && payload.is::<CancelUnwind>() => {
            TaskExit::Cancelled
        }
        Err(_) => TaskExit::Panicked,
    };
    drop(caught);
    frame.state.set(State::Done(exit));
    // SAFETY: no task user frames remain; the saved host continuation is live.
    // Never resume this bootstrap frame after publishing Done.
    unsafe { northstar_os_switch_context_v1(frame.task.get(), frame.host.get()) };
    std::process::abort()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwind_drops_task_locals_and_does_not_escape_the_switch() {
        struct CountDrops(Rc<Cell<u32>>);
        impl Drop for CountDrops {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }

        let drops = Rc::new(Cell::new(0));
        let count = Rc::clone(&drops);
        let mut fiber = Fiber::new(move |y| {
            let _guard = CountDrops(count);
            y.yield_now();
            panic!("test unwind within task stack");
        })
        .unwrap();
        assert_eq!(fiber.resume().unwrap(), Outcome::Yielded);
        assert_eq!(drops.get(), 0);
        assert_eq!(fiber.resume().unwrap(), Outcome::Exited(TaskExit::Panicked));
        assert_eq!(drops.get(), 1);
        assert_eq!(fiber.resume().unwrap(), Outcome::Exited(TaskExit::Panicked));
    }

    #[test]
    fn armed_fiber_cannot_be_resumed_as_ordinary_work() {
        let mut fiber = Fiber::new(|y| {
            y.yield_now();
            panic!("ordinary entry must not run beyond the checkpoint");
        })
        .unwrap();
        let probe = fiber.stack_probe();
        assert_eq!(fiber.resume().unwrap(), Outcome::Yielded);
        assert!(fiber.request_cancel().unwrap());
        assert!(matches!(
            fiber.resume(),
            Err(ContextError::CancellationPending)
        ));
        assert_eq!(probe.report().state, StackState::Mapped);
        assert_eq!(
            fiber.resume_cancelled().unwrap(),
            Outcome::Exited(TaskExit::Cancelled)
        );
        drop(fiber);
        assert_eq!(
            probe.report(),
            StackReport {
                state: StackState::Unmapped,
                unmap_attempts: 1
            }
        );
    }
}
