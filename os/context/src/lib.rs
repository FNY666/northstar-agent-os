//! Same-thread, stackful context switching for trusted Rust tasks.
//! This crate knows nothing about process identities, authorization or scheduling.
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
)))]
compile_error!("northstar-os-context supports only Linux x86-64 SysV (64-bit pointers)");

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
mod linux_x86_64;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
pub use linux_x86_64::{
    ContextError, Fiber, Outcome, StackProbe, StackReport, StackState, TaskExit, Yielder,
};

mod preempt;
pub use preempt::{ComputeProbe, ComputeProgress, NativeOp, WakeInterrupt};

mod cpu;
pub use cpu::{available_cpus, current_cpu, CpuBinding};
