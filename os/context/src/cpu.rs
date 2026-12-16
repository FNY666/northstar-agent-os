//! Linux affinity helpers. The guard can only restore its own OS thread.
use std::{io, marker::PhantomData, mem, rc::Rc};

pub struct CpuBinding {
    previous: libc::cpu_set_t,
    _local: PhantomData<Rc<()>>,
}
impl CpuBinding {
    pub fn bind(cpu: usize) -> io::Result<Self> {
        if cpu >= libc::CPU_SETSIZE as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "CPU id out of range",
            ));
        }
        // SAFETY: bounded CPU index, initialized Linux sets, pid 0 = current thread.
        unsafe {
            let mut previous = mem::zeroed();
            let mut next = mem::zeroed();
            let len = mem::size_of::<libc::cpu_set_t>();
            if libc::sched_getaffinity(0, len, &mut previous) != 0 {
                return Err(io::Error::last_os_error());
            }
            if !libc::CPU_ISSET(cpu, &previous) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "CPU not in current affinity",
                ));
            }
            libc::CPU_SET(cpu, &mut next);
            if libc::sched_setaffinity(0, len, &next) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                previous,
                _local: PhantomData,
            })
        }
    }
}
impl Drop for CpuBinding {
    fn drop(&mut self) {
        // SAFETY: restored on the original thread; guard is !Send.
        if unsafe { libc::sched_setaffinity(0, mem::size_of_val(&self.previous), &self.previous) }
            != 0
        {
            std::process::abort();
        }
    }
}
pub fn available_cpus() -> io::Result<Vec<usize>> {
    // SAFETY: kernel fills the supplied set; loop stays within its bounds.
    unsafe {
        let mut set = mem::zeroed();
        if libc::sched_getaffinity(0, mem::size_of::<libc::cpu_set_t>(), &mut set) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((0..libc::CPU_SETSIZE as usize)
            .filter(|&cpu| libc::CPU_ISSET(cpu, &set))
            .collect())
    }
}
pub fn current_cpu() -> io::Result<usize> {
    // SAFETY: sched_getcpu has no pointer arguments.
    let cpu = unsafe { libc::sched_getcpu() };
    if cpu < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(cpu as usize)
    }
}
