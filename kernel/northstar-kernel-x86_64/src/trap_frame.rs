#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)]
pub(crate) struct TrapFrame {
    pub(crate) r15: u64,
    pub(crate) r14: u64,
    pub(crate) r13: u64,
    pub(crate) r12: u64,
    pub(crate) r11: u64,
    pub(crate) r10: u64,
    pub(crate) r9: u64,
    pub(crate) r8: u64,
    pub(crate) rbp: u64,
    pub(crate) rdi: u64,
    pub(crate) rsi: u64,
    pub(crate) rdx: u64,
    pub(crate) rcx: u64,
    pub(crate) rbx: u64,
    pub(crate) rax: u64,
    pub(crate) vector: u64,
    pub(crate) error_code: u64,
    pub(crate) rip: u64,
    pub(crate) cs: u64,
    pub(crate) rflags: u64,
    pub(crate) rsp: u64,
    pub(crate) ss: u64,
}

/// CPU-pushed error-code exception vectors in the x86-64 IDT frame ABI.
pub(crate) const fn exception_has_cpu_error_code(vector: u64) -> bool {
    matches!(vector, 8 | 10..=14 | 17 | 21 | 29 | 30)
}

/// Validate the normalized error slot produced by the ISR stubs.
///
/// Error-code vectors retain the CPU-pushed value; no-error-code exception
/// stubs must supply the synthetic zero consumed by the shared restore path.
/// The architectural error code for `#AC` is always zero.
pub(crate) const fn normalized_error_slot_valid(vector: u64, error_code: u64) -> bool {
    match vector {
        17 => error_code == 0,
        _ => exception_has_cpu_error_code(vector) || error_code == 0,
    }
}

/// Synchronous user exceptions that are contained by faulting only their task.
pub(crate) const fn user_exception_is_contained(vector: u64) -> bool {
    matches!(vector, 0 | 3 | 6 | 13 | 14 | 17)
}

/// Only CPL3 exceptions may use the per-task containment path.
pub(crate) const fn user_exception_is_contained_at_cpl(vector: u64, cpl: u8) -> bool {
    cpl == 3 && user_exception_is_contained(vector)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn normalized_frame_offsets_match_the_isr_push_order() {
        assert_eq!(offset_of!(TrapFrame, vector), 120);
        assert_eq!(offset_of!(TrapFrame, error_code), 128);
        assert_eq!(offset_of!(TrapFrame, rip), 136);
        assert_eq!(offset_of!(TrapFrame, cs), 144);
        assert_eq!(offset_of!(TrapFrame, rflags), 152);
        assert_eq!(offset_of!(TrapFrame, rsp), 160);
        assert_eq!(offset_of!(TrapFrame, ss), 168);
        assert_eq!(size_of::<TrapFrame>(), 176);
    }

    #[test]
    fn no_error_code_ud_uses_the_synthetic_zero_slot() {
        let frame = TrapFrame {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            r11: 0,
            r10: 0,
            r9: 0,
            r8: 0,
            rbp: 0,
            rdi: 0,
            rsi: 0,
            rdx: 0,
            rcx: 0,
            rbx: 0,
            rax: 0,
            vector: 6,
            error_code: 0,
            rip: 0x4000_1234,
            cs: 0x2b,
            rflags: 0x202,
            rsp: 0x401f_f000,
            ss: 0x23,
        };
        assert!(!exception_has_cpu_error_code(frame.vector));
        assert!(normalized_error_slot_valid(frame.vector, frame.error_code));
        assert_eq!(
            (frame.rip, frame.cs, frame.rsp, frame.ss),
            (0x4000_1234, 0x2b, 0x401f_f000, 0x23)
        );
        assert!(!normalized_error_slot_valid(6, 1));
    }

    #[test]
    fn divide_error_and_breakpoint_use_synthetic_zero_slots() {
        for vector in [0, 3] {
            assert!(!exception_has_cpu_error_code(vector));
            assert!(normalized_error_slot_valid(vector, 0));
            assert!(!normalized_error_slot_valid(vector, 1));
        }
    }

    #[test]
    fn user_exception_containment_is_an_explicit_whitelist() {
        for vector in [0, 3, 6, 13, 14, 17] {
            assert!(user_exception_is_contained(vector));
        }
        for vector in [1, 2, 4, 5, 7, 8, 10, 18, 21, 29, 30, 255] {
            assert!(!user_exception_is_contained(vector));
        }
    }

    #[test]
    fn alignment_check_uses_error_code_slot_and_is_cpl3_only() {
        assert!(exception_has_cpu_error_code(17));
        assert!(normalized_error_slot_valid(17, 0));
        assert!(!normalized_error_slot_valid(17, 1));
        assert!(user_exception_is_contained_at_cpl(17, 3));
        for cpl in [0, 1, 2] {
            assert!(!user_exception_is_contained_at_cpl(17, cpl));
        }
        assert!(!user_exception_is_contained_at_cpl(18, 3));
    }

    #[test]
    fn machine_check_has_no_cpu_error_code_and_uses_synthetic_zero() {
        let machine_check = TrapFrame {
            vector: 18,
            error_code: 0,
            ..zeroed_frame()
        };
        assert!(!exception_has_cpu_error_code(machine_check.vector));
        assert!(normalized_error_slot_valid(
            machine_check.vector,
            machine_check.error_code
        ));
        assert!(!normalized_error_slot_valid(machine_check.vector, 1));
    }

    #[test]
    fn cpu_error_codes_for_gp_and_pf_are_preserved_in_the_frame() {
        let gp = TrapFrame {
            vector: 13,
            error_code: 0x40a,
            ..zeroed_frame()
        };
        let pf = TrapFrame {
            vector: 14,
            error_code: 0x5,
            ..zeroed_frame()
        };
        assert!(exception_has_cpu_error_code(13));
        assert!(exception_has_cpu_error_code(14));
        assert!(normalized_error_slot_valid(gp.vector, gp.error_code));
        assert!(normalized_error_slot_valid(pf.vector, pf.error_code));
        assert_eq!(gp.error_code, 0x40a);
        assert_eq!(pf.error_code, 0x5);
        assert!(!normalized_error_slot_valid(0x80, 1));
    }

    fn zeroed_frame() -> TrapFrame {
        TrapFrame {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            r11: 0,
            r10: 0,
            r9: 0,
            r8: 0,
            rbp: 0,
            rdi: 0,
            rsi: 0,
            rdx: 0,
            rcx: 0,
            rbx: 0,
            rax: 0,
            vector: 0,
            error_code: 0,
            rip: 0,
            cs: 0,
            rflags: 0,
            rsp: 0,
            ss: 0,
        }
    }
}
