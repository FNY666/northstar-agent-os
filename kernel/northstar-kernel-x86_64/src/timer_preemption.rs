pub(crate) const fn should_preempt(
    profile_enabled: bool,
    interrupted_cs: u64,
    current_running: bool,
    peer_ready: bool,
) -> bool {
    profile_enabled && interrupted_cs & 3 == 3 && current_running && peer_ready
}

#[cfg(test)]
mod tests {
    use super::should_preempt;

    #[test]
    fn profile_disabled_keeps_cooperative_policy() {
        assert!(!should_preempt(false, 0x23, true, true));
    }

    #[test]
    fn kernel_irq_frame_is_not_preempted() {
        assert!(!should_preempt(true, 0x08, true, true));
    }

    #[test]
    fn non_running_current_task_is_not_preempted() {
        assert!(!should_preempt(true, 0x23, false, true));
    }

    #[test]
    fn non_ready_peer_is_not_selected() {
        assert!(!should_preempt(true, 0x23, true, false));
    }

    #[test]
    fn running_cpl3_task_yields_only_to_ready_peer() {
        assert!(should_preempt(true, 0x23, true, true));
    }

    #[test]
    fn non_user_privilege_level_is_not_preempted() {
        assert!(!should_preempt(true, 0x22, true, true));
    }
}
