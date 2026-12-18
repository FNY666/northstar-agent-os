//! Audit-reason matrix: every capability decision carries a reason code,
//! success and denial both audited. Our own kernel slice, parallel to Manus.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Allowed,
    Expired,
    Revoked,
    OutOfScope,
    OneTimeConsumed,
    MissingCapability,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

pub fn decide(expired: bool, revoked: bool, in_scope: bool,
              one_time_used: bool, has_cap: bool) -> (Decision, Reason) {
    if !has_cap { return (Decision::Deny, Reason::MissingCapability); }
    if revoked { return (Decision::Deny, Reason::Revoked); }
    if expired { return (Decision::Deny, Reason::Expired); }
    if one_time_used { return (Decision::Deny, Reason::OneTimeConsumed); }
    if !in_scope { return (Decision::Deny, Reason::OutOfScope); }
    (Decision::Allow, Reason::Allowed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matrix() {
        assert_eq!(decide(false,false,true,false,true), (Decision::Allow, Reason::Allowed));
        assert_eq!(decide(true,false,true,false,true).1, Reason::Expired);
        assert_eq!(decide(false,true,true,false,true).1, Reason::Revoked);
        assert_eq!(decide(false,false,false,false,true).1, Reason::OutOfScope);
        assert_eq!(decide(false,false,true,true,true).1, Reason::OneTimeConsumed);
        assert_eq!(decide(false,false,true,false,false).1, Reason::MissingCapability);
    }
}
