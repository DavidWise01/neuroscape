//! RUST-158 — observation-only native witness-rotation replay qualification.
//!
//! Decision parity boundary: this module checks alias predecessor, source
//! highwater continuity, repeated response fingerprints and claimant custody.
//! It does not authenticate external witnesses, select forks or control gameplay.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WitnessObservation<'a> {
    pub alias: &'a str,
    pub custodian: &'a str,
    pub predecessor_alias: &'a str,
    pub source_epoch: u32,
    pub source_head: &'a str,
    pub response_fingerprint: &'a str,
    pub acquisition_nonce: &'a str,
    pub independent_custody_claimed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub hold: bool,
    pub valid_continuity: bool,
    pub alias_rotated: bool,
    pub replayed_response: bool,
    pub replayed_nonce: bool,
    pub source_rollback: bool,
    pub conflicting_same_epoch: bool,
    pub predecessor_mismatch: bool,
    pub forged_independence: bool,
}

impl Decision {
    pub fn code(self) -> &'static str {
        if self.forged_independence { "REJECT_FALSE_CUSTODY" }
        else if self.predecessor_mismatch { "REJECT_ALIAS_ANCESTRY" }
        else if self.source_rollback { "REJECT_SOURCE_ROLLBACK" }
        else if self.conflicting_same_epoch { "REJECT_SAME_EPOCH_FORK" }
        else { "HOLD_UNVERIFIED_EXTERNAL_WITNESS" }
    }
}

fn bounded(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.is_ascii()
}

/// Strict one-step replay comparison. Repeating a prior response/nonce is
/// evidence of replay even when alias and custodian names have both changed.
pub fn qualify(previous: WitnessObservation<'_>, next: WitnessObservation<'_>) -> Decision {
    let malformed = [
        previous.alias, previous.custodian, previous.source_head,
        previous.response_fingerprint, previous.acquisition_nonce,
        next.alias, next.custodian, next.predecessor_alias,
        next.source_head, next.response_fingerprint, next.acquisition_nonce,
    ].iter().any(|s| !bounded(s));
    let predecessor_mismatch = malformed || next.predecessor_alias != previous.alias;
    let source_rollback = next.source_epoch < previous.source_epoch;
    let conflicting_same_epoch = next.source_epoch == previous.source_epoch
        && next.source_head != previous.source_head;
    let forged_independence = previous.independent_custody_claimed
        || next.independent_custody_claimed;
    let replayed_response = previous.response_fingerprint == next.response_fingerprint;
    let replayed_nonce = previous.acquisition_nonce == next.acquisition_nonce;
    let alias_rotated = previous.alias != next.alias || previous.custodian != next.custodian;
    let valid_continuity = !predecessor_mismatch && !source_rollback
        && !conflicting_same_epoch && !forged_independence;
    Decision {
        hold: true,
        valid_continuity,
        alias_rotated,
        replayed_response,
        replayed_nonce,
        source_rollback,
        conflicting_same_epoch,
        predecessor_mismatch,
        forged_independence,
    }
}

/// Aggregate three distinct claimant slots. A disagreement or identity
/// collision blocks qualification, never grants authority.
pub fn qualify_three(
    previous: [WitnessObservation<'_>; 3],
    next: [WitnessObservation<'_>; 3],
) -> Result<[Decision; 3], &'static str> {
    let aliases = [next[0].alias, next[1].alias, next[2].alias];
    let nonces = [next[0].acquisition_nonce, next[1].acquisition_nonce, next[2].acquisition_nonce];
    if aliases[0] == aliases[1] || aliases[0] == aliases[2] || aliases[1] == aliases[2] {
        return Err("REJECT_DUPLICATE_WITNESS_ALIAS");
    }
    if nonces[0] == nonces[1] || nonces[0] == nonces[2] || nonces[1] == nonces[2] {
        return Err("REJECT_DUPLICATE_CHALLENGE_NONCE");
    }
    Ok(std::array::from_fn(|i| qualify(previous[i], next[i])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row<'a>(alias: &'a str, custodian: &'a str, predecessor_alias: &'a str,
        source_epoch: u32, source_head: &'a str, response_fingerprint: &'a str,
        acquisition_nonce: &'a str, independent_custody_claimed: bool
    ) -> WitnessObservation<'a> {
        WitnessObservation { alias, custodian, predecessor_alias, source_epoch,
            source_head, response_fingerprint, acquisition_nonce,
            independent_custody_claimed }
    }
    fn old() -> WitnessObservation<'static> {
        row("w0","c0","ignored",1,"head1","response1","nonce1",false)
    }
    fn new() -> WitnessObservation<'static> {
        row("w1","c1","w0",2,"head2","response2","nonce2",false)
    }
    #[test] fn advancing_source_is_hold() {
        let d = qualify(old(), new());
        assert!(d.valid_continuity && d.hold);
        assert_eq!(d.code(), "HOLD_UNVERIFIED_EXTERNAL_WITNESS");
    }
    #[test] fn alias_rotation_is_observed() {assert!(qualify(old(),new()).alias_rotated);}
    #[test] fn replay_response_under_renamed_custodian() {
        let mut n = new(); n.response_fingerprint="response1";
        assert!(qualify(old(),n).replayed_response);
    }
    #[test] fn replay_nonce_after_renaming() {
        let mut n=new();n.acquisition_nonce="nonce1";
        assert!(qualify(old(),n).replayed_nonce);
    }
    #[test] fn rollback_is_rejected() {
        let mut n=new();n.source_epoch=0;
        let d=qualify(old(),n);
        assert!(d.source_rollback && !d.valid_continuity);
        assert_eq!(d.code(),"REJECT_SOURCE_ROLLBACK");
    }
    #[test] fn equal_epoch_conflicting_head_is_rejected() {
        let mut n=new();n.source_epoch=1;
        assert_eq!(qualify(old(),n).code(),"REJECT_SAME_EPOCH_FORK");
    }
    #[test] fn same_epoch_same_head_is_hold() {
        let mut n=new();n.source_epoch=1;n.source_head="head1";
        assert!(qualify(old(),n).valid_continuity);
    }
    #[test] fn alias_predecessor_wrong_is_rejected() {
        let mut n=new();n.predecessor_alias="different";
        assert_eq!(qualify(old(),n).code(),"REJECT_ALIAS_ANCESTRY");
    }
    #[test] fn claimed_independence_is_rejected() {
        let mut n=new();n.independent_custody_claimed=true;
        assert_eq!(qualify(old(),n).code(),"REJECT_FALSE_CUSTODY");
    }
    #[test] fn prior_claimed_independence_is_rejected() {
        let mut p=old();p.independent_custody_claimed=true;
        assert_eq!(qualify(p,new()).code(),"REJECT_FALSE_CUSTODY");
    }
    #[test] fn no_live_gameplay_authority() {assert!(qualify(old(),new()).hold);}
    #[test] fn empty_alias_fails_closed() {
        let mut n=new();n.alias="";
        assert_eq!(qualify(old(),n).code(),"REJECT_ALIAS_ANCESTRY");
    }
    #[test] fn oversized_alias_fails_closed() {
        let oversized="x".repeat(129);
        let mut n=new();n.alias=&oversized;
        assert_eq!(qualify(old(),n).code(),"REJECT_ALIAS_ANCESTRY");
    }
    #[test] fn non_ascii_alias_fails_closed() {
        let mut n=new();n.alias="é";
        assert_eq!(qualify(old(),n).code(),"REJECT_ALIAS_ANCESTRY");
    }
    #[test] fn duplicate_aliases_rejected() {
        let prior=[old(),old(),old()];
        let next=[new(),new(),new()];
        assert_eq!(qualify_three(prior,next),Err("REJECT_DUPLICATE_WITNESS_ALIAS"));
    }
    #[test] fn duplicate_nonces_rejected() {
        let prior=[old(),old(),old()];
        let mut next=[new(),new(),new()];
        next[1].alias="w2";next[2].alias="w3";
        assert_eq!(qualify_three(prior,next),Err("REJECT_DUPLICATE_CHALLENGE_NONCE"));
    }
    #[test] fn three_distinct_rotations_hold() {
        let prior=[row("w0","c0","",1,"h1","r0","n0",false),
                   row("w1","c1","",1,"h1","r1","n1",false),
                   row("w2","c2","",1,"h1","r2","n2",false)];
        let next=[row("w3","c3","w0",2,"h2","r3","n3",false),
                  row("w4","c4","w1",2,"h2","r4","n4",false),
                  row("w5","c5","w2",2,"h2","r5","n5",false)];
        let decisions=qualify_three(prior,next).expect("distinct input");
        assert!(decisions.iter().all(|d| d.valid_continuity && d.hold));
    }
    #[test] fn fixture_parity_matrix() {
        // Shared with the Python parity gate; pipe-separated, no external crates.
        for line in include_str!("../tests/witness_rotation_parity_rust158.txt").lines() {
            if line.is_empty() || line.starts_with('#') {continue;}
            let parts:Vec<_>=line.split('|').collect();
            assert_eq!(parts.len(),8,"fixture column count");
            let p=row("w0","c0","",1,"head1","r1","n1",false);
            let n=row("w1","c1",parts[0],parts[1].parse().unwrap(),
                parts[2],parts[3],parts[4],parts[5]=="1");
            let d=qualify(p,n);
            assert_eq!(d.code(),parts[6],"{}",line);
            assert_eq!(d.replayed_response,parts[7]=="1","{}",line);
        }
    }
}
