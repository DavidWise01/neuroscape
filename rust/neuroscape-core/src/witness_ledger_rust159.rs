//! RUST-159 — native three-witness cross-epoch ledger decision parity.
//! Observation-only. No network, no external trust-root enrollment, no fork election.

use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Witness<'a> {
    pub alias: &'a str,
    pub predecessor_alias: &'a str,
    pub response: &'a str,
    pub nonce: &'a str,
    pub independent_custody_claimed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Epoch<'a> {
    pub epoch: u32,
    pub head: &'a str,
    pub prior_head: &'a str,
    pub witnesses: [Witness<'a>; 3],
    /// Sorted or unsorted evidence identities. No entry can disappear.
    pub retained: &'a [&'a str],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Audit {
    pub append_accepted: bool,
    pub authority_hold: bool,
    pub flags: BTreeSet<&'static str>,
}

fn bounded(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.is_ascii()
}

pub fn audit(history: &[Epoch<'_>], next: &Epoch<'_>) -> Audit {
    let mut flags = BTreeSet::new();
    flags.insert("INDEPENDENT_WITNESS_CUSTODY_UNVERIFIED");
    let mut accepted = true;
    if next.epoch == 0 || !bounded(next.head) || !bounded(next.prior_head) {
        flags.insert("INVALID_HIGHWATER");
        accepted = false;
    }
    let latest = history.last();
    if let Some(last) = latest {
        if next.epoch <= last.epoch {
            flags.insert("SOURCE_EPOCH_NOT_ADVANCING");
            accepted = false;
        }
        if next.prior_head != last.head {
            flags.insert("SOURCE_PREFIX_FORK");
            accepted = false;
        }
        if next.head == last.head {
            flags.insert("REUSED_SOURCE_HEAD");
            accepted = false;
        }
        let prior: BTreeSet<_> = last.retained.iter().copied().collect();
        let current: BTreeSet<_> = next.retained.iter().copied().collect();
        if !prior.is_subset(&current) {
            flags.insert("CONSERVATION_LOSS");
            accepted = false;
        }
    }
    if next.retained.iter().any(|value| !bounded(value)) {
        flags.insert("INVALID_EVIDENCE_ID");
        accepted = false;
    }
    for (i, witness) in next.witnesses.iter().enumerate() {
        if !bounded(witness.alias)
            || !bounded(witness.response)
            || !bounded(witness.nonce)
            || (latest.is_some() && !bounded(witness.predecessor_alias))
        {
            flags.insert("INVALID_WITNESS_FIELD");
            accepted = false;
        }
        if witness.independent_custody_claimed {
            flags.insert("FALSE_INDEPENDENT_CUSTODY");
            accepted = false;
        }
        if let Some(last) = latest {
            if witness.predecessor_alias != last.witnesses[i].alias {
                flags.insert("ALIAS_ANCESTRY_BROKEN");
                accepted = false;
            }
        } else if !witness.predecessor_alias.is_empty() {
            flags.insert("UNEXPECTED_INITIAL_PREDECESSOR");
            accepted = false;
        }
        for prior in history {
            for earlier in &prior.witnesses {
                if witness.response == earlier.response {
                    flags.insert("REPLAYED_RESPONSE");
                }
                if witness.nonce == earlier.nonce {
                    flags.insert("REPLAYED_NONCE");
                }
                if witness.alias == earlier.alias {
                    flags.insert("REUSED_ALIAS");
                }
            }
        }
    }
    for i in 0..3 {
        for j in (i + 1)..3 {
            if next.witnesses[i].alias == next.witnesses[j].alias {
                flags.insert("DUPLICATE_ALIAS");
                accepted = false;
            }
            if next.witnesses[i].nonce == next.witnesses[j].nonce {
                flags.insert("DUPLICATE_NONCE");
                accepted = false;
            }
            if next.witnesses[i].response == next.witnesses[j].response {
                flags.insert("COPIED_RESPONSE");
            }
        }
    }
    Audit {
        append_accepted: accepted,
        authority_hold: true,
        flags,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn witness<'a>(alias: &'a str, parent: &'a str, response: &'a str, nonce: &'a str) -> Witness<'a> {
        Witness {
            alias,
            predecessor_alias: parent,
            response,
            nonce,
            independent_custody_claimed: false,
        }
    }

    fn first<'a>() -> Epoch<'a> {
        Epoch {
            epoch: 1,
            head: "head-one",
            prior_head: "genesis",
            witnesses: [
                witness("a", "", "response-a", "nonce-a"),
                witness("b", "", "response-b", "nonce-b"),
                witness("c", "", "response-c", "nonce-c"),
            ],
            retained: &["refusal-1", "revocation-1"],
        }
    }

    fn second<'a>() -> Epoch<'a> {
        Epoch {
            epoch: 2,
            head: "head-two",
            prior_head: "head-one",
            witnesses: [
                witness("d", "a", "response-d", "nonce-d"),
                witness("e", "b", "response-e", "nonce-e"),
                witness("f", "c", "response-f", "nonce-f"),
            ],
            retained: &["refusal-1", "revocation-1", "conflict-1"],
        }
    }

    #[test]
    fn source_growth_holds_without_release() {
        let record = audit(&[first()], &second());
        assert!(record.append_accepted && record.authority_hold);
    }
    #[test]
    fn missing_refusal_blocks_append() {
        let mut next = second();
        next.retained = &["revocation-1", "conflict-1"];
        assert!(audit(&[first()], &next).flags.contains("CONSERVATION_LOSS"));
    }
    #[test]
    fn rollback_blocks_append() {
        let mut next = second();
        next.epoch = 1;
        assert!(!audit(&[first()], &next).append_accepted);
    }
    #[test]
    fn diverged_prefix_blocks_append() {
        let mut next = second();
        next.prior_head = "different";
        assert!(audit(&[first()], &next).flags.contains("SOURCE_PREFIX_FORK"));
    }
    #[test]
    fn repeated_head_blocks_append() {
        let mut next = second();
        next.head = "head-one";
        assert!(audit(&[first()], &next).flags.contains("REUSED_SOURCE_HEAD"));
    }
    #[test]
    fn alias_break_blocks_append() {
        let mut next = second();
        next.witnesses[0].predecessor_alias = "z";
        assert!(audit(&[first()], &next).flags.contains("ALIAS_ANCESTRY_BROKEN"));
    }
    #[test]
    fn identity_rotation_does_not_hide_replayed_response() {
        let mut next = second();
        next.witnesses[0].response = "response-a";
        let result = audit(&[first()], &next);
        assert!(result.flags.contains("REPLAYED_RESPONSE"));
        assert!(result.append_accepted && result.authority_hold);
    }
    #[test]
    fn replayed_nonce_remains_visible() {
        let mut next = second();
        next.witnesses[0].nonce = "nonce-a";
        assert!(audit(&[first()], &next).flags.contains("REPLAYED_NONCE"));
    }
    #[test]
    fn false_custody_blocks_append() {
        let mut next = second();
        next.witnesses[0].independent_custody_claimed = true;
        assert!(audit(&[first()], &next).flags.contains("FALSE_INDEPENDENT_CUSTODY"));
    }
    #[test]
    fn duplicate_witness_alias_blocks_append() {
        let mut next = second();
        next.witnesses[1].alias = "d";
        assert!(audit(&[first()], &next).flags.contains("DUPLICATE_ALIAS"));
    }
    #[test]
    fn duplicate_nonce_blocks_append() {
        let mut next = second();
        next.witnesses[1].nonce = "nonce-d";
        assert!(audit(&[first()], &next).flags.contains("DUPLICATE_NONCE"));
    }
    #[test]
    fn identical_response_retained_as_copy() {
        let mut next = second();
        next.witnesses[1].response = "response-d";
        assert!(audit(&[first()], &next).flags.contains("COPIED_RESPONSE"));
    }
    #[test]
    fn initial_parent_is_empty() {
        assert!(audit(&[], &first()).append_accepted);
    }
    #[test]
    fn initial_spurious_parent_rejected() {
        let mut next = first();
        next.witnesses[0].predecessor_alias = "invented";
        assert!(audit(&[], &next).flags.contains("UNEXPECTED_INITIAL_PREDECESSOR"));
    }
    #[test]
    fn no_evidence_erasure_on_three_epochs() {
        let mut third = second();
        third.epoch = 3;
        third.head = "head-three";
        third.prior_head = "head-two";
        third.witnesses = [
            witness("g", "d", "response-g", "nonce-g"),
            witness("h", "e", "response-h", "nonce-h"),
            witness("i", "f", "response-i", "nonce-i"),
        ];
        assert!(audit(&[first(), second()], &third).append_accepted);
    }
    #[test]
    fn shared_fixture_decisions() {
        for line in include_str!("../tests/witness_ledger_parity_rust159.txt").lines() {
            if line.is_empty() || line.starts_with('#') { continue; }
            let cols: Vec<_> = line.split('|').collect();
            assert_eq!(cols.len(), 4, "{}", line);
            let mut next = second();
            match cols[0] {
                "growth" => {}
                "rollback" => next.epoch = 1,
                "fork" => next.prior_head = "alternate-head",
                "erase" => next.retained = &["revocation-1"],
                "alias" => next.witnesses[0].predecessor_alias = "other",
                "replay" => next.witnesses[0].response = "response-a",
                "nonce" => next.witnesses[0].nonce = "nonce-a",
                "false-custody" => next.witnesses[0].independent_custody_claimed = true,
                "duplicate" => next.witnesses[1].alias = "d",
                "duplicate-nonce" => next.witnesses[1].nonce = "nonce-d",
                "copy" => next.witnesses[1].response = "response-d",
                "head" => next.head = "head-one",
                _ => panic!("unknown fixture case"),
            }
            let result = audit(&[first()], &next);
            assert_eq!(result.append_accepted, cols[1] == "1", "{}", line);
            assert!(result.authority_hold, "{}", line);
            assert_eq!(result.flags.contains(cols[2]), cols[3] == "1", "{}", line);
        }
    }
}
