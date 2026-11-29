"""RUST-153 adversarial revocation ancestry fork-highwater tests."""
import copy
import hashlib
import unittest
from test_key_revocation_finality_rust152 import fixture as source152,mock
from key_revocation_finality_rust152 import append as append152
from revocation_fork_highwater_rust153 import (
    ZERO,HOLD,claim,append,validate,checkpoint,verify_signed,report,missing)

def h(s):return hashlib.sha256(s.encode()).hexdigest()
def sample():
    upstream,signed_source,requests=source152(revoke=True)
    first=append152([],upstream,signed_source,requests,mock)
    source=append152(first,upstream,signed_source,requests,mock)
    claims=[claim(source,0,"CURRENT"),
            claim(source,1,"CONFLICT"),
            claim(source,2,"STALE")]
    return source,claims

def signed(history,i):
    pin=h("rust153-local-pin-"+str(i))
    nonce=h("rust153-local-nonce-"+str(i))
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock",
            "signature":"signed:"+pin,"payload":checkpoint(history,pin,nonce)}

class RevocationForkHighwaterRUST153(unittest.TestCase):
    def first(self):
        source,claims=sample()
        return append([],source,claims),source,claims
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_INDEPENDENT_REVOCATION_CUSTODY")
    def test_empty_chain_zero(self):self.assertEqual(validate([]),ZERO)
    def test_three_claims_retained(self):
        first,*_=self.first()
        self.assertEqual(len(first[0]["observation"]["claims"]),3)
    def test_status_hold(self):
        first,*_=self.first()
        self.assertEqual(report(first)["status"],HOLD)
    def test_witnesses_zero(self):
        first,*_=self.first()
        self.assertEqual(report(first)["independent_witnesses_verified"],0)
    def test_no_fork_winner(self):
        first,*_=self.first()
        self.assertFalse(report(first)["fork_selected"])
    def test_no_release(self):
        first,*_=self.first()
        self.assertFalse(report(first)["release_authorized"])
    def test_conflict_claim_flag(self):
        first,*_=self.first()
        self.assertIn("REVOCATION_ANCESTRY_FORK",
                      first[0]["observation"]["claims"][1]["flags"])
    def test_stale_predecessor_flag(self):
        first,*_=self.first()
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",
                      first[0]["observation"]["claims"][2]["flags"])
    def test_current_claim_has_no_fork_flag(self):
        first,*_=self.first()
        self.assertNotIn("REVOCATION_ANCESTRY_FORK",
                         first[0]["observation"]["claims"][0]["flags"])
    def test_mandatory_external_denial(self):
        first,*_=self.first()
        self.assertTrue(all("CLAIMANT_HIGHWATER_NOT_INDEPENDENT" in x["flags"]
                           for x in first[0]["observation"]["claims"]))
    def test_conflicting_same_epoch_retained(self):
        first,*_=self.first()
        self.assertIn("CONFLICTING_REVOCATION_HEAD_SAME_EPOCH",
                      first[0]["retained_conflicts"])
    def test_claimant_copies_no_winner(self):
        first,*_=self.first()
        self.assertIn("THREE_CLAIMANT_COPIES_NO_FORK_WINNER",
                      first[0]["retained_conflicts"])
    def test_duplicate_current_copies_detected(self):
        source,claims=sample()
        claims[1]=copy.deepcopy(claims[0])
        claims[1]["custodian_id"]="new-custodian"
        claims[1]["retrieval_id"]="new-retrieval"
        claims[1]["challenge_nonce_sha256"]=h("distinct-challenge")
        claims[1]["acquisition_nonce_sha256"]=h("distinct-acquisition")
        result=append([],source,claims)
        self.assertIn("COPIED_HIGHWATER_NOT_INDEPENDENT_WITNESS",
                      result[0]["retained_conflicts"])
    def test_deterministic_append(self):
        source,claims=sample()
        self.assertEqual(append([],source,claims),append([],source,claims))
    def test_immutable_prefix(self):
        prior,source,claims=self.first()
        self.assertEqual(append(prior,source,claims)[:1],prior)
    def test_replayed_acquisition_nonce(self):
        prior,source,claims=self.first()
        later=append(prior,source,claims)
        self.assertIn("REPLAYED_ACQUISITION_NONCE",later[-1]["retained_conflicts"])
    def test_replayed_challenge_nonce(self):
        prior,source,claims=self.first()
        later=append(prior,source,claims)
        self.assertIn("REPLAYED_CHALLENGE_NONCE",later[-1]["retained_conflicts"])
    def test_repeated_claim_commitment(self):
        prior,source,claims=self.first()
        later=append(prior,source,claims)
        self.assertIn("REPLAYED_HIGHWATER_CLAIM",later[-1]["retained_conflicts"])
    def test_reused_custodian(self):
        prior,source,claims=self.first()
        later=append(prior,source,claims)
        self.assertIn("REUSED_CUSTODIAN_ID",later[-1]["retained_conflicts"])
    def test_signing_checkpoint_local(self):
        prior,*_=self.first()
        payload,receipt=verify_signed(prior,signed(prior,1),mock)
        self.assertEqual(payload["epoch_count"],1)
        self.assertEqual(len(receipt),64)
    def test_forged_checkpoint_signature(self):
        prior,*_=self.first()
        proof=signed(prior,1);proof["signature"]="forged"
        with self.assertRaises(ValueError):verify_signed(prior,proof,mock)
    def test_forged_checkpoint_authority(self):
        prior,*_=self.first()
        proof=signed(prior,1);proof["payload"]["fork_selected"]=True
        with self.assertRaises(ValueError):verify_signed(prior,proof,mock)
    def test_missing_third_claim(self):
        source,claims=sample()
        with self.assertRaises(ValueError):append([],source,claims[:2])
    def test_extra_claim(self):
        source,claims=sample()
        with self.assertRaises(ValueError):append([],source,claims+[claims[0]])
    def test_unearned_independence(self):
        source,claims=sample();claims[0]["independent_acquisition_verified"]=True
        with self.assertRaises(ValueError):append([],source,claims)
    def test_forged_fork_selection(self):
        source,claims=sample();claims[0]["fork_selection_authorized"]=True
        with self.assertRaises(ValueError):append([],source,claims)
    def test_wrong_claim_schema(self):
        source,claims=sample();claims[0]["extra"]="forged"
        with self.assertRaises(ValueError):append([],source,claims)
    def test_invalid_epoch(self):
        source,claims=sample();claims[0]["claimed_epoch_count"]=0
        with self.assertRaises(ValueError):append([],source,claims)
    def test_modified_history_hash(self):
        prior,*_=self.first();prior[0]["entry_sha256"]="f"*64
        with self.assertRaises(ValueError):validate(prior)
    def test_deleted_conflict(self):
        prior,*_=self.first();prior[0]["retained_conflicts"].clear()
        with self.assertRaises(ValueError):validate(prior)
    def test_deleted_fork_reason(self):
        prior,*_=self.first()
        prior[0]["observation"]["claims"][1]["flags"].remove("REVOCATION_ANCESTRY_FORK")
        with self.assertRaises(ValueError):validate(prior)
    def test_authority_hold_tamper(self):
        prior,*_=self.first();prior[0]["authority_hold"]=False
        with self.assertRaises(ValueError):validate(prior)
    def test_input_immutability(self):
        prior,source,claims=self.first()
        old=copy.deepcopy((prior,source,claims))
        append(prior,source,claims)
        self.assertEqual((prior,source,claims),old)
    def test_capacity_blocks_overwrite(self):
        import revocation_fork_highwater_rust153 as module
        prior,source,claims=self.first();old=module.CAP
        try:
            module.CAP=1
            with self.assertRaises(ValueError):append(prior,source,claims)
        finally:module.CAP=old

if __name__=="__main__":unittest.main()
