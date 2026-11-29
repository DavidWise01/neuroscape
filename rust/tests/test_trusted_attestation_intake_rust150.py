"""RUST-150 out-of-band trust-root admission and provenance tests."""
import copy
import hashlib
import unittest
from test_rejection_reconsideration_rust149 import fixture as fixture149,verifier
from rejection_reconsideration_rust149 import append as append149
from trusted_attestation_intake_rust150 import (
    ZERO,HOLD,proposed_attestation,append,validate,
    checkpoint,verify_signed,report,missing)

def h(v):return hashlib.sha256(v.encode()).hexdigest()

def fixture():
    source,sig,claims=fixture149()
    ledger=append149([],source,sig,claims,verifier)
    reviews=ledger[-1]["observation"]["reviews"]
    attest=[proposed_attestation(r,i) for i,r in enumerate(reviews)]
    return ledger,attest

def signed(history,index):
    pin=h("rust150-pin-"+str(index))
    nonce=h("rust150-nonce-"+str(index))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock","signature":"signed:"+pin,
            "payload":checkpoint(history,pin,nonce)}

def mock(key,signature,pin,payload):
    if signature!="signed:"+pin:raise ValueError("signature mismatch")
    return h(signature)

class TrustedAttestationIntakeRUST150(unittest.TestCase):
    def first(self):
        source,claims=fixture()
        return append([],source,claims),source,claims
    def reject(self,change):
        source,claims=fixture()
        change(source,claims)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            append([],source,claims)
    def test_missing_trust_root_hold(self):
        self.assertEqual(missing()["status"],"HOLD_MISSING_INDEPENDENT_TRUST_ROOT")
    def test_empty_history_zero(self):self.assertEqual(validate([]),ZERO)
    def test_three_claims_retained(self):
        ledger,_,_=self.first()
        self.assertEqual(len(ledger[0]["observation"]["attestations"]),3)
    def test_all_attestations_hold(self):
        ledger,_,_=self.first()
        self.assertTrue(all(x["qualification"]=="HOLD_UNPINNED_EXTERNAL_TRUST_ROOT"
                            for x in ledger[0]["observation"]["attestations"]))
    def test_independent_count_zero(self):
        ledger,_,_=self.first()
        self.assertEqual(report(ledger)["independently_trusted_attestations"],0)
    def test_witness_count_zero(self):
        ledger,_,_=self.first()
        self.assertEqual(report(ledger)["independently_authenticated_witnesses"],0)
    def test_prior_rejections_unchanged(self):
        ledger,_,_=self.first()
        self.assertTrue(report(ledger)["old_rejections_unchanged"])
    def test_hold_status(self):
        ledger,_,_=self.first()
        self.assertEqual(report(ledger)["status"],HOLD)
    def test_release_closed(self):
        ledger,_,_=self.first()
        self.assertFalse(report(ledger)["release_authorized"])
    def test_fork_closed(self):
        ledger,_,_=self.first()
        self.assertFalse(report(ledger)["fork_selected"])
    def test_unpinned_root_conflict(self):
        ledger,_,_=self.first()
        self.assertIn("CLAIMANT_ROOT_NOT_INDEPENDENTLY_PINNED",
                      ledger[0]["retained_conflicts"])
    def test_external_attestation_conflict(self):
        ledger,_,_=self.first()
        self.assertIn("INDEPENDENT_ATTESTATION_NOT_VERIFIED",
                      ledger[0]["retained_conflicts"])
    def test_deterministic_append(self):
        source,claims=fixture()
        self.assertEqual(append([],source,claims),append([],source,claims))
    def test_append_retains_prefix(self):
        old,source,claims=self.first()
        new=append(old,source,claims)
        self.assertEqual(new[:1],old)
    def test_replayed_review_evidence_detected(self):
        old,source,claims=self.first()
        new=append(old,source,claims)
        self.assertIn("REPLAYED_REVIEW_EVIDENCE",new[-1]["retained_conflicts"])
    def test_replayed_transcript_detected(self):
        old,source,claims=self.first()
        new=append(old,source,claims)
        self.assertIn("REPLAYED_TRANSCRIPT",new[-1]["retained_conflicts"])
    def test_replayed_source_history_detected(self):
        old,source,claims=self.first()
        new=append(old,source,claims)
        self.assertIn("REUSED_RECONSIDERATION_HISTORY",new[-1]["retained_conflicts"])
    def test_reused_signer_detected(self):
        old,source,claims=self.first()
        new=append(old,source,claims)
        self.assertIn("REUSED_CLAIMED_SIGNER",new[-1]["retained_conflicts"])
    def test_shared_root_ancestry_detected(self):
        old,source,claims=self.first()
        new=append(old,source,claims)
        self.assertIn("SHARED_ROOT_ANCESTRY",new[-1]["retained_conflicts"])
    def test_provider_rotation_preserves_evidence_replay(self):
        old,source,claims=self.first()
        changed=copy.deepcopy(claims)
        for i,x in enumerate(changed):x["provider_key_id"]="new-key-"+str(i)
        new=append(old,source,changed)
        self.assertIn("REPLAYED_REVIEW_EVIDENCE",new[-1]["retained_conflicts"])
    def test_forged_trust_origin_rejected(self):
        self.reject(lambda s,c:c[0].update(trust_root_origin="INDEPENDENT"))
    def test_forged_signature_validation_rejected(self):
        self.reject(lambda s,c:c[0].update(external_signature_verified=True))
    def test_forged_root_pin_rejected(self):
        self.reject(lambda s,c:c[0].update(trust_root_independently_pinned=True))
    def test_forged_independent_custody_rejected(self):
        self.reject(lambda s,c:c[0].update(custody_independent=True))
    def test_forged_release_rejected(self):
        self.reject(lambda s,c:c[0].update(release_authorized=True))
    def test_wrong_review_binding_rejected(self):
        self.reject(lambda s,c:c[0].update(review_evidence_sha256="f"*64))
    def test_wrong_signed_source_rejected(self):
        self.reject(lambda s,c:c[0].update(source_head_sha256="f"*64))
    def test_wrong_review_nonce_rejected(self):
        self.reject(lambda s,c:c[0].update(challenge_nonce_sha256="f"*64))
    def test_missing_root_dimension_rejected(self):
        self.reject(lambda s,c:c[0]["source_ancestry"].pop("network"))
    def test_reclassified_ancestry_rejected(self):
        self.reject(lambda s,c:c[0]["source_ancestry"].update(root="f"*64))
    def test_swapped_witnesses_rejected(self):
        self.reject(lambda s,c:c.reverse())
    def test_missing_witness_rejected(self):
        self.reject(lambda s,c:c.pop())
    def test_extra_witness_rejected(self):
        self.reject(lambda s,c:c.append(copy.deepcopy(c[0])))
    def test_source_history_tamper_rejected(self):
        self.reject(lambda s,c:s[0]["observation"]["reviews"][0].update(
            witness_id="forged"))
    def test_ledger_digest_tamper_rejected(self):
        old,_,_=self.first();old[0]["entry_sha256"]="f"*64
        with self.assertRaises(ValueError):validate(old)
    def test_ledger_conflict_erasure_rejected(self):
        old,_,_=self.first();old[0]["retained_conflicts"].clear()
        with self.assertRaises(ValueError):validate(old)
    def test_ledger_authority_change_rejected(self):
        old,_,_=self.first();old[0]["authority_hold"]=False
        with self.assertRaises(ValueError):validate(old)
    def test_signed_checkpoint_valid_with_mock(self):
        old,_,_=self.first()
        p,receipt=verify_signed(old,signed(old,1),mock)
        self.assertEqual(p["epoch_count"],1)
        self.assertEqual(len(receipt),64)
    def test_signed_checkpoint_forgery_rejected(self):
        old,_,_=self.first()
        bad=signed(old,1);bad["signature"]="forged"
        with self.assertRaises(ValueError):verify_signed(old,bad,mock)
    def test_signed_checkpoint_history_forgery_rejected(self):
        old,_,_=self.first()
        bad=signed(old,1);bad["payload"]["history_sha256"]="f"*64
        with self.assertRaises(ValueError):verify_signed(old,bad,mock)
    def test_capacity_no_overwrite(self):
        import trusted_attestation_intake_rust150 as module
        old,source,claims=self.first();cap=module.CAP
        try:
            module.CAP=1
            with self.assertRaises(ValueError):append(old,source,claims)
        finally:module.CAP=cap
    def test_input_immutable(self):
        old,source,claims=self.first()
        prior=copy.deepcopy((old,source,claims))
        append(old,source,claims)
        self.assertEqual((old,source,claims),prior)

if __name__=="__main__":unittest.main()
