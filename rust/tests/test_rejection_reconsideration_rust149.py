"""RUST-149 frozen refusal reconsideration and external custody HOLD tests."""
import copy
import hashlib
import unittest
from test_admission_rejection_continuity_rust148 import sample as sample148
from admission_rejection_continuity_rust148 import checkpoint as checkpoint148
from rejection_reconsideration_rust149 import (
    ZERO,HOLD,make_claim,append,validate,report,missing,digest)

def h(s):return hashlib.sha256(s.encode()).hexdigest()
def signed(source,index=1):
    pin=h("rust149-pin-"+str(index))
    nonce=h("rust149-nonce-"+str(index))
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock",
            "signature":"signed:"+pin,
            "payload":checkpoint148(source,pin,nonce)}
def verifier(key,signature,pin,payload):
    if signature!="signed:"+pin:raise ValueError("forged mock signature")
    return h(signature)
def fixture():
    _,source,_=sample148()
    refused=source[-1]["observation"]["decisions"]
    claims=[make_claim(row,i) for i,row in enumerate(refused)]
    return source,signed(source),claims

class RejectionReconsiderationRUST149(unittest.TestCase):
    def first(self):
        source,signature,claims=fixture()
        return append([],source,signature,claims,verifier),source,signature,claims
    def reject(self,change):
        source,signature,claims=fixture()
        change(source,signature,claims)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            append([],source,signature,claims,verifier)
    def test_missing_is_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_AUTHENTICATED_RECONSIDERATION_EVIDENCE")
    def test_empty_history_zero(self):self.assertEqual(validate([]),ZERO)
    def test_three_reviews(self):
        ledger,*_=self.first()
        self.assertEqual(len(ledger[0]["observation"]["reviews"]),3)
    def test_original_refusals_retained(self):
        ledger,*_=self.first()
        self.assertEqual(len(ledger[0]["observation"]["refusals"]),3)
    def test_all_reconsiderations_hold(self):
        ledger,*_=self.first()
        self.assertTrue(all(r["review_status"]=="HOLD_NO_AUTHENTICATED_EXTERNAL_EVIDENCE"
                            for r in ledger[0]["observation"]["reviews"]))
    def test_denial_external_absent(self):
        ledger,*_=self.first()
        self.assertIn("EXTERNALLY_AUTHENTICATED_SOURCE_ABSENT",
                      ledger[0]["observation"]["reviews"][0]["retained_denials"])
    def test_prior_rejection_immutable(self):
        ledger,*_=self.first()
        self.assertIn("ORIGINAL_REJECTION_IMMUTABLE",
                      ledger[0]["observation"]["reviews"][0]["retained_denials"])
    def test_historical_hold_reason(self):
        ledger,*_=self.first()
        self.assertIn("PRIOR_REJECTION_REMAINS_EFFECTIVE",
                      ledger[0]["retained_conflicts"])
    def test_report_remains_hold(self):
        ledger,*_=self.first()
        self.assertEqual(report(ledger)["status"],HOLD)
    def test_zero_witnesses_admitted(self):
        ledger,*_=self.first()
        self.assertEqual(report(ledger)["independently_admitted_witnesses"],0)
    def test_release_not_authorized(self):
        ledger,*_=self.first()
        self.assertFalse(report(ledger)["release_authorized"])
    def test_fork_not_selected(self):
        ledger,*_=self.first()
        self.assertFalse(report(ledger)["fork_selected"])
    def test_recovery_not_authorized(self):
        ledger,*_=self.first()
        self.assertFalse(report(ledger)["recovery_authorized"])
    def test_deterministic_review(self):
        source,sig,claims=fixture()
        a=append([],source,sig,claims,verifier)
        b=append([],source,sig,claims,verifier)
        self.assertEqual(a,b)
    def test_prefix_immutable(self):
        prior,source,sig,claims=self.first()
        new=append(prior,source,sig,claims,verifier)
        self.assertEqual(new[:1],prior)
    def test_replay_evidence_detected(self):
        prior,source,sig,claims=self.first()
        new=append(prior,source,sig,claims,verifier)
        self.assertIn("REPLAYED_NEW_EVIDENCE",new[-1]["retained_conflicts"])
    def test_review_nonce_replay_detected(self):
        prior,source,sig,claims=self.first()
        new=append(prior,source,sig,claims,verifier)
        self.assertIn("REPLAYED_REVIEW_NONCE",new[-1]["retained_conflicts"])
    def test_refused_bytes_reintroduced_detected(self):
        prior,source,sig,claims=self.first()
        new=append(prior,source,sig,claims,verifier)
        self.assertIn("REINTRODUCED_REFUSED_RECEIPT",new[-1]["retained_conflicts"])
    def test_shared_ancestry_detected(self):
        prior,source,sig,claims=self.first()
        new=append(prior,source,sig,claims,verifier)
        self.assertIn("SHARED_ROOT_ANCESTRY",new[-1]["retained_conflicts"])
    def test_rotated_claimed_provider_cannot_erase_reused_evidence(self):
        prior,source,sig,claims=self.first()
        rotated=copy.deepcopy(claims)
        for i,r in enumerate(rotated):
            r["claimed_provider_id"]="rotated-"+str(i)
        new=append(prior,source,sig,rotated,verifier)
        self.assertIn("REPLAYED_NEW_EVIDENCE",new[-1]["retained_conflicts"])
    def test_forged_external_attestation_rejected(self):
        self.reject(lambda s,g,c:c[0].update(external_attestation_verified=True))
    def test_forged_independent_acquisition_rejected(self):
        self.reject(lambda s,g,c:c[0].update(independent_acquisition_claimed=True))
    def test_forged_reversal_rejected(self):
        self.reject(lambda s,g,c:c[0].update(reversal_authorized=True))
    def test_forged_old_signature_rejected(self):
        self.reject(lambda s,g,c:g.update(signature="forged"))
    def test_forged_signer_pin_rejected(self):
        self.reject(lambda s,g,c:g.update(signer_pin="f"*64))
    def test_forged_signed_conflict_digest_rejected(self):
        self.reject(lambda s,g,c:g["payload"].update(retained_conflicts_sha256="f"*64))
    def test_wrong_refused_candidate_rejected(self):
        self.reject(lambda s,g,c:c[0].update(rejected_candidate_sha256="f"*64))
    def test_wrong_refused_receipt_rejected(self):
        self.reject(lambda s,g,c:c[0].update(rejected_receipt_sha256="f"*64))
    def test_wrong_source_head_rejected(self):
        self.reject(lambda s,g,c:c[0].update(rejected_source_head_sha256="f"*64))
    def test_reclassified_ancestry_rejected(self):
        self.reject(lambda s,g,c:c[0]["source_ancestry"].update(root="f"*64))
    def test_missing_root_rejected(self):
        self.reject(lambda s,g,c:c[0]["source_ancestry"].pop("network"))
    def test_missing_third_review_rejected(self):
        self.reject(lambda s,g,c:c.pop())
    def test_fourth_review_rejected(self):
        self.reject(lambda s,g,c:c.append(copy.deepcopy(c[0])))
    def test_swapped_review_rejected(self):
        self.reject(lambda s,g,c:c.reverse())
    def test_modified_upstream_rejection_rejected(self):
        self.reject(lambda s,g,c:s[-1]["observation"]["decisions"][0].update(
            admission_status="ACCEPT"))
    def test_history_hash_tamper_detected(self):
        ledger,*_=self.first()
        ledger[0]["entry_sha256"]="f"*64
        with self.assertRaises(ValueError):validate(ledger)
    def test_denial_erasure_rejected(self):
        ledger,*_=self.first()
        ledger[0]["observation"]["reviews"][0]["retained_denials"].clear()
        with self.assertRaises(ValueError):validate(ledger)
    def test_history_hold_forgery_rejected(self):
        ledger,*_=self.first()
        ledger[0]["authority_hold"]=False
        with self.assertRaises(ValueError):validate(ledger)
    def test_conflict_erasure_rejected(self):
        ledger,*_=self.first()
        ledger[0]["retained_conflicts"].clear()
        with self.assertRaises(ValueError):validate(ledger)
    def test_no_input_mutation(self):
        prior,source,sig,claims=self.first()
        snapshot=copy.deepcopy((prior,source,sig,claims))
        append(prior,source,sig,claims,verifier)
        self.assertEqual(snapshot,(prior,source,sig,claims))
    def test_capacity_no_overwrite(self):
        import rejection_reconsideration_rust149 as m
        prior,source,sig,claims=self.first()
        cap=m.CAP
        try:
            m.CAP=1
            with self.assertRaises(ValueError):
                append(prior,source,sig,claims,verifier)
        finally:m.CAP=cap

if __name__=="__main__":unittest.main()
