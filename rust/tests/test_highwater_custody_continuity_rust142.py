"""RUST-142 signed highwater custody continuity regression checks."""
import copy
import hashlib
import unittest
from test_external_provider_highwater_rust141 import fixture,run as run141
from highwater_custody_continuity_rust142 import (
    ZERO,HOLD,append,validate,checkpoint,audit,missing)

def h(s):return hashlib.sha256(s.encode()).hexdigest()
def signed(history,i):
    pin=h("rust142-signing-pin-"+str(i))
    nonce=h("rust142-signing-nonce-"+str(i))
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock",
            "signature":"signed:"+pin,"payload":checkpoint(history,pin,nonce)}
def mock(key,signature,pin,payload):
    if signature!="signed:"+pin:raise ValueError("invalid mock signature")
    return h(signature)
def sample():
    upstream=run141(fixture())
    previous=append([],upstream)
    current=append(previous,upstream)
    return previous,current,upstream
def run(args):return audit(*args,verifier=mock)

class HighwaterCustodyContinuityRUST142(unittest.TestCase):
    def case(self):
        p,c,_=sample()
        return [p,c,signed(p,1),signed(c,2)]
    def reject(self,modify):
        args=self.case()
        modify(args)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            run(args)
    def test_missing_independent_evidence_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_EXTERNAL_HIGHWATER_CUSTODY_CONTINUITY")
    def test_empty_chain_zero(self):self.assertEqual(validate([]),ZERO)
    def test_initial_predecessor_zero(self):
        p,_,_=sample();self.assertEqual(p[0]["previous_sha256"],ZERO)
    def test_history_extension_retains_prefix(self):
        p,c,_=sample();self.assertEqual(c[:len(p)],p)
    def test_source_stale_highwater_retained(self):
        p,_,_=sample()
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",p[0]["retained_conflicts"])
    def test_source_ancestry_retained(self):
        p,_,_=sample()
        self.assertIn("COMMON_SIGNED_PROVIDER_FORK_ANCESTRY",
                      p[0]["retained_conflicts"])
    def test_source_external_unverified_retained(self):
        p,_,_=sample()
        self.assertIn("EXTERNAL_ACQUISITION_UNVERIFIED",
                      p[0]["retained_conflicts"])
    def test_replayed_audit_detected(self):
        _,c,_=sample()
        self.assertIn("REPLAYED_HIGHWATER_AUDIT",c[-1]["retained_conflicts"])
    def test_reused_custodian_detected(self):
        _,c,_=sample()
        self.assertIn("REUSED_CUSTODIAN_ID",c[-1]["retained_conflicts"])
    def test_reused_retrieval_detected(self):
        _,c,_=sample()
        self.assertIn("REUSED_RETRIEVAL_ID",c[-1]["retained_conflicts"])
    def test_replayed_challenge_detected(self):
        _,c,_=sample()
        self.assertIn("REPLAYED_CHALLENGE_NONCE",c[-1]["retained_conflicts"])
    def test_replayed_acquisition_detected(self):
        _,c,_=sample()
        self.assertIn("REPLAYED_ACQUISITION_NONCE",c[-1]["retained_conflicts"])
    def test_replayed_highwater_bytes_detected(self):
        _,c,_=sample()
        self.assertIn("REPLAYED_SIGNED_HIGHWATER_BYTES",c[-1]["retained_conflicts"])
    def test_replayed_signature_detected(self):
        _,c,_=sample()
        self.assertIn("REPLAYED_SIGNATURE_RECEIPT",c[-1]["retained_conflicts"])
    def test_replayed_signing_nonce_detected(self):
        _,c,_=sample()
        self.assertIn("REPLAYED_SIGNING_NONCE",c[-1]["retained_conflicts"])
    def test_rotated_custodians_cannot_hide_source(self):
        p,c,report=sample()
        rotated=copy.deepcopy(report)
        for i,row in enumerate(rotated["retained_claims"]):
            row["custodian_id"]="new-custodian-"+str(i)
            row["retrieval_id"]="new-retrieval-"+str(i)
            row["acquisition_nonce_sha256"]=h("new-acquisition-"+str(i))
            row["challenge_nonce_sha256"]=h("new-challenge-"+str(i))
        newer=append(c,rotated)
        self.assertIn("REUSED_CUSTODY_ANCESTRY",newer[-1]["retained_conflicts"])
        self.assertIn("REPLAYED_SIGNED_HIGHWATER_BYTES",
                      newer[-1]["retained_conflicts"])
    def test_signed_audit_stays_hold(self):
        report=run(self.case())
        self.assertEqual(report["status"],HOLD)
        self.assertEqual(report["independent_external_highwaters_verified"],0)
        self.assertFalse(report["release_authorized"])
        self.assertFalse(report["fork_selected"])
    def test_conflicts_preserved_flag(self):
        self.assertTrue(run(self.case())["historical_conflicts_preserved"])
    def test_deterministic_append(self):
        p,_,report=sample()
        self.assertEqual(append(p,report),append(p,report))
    def test_deterministic_audit(self):
        args=self.case();self.assertEqual(run(args),run(args))
    def test_reject_rollback(self):
        self.reject(lambda a:a.__setitem__(1,[]))
    def test_reject_nonadvancing_history(self):
        self.reject(lambda a:a.__setitem__(1,a[0]))
    def test_reject_historical_identity_rewrite(self):
        self.reject(lambda a:a[1][0]["observation"]["claims"][0].update(
            custodian_id="forged"))
    def test_reject_old_conflicts_erasure(self):
        self.reject(lambda a:a[1][0]["retained_conflicts"].clear())
    def test_reject_latest_conflicts_erasure(self):
        self.reject(lambda a:a[1][-1]["retained_conflicts"].clear())
    def test_reject_old_signature_forgery(self):
        self.reject(lambda a:a[2].update(signature="forged"))
    def test_reject_new_signature_forgery(self):
        self.reject(lambda a:a[3].update(signature="forged"))
    def test_reject_signed_history_digest_change(self):
        self.reject(lambda a:a[3]["payload"].update(history_sha256="f"*64))
    def test_reject_signed_conflict_digest_change(self):
        self.reject(lambda a:a[3]["payload"].update(retained_conflicts_sha256="f"*64))
    def test_reject_signer_reuse(self):
        self.reject(lambda a:a[3].update(signer_pin=a[2]["signer_pin"]))
    def test_reject_signing_nonce_reuse(self):
        self.reject(lambda a:a[3].update(nonce_sha256=a[2]["nonce_sha256"]))
    def test_reject_false_fork_election(self):
        self.reject(lambda a:a[3]["payload"].update(fork_selected=True))
    def test_reject_false_custody_promotion(self):
        self.reject(lambda a:a[3]["payload"].update(
            independent_external_custody_verified=True))
    def test_reject_false_release(self):
        self.reject(lambda a:a[3]["payload"].update(release_authorized=True))
    def test_source_release_promotion_rejected(self):
        p,c,report=sample();report["release_authorized"]=True
        with self.assertRaises(ValueError):append(c,report)
    def test_source_conflicts_erasure_rejected(self):
        p,c,report=sample()
        report["retained_conflicts"].remove("EXTERNAL_ACQUISITION_UNVERIFIED")
        with self.assertRaises(ValueError):append(c,report)
    def test_capacity_never_overwrites(self):
        import highwater_custody_continuity_rust142 as module
        p,_,report=sample();cap=module.CAP
        try:
            module.CAP=1
            with self.assertRaises(ValueError):append(p,report)
        finally:module.CAP=cap
        self.assertEqual(len(p),1)
    def test_input_immutability(self):
        p,_,report=sample();frozen=copy.deepcopy((p,report))
        append(p,report)
        self.assertEqual((p,report),frozen)

if __name__=="__main__":unittest.main()
