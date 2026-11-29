"""RUST-140 cross-epoch provider-fork ancestry and signed custody regressions."""
import copy
import hashlib
import unittest
from test_cross_provider_independence_rust139 import fixture,run as run139
from durable_provider_fork_evidence_rust140 import (
    ZERO,HOLD,append,validate,checkpoint,audit,missing)

def h(s):return hashlib.sha256(s.encode()).hexdigest()
def signed(history,index):
    pin=h("rust140-pin-"+str(index))
    nonce=h("rust140-nonce-"+str(index))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock","signature":"signed:"+pin,
            "payload":checkpoint(history,pin,nonce)}
def mock(public_key,signature,pin,payload):
    if signature!="signed:"+pin:raise ValueError("mock signature invalid")
    return h(signature)
def sample():
    report=run139(fixture())
    previous=append([],report)
    current=append(previous,report)
    return previous,current,report
def run(args):return audit(*args,verifier=mock)

class DurableProviderForkEvidenceRUST140(unittest.TestCase):
    def case(self):
        previous,current,_=sample()
        return [previous,current,signed(previous,1),signed(current,2)]
    def reject(self,mutate):
        items=self.case()
        mutate(items)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            run(items)
    def test_missing_holds(self):
        self.assertEqual(missing()["status"],"HOLD_MISSING_SIGNED_PROVIDER_FORK_HISTORY")
    def test_zero_head(self):self.assertEqual(validate([]),ZERO)
    def test_first_predecessor_zero(self):
        old,_,_=sample();self.assertEqual(old[0]["previous_sha256"],ZERO)
    def test_prefix_retained(self):
        old,new,_=sample();self.assertEqual(new[:len(old)],old)
    def test_upstream_stale_preserved(self):
        old,_,_=sample()
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",old[0]["retained_conflicts"])
    def test_upstream_common_ancestry_preserved(self):
        old,_,_=sample()
        self.assertIn("COMMON_SIGNED_RETRIEVAL_ANCESTRY",old[0]["retained_conflicts"])
    def test_claimed_provider_copy_not_independent(self):
        old,_,_=sample()
        self.assertIn("CLAIMED_PROVIDER_COPIES_NOT_INDEPENDENT",
                      old[0]["retained_conflicts"])
    def test_replayed_audit_detected(self):
        _,new,_=sample()
        self.assertIn("REPLAYED_PROVIDER_FORK_AUDIT",new[-1]["retained_conflicts"])
    def test_reused_provider_detected(self):
        _,new,_=sample()
        self.assertIn("REUSED_PROVIDER_ID",new[-1]["retained_conflicts"])
    def test_reused_retrieval_detected(self):
        _,new,_=sample()
        self.assertIn("REUSED_RETRIEVAL_ID",new[-1]["retained_conflicts"])
    def test_repeated_acquisition_detected(self):
        _,new,_=sample()
        self.assertIn("REPLAYED_ACQUISITION_NONCE",new[-1]["retained_conflicts"])
    def test_reintroduced_bytes_detected(self):
        _,new,_=sample()
        self.assertIn("REPLAYED_SIGNED_HIGHWATER_BYTES",new[-1]["retained_conflicts"])
    def test_reused_signer_detected(self):
        _,new,_=sample()
        self.assertIn("REUSED_SIGNER_PIN",new[-1]["retained_conflicts"])
    def test_reused_signature_receipt_detected(self):
        _,new,_=sample()
        self.assertIn("REPLAYED_SIGNATURE_RECEIPT",new[-1]["retained_conflicts"])
    def test_replayed_signed_nonce_detected(self):
        _,new,_=sample()
        self.assertIn("REPLAYED_SIGNED_NONCE",new[-1]["retained_conflicts"])
    def test_rotated_provider_does_not_erase_ancestry(self):
        old,new,report=sample()
        rotated=copy.deepcopy(report)
        for index,row in enumerate(rotated["retained_claims"]):
            row["provider_id"]="rotated-provider-"+str(index)
            row["retrieval_id"]="rotated-retrieval-"+str(index)
            row["acquisition_nonce_sha256"]=h("rotated-"+str(index))
        third=append(new,rotated)
        self.assertIn("REUSED_PROVIDER_CUSTODY_ANCESTRY",
                      third[-1]["retained_conflicts"])
        self.assertIn("REPLAYED_SIGNED_HIGHWATER_BYTES",
                      third[-1]["retained_conflicts"])
    def test_signed_checkpoint_holds(self):
        outcome=run(self.case())
        self.assertEqual(outcome["status"],HOLD)
        self.assertTrue(outcome["historical_provider_conflicts_retained"])
        self.assertEqual(outcome["independently_authenticated_witnesses"],0)
        self.assertFalse(outcome["release_authorized"])
    def test_deterministic_append(self):
        old,_,report=sample()
        self.assertEqual(append(old,report),append(old,report))
    def test_deterministic_signed_audit(self):
        items=self.case();self.assertEqual(run(items),run(items))
    def test_rollback_rejected(self):
        self.reject(lambda p:p.__setitem__(1,[]))
    def test_nonadvance_rejected(self):
        self.reject(lambda p:p.__setitem__(1,p[0]))
    def test_historical_provider_rewrite_rejected(self):
        self.reject(lambda p:p[1][0]["observation"]["claims"][0].update(
            provider_id="tampered"))
    def test_earlier_conflicts_erasure_rejected(self):
        self.reject(lambda p:p[1][0]["retained_conflicts"].clear())
    def test_latest_conflicts_erasure_rejected(self):
        self.reject(lambda p:p[1][-1]["retained_conflicts"].clear())
    def test_old_signature_forgery_rejected(self):
        self.reject(lambda p:p[2].update(signature="forged"))
    def test_new_signature_forgery_rejected(self):
        self.reject(lambda p:p[3].update(signature="forged"))
    def test_signed_history_tamper_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(history_sha256="f"*64))
    def test_signed_conflicts_tamper_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(retained_conflicts_sha256="f"*64))
    def test_replayed_checkpoint_signer_rejected(self):
        self.reject(lambda p:p[3].update(signer_pin=p[2]["signer_pin"]))
    def test_replayed_checkpoint_nonce_rejected(self):
        self.reject(lambda p:p[3].update(nonce_sha256=p[2]["nonce_sha256"]))
    def test_false_fork_election_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(fork_selected=True))
    def test_false_custody_promotion_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(
            independent_external_custody_verified=True))
    def test_false_release_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(release_authorized=True))
    def test_source_release_promotion_rejected(self):
        old,new,report=sample()
        report["release_authorized"]=True
        with self.assertRaises(ValueError):append(new,report)
    def test_source_fork_erasure_rejected(self):
        old,new,report=sample()
        report["retained_conflicts"].remove("STALE_PREDECESSOR_HIGHWATER")
        with self.assertRaises(ValueError):append(new,report)
    def test_bounded_capacity_prevents_overwrite(self):
        import durable_provider_fork_evidence_rust140 as mod
        old,_,report=sample()
        prior=mod.CAP
        try:
            mod.CAP=1
            with self.assertRaises(ValueError):append(old,report)
        finally:mod.CAP=prior
        self.assertEqual(len(old),1)
    def test_no_input_mutation(self):
        old,_,report=sample()
        baseline=copy.deepcopy((old,report))
        append(old,report)
        self.assertEqual((old,report),baseline)

if __name__=="__main__":unittest.main()
