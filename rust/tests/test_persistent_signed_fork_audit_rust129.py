"""RUST-129 cross-epoch external custody fork continuity regressions."""
import copy
import hashlib
import unittest
from test_signed_fork_continuity_audit_rust128 import sample, run as run126
from persistent_signed_fork_audit_rust129 import (
    append, validate, checkpoint, audit, missing, HOLD, ZERO)

def h(text):return hashlib.sha256(text.encode()).hexdigest()

def fixture():
    temp,args=sample()
    return temp,run126(args)

def signed(ledger,n):
    pin=h("rust129-signer-"+str(n))
    nonce=h("rust129-nonce-"+str(n))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock","signature":"signed:"+pin,
            "payload":checkpoint(ledger,pin,nonce)}

def verify_mock(key,signature,pin,payload):
    if signature!="signed:"+pin:
        raise ValueError("mock signature rejected")
    return h(signature)

def check(values):return audit(*values,verifier=verify_mock)

class PersistentSignedForkAuditRUST129(unittest.TestCase):
    def report(self):
        temp,value=fixture()
        self.addCleanup(temp.cleanup)
        return value
    def ledger(self):
        report=self.report()
        prior=append([],report)
        current=append(prior,report)
        return prior,current,report
    def signed_case(self):
        old,new,_=self.ledger()
        return [old,new,signed(old,1),signed(new,2)]
    def reject(self,mutate):
        value=self.signed_case()
        mutate(value)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            check(value)
    def test_missing_is_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_PERSISTENT_SIGNED_FORK_AUDIT")
    def test_zero_head(self):
        self.assertEqual(validate([]),ZERO)
    def test_first_predecessor_zero(self):
        prior,_,_=self.ledger()
        self.assertEqual(prior[0]["previous_sha256"],ZERO)
    def test_history_prefix_unchanged(self):
        prior,current,_=self.ledger()
        self.assertEqual(current[:len(prior)],prior)
    def test_upstream_stale_head_preserved(self):
        prior,_,_=self.ledger()
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",
                      prior[0]["retained_conflicts"])
    def test_upstream_divergent_head_preserved(self):
        prior,_,_=self.ledger()
        self.assertIn("DIFFERENT_SIGNED_FORK_CONTINUITY_HEADS",
                      prior[0]["retained_conflicts"])
    def test_replayed_audit_detected(self):
        _,current,_=self.ledger()
        self.assertIn("REPLAYED_EXTERNAL_FORK_AUDIT",
                      current[-1]["retained_conflicts"])
    def test_reused_custodian_detected(self):
        _,current,_=self.ledger()
        self.assertIn("REUSED_CUSTODIAN_ID",current[-1]["retained_conflicts"])
    def test_reused_retrieval_detected(self):
        _,current,_=self.ledger()
        self.assertIn("REUSED_RETRIEVAL_ID",current[-1]["retained_conflicts"])
    def test_reused_ancestry_detected(self):
        _,current,_=self.ledger()
        self.assertIn("REUSED_CUSTODY_ANCESTRY",
                      current[-1]["retained_conflicts"])
    def test_replayed_acquisition_nonce_detected(self):
        _,current,_=self.ledger()
        self.assertIn("REPLAYED_ACQUISITION_NONCE",
                      current[-1]["retained_conflicts"])
    def test_reintroduced_bytes_detected(self):
        _,current,_=self.ledger()
        self.assertIn("REINTRODUCED_SIGNED_HIGHWATER_BYTES",
                      current[-1]["retained_conflicts"])
    def test_reused_signature_receipt_detected(self):
        _,current,_=self.ledger()
        self.assertIn("REUSED_SIGNATURE_RECEIPT",
                      current[-1]["retained_conflicts"])
    def test_reused_signer_detected(self):
        _,current,_=self.ledger()
        self.assertIn("REUSED_SIGNER_PIN",current[-1]["retained_conflicts"])
    def test_replayed_signed_nonce_detected(self):
        _,current,_=self.ledger()
        self.assertIn("REPLAYED_SIGNED_NONCE",
                      current[-1]["retained_conflicts"])
    def test_rotated_identity_retains_ancestry(self):
        _,current,report=self.ledger()
        next_report=copy.deepcopy(report)
        for i,item in enumerate(next_report["retained_claims"]):
            item["custodian_id"]="rotated-custodian-"+str(i)
            item["retrieval_id"]="rotated-retrieval-"+str(i)
            item["acquisition_nonce_sha256"]=h("rotated-acquisition-"+str(i))
        new=append(current,next_report)
        self.assertIn("REUSED_CUSTODY_ANCESTRY",
                      new[-1]["retained_conflicts"])
    def test_signed_checkpoint_is_hold(self):
        result=check(self.signed_case())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["historical_fork_custody_retained"])
        self.assertFalse(result["independent_external_custody_verified"])
        self.assertFalse(result["release_authorized"])
    def test_deterministic_append(self):
        old,_,report=self.ledger()
        self.assertEqual(append(old,report),append(old,report))
    def test_deterministic_signed_check(self):
        values=self.signed_case()
        self.assertEqual(check(values),check(values))
    def test_rollback_rejected(self):
        self.reject(lambda p:p.__setitem__(1,[]))
    def test_nonadvancing_history_rejected(self):
        self.reject(lambda p:p.__setitem__(1,p[0]))
    def test_old_row_rewrite_rejected(self):
        self.reject(lambda p:p[1][0]["observation"]["claims"][0].update(
            custodian_id="tampered"))
    def test_old_conflicts_erasure_rejected(self):
        self.reject(lambda p:p[1][0]["retained_conflicts"].clear())
    def test_new_conflicts_erasure_rejected(self):
        self.reject(lambda p:p[1][-1]["retained_conflicts"].clear())
    def test_signed_new_signature_forgery_rejected(self):
        self.reject(lambda p:p[3].update(signature="forged"))
    def test_signed_old_signature_forgery_rejected(self):
        self.reject(lambda p:p[2].update(signature="forged"))
    def test_signed_history_digest_forgery_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(history_sha256="f"*64))
    def test_signed_conflict_digest_forgery_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(conflicts_sha256="f"*64))
    def test_signer_replay_rejected(self):
        self.reject(lambda p:p[3].update(signer_pin=p[2]["signer_pin"]))
    def test_nonce_replay_rejected(self):
        self.reject(lambda p:p[3].update(nonce_sha256=p[2]["nonce_sha256"]))
    def test_fork_authority_forgery_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(fork_selected=True))
    def test_custody_authority_forgery_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(
            independent_external_custody_verified=True))
    def test_release_authority_forgery_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(release_authorized=True))
    def test_false_upstream_release_rejected(self):
        report=self.report()
        report["release_authorized"]=True
        with self.assertRaises(ValueError):append([],report)
    def test_upstream_fork_erasure_rejected(self):
        report=self.report()
        report["retained_conflicts"].remove("DIFFERENT_SIGNED_FORK_CONTINUITY_HEADS")
        with self.assertRaises(ValueError):append([],report)
    def test_capacity_prevents_overwrite(self):
        import persistent_signed_fork_audit_rust129 as module
        old,_,report=self.ledger()
        original=module.CAP
        try:
            module.CAP=1
            with self.assertRaises(ValueError):append(old,report)
        finally:
            module.CAP=original
        self.assertEqual(len(old),1)
    def test_input_objects_not_mutated(self):
        old,_,report=self.ledger()
        frozen=copy.deepcopy((old,report))
        append(old,report)
        self.assertEqual((old,report),frozen)

if __name__=="__main__":
    unittest.main()
