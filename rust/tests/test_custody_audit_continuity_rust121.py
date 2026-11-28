"""RUST-121 append-only custody audit continuity adversarial regressions."""
import copy
import hashlib
import unittest
from test_signed_reconciliation_audit_rust120 import sample,run as run120
from custody_audit_continuity_rust121 import (
    append,validate,checkpoint,audit,missing,HOLD,ZERO)

def h(s):
    return hashlib.sha256(s.encode()).hexdigest()

def fixture():
    temp,arguments=sample()
    return temp,run120(arguments)

def signing(ledger,n):
    pin=h("rust121-signer-"+str(n))
    nonce=h("rust121-nonce-"+str(n))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock","signature":"signed:"+pin,
            "payload":checkpoint(ledger,pin,nonce)}

def verify_mock(public_key,signature,pin,payload):
    if signature!="signed:"+pin:
        raise ValueError("signature rejected")
    return h(signature)

def check(args):
    return audit(*args,verifier=verify_mock)

class CustodyAuditContinuityRUST121(unittest.TestCase):
    def case(self):
        temp,report=fixture()
        self.addCleanup(temp.cleanup)
        return report
    def history(self):
        report=self.case()
        old=append([],report)
        current=append(old,report)
        return old,current,report
    def signed_history(self):
        old,current,_=self.history()
        return [old,current,signing(old,1),signing(current,2)]
    def reject(self,mutation):
        args=self.signed_history()
        mutation(args)
        with self.assertRaises((ValueError,KeyError,TypeError)):
            check(args)
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
            "HOLD_MISSING_SIGNED_CUSTODY_AUDIT_CONTINUITY")
    def test_empty_history_head(self):
        self.assertEqual(validate([]),ZERO)
    def test_first_observation_binds_zero(self):
        old,_,_=self.history()
        self.assertEqual(old[0]["previous_sha256"],ZERO)
    def test_append_only_prefix(self):
        old,new,_=self.history()
        self.assertEqual(new[:len(old)],old)
    def test_replayed_report_detected(self):
        _,new,_=self.history()
        self.assertIn("REPLAYED_RUST120_AUDIT",new[1]["retained_conflicts"])
    def test_reused_ancestry_detected(self):
        _,new,_=self.history()
        self.assertIn("REUSED_CUSTODY_ANCESTRY",new[1]["retained_conflicts"])
    def test_reused_custodian_detected(self):
        _,new,_=self.history()
        self.assertIn("REUSED_CUSTODIAN_ID",new[1]["retained_conflicts"])
    def test_reused_retrieval_detected(self):
        _,new,_=self.history()
        self.assertIn("REUSED_RETRIEVAL_ID",new[1]["retained_conflicts"])
    def test_acquisition_nonce_replay_detected(self):
        _,new,_=self.history()
        self.assertIn("REPLAYED_ACQUISITION_NONCE",new[1]["retained_conflicts"])
    def test_reintroduced_payload_detected(self):
        _,new,_=self.history()
        self.assertIn("REINTRODUCED_SIGNED_PAYLOAD",new[1]["retained_conflicts"])
    def test_signer_reuse_detected(self):
        _,new,_=self.history()
        self.assertIn("REUSED_SIGNER_PIN",new[1]["retained_conflicts"])
    def test_signed_nonce_replay_detected(self):
        _,new,_=self.history()
        self.assertIn("REPLAYED_SIGNED_NONCE",new[1]["retained_conflicts"])
    def test_upstream_stale_conflict_retained(self):
        old,_,_=self.history()
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",old[0]["retained_conflicts"])
    def test_upstream_fork_conflict_retained(self):
        old,_,_=self.history()
        self.assertIn("DIFFERENT_OBSERVED_HIGHWATER_HEADS",
                      old[0]["retained_conflicts"])
    def test_rotated_identity_shared_ancestry(self):
        old,new,report=self.history()
        rotated=copy.deepcopy(report)
        for i,c in enumerate(rotated["retained_copies"]):
            c["custodian_id"]="rotated-"+str(i)
            c["retrieval_id"]="rotated-retrieval-"+str(i)
            c["acquisition_nonce_sha256"]=h("rotated-acquisition-"+str(i))
        third=append(new,rotated)
        self.assertIn("REUSED_CUSTODY_ANCESTRY",
                      third[-1]["retained_conflicts"])
    def test_signed_audit_still_hold(self):
        result=check(self.signed_history())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["historic_custody_quarantine_retained"])
        self.assertFalse(result["independent_external_custody_verified"])
        self.assertFalse(result["release_authorized"])
    def test_deterministic_signed_audit(self):
        args=self.signed_history()
        self.assertEqual(check(args),check(args))
    def test_deterministic_append(self):
        old,_,report=self.history()
        self.assertEqual(append(old,report),append(old,report))
    def test_rollback_rejected(self):
        self.reject(lambda a:a.__setitem__(1,[]))
    def test_same_history_rejected(self):
        self.reject(lambda a:a.__setitem__(1,a[0]))
    def test_old_row_rewrite_rejected(self):
        self.reject(lambda a:a[1][0]["observation"]["retained_copies"][0].update(
            custodian_id="rewritten"))
    def test_erased_prior_conflicts_rejected(self):
        self.reject(lambda a:a[1][0]["retained_conflicts"].clear())
    def test_erased_current_conflicts_rejected(self):
        self.reject(lambda a:a[1][-1]["retained_conflicts"].clear())
    def test_bad_signature_rejected(self):
        self.reject(lambda a:a[3].update(signature="forged"))
    def test_bad_prior_signature_rejected(self):
        self.reject(lambda a:a[2].update(signature="forged"))
    def test_signer_replay_rejected(self):
        self.reject(lambda a:a[3].update(signer_pin=a[2]["signer_pin"]))
    def test_signature_nonce_replay_rejected(self):
        self.reject(lambda a:a[3].update(nonce_sha256=a[2]["nonce_sha256"]))
    def test_history_digest_forgery_rejected(self):
        self.reject(lambda a:a[3]["payload"].update(history_sha256="f"*64))
    def test_conflicts_digest_forgery_rejected(self):
        self.reject(lambda a:a[3]["payload"].update(
            retained_conflicts_sha256="f"*64))
    def test_custody_promotion_rejected(self):
        self.reject(lambda a:a[3]["payload"].update(
            independent_external_custody_verified=True))
    def test_release_promotion_rejected(self):
        self.reject(lambda a:a[3]["payload"].update(release_authorized=True))
    def test_false_upstream_authority_rejected(self):
        report=self.case()
        report["release_authorized"]=True
        with self.assertRaises(ValueError):append([],report)
    def test_missing_upstream_fork_rejected(self):
        report=self.case()
        report["retained_conflicts"].remove("DIFFERENT_OBSERVED_HIGHWATER_HEADS")
        with self.assertRaises(ValueError):append([],report)
    def test_bounded_capacity_without_overwrite(self):
        import custody_audit_continuity_rust121 as module
        old,_,report=self.history()
        limit=module.LIMIT
        try:
            module.LIMIT=1
            with self.assertRaises(ValueError):append(old,report)
        finally:
            module.LIMIT=limit
        self.assertEqual(len(old),1)
    def test_inputs_not_mutated(self):
        old,_,report=self.history()
        before=copy.deepcopy((old,report))
        append(old,report)
        self.assertEqual((old,report),before)

if __name__=="__main__":
    unittest.main()
