import copy
import hashlib
import unittest

from test_external_witness_highwater_rust114 import make, check
from external_custody_quarantine_rust115 import (
    append, audit, validate, highwater, missing, HOLD, ZERO, digest)

def h(s):return hashlib.sha256(s.encode()).hexdigest()

def fixture():
    temp,previous,current,copies=make()
    return temp,check(previous,current,copies)

def signed(ledger,i):
    pin,nonce=h("custody-highwater-signer-"+str(i)),h("custody-highwater-nonce-"+str(i))
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock",
            "signature":"signed:"+pin,
            "payload":highwater(ledger,pin,nonce)}

def verify_mock(key,signature,pin,payload):
    if signature!="signed:"+pin:raise ValueError("mock signature invalid")
    return h(signature)

def run(p):return audit(*p,verifier=verify_mock)

class ExternalCustodyQuarantineRUST115(unittest.TestCase):
    def case(self):
        temp,report=fixture()
        self.addCleanup(temp.cleanup)
        return report
    def history(self):
        report=self.case()
        old=append([],report)
        new=append(old,report)
        return old,new,report
    def signed_history(self):
        old,new,_=self.history()
        return [old,new,signed(old,1),signed(new,2)]
    def reject_signed(self,change):
        p=self.signed_history()
        change(p)
        with self.assertRaises((ValueError,KeyError,TypeError)):
            run(p)
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
            "HOLD_MISSING_SIGNED_EXTERNAL_CUSTODY_QUARANTINE")
    def test_empty_head(self):
        self.assertEqual(validate([]),ZERO)
    def test_initial_epoch(self):
        old,_,_=self.history()
        self.assertEqual(old[0]["index"],0)
        self.assertEqual(old[0]["previous_sha256"],ZERO)
    def test_replayed_report_preserved(self):
        _,new,_=self.history()
        self.assertIn("REPLAYED_EXTERNAL_CUSTODY_REPORT",
                      new[-1]["retained_conflicts"])
    def test_reused_custody_ancestry_preserved(self):
        _,new,_=self.history()
        self.assertIn("REUSED_CUSTODY_ANCESTRY",
                      new[-1]["retained_conflicts"])
    def test_reused_custodian_preserved(self):
        _,new,_=self.history()
        self.assertIn("REUSED_CUSTODIAN_ID",new[-1]["retained_conflicts"])
    def test_repeated_retrieval_preserved(self):
        _,new,_=self.history()
        self.assertIn("REUSED_RETRIEVAL_ID",new[-1]["retained_conflicts"])
    def test_replayed_nonce_preserved(self):
        _,new,_=self.history()
        self.assertIn("REPLAYED_ACQUISITION_NONCE",
                      new[-1]["retained_conflicts"])
    def test_highwater_bytes_reintroduced_detected(self):
        _,new,_=self.history()
        self.assertIn("REINTRODUCED_SIGNED_HIGHWATER_BYTES",
                      new[-1]["retained_conflicts"])
    def test_signer_reuse_detected(self):
        _,new,_=self.history()
        self.assertIn("REUSED_SIGNER_PIN",new[-1]["retained_conflicts"])
    def test_old_conflicts_retained(self):
        old,new,_=self.history()
        self.assertEqual(old,new[:len(old)])
        self.assertTrue(new[-1]["observation"]["upstream_conflicts"])
    def test_rotation_preserves_shared_ancestry(self):
        old,new,report=self.history()
        revised=copy.deepcopy(report)
        for i,c in enumerate(revised["copies"]):
            c["custodian_id"]="rotated-"+str(i)
            c["retrieval_id"]="rotated-run-"+str(i)
            c["acquisition_nonce_sha256"]=h("rotated-nonce-"+str(i))
        later=append(new,revised)
        self.assertIn("REUSED_CUSTODY_ANCESTRY",
                      later[-1]["retained_conflicts"])
    def test_signed_hold_and_exclusions(self):
        result=run(self.signed_history())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["quarantine_history_retained"])
        self.assertFalse(result["release_authorized"])
    def test_deterministic_append(self):
        old,_,report=self.history()
        self.assertEqual(append(old,report),append(old,report))
    def test_deterministic_signature_audit(self):
        parts=self.signed_history()
        self.assertEqual(run(parts),run(parts))
    def test_rollback_refused(self):
        self.reject_signed(lambda p:p.__setitem__(1,[]))
    def test_unchanged_history_refused(self):
        self.reject_signed(lambda p:p.__setitem__(1,p[0]))
    def test_previous_row_edit_refused(self):
        self.reject_signed(lambda p:p[1][0]["observation"]["copies"][0].update(
            custodian_id="rewritten"))
    def test_erased_conflict_refused(self):
        self.reject_signed(lambda p:p[1][-1].update(retained_conflicts=[]))
    def test_old_signature_forgery_refused(self):
        self.reject_signed(lambda p:p[2].update(signature="bad"))
    def test_new_signature_forgery_refused(self):
        self.reject_signed(lambda p:p[3].update(signature="bad"))
    def test_conflict_digest_forgery_refused(self):
        self.reject_signed(lambda p:p[3]["payload"].update(
            all_conflicts_sha256="f"*64))
    def test_signer_replay_refused(self):
        self.reject_signed(lambda p:p[3].update(signer_pin=p[2]["signer_pin"]))
    def test_signed_nonce_replay_refused(self):
        self.reject_signed(lambda p:p[3].update(nonce_sha256=p[2]["nonce_sha256"]))
    def test_release_promotion_refused(self):
        self.reject_signed(lambda p:p[3]["payload"].update(release_authorized=True))
    def test_external_custody_promotion_refused(self):
        self.reject_signed(lambda p:p[3]["payload"].update(
            independent_external_custody_verified=True))
    def test_false_global_latest_refused(self):
        self.reject_signed(lambda p:p[3]["payload"].update(
            global_latest_authenticated=True))
    def test_bound_capacity_refused_without_overwrite(self):
        import external_custody_quarantine_rust115 as m
        old,_,report=self.history()
        prior=m.MAX_ROWS
        try:
            m.MAX_ROWS=1
            with self.assertRaises(ValueError):append(old,report)
        finally:m.MAX_ROWS=prior
        self.assertEqual(len(old),1)
    def test_no_input_mutation(self):
        old,_,report=self.history()
        before=copy.deepcopy((old,report))
        append(old,report)
        self.assertEqual((old,report),before)

if __name__=="__main__":
    unittest.main()
