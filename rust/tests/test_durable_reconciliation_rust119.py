"""RUST-119 durable reconciliation and signed highwater regressions."""
import copy
import hashlib
import unittest
from test_cross_custodian_reconciliation_rust118 import sample,run as run118
from durable_reconciliation_rust119 import (
    append,validate,checkpoint,audit,missing,HOLD,ZERO,digest)

def h(s):
    return hashlib.sha256(s.encode()).hexdigest()

def fixture():
    tmp,args=sample()
    return tmp,run118(args)

def sign(ledger,i):
    pin=h("rust119-signer-"+str(i))
    nonce=h("rust119-nonce-"+str(i))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock","signature":"signed:"+pin,
            "payload":checkpoint(ledger,pin,nonce)}

def mock(pub,sig,pin,raw):
    if sig!="signed:"+pin:
        raise ValueError("bad mocked signature")
    return h(sig)

def run(parts):
    return audit(*parts,verifier=mock)

class DurableReconciliationRUST119(unittest.TestCase):
    def case(self):
        temp,report=fixture()
        self.addCleanup(temp.cleanup)
        return report
    def ledger(self):
        report=self.case()
        first=append([],report)
        second=append(first,report)
        return first,second,report
    def signed_history(self):
        old,new,_=self.ledger()
        return [old,new,sign(old,1),sign(new,2)]
    def reject(self,mutation):
        p=self.signed_history()
        mutation(p)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            run(p)
    def test_missing_is_hold(self):
        self.assertEqual(missing()["status"],
            "HOLD_MISSING_DURABLE_RECONCILIATION_HIGHWATER")
    def test_zero_head(self):
        self.assertEqual(validate([]),ZERO)
    def test_first_append(self):
        first,_,_=self.ledger()
        self.assertEqual(first[0]["previous_sha256"],ZERO)
    def test_prefix_retained(self):
        old,new,_=self.ledger()
        self.assertEqual(new[:len(old)],old)
    def test_replayed_report_detected(self):
        _,new,_=self.ledger()
        self.assertIn("REPLAYED_RECONCILIATION_REPORT",
                      new[-1]["retained_conflicts"])
    def test_shared_ancestry_detected(self):
        _,new,_=self.ledger()
        self.assertIn("SHARED_CUSTODY_ANCESTRY",new[-1]["retained_conflicts"])
    def test_reintroduced_payload_detected(self):
        _,new,_=self.ledger()
        self.assertIn("REINTRODUCED_SIGNED_PAYLOAD",
                      new[-1]["retained_conflicts"])
    def test_reused_custodian_detected(self):
        _,new,_=self.ledger()
        self.assertIn("REUSED_CUSTODIAN_ID",new[-1]["retained_conflicts"])
    def test_reused_retrieval_detected(self):
        _,new,_=self.ledger()
        self.assertIn("REUSED_RETRIEVAL_ID",new[-1]["retained_conflicts"])
    def test_reused_nonce_detected(self):
        _,new,_=self.ledger()
        self.assertIn("REPLAYED_ACQUISITION_NONCE",new[-1]["retained_conflicts"])
    def test_reused_signing_pin_detected(self):
        _,new,_=self.ledger()
        self.assertIn("REUSED_SIGNER_PIN",new[-1]["retained_conflicts"])
    def test_upstream_stale_fork_retained(self):
        first,_,_=self.ledger()
        flags=first[0]["retained_conflicts"]
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",flags)
        self.assertIn("DIFFERENT_OBSERVED_HIGHWATER_HEADS",flags)
    def test_rotated_identity_preserves_ancestry(self):
        old,new,report=self.ledger()
        rotated=copy.deepcopy(report)
        for i,item in enumerate(rotated["retained_copies"]):
            item["custodian_id"]="new-custodian-"+str(i)
            item["retrieval_id"]="new-retrieval-"+str(i)
            item["acquisition_nonce_sha256"]=h("new-acquisition-"+str(i))
        third=append(new,rotated)
        self.assertIn("SHARED_CUSTODY_ANCESTRY",
                      third[-1]["retained_conflicts"])
    def test_signed_extension_remains_hold(self):
        result=run(self.signed_history())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["historical_quarantine_retained"])
        self.assertFalse(result["independent_external_custody_verified"])
        self.assertFalse(result["release_authorized"])
    def test_deterministic_append(self):
        old,_,report=self.ledger()
        self.assertEqual(append(old,report),append(old,report))
    def test_deterministic_signed_audit(self):
        p=self.signed_history()
        self.assertEqual(run(p),run(p))
    def test_rollback_rejected(self):
        self.reject(lambda p:p.__setitem__(1,[]))
    def test_same_history_rejected(self):
        self.reject(lambda p:p.__setitem__(1,p[0]))
    def test_prior_row_rewrite_rejected(self):
        self.reject(lambda p:p[1][0]["observation"]["copies"][0].update(
            custodian_id="forged"))
    def test_erased_conflict_rejected(self):
        self.reject(lambda p:p[1][-1].update(retained_conflicts=[]))
    def test_bad_signed_history_hash_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(history_sha256="f"*64))
    def test_bad_signed_conflicts_hash_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(conflicts_sha256="f"*64))
    def test_bad_signature_rejected(self):
        self.reject(lambda p:p[3].update(signature="forged"))
    def test_signer_reuse_rejected(self):
        self.reject(lambda p:p[3].update(signer_pin=p[2]["signer_pin"]))
    def test_nonce_reuse_rejected(self):
        self.reject(lambda p:p[3].update(nonce_sha256=p[2]["nonce_sha256"]))
    def test_release_claim_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(release_authorized=True))
    def test_external_custody_claim_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(
            independent_external_custody_verified=True))
    def test_fork_selection_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(fork_selected=True))
    def test_false_upstream_authority_rejected(self):
        report=self.case()
        report["release_authorized"]=True
        with self.assertRaises(ValueError):append([],report)
    def test_missing_upstream_conflict_rejected(self):
        report=self.case()
        report["retained_conflicts"].remove("STALE_PREDECESSOR_HIGHWATER")
        with self.assertRaises(ValueError):append([],report)
    def test_capacity_blocks_without_overwrite(self):
        import durable_reconciliation_rust119 as m
        old,_,report=self.ledger()
        original=m.LIMIT
        try:
            m.LIMIT=1
            with self.assertRaises(ValueError):append(old,report)
        finally:m.LIMIT=original
        self.assertEqual(len(old),1)
    def test_no_input_mutation(self):
        old,_,report=self.ledger()
        before=copy.deepcopy((old,report))
        append(old,report)
        self.assertEqual((old,report),before)

if __name__=="__main__":
    unittest.main()
