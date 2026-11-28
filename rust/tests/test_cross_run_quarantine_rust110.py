import copy
import hashlib
import unittest

from test_signed_quarantine_highwater_rust109 import fixture, verify_mock
from external_floor_quarantine_rust108 import append as append_floor
from signed_quarantine_highwater_rust109 import checkpoint
from cross_run_quarantine_rust110 import (
    append, audit, validate_ledger, missing, HOLD, DOMAIN, ZERO, hash_obj)

def h(x):return hashlib.sha256(x.encode()).hexdigest()

def signing(history,i):
    pin=h("run-signer-"+str(i)); nonce=h("signed-nonce-"+str(i))
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock-key",
            "signature":"signed:"+pin,
            "payload":checkpoint(history,pin,nonce)}

def claim(signed,i):
    return {"phase":"RUST-110","domain":DOMAIN,"run_id":"run-"+str(i),
            "run_nonce_sha256":h("run-nonce-"+str(i)),
            "signed_payload_sha256":hash_obj(signed["payload"]),
            "custody":{k:h(k+"-"+str(i)) for k in
                      ("controller","operator","root","acquisition")},
            "independent_custody_verified":False,
            "release_authorized":False,"fork_selected":False}

def sample():
    temp,parts=fixture()
    previous,current=parts[:2]
    signed1=signing(previous,1);signed2=signing(current,2)
    c1,c2=claim(signed1,1),claim(signed2,2)
    return temp,previous,current,signed1,signed2,c1,c2

def add(ledger,history,signed,claim):
    return append(ledger,history,signed,claim,verifier=verify_mock)

class CrossRunQuarantineRUST110(unittest.TestCase):
    def case(self):
        temp,old,new,s1,s2,c1,c2=sample()
        self.addCleanup(temp.cleanup)
        return old,new,s1,s2,c1,c2
    def history(self):
        old,new,s1,s2,c1,c2=self.case()
        first=add([],old,s1,c1)
        second=add(first,new,s2,c2)
        return first,second,old,new,s1,s2,c1,c2
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_CROSS_RUN_SIGNED_QUARANTINE_CUSTODY")
    def test_empty_head(self):
        self.assertEqual(validate_ledger([]),ZERO)
    def test_first_run(self):
        first,*_=self.history()
        self.assertEqual(first[0]["previous_sha256"],ZERO)
    def test_second_run_extends(self):
        first,second,*_=self.history()
        self.assertEqual(second[:len(first)],first)
    def test_cross_run_audit_remains_hold(self):
        first,second,*_=self.history()
        result=audit(first,second)
        self.assertEqual(result["status"],HOLD)
        self.assertFalse(result["independent_external_custody_verified"])
        self.assertFalse(result["release_authorized"])
    def test_historical_exclusions_retained(self):
        first,second,*_=self.history()
        self.assertEqual(len(first[0]["observation"]["historical_exclusions"]),1)
        self.assertEqual(len(second[1]["observation"]["historical_exclusions"]),2)
    def test_replayed_run_detected(self):
        first,second,old,new,s1,s2,c1,c2=self.history()
        third=add(second,new,s2,c2)
        self.assertIn("REUSED_RUN_ID",third[-1]["cross_run_conflicts"])
        self.assertIn("REUSED_SIGNED_PAYLOAD",third[-1]["cross_run_conflicts"])
    def test_replayed_signature_receipt(self):
        first,second,old,new,s1,s2,c1,c2=self.history()
        third=add(second,new,s2,c2)
        self.assertIn("REUSED_SIGNATURE_RECEIPT",third[-1]["cross_run_conflicts"])
    def test_replayed_nonce_detected(self):
        first,second,old,new,s1,s2,c1,c2=self.history()
        third=add(second,new,s2,c2)
        self.assertIn("REPLAYED_RUN_NONCE",third[-1]["cross_run_conflicts"])
    def test_shared_controller_ancestry(self):
        self.shared("controller")
    def test_shared_operator_ancestry(self):
        self.shared("operator")
    def test_shared_root_ancestry(self):
        self.shared("root")
    def test_shared_acquisition_ancestry(self):
        self.shared("acquisition")
    def shared(self,k):
        old,new,s1,s2,c1,c2=self.case()
        c2["custody"][k]=c1["custody"][k]
        first=add([],old,s1,c1)
        second=add(first,new,s2,c2)
        self.assertIn("SHARED_"+k.upper()+"_ANCESTRY",
                      second[-1]["cross_run_conflicts"])
    def test_stale_reintroduced_epoch(self):
        first,second,old,new,s1,s2,c1,c2=self.history()
        third=add(second,old,s1,c1)
        self.assertIn("STALE_REINTRODUCED_EPOCH",third[-1]["cross_run_conflicts"])
    def test_same_epoch_repeated(self):
        first,second,old,new,s1,s2,c1,c2=self.history()
        third=add(second,new,s2,c2)
        self.assertIn("REPEATED_HIGHWATER_AT_SAME_EPOCH",
                      third[-1]["cross_run_conflicts"])
    def test_corrupt_signature_rejected(self):
        old,new,s1,s2,c1,c2=self.case()
        s2["signature"]="forged"
        with self.assertRaises(ValueError):add([],new,s2,c2)
    def test_wrong_receipt_binding_rejected(self):
        old,new,s1,s2,c1,c2=self.case()
        c2["signed_payload_sha256"]="f"*64
        with self.assertRaises(ValueError):add([],new,s2,c2)
    def test_unearned_release_rejected(self):
        old,new,s1,s2,c1,c2=self.case()
        c2["release_authorized"]=True
        with self.assertRaises(ValueError):add([],new,s2,c2)
    def test_missing_ancestry_rejected(self):
        old,new,s1,s2,c1,c2=self.case()
        c2["custody"].pop("root")
        with self.assertRaises(ValueError):add([],new,s2,c2)
    def test_rewrite_prior_event_rejected(self):
        first,second,*_=self.history()
        second[0]["observation"]["history_head_sha256"]="f"*64
        with self.assertRaises(ValueError):validate_ledger(second)
    def test_erase_retained_conflict_rejected(self):
        first,second,old,new,s1,s2,c1,c2=self.history()
        third=add(second,new,s2,c2)
        third[-1]["cross_run_conflicts"]=[]
        with self.assertRaises(ValueError):validate_ledger(third)
    def test_erase_exclusion_record_rejected(self):
        first,second,*_=self.history()
        second[1]["observation"]["historical_exclusions"].pop()
        with self.assertRaises(ValueError):validate_ledger(second)
    def test_rollback_rejected(self):
        first,second,*_=self.history()
        with self.assertRaises(ValueError):audit(second,first)
    def test_same_history_refused(self):
        first,second,*_=self.history()
        with self.assertRaises(ValueError):audit(second,second)
    def test_deterministic_replay(self):
        first,second,old,new,s1,s2,c1,c2=self.history()
        self.assertEqual(add(second,new,s2,c2),add(second,new,s2,c2))
    def test_no_input_mutation(self):
        old,new,s1,s2,c1,c2=self.case()
        before=copy.deepcopy((old,new,s1,s2,c1,c2))
        add([],old,s1,c1)
        self.assertEqual((old,new,s1,s2,c1,c2),before)

if __name__=="__main__": unittest.main()
