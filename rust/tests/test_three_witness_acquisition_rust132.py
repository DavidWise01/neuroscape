"""RUST-132 three-witness declared source-ancestry qualification regressions."""
import copy
import hashlib
import unittest
from rotation_rust022 import canonical
from test_witness_acquisition_ledger_rust131 import fixture, issued
from witness_acquisition_ledger_rust131 import append, validate
from three_witness_acquisition_rust132 import (
    DOMAIN,ROOT_FIELDS,AUTHORITY,digest,inspect,missing,HOLD)

def h(text):
    return hashlib.sha256(text.encode()).hexdigest()

def make_receipt(head,i,ancestry=None):
    core={"domain":DOMAIN,
          "witness_id":"witness-"+str(i),
          "session_id":"session-"+str(i),
          "issuer_id":"issuer-"+str(i),
          "challenge_nonce_sha256":h("challenge-"+str(i)),
          "acquisition_nonce_sha256":h("acquisition-"+str(i)),
          "signed_highwater_sha256":head,
          "source_ancestry":ancestry or {key:h(key+"-"+str(i)) for key in ROOT_FIELDS}}
    core.update({key:False for key in AUTHORITY})
    return {**core,"receipt_sha256":digest(core)}

def rebind(receipt):
    receipt["receipt_sha256"]=digest({k:v for k,v in receipt.items()
                                     if k!="receipt_sha256"})

def sample():
    temp,report=fixture()
    ledger=append([],report,issued(report))
    head=validate(ledger)
    receipts=[make_receipt(head,i) for i in range(3)]
    return temp,ledger,receipts

class ThreeWitnessAcquisitionRUST132(unittest.TestCase):
    def case(self):
        temp,history,receipts=sample()
        self.addCleanup(temp.cleanup)
        return history,receipts
    def reject(self,alter):
        history,receipts=self.case()
        alter(history,receipts)
        with self.assertRaises((ValueError,KeyError,TypeError)):
            inspect(history,receipts)
    def test_missing_independent_witness_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_INDEPENDENT_THREE_WITNESS_RECEIPTS")
    def test_three_claimed_roots_still_hold(self):
        hst,claims=self.case()
        result=inspect(hst,claims)
        self.assertEqual(result["status"],HOLD)
        self.assertEqual(result["declared_three_roots"],3)
        self.assertEqual(result["independent_roots_verified"],0)
        self.assertFalse(result["release_authorized"])
    def test_three_distinct_claimed_ancestries_not_independent_proof(self):
        hist,receipts=self.case()
        result=inspect(hist,receipts)
        self.assertFalse(result["independent_external_custody_verified"])
        self.assertFalse(result["globally_authenticated_latest"])
    def test_same_underlying_highwater_detected(self):
        history,receipts=self.case()
        self.assertIn("COMMON_SIGNED_HIGHWATER_ANCESTRY",
                      inspect(history,receipts)["retained_conflicts"])
    def test_repeat_witness_id_detected(self):
        hist,recs=self.case()
        recs[1]["witness_id"]=recs[0]["witness_id"];rebind(recs[1])
        self.assertIn("REUSED_WITNESS_ID",inspect(hist,recs)["retained_conflicts"])
    def test_repeat_session_detected(self):
        hist,recs=self.case()
        recs[1]["session_id"]=recs[0]["session_id"];rebind(recs[1])
        self.assertIn("REUSED_ACQUISITION_SESSION",inspect(hist,recs)["retained_conflicts"])
    def test_repeat_issuer_detected(self):
        hist,recs=self.case()
        recs[1]["issuer_id"]=recs[0]["issuer_id"];rebind(recs[1])
        self.assertIn("SHARED_DECLARED_ISSUER",inspect(hist,recs)["retained_conflicts"])
    def test_repeat_challenge_nonce_detected(self):
        hist,recs=self.case()
        recs[1]["challenge_nonce_sha256"]=recs[0]["challenge_nonce_sha256"];rebind(recs[1])
        self.assertIn("REPLAYED_CHALLENGE_NONCE",inspect(hist,recs)["retained_conflicts"])
    def test_repeat_acquisition_nonce_detected(self):
        hist,recs=self.case()
        recs[1]["acquisition_nonce_sha256"]=recs[0]["acquisition_nonce_sha256"];rebind(recs[1])
        self.assertIn("REPLAYED_ACQUISITION_NONCE",inspect(hist,recs)["retained_conflicts"])
    def shared(self,key):
        hist,recs=self.case()
        recs[1]["source_ancestry"][key]=recs[0]["source_ancestry"][key]
        rebind(recs[1])
        self.assertIn("SHARED_"+key.upper()+"_ANCESTRY",
                      inspect(hist,recs)["retained_conflicts"])
    def test_shared_controller(self):self.shared("controller")
    def test_shared_signer(self):self.shared("signer")
    def test_shared_root(self):self.shared("root")
    def test_shared_network(self):self.shared("network")
    def test_shared_acquisition(self):self.shared("acquisition")
    def test_bad_receipt_commitment_rejected(self):
        self.reject(lambda h,r:r[0].update(receipt_sha256="f"*64))
    def test_receipt_payload_mutation_rejected(self):
        self.reject(lambda h,r:r[0].update(witness_id="tampered"))
    def test_mismatched_signed_head_rejected(self):
        def f(h,r):
            r[0]["signed_highwater_sha256"]="f"*64
            rebind(r[0])
        self.reject(f)
    def test_missing_third_witness_rejected(self):
        self.reject(lambda h,r:r.pop())
    def test_fourth_witness_rejected(self):
        self.reject(lambda h,r:r.append(copy.deepcopy(r[0])))
    def test_missing_source_dimension_rejected(self):
        def f(h,r):
            r[1]["source_ancestry"].pop("controller")
            rebind(r[1])
        self.reject(f)
    def test_false_independent_custody_rejected(self):
        def f(h,r):
            r[1]["independent_custody_verified"]=True
            rebind(r[1])
        self.reject(f)
    def test_false_external_acquisition_rejected(self):
        def f(h,r):
            r[0]["externally_acquired"]=True
            rebind(r[0])
        self.reject(f)
    def test_false_fork_selection_rejected(self):
        def f(h,r):
            r[2]["fork_selected"]=True
            rebind(r[2])
        self.reject(f)
    def test_false_recovery_rejected(self):
        def f(h,r):
            r[2]["recovery_authorized"]=True
            rebind(r[2])
        self.reject(f)
    def test_false_release_rejected(self):
        def f(h,r):
            r[1]["release_authorized"]=True
            rebind(r[1])
        self.reject(f)
    def test_history_tamper_rejected(self):
        self.reject(lambda h,r:h[0]["observation"]["issued"][0].update(
            session_id="altered"))
    def test_history_fork_erasure_rejected(self):
        self.reject(lambda h,r:h[0]["retained_conflicts"].clear())
    def test_wrong_receipt_domain_rejected(self):
        def f(h,r):
            r[0]["domain"]="other-domain";rebind(r[0])
        self.reject(f)
    def test_no_input_mutation(self):
        hst,recs=self.case()
        prior=copy.deepcopy((hst,recs))
        inspect(hst,recs)
        self.assertEqual((hst,recs),prior)
    def test_deterministic_results(self):
        hst,recs=self.case()
        self.assertEqual(inspect(hst,recs),inspect(hst,recs))

if __name__=="__main__":
    unittest.main()
