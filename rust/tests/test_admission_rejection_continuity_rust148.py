"""RUST-148 signed rejection continuity and witness promotion regressions."""
import copy
import hashlib
import unittest
from test_independent_retrieval_admission_rust147 import fixture as fixture147
from independent_retrieval_admission_rust147 import append as append147
from admission_rejection_continuity_rust148 import (
    ZERO,HOLD,append,validate,checkpoint,audit,missing)

def h(v):return hashlib.sha256(v.encode()).hexdigest()

def signed(history,i):
    pin=h("rust148-pin-"+str(i))
    nonce=h("rust148-nonce-"+str(i))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock","signature":"signed:"+pin,
            "payload":checkpoint(history,pin,nonce)}

def mock(key,signature,pin,payload):
    if signature!="signed:"+pin:raise ValueError("mock signature forgery")
    return h(signature)

def sample():
    upstream,candidates=fixture147()
    source=append147([],upstream,candidates)
    previous=append([],source)
    current=append(previous,source)
    return previous,current,source

def run(inputs):return audit(*inputs,verifier=mock)

class AdmissionRejectionContinuityRUST148(unittest.TestCase):
    def inputs(self):
        old,new,_=sample()
        return [old,new,signed(old,1),signed(new,2)]
    def reject(self,mutate):
        values=self.inputs();mutate(values)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            run(values)
    def test_missing_evidence_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_SIGNED_REJECTION_CONTINUITY")
    def test_empty_chain_zero(self):self.assertEqual(validate([]),ZERO)
    def test_first_predecessor_zero(self):
        old,_,_=sample()
        self.assertEqual(old[0]["previous_sha256"],ZERO)
    def test_three_rejected_records(self):
        old,_,_=sample()
        self.assertEqual(len(old[0]["observation"]["decisions"]),3)
    def test_all_candidates_rejected(self):
        old,_,_=sample()
        self.assertTrue(all(r["admission_status"]=="REJECT_INDEPENDENT_CUSTODY"
                            for r in old[0]["observation"]["decisions"]))
    def test_reasons_retained(self):
        old,_,_=sample()
        self.assertIn("INDEPENDENT_PROVIDER_SIGNATURE_ABSENT",
                      old[0]["observation"]["decisions"][0]["rejection_reasons"])
    def test_sha_commitment_to_ancestry(self):
        old,_,_=sample()
        self.assertEqual(len(old[0]["observation"]["ancestry_sha256"]),3)
    def test_replay_source_head_detected(self):
        _,new,_=sample()
        self.assertIn("REPLAYED_UPSTREAM_ADMISSION_HEAD",
                      new[-1]["retained_conflicts"])
    def test_replay_refused_receipt_detected(self):
        _,new,_=sample()
        self.assertIn("REINTRODUCED_REFUSED_RECEIPT",
                      new[-1]["retained_conflicts"])
    def test_replay_refused_bytes_detected(self):
        _,new,_=sample()
        self.assertIn("REINTRODUCED_REFUSED_BYTES",
                      new[-1]["retained_conflicts"])
    def test_repeated_candidate_detected(self):
        _,new,_=sample()
        self.assertIn("REINTRODUCED_REFUSED_CANDIDATE",
                      new[-1]["retained_conflicts"])
    def test_shared_ancestry_detected(self):
        _,new,_=sample()
        self.assertIn("SHARED_SOURCE_ANCESTRY",new[-1]["retained_conflicts"])
    def test_shared_controller_detected(self):
        _,new,_=sample()
        self.assertIn("SHARED_CONTROLLER_ANCESTRY",new[-1]["retained_conflicts"])
    def test_shared_acquisition_detected(self):
        _,new,_=sample()
        self.assertIn("SHARED_ACQUISITION_ANCESTRY",
                      new[-1]["retained_conflicts"])
    def test_replayed_nonce_detected(self):
        _,new,_=sample()
        self.assertIn("REPLAYED_ACQUISITION_NONCE",
                      new[-1]["retained_conflicts"])
    def test_same_history_deterministic(self):
        old,_,source=sample()
        self.assertEqual(append(old,source),append(old,source))
    def test_extension_preserves_prefix(self):
        old,new,_=sample()
        self.assertEqual(new[:len(old)],old)
    def test_signed_audit_hold(self):
        result=run(self.inputs())
        self.assertEqual(result["status"],HOLD)
        self.assertEqual(result["independently_admitted_witnesses"],0)
    def test_no_release(self):
        self.assertFalse(run(self.inputs())["release_authorized"])
    def test_no_fork_winner(self):
        self.assertFalse(run(self.inputs())["fork_selected"])
    def test_signed_audit_deterministic(self):
        values=self.inputs()
        self.assertEqual(run(values),run(values))
    def test_historical_rejections_preserved(self):
        self.assertTrue(run(self.inputs())["historical_rejection_evidence_retained"])
    def test_reject_rollback(self):
        self.reject(lambda x:x.__setitem__(1,[]))
    def test_reject_nonadvancing_history(self):
        self.reject(lambda x:x.__setitem__(1,x[0]))
    def test_reject_historical_refusal_erasure(self):
        self.reject(lambda x:x[1][0]["observation"]["decisions"][0][
            "rejection_reasons"].clear())
    def test_reject_refusal_status_promotion(self):
        self.reject(lambda x:x[1][0]["observation"]["decisions"][0].update(
            admission_status="ACCEPT"))
    def test_reject_refusal_ancestry_reclassification(self):
        self.reject(lambda x:x[1][0]["observation"]["decisions"][0][
            "source_ancestry"].update(root="f"*64))
    def test_reject_prior_conflicts_erasure(self):
        self.reject(lambda x:x[1][-1]["retained_conflicts"].clear())
    def test_reject_old_signature_forgery(self):
        self.reject(lambda x:x[2].update(signature="forged"))
    def test_reject_new_signature_forgery(self):
        self.reject(lambda x:x[3].update(signature="forged"))
    def test_reject_history_commitment_change(self):
        self.reject(lambda x:x[3]["payload"].update(history_sha256="f"*64))
    def test_reject_conflicts_commitment_change(self):
        self.reject(lambda x:x[3]["payload"].update(
            retained_conflicts_sha256="f"*64))
    def test_reject_signer_replay(self):
        self.reject(lambda x:x[3].update(signer_pin=x[2]["signer_pin"]))
    def test_reject_nonce_replay(self):
        self.reject(lambda x:x[3].update(nonce_sha256=x[2]["nonce_sha256"]))
    def test_reject_signed_independence_promotion(self):
        self.reject(lambda x:x[3]["payload"].update(
            independent_external_custody_verified=True))
    def test_reject_signed_fork_promotion(self):
        self.reject(lambda x:x[3]["payload"].update(fork_selected=True))
    def test_reject_upstream_witness_promotion(self):
        old,new,source=sample()
        source[0]["observation"]["decisions"][0]["admission_status"]="ACCEPT"
        with self.assertRaises(ValueError):append(new,source)
    def test_reject_upstream_rejection_erase(self):
        old,new,source=sample()
        source[0]["observation"]["decisions"][0]["rejection_reasons"].clear()
        with self.assertRaises(ValueError):append(new,source)
    def test_immutable_input_objects(self):
        old,_,source=sample()
        frozen=copy.deepcopy((old,source))
        append(old,source)
        self.assertEqual((old,source),frozen)
    def test_capacity_blocks_overwrite(self):
        import admission_rejection_continuity_rust148 as module
        old,_,source=sample()
        cap=module.CAP
        try:
            module.CAP=1
            with self.assertRaises(ValueError):append(old,source)
        finally:module.CAP=cap
        self.assertEqual(len(old),1)

if __name__=="__main__":unittest.main()
