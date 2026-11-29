"""RUST-136 external acquisition observation replay and independence tests."""
import copy
import hashlib
import unittest
from test_external_acquisition_observation_rust135 import sample as sample135
from external_acquisition_observation_rust135 import assess as assess135
from external_observation_replay_rust136 import (
    ZERO, HOLD, REQUIRED, append, validate, checkpoint, audit, missing)

def h(text):
    return hashlib.sha256(text.encode()).hexdigest()

def fixture():
    temp,history,claims=sample135()
    return temp,assess135(history,claims)

def signed(history,index):
    pin=h("rust136-signing-pin-"+str(index))
    nonce=h("rust136-signing-nonce-"+str(index))
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock",
            "signature":"signed:"+pin,
            "payload":checkpoint(history,pin,nonce)}

def mock(pub,signature,pin,payload):
    if signature!="signed:"+pin:
        raise ValueError("mock signature invalid")
    return h(signature)

def run(args):
    return audit(*args,verifier=mock)

class ExternalObservationReplayRUST136(unittest.TestCase):
    def report(self):
        temp,report=fixture()
        self.addCleanup(temp.cleanup)
        return report
    def histories(self):
        observed=self.report()
        previous=append([],observed)
        current=append(previous,observed)
        return previous,current,observed
    def signed_case(self):
        before,after,_=self.histories()
        return [before,after,signed(before,1),signed(after,2)]
    def reject(self,modify):
        args=self.signed_case()
        modify(args)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            run(args)
    def test_missing_evidence_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_EXTERNAL_OBSERVATION_REPLAY_EVIDENCE")
    def test_zero_head(self):
        self.assertEqual(validate([]),ZERO)
    def test_first_entry_binds_zero(self):
        previous,_,_=self.histories()
        self.assertEqual(previous[0]["previous_sha256"],ZERO)
    def test_prefix_unchanged(self):
        previous,current,_=self.histories()
        self.assertEqual(current[:len(previous)],previous)
    def test_repeat_report_detected(self):
        _,current,_=self.histories()
        self.assertIn("REPLAYED_EXTERNAL_OBSERVATION_REPORT",
                      current[-1]["retained_conflicts"])
    def test_repeat_signed_head_detected(self):
        _,current,_=self.histories()
        self.assertIn("REPEATED_SOURCE_HIGHWATER",
                      current[-1]["retained_conflicts"])
    def test_repeat_provider_detected(self):
        _,current,_=self.histories()
        self.assertIn("REUSED_PROVIDER_ID",current[-1]["retained_conflicts"])
    def test_repeat_retrieval_detected(self):
        _,current,_=self.histories()
        self.assertIn("REUSED_RETRIEVAL_ID",current[-1]["retained_conflicts"])
    def test_repeat_acquisition_nonce_detected(self):
        _,current,_=self.histories()
        self.assertIn("REPLAYED_ACQUISITION_NONCE",
                      current[-1]["retained_conflicts"])
    def test_repeat_challenge_nonce_detected(self):
        _,current,_=self.histories()
        self.assertIn("REPLAYED_CHALLENGE_NONCE",
                      current[-1]["retained_conflicts"])
    def test_duplicate_retrieval_bytes_detected(self):
        _,current,_=self.histories()
        self.assertIn("REPLAYED_RETRIEVAL_BYTES",
                      current[-1]["retained_conflicts"])
    def test_repeat_receipt_detected(self):
        _,current,_=self.histories()
        self.assertIn("REPLAYED_OBSERVATION_RECEIPT",
                      current[-1]["retained_conflicts"])
    def test_shared_ancestry_detected(self):
        _,current,_=self.histories()
        self.assertIn("SHARED_CUSTODY_ANCESTRY",
                      current[-1]["retained_conflicts"])
    def test_upstream_common_source_retained(self):
        previous,_,_=self.histories()
        self.assertIn("COMMON_SIGNED_HIGHWATER_ANCESTRY",
                      previous[0]["retained_conflicts"])
    def test_rotated_provider_preserves_shared_source(self):
        before,current,report=self.histories()
        newer=copy.deepcopy(report)
        for i,claim in enumerate(newer["retained_observations"]):
            claim["provider_id"]="rotated-provider-"+str(i)
            claim["retrieval_id"]="rotated-retrieval-"+str(i)
            claim["acquisition_nonce_sha256"]=h("rotated-acquisition-"+str(i))
        latest=append(current,newer)
        self.assertIn("SHARED_CUSTODY_ANCESTRY",
                      latest[-1]["retained_conflicts"])
        self.assertIn("REPLAYED_RETRIEVAL_BYTES",
                      latest[-1]["retained_conflicts"])
    def test_independence_requirements_explicit(self):
        result=run(self.signed_case())
        self.assertEqual(result["unmet_independence_requirements"],list(REQUIRED))
        self.assertFalse(result["independent_external_custody_verified"])
    def test_signed_highwater_stays_hold(self):
        result=run(self.signed_case())
        self.assertEqual(result["status"],HOLD)
        self.assertFalse(result["fork_selected"])
        self.assertFalse(result["release_authorized"])
    def test_deterministic_append(self):
        previous,_,report=self.histories()
        self.assertEqual(append(previous,report),append(previous,report))
    def test_deterministic_audit(self):
        args=self.signed_case()
        self.assertEqual(run(args),run(args))
    def test_rollback_rejected(self):
        self.reject(lambda a:a.__setitem__(1,[]))
    def test_nonadvancing_history_rejected(self):
        self.reject(lambda a:a.__setitem__(1,a[0]))
    def test_prior_history_rewrite_rejected(self):
        self.reject(lambda a:a[1][0]["observation"]["claimed_observations"][0].update(
            provider_id="altered"))
    def test_historical_conflicts_erasure_rejected(self):
        self.reject(lambda a:a[1][0]["retained_conflicts"].clear())
    def test_current_conflicts_erasure_rejected(self):
        self.reject(lambda a:a[1][-1]["retained_conflicts"].clear())
    def test_prior_signature_forgery_rejected(self):
        self.reject(lambda a:a[2].update(signature="forged"))
    def test_new_signature_forgery_rejected(self):
        self.reject(lambda a:a[3].update(signature="forged"))
    def test_signed_history_digest_tamper_rejected(self):
        self.reject(lambda a:a[3]["payload"].update(history_sha256="f"*64))
    def test_signed_conflict_digest_tamper_rejected(self):
        self.reject(lambda a:a[3]["payload"].update(retained_conflicts_sha256="f"*64))
    def test_signer_pin_reuse_rejected(self):
        self.reject(lambda a:a[3].update(signer_pin=a[2]["signer_pin"]))
    def test_signed_nonce_reuse_rejected(self):
        self.reject(lambda a:a[3].update(nonce_sha256=a[2]["nonce_sha256"]))
    def test_false_custody_claim_rejected(self):
        self.reject(lambda a:a[3]["payload"].update(
            independent_external_custody_verified=True))
    def test_false_fork_selection_rejected(self):
        self.reject(lambda a:a[3]["payload"].update(fork_selected=True))
    def test_false_release_rejected(self):
        self.reject(lambda a:a[3]["payload"].update(release_authorized=True))
    def test_upstream_promotion_rejected(self):
        report=self.report()
        report["release_authorized"]=True
        with self.assertRaises(ValueError):
            append([],report)
    def test_upstream_fork_erasure_rejected(self):
        report=self.report()
        report["retained_conflicts"].remove("COMMON_SIGNED_HIGHWATER_ANCESTRY")
        with self.assertRaises(ValueError):
            append([],report)
    def test_no_input_mutation(self):
        previous,_,report=self.histories()
        frozen=copy.deepcopy((previous,report))
        append(previous,report)
        self.assertEqual((previous,report),frozen)
    def test_bounded_capacity_blocks_overwrite(self):
        import external_observation_replay_rust136 as module
        previous,_,report=self.histories()
        limit=module.LIMIT
        try:
            module.LIMIT=1
            with self.assertRaises(ValueError):
                append(previous,report)
        finally:
            module.LIMIT=limit
        self.assertEqual(len(previous),1)

if __name__=="__main__":
    unittest.main()
