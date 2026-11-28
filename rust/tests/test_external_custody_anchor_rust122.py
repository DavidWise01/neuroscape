"""RUST-122 signed external custody anchor parity and provenance regressions."""
import base64
import copy
import hashlib
import unittest

from rotation_rust022 import canonical
from test_custody_audit_continuity_rust121 import fixture, signing, verify_mock
from custody_audit_continuity_rust121 import append
from external_custody_anchor_rust122 import assess, missing, HOLD, DOMAIN

def h(s):
    return hashlib.sha256(s.encode()).hexdigest()

def sample():
    temp,report=fixture()
    prior=append([],report)
    current=append(prior,report)
    copies=[]
    for i,history in enumerate((prior,current)):
        record=signing(history,i+1)
        raw=canonical(record["payload"])
        copies.append({
            "domain":DOMAIN,"signed_highwater":record,
            "payload_base64":base64.b64encode(raw).decode("ascii"),
            "payload_sha256":hashlib.sha256(raw).hexdigest(),
            "custodian_id":"custodian-"+str(i),
            "retrieval_id":"acquire-"+str(i),
            "acquisition_nonce_sha256":h("anchor-acquisition-"+str(i)),
            "custody_ancestry":{key:h(key+"-"+str(i)) for key in (
                "controller","signer","root","network","acquisition")},
            "independent_custody_verified":False,
            "fork_selected":False,"release_authorized":False})
    return temp,[prior,current,copies]

def run(args):
    return assess(*args,verifier=verify_mock)

class ExternalCustodyAnchorRUST122(unittest.TestCase):
    def case(self):
        tmp,args=sample()
        self.addCleanup(tmp.cleanup)
        return args
    def reject(self,change):
        args=self.case()
        change(args)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            run(args)
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_EXTERNAL_SIGNED_CUSTODY_ANCHORS")
    def test_parity_is_not_external_custody(self):
        result=run(self.case())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["locally_verified_signed_byte_parity"])
        self.assertFalse(result["external_channels_authenticated"])
        self.assertFalse(result["release_authorized"])
        self.assertFalse(result["fork_selected"])
    def test_deterministic_observation(self):
        args=self.case()
        self.assertEqual(run(args),run(args))
    def test_stale_head_retained(self):
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",
                      run(self.case())["retained_conflicts"])
    def test_competing_heads_retained(self):
        self.assertIn("COMPETING_OBSERVED_HIGHWATER_HEADS",
                      run(self.case())["retained_conflicts"])
    def test_conflict_digests_retained(self):
        self.assertIn("DIVERGENT_RETAINED_CONFLICT_HISTORY",
                      run(self.case())["retained_conflicts"])
    def test_reused_custodian_flagged(self):
        args=self.case()
        args[2][1]["custodian_id"]=args[2][0]["custodian_id"]
        self.assertIn("REUSED_CUSTODIAN_ID",run(args)["retained_conflicts"])
    def test_repeated_retrieval_flagged(self):
        args=self.case()
        args[2][1]["retrieval_id"]=args[2][0]["retrieval_id"]
        self.assertIn("REUSED_RETRIEVAL_ID",run(args)["retained_conflicts"])
    def test_replayed_acquisition_nonce_flagged(self):
        args=self.case()
        args[2][1]["acquisition_nonce_sha256"]=args[2][0]["acquisition_nonce_sha256"]
        self.assertIn("REPLAYED_ACQUISITION_NONCE",run(args)["retained_conflicts"])
    def shared(self,key):
        args=self.case()
        args[2][1]["custody_ancestry"][key]=args[2][0]["custody_ancestry"][key]
        self.assertIn("SHARED_"+key.upper()+"_ANCESTRY",
                      run(args)["retained_conflicts"])
    def test_shared_controller(self):self.shared("controller")
    def test_shared_signer(self):self.shared("signer")
    def test_shared_root(self):self.shared("root")
    def test_shared_network(self):self.shared("network")
    def test_shared_acquisition(self):self.shared("acquisition")
    def test_malformed_base64_rejected(self):
        self.reject(lambda args:args[2][0].update(payload_base64="!notbase64"))
    def test_payload_byte_substitution_rejected(self):
        self.reject(lambda args:args[2][1].update(
            payload_base64=base64.b64encode(b"not a signed checkpoint").decode()))
    def test_digest_mismatch_rejected(self):
        self.reject(lambda args:args[2][0].update(payload_sha256="f"*64))
    def test_signature_forgery_rejected(self):
        self.reject(lambda args:args[2][1]["signed_highwater"].update(
            signature="forged"))
    def test_signed_history_digest_forgery_rejected(self):
        self.reject(lambda args:args[2][1]["signed_highwater"]["payload"].update(
            history_sha256="f"*64))
    def test_signed_conflicts_digest_forgery_rejected(self):
        self.reject(lambda args:args[2][1]["signed_highwater"]["payload"].update(
            retained_conflicts_sha256="f"*64))
    def test_signed_head_forgery_rejected(self):
        self.reject(lambda args:args[2][0]["signed_highwater"]["payload"].update(
            head_sha256="f"*64))
    def test_history_rollback_rejected(self):
        self.reject(lambda args:args[1].pop())
    def test_history_rewrite_rejected(self):
        self.reject(lambda args:args[1][0]["observation"]["retained_copies"][0].update(
            custodian_id="changed"))
    def test_conflict_erasure_rejected(self):
        self.reject(lambda args:args[1][-1]["retained_conflicts"].clear())
    def test_missing_custody_copy_rejected(self):
        self.reject(lambda args:args[2].pop())
    def test_missing_ancestry_rejected(self):
        self.reject(lambda args:args[2][0]["custody_ancestry"].pop("network"))
    def test_false_independent_custody_rejected(self):
        self.reject(lambda args:args[2][0].update(independent_custody_verified=True))
    def test_false_fork_authorization_rejected(self):
        self.reject(lambda args:args[2][1].update(fork_selected=True))
    def test_false_release_rejected(self):
        self.reject(lambda args:args[2][1].update(release_authorized=True))
    def test_no_input_mutation(self):
        args=self.case()
        frozen=copy.deepcopy(args)
        run(args)
        self.assertEqual(args,frozen)

if __name__=="__main__":
    unittest.main()
