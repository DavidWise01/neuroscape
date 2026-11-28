"""RUST-124 signed fork custody audit adversarial tests."""
import base64
import copy
import hashlib
import unittest
from rotation_rust022 import canonical
from test_external_anchor_continuity_rust123 import fixture,sign,mock
from external_anchor_continuity_rust123 import append
from signed_fork_custody_audit_rust124 import assess,missing,HOLD,DOMAIN

def h(value):
    return hashlib.sha256(value.encode()).hexdigest()

def sample():
    temp,report=fixture()
    previous=append([],report)
    current=append(previous,report)
    claims=[]
    for i,history in enumerate((previous,current)):
        signed=sign(history,i+1)
        raw=canonical(signed["payload"])
        claims.append({
            "domain":DOMAIN,"signed_highwater":signed,
            "payload_base64":base64.b64encode(raw).decode("ascii"),
            "payload_sha256":hashlib.sha256(raw).hexdigest(),
            "custodian_id":"custodian-"+str(i),
            "retrieval_id":"retrieval-"+str(i),
            "acquisition_nonce_sha256":h("acquire-"+str(i)),
            "custody_ancestry":{k:h(k+"-"+str(i)) for k in (
                "controller","signer","root","network","acquisition")},
            "independent_custody_verified":False,"fork_selected":False,
            "release_authorized":False})
    return temp,[previous,current,claims]

def run(args):
    return assess(*args,verifier=mock)

class SignedForkCustodyRUST124(unittest.TestCase):
    def case(self):
        temp,args=sample()
        self.addCleanup(temp.cleanup)
        return args
    def reject(self,change):
        args=self.case()
        change(args)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            run(args)
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_EXTERNAL_SIGNED_FORK_CUSTODY")
    def test_local_byte_parity_still_hold(self):
        result=run(self.case())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["local_signature_and_byte_parity_verified"])
        self.assertFalse(result["independent_external_custody_verified"])
        self.assertFalse(result["fork_selected"])
        self.assertFalse(result["release_authorized"])
    def test_deterministic(self):
        a=self.case()
        self.assertEqual(run(a),run(a))
    def test_stale_predecessor_retained(self):
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",
                      run(self.case())["retained_conflicts"])
    def test_competing_heads_retained(self):
        self.assertIn("COMPETING_SIGNED_FORK_HEADS",
                      run(self.case())["retained_conflicts"])
    def test_different_fork_history_retained(self):
        self.assertIn("DIFFERENT_RETAINED_FORK_EVIDENCE",
                      run(self.case())["retained_conflicts"])
    def test_custodian_reuse_flagged(self):
        a=self.case()
        a[2][1]["custodian_id"]=a[2][0]["custodian_id"]
        self.assertIn("REUSED_CUSTODIAN_ID",run(a)["retained_conflicts"])
    def test_retrieval_reuse_flagged(self):
        a=self.case()
        a[2][1]["retrieval_id"]=a[2][0]["retrieval_id"]
        self.assertIn("REUSED_RETRIEVAL_ID",run(a)["retained_conflicts"])
    def test_acquisition_nonce_reuse_flagged(self):
        a=self.case()
        a[2][1]["acquisition_nonce_sha256"]=a[2][0]["acquisition_nonce_sha256"]
        self.assertIn("REPLAYED_ACQUISITION_NONCE",run(a)["retained_conflicts"])
    def shared(self,key):
        a=self.case()
        a[2][1]["custody_ancestry"][key]=a[2][0]["custody_ancestry"][key]
        self.assertIn("SHARED_"+key.upper()+"_ANCESTRY",run(a)["retained_conflicts"])
    def test_shared_controller(self):self.shared("controller")
    def test_shared_signer(self):self.shared("signer")
    def test_shared_root(self):self.shared("root")
    def test_shared_network(self):self.shared("network")
    def test_shared_acquisition(self):self.shared("acquisition")
    def test_invalid_base64_rejected(self):
        self.reject(lambda a:a[2][0].update(payload_base64="!"))
    def test_wrong_bytes_rejected(self):
        self.reject(lambda a:a[2][0].update(
            payload_base64=base64.b64encode(b"substitution").decode()))
    def test_wrong_payload_digest_rejected(self):
        self.reject(lambda a:a[2][0].update(payload_sha256="f"*64))
    def test_forged_signature_rejected(self):
        self.reject(lambda a:a[2][1]["signed_highwater"].update(signature="bad"))
    def test_forged_history_digest_rejected(self):
        self.reject(lambda a:a[2][1]["signed_highwater"]["payload"].update(
            history_sha256="f"*64))
    def test_forged_forks_digest_rejected(self):
        self.reject(lambda a:a[2][1]["signed_highwater"]["payload"].update(
            all_forks_sha256="f"*64))
    def test_forged_head_rejected(self):
        self.reject(lambda a:a[2][1]["signed_highwater"]["payload"].update(
            head_sha256="f"*64))
    def test_rollback_rejected(self):
        self.reject(lambda a:a[1].pop())
    def test_prior_row_rewrite_rejected(self):
        self.reject(lambda a:a[1][0]["observation"]["copies"][0].update(
            custodian_id="rewritten"))
    def test_fork_erasure_rejected(self):
        self.reject(lambda a:a[1][-1]["retained_conflicts"].clear())
    def test_copy_removed_rejected(self):
        self.reject(lambda a:a[2].pop())
    def test_incomplete_lineage_rejected(self):
        self.reject(lambda a:a[2][0]["custody_ancestry"].pop("root"))
    def test_false_external_custody_rejected(self):
        self.reject(lambda a:a[2][1].update(independent_custody_verified=True))
    def test_false_fork_winner_rejected(self):
        self.reject(lambda a:a[2][1].update(fork_selected=True))
    def test_false_release_rejected(self):
        self.reject(lambda a:a[2][1].update(release_authorized=True))
    def test_input_immutable(self):
        a=self.case()
        frozen=copy.deepcopy(a)
        run(a)
        self.assertEqual(a,frozen)

if __name__=="__main__":
    unittest.main()
