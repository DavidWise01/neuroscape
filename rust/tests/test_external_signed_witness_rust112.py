import base64
import copy
import hashlib
import unittest
from rotation_rust022 import canonical
from test_signed_cross_run_highwater_rust111 import fixture,verify_mock,signature
from external_signed_witness_rust112 import assess,missing,HOLD,DOMAIN

def h(s):return hashlib.sha256(s.encode()).hexdigest()

def sample():
    temp,parts=fixture()
    history=parts[1]
    copies=[]
    for i in (3,4):
        signed=signature(history,i)
        raw=canonical(signed["payload"])
        copies.append({"domain":DOMAIN,"signed_highwater":signed,
            "payload_base64":base64.b64encode(raw).decode(),
            "payload_sha256":hashlib.sha256(raw).hexdigest(),
            "witness_id":"witness-"+str(i),"run_id":"run-"+str(i),
            "acquisition_nonce_sha256":h("nonce-"+str(i)),
            "custody_ancestry":{k:h(k+"-"+str(i)) for k in
                  ("controller","signer","root","network","acquisition")},
            "independent_custody_verified":False,"release_authorized":False,
            "fork_selected":False})
    return temp,history,copies

def check(history,copies):
    return assess(history,copies,verifier=verify_mock)

class ExternalSignedWitnessRUST112(unittest.TestCase):
    def case(self):
        temp,history,copies=sample();self.addCleanup(temp.cleanup)
        return history,copies
    def reject(self,mutate):
        hist,copies=self.case()
        mutate(hist,copies)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            check(hist,copies)
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_EXTERNAL_SIGNED_WITNESS_BYTES")
    def test_separate_claimants_still_hold(self):
        r=check(*self.case())
        self.assertEqual(r["status"],HOLD)
        self.assertTrue(r["exact_signed_history_parity"])
        self.assertFalse(r["independent_external_custody_verified"])
        self.assertFalse(r["release_authorized"])
    def test_deterministic(self):
        h,c=self.case()
        self.assertEqual(check(h,c),check(h,c))
    def test_identical_copy_detected(self):
        hist,c=self.case()
        c[1]=copy.deepcopy(c[0])
        reasons=check(hist,c)["provenance_conflicts"]
        self.assertIn("IDENTICAL_SIGNED_HIGHWATER_BYTES",reasons)
        self.assertIn("COMMON_HIGHWATER_SIGNER",reasons)
    def test_duplicate_witness_detected(self):
        hist,c=self.case()
        c[1]["witness_id"]=c[0]["witness_id"]
        self.assertIn("REUSED_WITNESS_ID",check(hist,c)["provenance_conflicts"])
    def test_duplicate_run_detected(self):
        hist,c=self.case()
        c[1]["run_id"]=c[0]["run_id"]
        self.assertIn("REUSED_ACQUISITION_RUN",check(hist,c)["provenance_conflicts"])
    def test_duplicate_nonce_detected(self):
        hist,c=self.case()
        c[1]["acquisition_nonce_sha256"]=c[0]["acquisition_nonce_sha256"]
        self.assertIn("REPLAYED_ACQUISITION_NONCE",check(hist,c)["provenance_conflicts"])
    def shared(self,field):
        hist,c=self.case()
        c[1]["custody_ancestry"][field]=c[0]["custody_ancestry"][field]
        self.assertIn("SHARED_"+field.upper()+"_ANCESTRY",
                      check(hist,c)["provenance_conflicts"])
    def test_shared_controller(self):self.shared("controller")
    def test_shared_signer(self):self.shared("signer")
    def test_shared_root(self):self.shared("root")
    def test_shared_network(self):self.shared("network")
    def test_shared_acquisition(self):self.shared("acquisition")
    def test_changed_bytes_rejected(self):
        self.reject(lambda h,c:c[0].update(
            payload_base64=base64.b64encode(b"altered").decode()))
    def test_changed_digest_rejected(self):
        self.reject(lambda h,c:c[0].update(payload_sha256="f"*64))
    def test_invalid_base64_rejected(self):
        self.reject(lambda h,c:c[0].update(payload_base64="%%%"))
    def test_forged_signature_rejected(self):
        self.reject(lambda h,c:c[0]["signed_highwater"].update(signature="forged"))
    def test_wrong_signed_head_rejected(self):
        self.reject(lambda h,c:c[1]["signed_highwater"]["payload"].update(
            head_sha256="f"*64))
    def test_history_rewrite_rejected(self):
        self.reject(lambda h,c:h[0]["observation"].update(run_id="rewritten"))
    def test_exclusions_removed_rejected(self):
        self.reject(lambda h,c:h[1]["observation"]["historical_exclusions"].pop())
    def test_custody_promotion_rejected(self):
        self.reject(lambda h,c:c[0].update(independent_custody_verified=True))
    def test_release_promotion_rejected(self):
        self.reject(lambda h,c:c[0].update(release_authorized=True))
    def test_missing_ancestry_rejected(self):
        self.reject(lambda h,c:c[0]["custody_ancestry"].pop("network"))
    def test_missing_second_copy_rejected(self):
        self.reject(lambda h,c:c.pop())
    def test_no_input_mutation(self):
        hist,c=self.case()
        before=copy.deepcopy((hist,c))
        check(hist,c)
        self.assertEqual((hist,c),before)

if __name__=="__main__":unittest.main()
