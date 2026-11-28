import base64
import copy
import hashlib
import unittest

from rotation_rust022 import canonical
from test_witness_continuity_rust113 import fixture, signed, verify_mock
from external_witness_highwater_rust114 import assess, missing, HOLD, DOMAIN

def h(x):return hashlib.sha256(x.encode()).hexdigest()

def make():
    temp,report,ancestry=fixture()
    from witness_continuity_rust113 import append
    old=append([],report,ancestry)
    now=append(old,report,ancestry)
    copies=[]
    for i,history in enumerate((old,now)):
        cert=signed(history,i+1)
        raw=canonical(cert["payload"])
        copies.append({
            "domain":DOMAIN,
            "history_slot":i,
            "signed_highwater":cert,
            "payload_base64":base64.b64encode(raw).decode("ascii"),
            "payload_sha256":hashlib.sha256(raw).hexdigest(),
            "custodian_id":"custodian-"+str(i),
            "retrieval_id":"retrieval-"+str(i),
            "acquisition_nonce_sha256":h("external-nonce-"+str(i)),
            "custody_ancestry":{k:h(k+"-"+str(i)) for k in (
                "controller","operator","root","network","acquisition")},
            "independent_custody_verified":False,
            "release_authorized":False,"fork_selected":False})
    return temp,old,now,copies

def check(old,now,copies):
    return assess(old,now,copies,verifier=verify_mock)

class ExternalWitnessHighwaterRUST114(unittest.TestCase):
    def case(self):
        temp,old,now,copies=make()
        self.addCleanup(temp.cleanup)
        return old,now,copies
    def rejected(self,mutate):
        old,now,copies=self.case()
        mutate(old,now,copies)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            check(old,now,copies)
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
            "HOLD_MISSING_EXTERNAL_WITNESS_HIGHWATER_BYTES")
    def test_valid_copies_still_hold(self):
        result=check(*self.case())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["locally_verified_signed_byte_parity"])
        self.assertFalse(result["independent_external_custody_verified"])
        self.assertFalse(result["release_authorized"])
    def test_deterministic_replay(self):
        args=self.case()
        self.assertEqual(check(*args),check(*args))
    def test_stale_copy_preserved(self):
        self.assertIn("STALE_EXTERNAL_HIGHWATER",
                      check(*self.case())["retained_conflicts"])
    def test_conflicting_heads_preserved(self):
        self.assertIn("CONFLICTING_OBSERVED_HEADS",
                      check(*self.case())["retained_conflicts"])
    def test_conflicting_exclusions_preserved(self):
        self.assertIn("DIFFERENT_EXCLUSION_HISTORY",
                      check(*self.case())["retained_conflicts"])
    def test_same_signed_copy_detected(self):
        old,now,copies=self.case()
        copies[0]=copy.deepcopy(copies[1])
        reasons=check(old,now,copies)["retained_conflicts"]
        self.assertIn("DUPLICATE_HIGHWATER_BYTES",reasons)
        self.assertIn("COMMON_SIGNER_PIN",reasons)
    def test_reused_custodian_detected(self):
        old,now,copies=self.case()
        copies[1]["custodian_id"]=copies[0]["custodian_id"]
        self.assertIn("REUSED_CUSTODIAN_ID",check(old,now,copies)["retained_conflicts"])
    def test_reused_retrieval_detected(self):
        old,now,copies=self.case()
        copies[1]["retrieval_id"]=copies[0]["retrieval_id"]
        self.assertIn("REUSED_RETRIEVAL_ID",check(old,now,copies)["retained_conflicts"])
    def test_replayed_nonce_detected(self):
        old,now,copies=self.case()
        copies[1]["acquisition_nonce_sha256"]=copies[0]["acquisition_nonce_sha256"]
        self.assertIn("REPLAYED_ACQUISITION_NONCE",
                      check(old,now,copies)["retained_conflicts"])
    def ancestry(self,field):
        old,now,copies=self.case()
        copies[1]["custody_ancestry"][field]=copies[0]["custody_ancestry"][field]
        self.assertIn("SHARED_"+field.upper()+"_ANCESTRY",
                      check(old,now,copies)["retained_conflicts"])
    def test_shared_controller(self):self.ancestry("controller")
    def test_shared_operator(self):self.ancestry("operator")
    def test_shared_root(self):self.ancestry("root")
    def test_shared_network(self):self.ancestry("network")
    def test_shared_acquisition(self):self.ancestry("acquisition")
    def test_bad_base64_rejected(self):
        self.rejected(lambda a,b,c:c[0].update(payload_base64="not!!base64"))
    def test_altered_byte_payload_rejected(self):
        self.rejected(lambda a,b,c:c[0].update(
            payload_base64=base64.b64encode(b"tampered").decode()))
    def test_payload_digest_forgery_rejected(self):
        self.rejected(lambda a,b,c:c[0].update(payload_sha256="f"*64))
    def test_forged_signature_rejected(self):
        self.rejected(lambda a,b,c:c[0]["signed_highwater"].update(signature="bad"))
    def test_forged_history_head_rejected(self):
        self.rejected(lambda a,b,c:c[1]["signed_highwater"]["payload"].update(
            ledger_head_sha256="f"*64))
    def test_false_custody_rejected(self):
        self.rejected(lambda a,b,c:c[0].update(independent_custody_verified=True))
    def test_false_release_rejected(self):
        self.rejected(lambda a,b,c:c[0].update(release_authorized=True))
    def test_missing_lineage_rejected(self):
        self.rejected(lambda a,b,c:c[0]["custody_ancestry"].pop("network"))
    def test_invalid_history_slot_rejected(self):
        self.rejected(lambda a,b,c:c[0].update(history_slot=2))
    def test_history_rollback_rejected(self):
        self.rejected(lambda a,b,c:b.pop())
    def test_history_rewrite_rejected(self):
        self.rejected(lambda a,b,c:b[0]["observation"]["witnesses"][0].update(
            witness_id="forged"))
    def test_missing_copy_rejected(self):
        self.rejected(lambda a,b,c:c.pop())
    def test_no_input_mutation(self):
        old,now,copies=self.case()
        saved=copy.deepcopy((old,now,copies))
        check(old,now,copies)
        self.assertEqual((old,now,copies),saved)

if __name__=="__main__":
    unittest.main()
