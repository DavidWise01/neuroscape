"""RUST-118 signed cross-custodian evidence regression tests."""
import base64
import copy
import hashlib
import unittest
from rotation_rust022 import canonical
from test_challenge_continuity_rust117 import fixture, sign, mock
from challenge_continuity_rust117 import append
from cross_custodian_reconciliation_rust118 import assess, missing, DOMAIN, HOLD

def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()

def sample():
    temp, report, ancestry = fixture()
    old = append([], report, ancestry)
    now = append(old, report, ancestry)
    copies = []
    for i, history in enumerate((old, now)):
        signed = sign(history, i+1)
        raw = canonical(signed["payload"])
        copies.append({
            "domain": DOMAIN, "signed_highwater": signed,
            "payload_base64": base64.b64encode(raw).decode(),
            "payload_sha256": hashlib.sha256(raw).hexdigest(),
            "custodian_id": "custodian-"+str(i),
            "retrieval_id": "retrieval-"+str(i),
            "acquisition_nonce_sha256": sha("nonce-"+str(i)),
            "ancestry": {k:sha(k+"-"+str(i)) for k in (
                "controller","signer","root","network","acquisition")},
            "independent_custody_verified": False,
            "fork_selected": False, "release_authorized": False})
    return temp, (old, now, copies)

def run(args):
    return assess(*args, verifier=mock)

class CrossCustodianRUST118(unittest.TestCase):
    def case(self):
        temp, args = sample()
        self.addCleanup(temp.cleanup)
        return args
    def reject(self, f):
        args=self.case()
        f(args)
        with self.assertRaises((ValueError, KeyError, TypeError)):
            run(args)
    def test_missing(self):
        self.assertEqual(missing()["status"], "HOLD_MISSING_CROSS_CUSTODIAN_SIGNED_EVIDENCE")
    def test_signed_parity_is_not_custody(self):
        r=run(self.case())
        self.assertEqual(r["status"], HOLD)
        self.assertTrue(r["locally_verified_byte_parity"])
        self.assertFalse(r["independent_external_custody_verified"])
        self.assertFalse(r["release_authorized"])
    def test_stale_is_retained(self):
        self.assertIn("STALE_PREDECESSOR_HIGHWATER", run(self.case())["retained_conflicts"])
    def test_conflicting_heads_retained(self):
        self.assertIn("DIFFERENT_OBSERVED_HIGHWATER_HEADS", run(self.case())["retained_conflicts"])
    def test_exclusion_difference_retained(self):
        self.assertIn("DIFFERENT_CONFLICT_HISTORY", run(self.case())["retained_conflicts"])
    def test_deterministic(self):
        a=self.case()
        self.assertEqual(run(a),run(a))
    def test_reused_custodian(self):
        a=self.case()
        a[2][1]["custodian_id"]=a[2][0]["custodian_id"]
        self.assertIn("REUSED_CUSTODIAN_ID",run(a)["retained_conflicts"])
    def test_reused_retrieval(self):
        a=self.case()
        a[2][1]["retrieval_id"]=a[2][0]["retrieval_id"]
        self.assertIn("REUSED_RETRIEVAL_ID",run(a)["retained_conflicts"])
    def test_reused_nonce(self):
        a=self.case()
        a[2][1]["acquisition_nonce_sha256"]=a[2][0]["acquisition_nonce_sha256"]
        self.assertIn("REPLAYED_ACQUISITION_NONCE",run(a)["retained_conflicts"])
    def shared(self,k):
        a=self.case()
        a[2][1]["ancestry"][k]=a[2][0]["ancestry"][k]
        self.assertIn("SHARED_"+k.upper()+"_ANCESTRY",run(a)["retained_conflicts"])
    def test_shared_controller(self):self.shared("controller")
    def test_shared_signer(self):self.shared("signer")
    def test_shared_root(self):self.shared("root")
    def test_shared_network(self):self.shared("network")
    def test_shared_acquisition(self):self.shared("acquisition")
    def test_corrupted_base64(self):
        self.reject(lambda a:a[2][0].update(payload_base64="invalid!"))
    def test_corrupted_bytes(self):
        self.reject(lambda a:a[2][0].update(payload_base64=base64.b64encode(b"bad").decode()))
    def test_bad_digest(self):
        self.reject(lambda a:a[2][0].update(payload_sha256="f"*64))
    def test_bad_signature(self):
        self.reject(lambda a:a[2][1]["signed_highwater"].update(signature="invalid"))
    def test_bad_signed_history(self):
        self.reject(lambda a:a[2][1]["signed_highwater"]["payload"].update(head_sha256="f"*64))
    def test_rollback(self):
        self.reject(lambda a:a[1].pop())
    def test_rewrite(self):
        self.reject(lambda a:a[1][0]["observation"]["responses"][0].update(custodian_pin="f"*64))
    def test_erased_conflict(self):
        self.reject(lambda a:a[1][-1].update(retained_conflicts=[]))
    def test_missing_copy(self):
        self.reject(lambda a:a[2].pop())
    def test_missing_lineage(self):
        self.reject(lambda a:a[2][0]["ancestry"].pop("network"))
    def test_fake_independent_custody(self):
        self.reject(lambda a:a[2][0].update(independent_custody_verified=True))
    def test_fake_fork_selection(self):
        self.reject(lambda a:a[2][0].update(fork_selected=True))
    def test_fake_release(self):
        self.reject(lambda a:a[2][0].update(release_authorized=True))
    def test_no_mutation(self):
        a=self.case()
        frozen=copy.deepcopy(a)
        run(a)
        self.assertEqual(a,frozen)

if __name__=="__main__":
    unittest.main()
