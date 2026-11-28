"""RUST-120 signed reconciliation audit and anti-rollback regressions."""
import base64
import copy
import hashlib
import unittest

from rotation_rust022 import canonical
from test_durable_reconciliation_rust119 import fixture, sign, mock
from durable_reconciliation_rust119 import append
from signed_reconciliation_audit_rust120 import assess, missing, DOMAIN, HOLD

def h(s):
    return hashlib.sha256(s.encode()).hexdigest()

def sample():
    temp, report = fixture()
    previous = append([], report)
    current = append(previous, report)
    copies = []
    for index, history in enumerate((previous, current)):
        signed = sign(history, index+1)
        raw = canonical(signed["payload"])
        copies.append({
            "domain": DOMAIN,
            "signed_highwater": signed,
            "payload_base64": base64.b64encode(raw).decode("ascii"),
            "payload_sha256": hashlib.sha256(raw).hexdigest(),
            "custodian_id": "custodian-" + str(index),
            "retrieval_id": "retrieval-" + str(index),
            "acquisition_nonce_sha256": h("acquisition-" + str(index)),
            "custody_ancestry": {field:h(field+"-"+str(index)) for field in (
                "controller","operator","root","network","acquisition")},
            "independent_custody_verified": False, "fork_selected": False,
            "release_authorized": False,
        })
    return temp, [previous, current, copies]

def run(parts):
    return assess(*parts, verifier=mock)

class SignedReconciliationAuditRUST120(unittest.TestCase):
    def case(self):
        temp, parts = sample()
        self.addCleanup(temp.cleanup)
        return parts
    def reject(self, change):
        parts = self.case()
        change(parts)
        with self.assertRaises((ValueError, TypeError, KeyError)):
            run(parts)
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
            "HOLD_MISSING_SIGNED_RECONCILIATION_AUDIT_BYTES")
    def test_valid_local_signature_still_hold(self):
        result=run(self.case())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["locally_verified_signed_byte_parity"])
        self.assertFalse(result["independent_external_custody_verified"])
        self.assertFalse(result["release_authorized"])
    def test_deterministic_evidence(self):
        p=self.case()
        self.assertEqual(run(p),run(p))
    def test_stale_previous_head_retained(self):
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",
            run(self.case())["retained_conflicts"])
    def test_different_heads_retained(self):
        self.assertIn("DIFFERENT_OBSERVED_HIGHWATER_HEADS",
            run(self.case())["retained_conflicts"])
    def test_differing_conflicts_retained(self):
        self.assertIn("DIFFERENT_CONFLICT_HISTORY",
            run(self.case())["retained_conflicts"])
    def test_reused_custodian(self):
        p=self.case()
        p[2][1]["custodian_id"]=p[2][0]["custodian_id"]
        self.assertIn("REUSED_CUSTODIAN_ID",run(p)["retained_conflicts"])
    def test_reused_retrieval(self):
        p=self.case()
        p[2][1]["retrieval_id"]=p[2][0]["retrieval_id"]
        self.assertIn("REUSED_RETRIEVAL_ID",run(p)["retained_conflicts"])
    def test_replayed_acquisition_nonce(self):
        p=self.case()
        p[2][1]["acquisition_nonce_sha256"]=p[2][0]["acquisition_nonce_sha256"]
        self.assertIn("REPLAYED_ACQUISITION_NONCE",run(p)["retained_conflicts"])
    def shared(self,k):
        p=self.case()
        p[2][1]["custody_ancestry"][k]=p[2][0]["custody_ancestry"][k]
        self.assertIn("SHARED_"+k.upper()+"_ANCESTRY",run(p)["retained_conflicts"])
    def test_shared_controller(self):self.shared("controller")
    def test_shared_operator(self):self.shared("operator")
    def test_shared_root(self):self.shared("root")
    def test_shared_network(self):self.shared("network")
    def test_shared_acquisition(self):self.shared("acquisition")
    def test_bad_base64(self):
        self.reject(lambda p:p[2][0].update(payload_base64="%%%"))
    def test_altered_payload_bytes(self):
        self.reject(lambda p:p[2][0].update(
            payload_base64=base64.b64encode(b"changed").decode()))
    def test_wrong_payload_digest(self):
        self.reject(lambda p:p[2][0].update(payload_sha256="f"*64))
    def test_forged_signature(self):
        self.reject(lambda p:p[2][1]["signed_highwater"].update(signature="invalid"))
    def test_replaced_signed_head(self):
        self.reject(lambda p:p[2][1]["signed_highwater"]["payload"].update(
            head_sha256="f"*64))
    def test_replaced_history_digest(self):
        self.reject(lambda p:p[2][1]["signed_highwater"]["payload"].update(
            history_sha256="f"*64))
    def test_replaced_conflict_digest(self):
        self.reject(lambda p:p[2][1]["signed_highwater"]["payload"].update(
            conflicts_sha256="f"*64))
    def test_known_history_rollback(self):
        self.reject(lambda p:p[1].pop())
    def test_known_history_rewrite(self):
        self.reject(lambda p:p[1][0]["observation"]["copies"][0].update(
            custodian_id="rewritten"))
    def test_erased_old_conflict(self):
        self.reject(lambda p:p[1][-1].update(retained_conflicts=[]))
    def test_missing_copy(self):
        self.reject(lambda p:p[2].pop())
    def test_missing_ancestry(self):
        self.reject(lambda p:p[2][0]["custody_ancestry"].pop("network"))
    def test_false_independent_custody(self):
        self.reject(lambda p:p[2][0].update(independent_custody_verified=True))
    def test_false_fork_selection(self):
        self.reject(lambda p:p[2][0].update(fork_selected=True))
    def test_false_release(self):
        self.reject(lambda p:p[2][1].update(release_authorized=True))
    def test_no_mutation(self):
        p=self.case()
        frozen=copy.deepcopy(p)
        run(p)
        self.assertEqual(p,frozen)

if __name__=="__main__":
    unittest.main()
