import copy
import hashlib
import unittest

from test_external_custody_quarantine_rust115 import fixture, signed, verify_mock
from external_custody_quarantine_rust115 import append
from custody_challenge_rust116 import assess, challenge, missing, HOLD, DOMAIN, digest

def h(s): return hashlib.sha256(s.encode()).hexdigest()

def example():
    temp, report = fixture()
    old = append([], report)
    new = append(old, report)
    signed_records = [signed(old, 1), signed(new, 2)]
    responses = []
    for index, (history, record) in enumerate(zip((old, new), signed_records)):
        nonce = h("custody-challenge-nonce-" + str(index))
        payload = challenge(history, record, nonce, verifier=verify_mock)
        pin = h("custodian-challenge-key-" + str(index))
        responses.append({
            "domain": DOMAIN, "challenge_nonce_sha256": nonce,
            "challenge": payload, "challenge_sha256": digest(payload),
            "custodian_pin": pin, "public_key": "mock",
            "signature": "signed:" + pin,
            "ancestry": {key: h(key + "-" + str(index)) for key in
                         ("controller", "operator", "root", "network", "acquisition")},
            "independent_custody_verified": False,
            "fork_selected": False, "release_authorized": False,
        })
    return temp, [old, new, signed_records, responses]

def run(parts): return assess(*parts, verifier=verify_mock)

class CustodyChallengeRUST116(unittest.TestCase):
    def case(self):
        temp, parts = example()
        self.addCleanup(temp.cleanup)
        return parts

    def reject(self, mutate):
        parts = self.case()
        mutate(parts)
        with self.assertRaises((ValueError, TypeError, KeyError)):
            run(parts)

    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_EXTERNAL_CUSTODY_CHALLENGE_RESPONSES")
    def test_valid_local_response_still_hold(self):
        result = run(self.case())
        self.assertEqual(result["status"], HOLD)
        self.assertTrue(result["challenge_signatures_locally_verified"])
        self.assertFalse(result["independent_external_custody_verified"])
        self.assertFalse(result["release_authorized"])
        self.assertFalse(result["fork_selected"])
    def test_replay_determinism(self):
        parts = self.case()
        self.assertEqual(run(parts), run(parts))
    def test_different_heads_retained(self):
        self.assertIn("DIFFERENT_OBSERVED_HIGHWATER_HEADS",
                      run(self.case())["retained_conflicts"])
    def test_conflicting_exclusions_retained(self):
        self.assertIn("DIFFERENT_RETAINED_CONFLICT_HISTORY",
                      run(self.case())["retained_conflicts"])
    def test_replayed_nonce_detected(self):
        parts = self.case()
        parts[3][1]["challenge_nonce_sha256"] = parts[3][0]["challenge_nonce_sha256"]
        # A mismatched signed challenge is rejected rather than counted as valid replay.
        with self.assertRaises(ValueError): run(parts)
    def test_shared_controller_ancestry(self): self.shared("controller")
    def test_shared_operator_ancestry(self): self.shared("operator")
    def test_shared_root_ancestry(self): self.shared("root")
    def test_shared_network_ancestry(self): self.shared("network")
    def test_shared_acquisition_ancestry(self): self.shared("acquisition")
    def shared(self, field):
        parts = self.case()
        parts[3][1]["ancestry"][field] = parts[3][0]["ancestry"][field]
        self.assertIn("SHARED_" + field.upper() + "_ANCESTRY",
                      run(parts)["retained_conflicts"])
    def test_reused_custodian_pin_detected(self):
        parts = self.case()
        pin = parts[3][0]["custodian_pin"]
        parts[3][1]["custodian_pin"] = pin
        parts[3][1]["signature"] = "signed:" + pin
        self.assertIn("REUSED_CUSTODIAN_PIN", run(parts)["retained_conflicts"])
    def test_tampered_challenge_digest_rejected(self):
        self.reject(lambda p: p[3][0].update(challenge_sha256="f"*64))
    def test_tampered_challenge_content_rejected(self):
        self.reject(lambda p: p[3][1]["challenge"].update(history_sha256="f"*64))
    def test_tampered_signature_rejected(self):
        self.reject(lambda p: p[3][1].update(signature="forged"))
    def test_tampered_highwater_signature_rejected(self):
        self.reject(lambda p: p[2][0].update(signature="forged"))
    def test_tampered_signed_highwater_rejected(self):
        self.reject(lambda p: p[2][1]["payload"].update(
            all_conflicts_sha256="f"*64))
    def test_recovery_claim_rejected(self):
        self.reject(lambda p: p[3][0]["challenge"].update(
            release_authorized=True))
    def test_false_custody_promotion_rejected(self):
        self.reject(lambda p: p[3][0].update(independent_custody_verified=True))
    def test_false_fork_selection_rejected(self):
        self.reject(lambda p: p[3][0].update(fork_selected=True))
    def test_false_release_rejected(self):
        self.reject(lambda p: p[3][0].update(release_authorized=True))
    def test_missing_ancestry_rejected(self):
        self.reject(lambda p: p[3][1]["ancestry"].pop("network"))
    def test_missing_second_response_rejected(self):
        self.reject(lambda p: p[3].pop())
    def test_missing_second_highwater_rejected(self):
        self.reject(lambda p: p[2].pop())
    def test_rollback_rejected(self):
        self.reject(lambda p: p[1].pop())
    def test_rewritten_predecessor_rejected(self):
        self.reject(lambda p: p[1][0]["observation"]["copies"][0].update(
            custodian_id="rewritten"))
    def test_signature_receipt_binding_rejected(self):
        self.reject(lambda p: p[3][1]["challenge"].update(
            highwater_signature_receipt_sha256="f"*64))
    def test_no_input_mutation(self):
        parts = self.case()
        frozen = copy.deepcopy(parts)
        run(parts)
        self.assertEqual(parts, frozen)

if __name__ == "__main__":
    unittest.main()
