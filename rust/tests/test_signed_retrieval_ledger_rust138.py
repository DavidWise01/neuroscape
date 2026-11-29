"""RUST-138 signed retrieval evidence, failure retention and replay regressions."""
import copy
import hashlib
import unittest
from external_acquisition_probe_rust137 import audit as probe_audit
from test_external_acquisition_probe_rust137 import requests,transport,distinct_transport,bad_transport
from signed_retrieval_ledger_rust138 import (
    ZERO,HOLD,append,validate,checkpoint,verify_signed,audit,missing)

def h(s):return hashlib.sha256(s.encode()).hexdigest()

def sample():
    q=requests()
    probe=probe_audit(q,transport)
    previous=append([],probe)
    current=append(previous,probe)
    return previous,current,probe

def signed(history,i):
    pin=h("rust138-pin-"+str(i))
    nonce=h("rust138-nonce-"+str(i))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock","signature":"signed:"+pin,
            "payload":checkpoint(history,pin,nonce)}

def mock(key,signature,pin,payload):
    if signature!="signed:"+pin:raise ValueError("mock signature invalid")
    return h(signature)

def check(values):return audit(*values,verifier=mock)

class SignedRetrievalLedgerRUST138(unittest.TestCase):
    def cases(self):
        old,new,probe=sample()
        return [old,new,signed(old,1),signed(new,2)],probe
    def reject(self,mutate):
        values,_=self.cases()
        mutate(values)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            check(values)
    def test_missing_is_hold(self):
        self.assertEqual(missing()["status"],"HOLD_MISSING_SIGNED_RETRIEVAL_EVIDENCE")
    def test_empty_head_is_zero(self):
        self.assertEqual(validate([]),ZERO)
    def test_initial_predecessor_zero(self):
        old,_,_=sample()
        self.assertEqual(old[0]["previous_sha256"],ZERO)
    def test_prefix_preserved(self):
        old,new,_=sample()
        self.assertEqual(new[:len(old)],old)
    def test_source_ancestry_retained(self):
        old,_,_=sample()
        self.assertIn("COMMON_GITHUB_SOURCE_ANCESTRY",old[0]["retained_conflicts"])
    def test_repeat_probe_report_detected(self):
        _,new,_=sample()
        self.assertIn("REPLAYED_PROBE_REPORT",new[-1]["retained_conflicts"])
    def test_repeat_bytes_detected(self):
        _,new,_=sample()
        self.assertIn("REPLAYED_RETRIEVED_BYTES",new[-1]["retained_conflicts"])
    def test_repeat_challenge_detected(self):
        _,new,_=sample()
        self.assertIn("REPLAYED_CHALLENGE_NONCE",new[-1]["retained_conflicts"])
    def test_repeat_receipt_detected(self):
        _,new,_=sample()
        self.assertIn("REPLAYED_RETRIEVAL_RECEIPT",new[-1]["retained_conflicts"])
    def test_duplicate_retrieval_url_detected(self):
        _,new,_=sample()
        self.assertIn("REUSED_RETRIEVAL_URL",new[-1]["retained_conflicts"])
    def test_byte_parity_retained(self):
        old,_,_=sample()
        self.assertEqual(old[0]["observation"]["observed_count"],3)
        self.assertEqual(old[0]["observation"]["receipts"][0]["byte_length"],
                         len(b"read-only acquired bytes"))
    def test_http_failure_retained(self):
        failed=probe_audit(requests(),bad_transport)
        ledger=append([],failed)
        self.assertEqual(ledger[0]["observation"]["observed_count"],0)
    def test_network_failure_retained(self):
        def failing(url):raise TimeoutError("fixture")
        ledger=append([],probe_audit(requests(),failing))
        self.assertEqual(ledger[0]["observation"]["receipts"][0]["failure_type"],
                         "TimeoutError")
    def test_mismatch_is_not_success(self):
        q=requests()
        for item in q:item["expected_sha256"]="f"*64
        ledger=append([],probe_audit(q,transport))
        self.assertEqual(ledger[0]["observation"]["observed_count"],0)
    def test_rotated_witness_still_replays_bytes(self):
        old,_,_=sample()
        q=requests()
        for i,item in enumerate(q):
            item["witness_id"]="rotated-"+str(i)
            item["challenge_nonce_sha256"]=h("rotated-"+str(i))
        newer=append(old,probe_audit(q,transport))
        self.assertIn("REPLAYED_RETRIEVED_BYTES",
                      newer[-1]["retained_conflicts"])
    def test_deterministic_append(self):
        old,_,probe=sample()
        self.assertEqual(append(old,probe),append(old,probe))
    def test_signed_hold(self):
        values,_=self.cases()
        result=check(values)
        self.assertEqual(result["status"],HOLD)
        self.assertEqual(result["independently_authenticated_witnesses"],0)
        self.assertFalse(result["release_authorized"])
    def test_deterministic_signed_audit(self):
        values,_=self.cases()
        self.assertEqual(check(values),check(values))
    def test_reject_rollback(self):
        self.reject(lambda v:v.__setitem__(1,[]))
    def test_reject_no_advancement(self):
        self.reject(lambda v:v.__setitem__(1,v[0]))
    def test_reject_historical_byte_tamper(self):
        self.reject(lambda v:v[1][0]["observation"]["receipts"][0].update(
            payload_base64="AAAA"))
    def test_reject_historical_digest_tamper(self):
        self.reject(lambda v:v[1][0]["observation"]["receipts"][0].update(
            payload_sha256="f"*64))
    def test_reject_historical_conflict_erasure(self):
        self.reject(lambda v:v[1][0]["retained_conflicts"].clear())
    def test_reject_current_conflict_erasure(self):
        self.reject(lambda v:v[1][-1]["retained_conflicts"].clear())
    def test_reject_old_signature_forgery(self):
        self.reject(lambda v:v[2].update(signature="forged"))
    def test_reject_new_signature_forgery(self):
        self.reject(lambda v:v[3].update(signature="forged"))
    def test_reject_history_commitment_forgery(self):
        self.reject(lambda v:v[3]["payload"].update(history_sha256="f"*64))
    def test_reject_conflicts_commitment_forgery(self):
        self.reject(lambda v:v[3]["payload"].update(
            retained_conflicts_sha256="f"*64))
    def test_reject_signer_replay(self):
        self.reject(lambda v:v[3].update(signer_pin=v[2]["signer_pin"]))
    def test_reject_nonce_replay(self):
        self.reject(lambda v:v[3].update(nonce_sha256=v[2]["nonce_sha256"]))
    def test_reject_release_promotion(self):
        self.reject(lambda v:v[3]["payload"].update(release_authorized=True))
    def test_reject_custody_promotion(self):
        self.reject(lambda v:v[3]["payload"].update(
            independent_external_custody_verified=True))
    def test_reject_false_probe_witness(self):
        _,_,probe=sample()
        probe["independently_authenticated_witnesses"]=3
        with self.assertRaises(ValueError):append([],probe)
    def test_reject_erased_upstream_source(self):
        _,_,probe=sample()
        probe["retained_conflicts"].remove("COMMON_GITHUB_SOURCE_ANCESTRY")
        with self.assertRaises(ValueError):append([],probe)
    def test_no_mutation(self):
        old,_,probe=sample()
        frozen=copy.deepcopy((old,probe))
        append(old,probe)
        self.assertEqual((old,probe),frozen)
    def test_at_capacity_never_overwrite(self):
        import signed_retrieval_ledger_rust138 as mod
        old,_,probe=sample()
        limit=mod.LIMIT
        try:
            mod.LIMIT=1
            with self.assertRaises(ValueError):append(old,probe)
        finally:mod.LIMIT=limit
        self.assertEqual(len(old),1)

if __name__=="__main__":unittest.main()
