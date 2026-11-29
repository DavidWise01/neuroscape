"""RUST-146 origin-bound acquisition receipt qualification and replay tests."""
import copy
import hashlib
import unittest
from test_response_origin_attestation_rust145 import fixture as source145
from response_origin_attestation_rust145 import append as append145
from retrieval_session_custody_rust146 import (
    ZERO,HOLD,make_receipt,response_bytes,append,validate,report,missing,digest)

def h(s):return hashlib.sha256(s.encode()).hexdigest()

def fixture():
    source,claims=source145()
    history=append145([],source,claims)
    receipts=[]
    for i,claim in enumerate(history[-1]["observation"]["claims"]):
        receipts.append(make_receipt(claim,"provider-%d"%i,
                        "session-%d"%i,h("acquisition-%d"%i),
                        response_bytes(claim)))
    return history,receipts

class RetrievalSessionCustodyRUST146(unittest.TestCase):
    def case(self):return fixture()
    def first(self):
        source,receipts=self.case()
        return append([],source,receipts),source,receipts
    def rehash(self,r):
        r["receipt_sha256"]=digest({k:v for k,v in r.items() if k!="receipt_sha256"})
    def reject(self,modify):
        source,receipts=self.case()
        modify(source,receipts)
        with self.assertRaises((ValueError,KeyError,TypeError)):
            append([],source,receipts)
    def test_missing_evidence_hold(self):
        self.assertEqual(missing()["status"],"HOLD_MISSING_AUTHENTICATED_RETRIEVAL_SESSION")
    def test_zero_head(self):self.assertEqual(validate([]),ZERO)
    def test_three_receipts_retained(self):
        ledger,_,_=self.first()
        self.assertEqual(len(ledger[0]["observation"]["receipts"]),3)
    def test_report_hold(self):
        ledger,_,_=self.first()
        self.assertEqual(report(ledger)["status"],HOLD)
    def test_no_authenticated_retrievals(self):
        ledger,_,_=self.first()
        self.assertEqual(report(ledger)["authenticated_retrieval_sessions"],0)
    def test_no_witnesses_qualified(self):
        ledger,_,_=self.first()
        self.assertEqual(report(ledger)["independently_authenticated_witnesses"],0)
    def test_no_gameplay_authority(self):
        ledger,_,_=self.first()
        self.assertFalse(report(ledger)["live_gameplay_authorized"])
    def test_claimant_http_warning(self):
        ledger,_,_=self.first()
        self.assertIn("SELF_DECLARED_HTTP_METADATA_NOT_INDEPENDENT_CUSTODY",
                      ledger[0]["retained_conflicts"])
    def test_repeat_receipt_detected(self):
        prior,source,claims=self.first()
        current=append(prior,source,claims)
        self.assertIn("REPLAYED_ACQUISITION_RECEIPT",current[-1]["retained_conflicts"])
    def test_repeat_bytes_detected(self):
        prior,source,claims=self.first()
        current=append(prior,source,claims)
        self.assertIn("REPLAYED_RETRIEVAL_BYTES",current[-1]["retained_conflicts"])
    def test_repeat_sessions_detected(self):
        prior,source,claims=self.first()
        current=append(prior,source,claims)
        self.assertIn("REUSED_RETRIEVAL_SESSION",current[-1]["retained_conflicts"])
    def test_repeated_source_head_detected(self):
        prior,source,claims=self.first()
        current=append(prior,source,claims)
        self.assertIn("REUSED_ORIGIN_EVIDENCE_HEAD",current[-1]["retained_conflicts"])
    def test_replayed_nonce_detected(self):
        prior,source,claims=self.first()
        current=append(prior,source,claims)
        self.assertIn("REPLAYED_ACQUISITION_NONCE",current[-1]["retained_conflicts"])
    def test_provider_rotation_preserves_byte_replay(self):
        prior,source,claims=self.first()
        new=copy.deepcopy(claims)
        for i,r in enumerate(new):
            r["provider_id"]="rotated-%d"%i
            r["session_id"]="new-session-%d"%i
            r["acquisition_nonce_sha256"]=h("new-%d"%i)
            self.rehash(r)
        current=append(prior,source,new)
        self.assertIn("REPLAYED_RETRIEVAL_BYTES",current[-1]["retained_conflicts"])
    def test_deterministic_append(self):
        source,claims=self.case()
        self.assertEqual(append([],source,claims),append([],source,claims))
    def test_immutable_prefix(self):
        prior,source,claims=self.first()
        self.assertEqual(append(prior,source,claims)[:1],prior)
    def test_corrupt_receipt_digest(self):
        self.reject(lambda h,r:r[0].update(receipt_sha256="f"*64))
    def test_corrupt_body_sha(self):
        self.reject(lambda h,r:r[0].update(body_sha256="f"*64))
    def test_corrupt_base64(self):
        def alter(h,r):
            r[0]["body_base64"]="!!";self.rehash(r[0])
        self.reject(alter)
    def test_substituted_body(self):
        def alter(h,r):
            r[0]["body_base64"]="ZHVtbXk=";self.rehash(r[0])
        self.reject(alter)
    def test_forged_source_head(self):
        def alter(h,r):
            r[0]["source_head_sha256"]="f"*64;self.rehash(r[0])
        self.reject(alter)
    def test_forged_response_hash(self):
        def alter(h,r):
            r[0]["response_sha256"]="f"*64;self.rehash(r[0])
        self.reject(alter)
    def test_forged_origin(self):
        def alter(h,r):
            r[0]["origin"]="EXTERNALLY_OBSERVED";self.rehash(r[0])
        self.reject(alter)
    def test_forged_channel(self):
        def alter(h,r):
            r[0]["externally_authenticated"]=True;self.rehash(r[0])
        self.reject(alter)
    def test_forged_http_status(self):
        def alter(h,r):
            r[0]["http_status"]="VERIFIED_200";self.rehash(r[0])
        self.reject(alter)
    def test_wrong_witness(self):
        def alter(h,r):
            r[0]["witness_id"]="swapped";self.rehash(r[0])
        self.reject(alter)
    def test_swapped_receipts(self):
        self.reject(lambda h,r:r.reverse())
    def test_missing_receipt(self):
        self.reject(lambda h,r:r.pop())
    def test_extra_receipt(self):
        self.reject(lambda h,r:r.append(copy.deepcopy(r[0])))
    def test_forged_upstream_origin(self):
        self.reject(lambda h,r:h[0]["observation"]["claims"][0].update(
            provider_id="tampered"))
    def test_history_hash_tamper(self):
        ledger,_,_=self.first()
        ledger[0]["entry_sha256"]="f"*64
        with self.assertRaises(ValueError):validate(ledger)
    def test_conflict_erasure(self):
        ledger,_,_=self.first()
        ledger[0]["retained_conflicts"].clear()
        with self.assertRaises(ValueError):validate(ledger)
    def test_authority_forgery(self):
        ledger,_,_=self.first()
        ledger[0]["authority_hold"]=False
        with self.assertRaises(ValueError):validate(ledger)
    def test_immutable_inputs(self):
        prior,source,claims=self.first()
        frozen=copy.deepcopy((prior,source,claims))
        append(prior,source,claims)
        self.assertEqual((prior,source,claims),frozen)
    def test_capacity_no_overwrite(self):
        import retrieval_session_custody_rust146 as m
        prior,source,claims=self.first()
        cap=m.CAP
        try:
            m.CAP=1
            with self.assertRaises(ValueError):append(prior,source,claims)
        finally:m.CAP=cap

if __name__=="__main__":unittest.main()
