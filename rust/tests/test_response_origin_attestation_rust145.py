"""RUST-145 source-bound response-origin attestation adversarial tests."""
import copy
import hashlib
import unittest
from test_witness_response_acquisition_rust144 import sample as source144
from witness_response_acquisition_rust144 import append as append144
from response_origin_attestation_rust145 import (
    ZERO,HOLD,claim,digest,append,validate,report,missing)

def h(value):return hashlib.sha256(value.encode()).hexdigest()

def fixture():
    challenge,source_claims=source144()
    source=append144([],challenge,source_claims)
    receipts=source[-1]["observation"]["receipts"]
    claims=[claim(r,"provider-%d"%i,"origin-session-%d"%i,h("etag-%d"%i))
            for i,r in enumerate(receipts)]
    return source,claims

class ResponseOriginAttestationRUST145(unittest.TestCase):
    def case(self):return fixture()
    def first(self):
        source,claims=self.case()
        return append([],source,claims),source,claims
    def reject(self,change):
        source,claims=self.case()
        change(source,claims)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            append([],source,claims)
    def reseal(self,c):
        c["origin_attestation_sha256"]=digest({
            k:v for k,v in c.items() if k!="origin_attestation_sha256"})
    def test_missing_origin_holds(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_AUTHENTICATED_ORIGIN_ACQUISITION")
    def test_zero_chain(self):self.assertEqual(validate([]),ZERO)
    def test_three_attestations(self):
        first,_,_=self.first()
        self.assertEqual(len(first[0]["observation"]["claims"]),3)
    def test_declared_http_is_not_authenticated(self):
        first,_,_=self.first()
        r=report(first)
        self.assertEqual(r["authenticated_http_acquisitions"],0)
        self.assertEqual(r["independent_origin_attestations_verified"],0)
    def test_status_hold(self):
        first,_,_=self.first()
        self.assertEqual(report(first)["status"],HOLD)
    def test_authority_remains_closed(self):
        first,_,_=self.first()
        r=report(first)
        self.assertFalse(r["fork_selected"])
        self.assertFalse(r["release_authorized"])
        self.assertFalse(r["live_gameplay_authorized"])
    def test_claimant_metadata_warning(self):
        first,_,_=self.first()
        self.assertIn("CLAIMANT_HTTP_METADATA_NOT_EXTERNAL_AUTHENTICATION",
                      first[0]["retained_conflicts"])
    def test_deterministic_append(self):
        source,claims=self.case()
        self.assertEqual(append([],source,claims),append([],source,claims))
    def test_immutable_prefix(self):
        first,source,claims=self.first()
        second=append(first,source,claims)
        self.assertEqual(second[:1],first)
    def test_repeated_origin_attestation_detected(self):
        first,source,claims=self.first()
        second=append(first,source,claims)
        self.assertIn("REPLAYED_ORIGIN_ATTESTATION",
                      second[-1]["retained_conflicts"])
    def test_replayed_bytes_detected(self):
        first,source,claims=self.first()
        second=append(first,source,claims)
        self.assertIn("REPLAYED_RESPONSE_BYTES",second[-1]["retained_conflicts"])
    def test_replayed_issuance_detected(self):
        first,source,claims=self.first()
        second=append(first,source,claims)
        self.assertIn("REPLAYED_ISSUANCE",second[-1]["retained_conflicts"])
    def test_reused_source_conflict_digest(self):
        first,source,claims=self.first()
        second=append(first,source,claims)
        self.assertIn("REUSED_SOURCE_CONFLICT_COMMITMENT",
                      second[-1]["retained_conflicts"])
    def test_provider_rotation_does_not_remove_byte_replay(self):
        first,source,claims=self.first()
        changed=copy.deepcopy(claims)
        for i,c in enumerate(changed):
            c["provider_id"]="new-provider-%d"%i
            c["session_id"]="rotated-session-%d"%i
            c["etag_sha256"]=h("new-etag-%d"%i)
            self.reseal(c)
        second=append(first,source,changed)
        self.assertIn("REPLAYED_RESPONSE_BYTES",second[-1]["retained_conflicts"])
    def test_missing_claim_rejected(self):
        self.reject(lambda s,c:c.pop())
    def test_extra_claim_rejected(self):
        self.reject(lambda s,c:c.append(copy.deepcopy(c[0])))
    def test_swapped_claims_rejected(self):
        self.reject(lambda s,c:c.reverse())
    def test_bad_origin_digest_rejected(self):
        self.reject(lambda s,c:c[0].update(origin_attestation_sha256="f"*64))
    def test_bad_response_hash_rejected(self):
        def change(s,c):
            c[0]["response_sha256"]="f"*64
            self.reseal(c[0])
        self.reject(change)
    def test_bad_issuance_rejected(self):
        def change(s,c):
            c[0]["issuance_sha256"]="f"*64
            self.reseal(c[0])
        self.reject(change)
    def test_bad_source_head_rejected(self):
        def change(s,c):
            c[0]["source_head_sha256"]="f"*64
            self.reseal(c[0])
        self.reject(change)
    def test_forged_external_origin_rejected(self):
        def change(s,c):
            c[0]["response_origin"]="EXTERNAL_AUTHENTICATED"
            self.reseal(c[0])
        self.reject(change)
    def test_forged_channel_authentication_rejected(self):
        def change(s,c):
            c[0]["independent_channel_authenticated"]=True
            self.reseal(c[0])
        self.reject(change)
    def test_forged_status_rejected(self):
        def change(s,c):
            c[0]["transport_status"]="HTTP_200_VERIFIED"
            self.reseal(c[0])
        self.reject(change)
    def test_upstream_ledger_rewrite_rejected(self):
        self.reject(lambda s,c:s[0]["observation"]["receipts"][0].update(
            provider_id="forged"))
    def test_history_rewrite_rejected(self):
        first,_,_=self.first()
        first[0]["entry_sha256"]="f"*64
        with self.assertRaises(ValueError):validate(first)
    def test_conflict_erasure_rejected(self):
        first,_,_=self.first()
        first[0]["retained_conflicts"].clear()
        with self.assertRaises(ValueError):validate(first)
    def test_false_authority_rejected(self):
        first,_,_=self.first()
        first[0]["authority_hold"]=False
        with self.assertRaises(ValueError):validate(first)
    def test_empty_history_report_rejected(self):
        with self.assertRaises(ValueError):report([])
    def test_no_mutation(self):
        first,source,claims=self.first()
        frozen=copy.deepcopy((first,source,claims))
        append(first,source,claims)
        self.assertEqual((first,source,claims),frozen)
    def test_capacity_halts_no_overwrite(self):
        import response_origin_attestation_rust145 as module
        first,source,claims=self.first()
        old=module.CAP
        try:
            module.CAP=1
            with self.assertRaises(ValueError):append(first,source,claims)
        finally:module.CAP=old
        self.assertEqual(len(first),1)

if __name__=="__main__":unittest.main()
