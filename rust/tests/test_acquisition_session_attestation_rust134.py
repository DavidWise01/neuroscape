"""RUST-134 acquisition-session custody attestation and replay tests."""
import copy
import hashlib
import unittest
from test_three_root_challenge_rust133 import fixture as source_fixture,requests,response
from three_root_challenge_rust133 import issue,bind_response,append as append133
from acquisition_session_attestation_rust134 import (
    DOMAIN,HOLD,digest,append,validate,report,missing,ZERO)

def h(v):return hashlib.sha256(v.encode()).hexdigest()

def make_challenge_history(source,session=0):
    items=issue(source,requests(session))
    items=[bind_response(item,response(item)) for item in items]
    return append133([],source,items)

def attestations(challenge_history,session=0):
    rows=[]
    for index,item in enumerate(challenge_history[-1]["entries"]):
        core={"custodian_id":"custodian-"+str(index),
              "acquisition_id":"acquisition-%d-%d"%(session,index),
              "acquisition_nonce_sha256":h("acquisition-nonce-%d-%d"%(session,index)),
              "witness_id":item["witness_id"],
              "issuer_id":item["issuer_id"],
              "session_id":item["session_id"],
              "challenge_nonce_sha256":item["challenge_nonce_sha256"],
              "issuance_sha256":item["issuance_sha256"],
              "response_sha256":item["response_sha256"],
              "source_ancestry_sha256":item["source_ancestry_sha256"],
              "source_highwater_sha256":item["source_highwater_sha256"],
              "acquisition_channel":"CLAIMANT_DECLARED",
              "independent_channel_authenticated":False}
        rows.append({**core,"attestation_sha256":digest(core)})
    return rows

def rebind(item):
    item["attestation_sha256"]=digest({
        k:v for k,v in item.items() if k!="attestation_sha256"})

class AcquisitionSessionAttestationRUST134(unittest.TestCase):
    def source(self):
        temp,source=source_fixture()
        self.addCleanup(temp.cleanup)
        return source
    def case(self):
        source=self.source()
        challenge=make_challenge_history(source)
        return challenge,attestations(challenge)
    def first(self):
        challenge,records=self.case()
        return append([],challenge,records),challenge,records
    def reject(self,mutation):
        challenge,records=self.case()
        mutation(challenge,records)
        with self.assertRaises((ValueError,KeyError,TypeError)):
            append([],challenge,records)
    def test_missing_session_is_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_AUTHENTICATED_ACQUISITION_SESSIONS")
    def test_zero_head(self):
        self.assertEqual(validate([]),ZERO)
    def test_three_claimant_attestations(self):
        challenge,records=self.case()
        self.assertEqual(len(records),3)
        self.assertEqual(len(append([],challenge,records)[0]["observation"]["attestations"]),3)
    def test_claimant_attestations_are_not_independent(self):
        first,_,_=self.first()
        result=report(first)
        self.assertEqual(result["status"],HOLD)
        self.assertEqual(result["independent_witness_roots_verified"],0)
        self.assertFalse(result["release_authorized"])
    def test_common_signed_highwater_remains_conflict(self):
        first,_,_=self.first()
        self.assertIn("COMMON_SIGNED_HIGHWATER",first[0]["retained_conflicts"])
    def test_common_source_ancestry_remains(self):
        first,_,_=self.first()
        self.assertIn("COMMON_SIGNED_HIGHWATER_ANCESTRY",
                      first[0]["retained_conflicts"])
    def test_history_is_deterministic(self):
        challenge,records=self.case()
        self.assertEqual(append([],challenge,records),
                         append([],challenge,records))
    def test_prefix_append_immutable(self):
        first,challenge,records=self.first()
        next_ledger=append(first,challenge,records)
        self.assertEqual(next_ledger[:1],first)
    def test_replayed_highwater_detected(self):
        first,challenge,records=self.first()
        later=append(first,challenge,records)
        self.assertIn("REPLAYED_CHALLENGE_HISTORY_HEAD",
                      later[-1]["retained_conflicts"])
    def test_reused_acquisition_ids_detected(self):
        first,challenge,records=self.first()
        later=append(first,challenge,records)
        self.assertIn("REUSED_ACQUISITION_ID",later[-1]["retained_conflicts"])
    def test_replayed_acquisition_nonces_detected(self):
        first,challenge,records=self.first()
        later=append(first,challenge,records)
        self.assertIn("REPLAYED_ACQUISITION_NONCE",later[-1]["retained_conflicts"])
    def test_reused_custodian_detected(self):
        first,challenge,records=self.first()
        later=append(first,challenge,records)
        self.assertIn("REUSED_CUSTODIAN_ID",later[-1]["retained_conflicts"])
    def test_rotated_custodians_preserve_source_ancestry(self):
        first,challenge,records=self.first()
        newer=copy.deepcopy(records)
        for i,row in enumerate(newer):
            row["custodian_id"]="rotated-"+str(i)
            row["acquisition_id"]="rotated-session-"+str(i)
            row["acquisition_nonce_sha256"]=h("rotated-nonce-"+str(i))
            rebind(row)
        second=append(first,challenge,newer)
        self.assertIn("SHARED_ACQUISITION_SOURCE_ANCESTRY",
                      second[-1]["retained_conflicts"])
    def test_replayed_claimant_response_detected(self):
        first,challenge,records=self.first()
        second=append(first,challenge,records)
        self.assertIn("REINTRODUCED_CLAIMANT_RESPONSE",
                      second[-1]["retained_conflicts"])
    def test_bad_attestation_digest_rejected(self):
        self.reject(lambda h,r:r[0].update(attestation_sha256="f"*64))
    def test_rebound_source_receipt_mismatch_rejected(self):
        def change(h,r):
            r[0]["source_highwater_sha256"]="f"*64
            rebind(r[0])
        self.reject(change)
    def test_rebound_challenge_nonce_mismatch_rejected(self):
        def change(h,r):
            r[0]["challenge_nonce_sha256"]="f"*64
            rebind(r[0])
        self.reject(change)
    def test_fake_independent_channel_rejected(self):
        def change(h,r):
            r[0]["independent_channel_authenticated"]=True
            rebind(r[0])
        self.reject(change)
    def test_fake_external_acquisition_channel_rejected(self):
        def change(h,r):
            r[1]["acquisition_channel"]="EXTERNAL_AUTHENTICATED"
            rebind(r[1])
        self.reject(change)
    def test_missing_acquisition_rejected(self):
        self.reject(lambda h,r:r.pop())
    def test_extra_acquisition_rejected(self):
        self.reject(lambda h,r:r.append(copy.deepcopy(r[0])))
    def test_attestation_order_swap_rejected(self):
        self.reject(lambda h,r:r.reverse())
    def test_unanswered_challenge_rejected(self):
        def change(h,r):
            h[0]["entries"][0]["response_sha256"]=None
        self.reject(change)
    def test_upstream_history_mutation_rejected(self):
        def change(h,r):
            h[0]["entries"][0]["issuer_id"]="tampered"
        self.reject(change)
    def test_conflict_erasure_rejected(self):
        first,_,_=self.first()
        first[0]["retained_conflicts"].clear()
        with self.assertRaises(ValueError):validate(first)
    def test_digest_rewrite_rejected(self):
        first,_,_=self.first()
        first[0]["entry_sha256"]="f"*64
        with self.assertRaises(ValueError):validate(first)
    def test_ledger_authority_forgery_rejected(self):
        first,_,_=self.first()
        first[0]["authority_hold"]=False
        with self.assertRaises(ValueError):validate(first)
    def test_no_input_mutation(self):
        challenge,records=self.case()
        snapshot=copy.deepcopy((challenge,records))
        append([],challenge,records)
        self.assertEqual(snapshot,(challenge,records))
    def test_bounded_capacity_blocks_append(self):
        import acquisition_session_attestation_rust134 as module
        first,challenge,records=self.first()
        old=module.LIMIT
        try:
            module.LIMIT=1
            with self.assertRaises(ValueError):append(first,challenge,records)
        finally:module.LIMIT=old
    def test_replay_and_challenge_digests_preserved(self):
        first,challenge,records=self.first()
        result=append(first,challenge,records)
        self.assertEqual(result[-1]["observation"]["challenge_head_sha256"],
                         first[0]["observation"]["challenge_head_sha256"])

if __name__=="__main__":
    unittest.main()
