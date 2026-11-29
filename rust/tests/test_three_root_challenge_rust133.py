"""RUST-133 source-specific challenge and custody-boundary regressions."""
import copy
import hashlib
import unittest
from test_three_witness_acquisition_rust132 import sample as sample132
from three_witness_acquisition_rust132 import inspect
from three_root_challenge_rust133 import (
    DOMAIN,HOLD,ZERO,digest,issue,bind_response,append,validate,report,missing)

def h(s):return hashlib.sha256(s.encode()).hexdigest()

def fixture():
    temp,history,receipts=sample132()
    prior=inspect(history,receipts)
    return temp,prior

def requests(n=0):
    return [{"issuer_id":"issuer-%d"%i,
             "session_id":"session-%d-%d"%(n,i),
             "nonce_sha256":h("challenge-%d-%d"%(n,i))}
            for i in range(3)]

def response(item):
    return {"issuance_sha256":item["issuance_sha256"],
            "receipt_sha256":item["source_receipt_sha256"],
            "source_highwater_sha256":item["source_highwater_sha256"],
            "response_sha256":digest({
                "domain":DOMAIN,
                "issuance_sha256":item["issuance_sha256"],
                "receipt_sha256":item["source_receipt_sha256"],
                "source_highwater_sha256":item["source_highwater_sha256"]}),
            "response_origin":"CLAIMANT_SUPPLIED",
            "independent_acquisition_verified":False}

class ThreeRootChallengeRUST133(unittest.TestCase):
    def upstream(self):
        temp,source=fixture()
        self.addCleanup(temp.cleanup)
        return source
    def sample(self):
        source=self.upstream()
        rows=issue(source,requests())
        return source,rows
    def test_missing_evidence_holds(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_THREE_ROOT_EXTERNAL_CHALLENGE_EVIDENCE")
    def test_zero_history_head(self):
        self.assertEqual(validate([]),ZERO)
    def test_three_source_specific_issuances(self):
        source,rows=self.sample()
        self.assertEqual(len(rows),3)
        self.assertEqual(len({row["issuance_sha256"] for row in rows}),3)
    def test_unobserved_response_remains_none(self):
        _,rows=self.sample()
        self.assertTrue(all(row["response_sha256"] is None for row in rows))
    def test_one_claimant_response_bound(self):
        _,rows=self.sample()
        item=bind_response(rows[0],response(rows[0]))
        self.assertEqual(item["response_origin"],"CLAIMANT_SUPPLIED")
        self.assertFalse(item["independent_acquisition_verified"])
    def test_cannot_bind_twice(self):
        _,rows=self.sample()
        item=bind_response(rows[0],response(rows[0]))
        with self.assertRaises(ValueError):bind_response(item,response(item))
    def test_response_issuance_swap_rejected(self):
        _,rows=self.sample()
        bad=response(rows[1])
        with self.assertRaises(ValueError):bind_response(rows[0],bad)
    def test_response_digest_forgery_rejected(self):
        _,rows=self.sample()
        bad=response(rows[0]);bad["response_sha256"]="f"*64
        with self.assertRaises(ValueError):bind_response(rows[0],bad)
    def test_response_source_replacement_rejected(self):
        _,rows=self.sample()
        bad=response(rows[0]);bad["receipt_sha256"]="f"*64
        with self.assertRaises(ValueError):bind_response(rows[0],bad)
    def test_fake_external_response_rejected(self):
        _,rows=self.sample()
        bad=response(rows[0]);bad["response_origin"]="EXTERNAL_ATTESTED"
        with self.assertRaises(ValueError):bind_response(rows[0],bad)
    def test_fake_independence_rejected(self):
        _,rows=self.sample()
        bad=response(rows[0]);bad["independent_acquisition_verified"]=True
        with self.assertRaises(ValueError):bind_response(rows[0],bad)
    def test_durable_history_first_append(self):
        source,rows=self.sample()
        first=append([],source,rows)
        self.assertEqual(first[0]["previous_sha256"],ZERO)
    def test_upstream_highwater_common_ancestry_retained(self):
        source,rows=self.sample()
        first=append([],source,rows)
        self.assertIn("COMMON_SIGNED_HIGHWATER_ANCESTRY",
                      first[0]["retained_conflicts"])
    def test_duplicate_highwater_across_three_roots_flagged(self):
        source,rows=self.sample()
        first=append([],source,rows)
        self.assertIn("COMMON_SIGNED_HIGHWATER",
                      first[0]["retained_conflicts"])
    def test_append_is_deterministic(self):
        source,rows=self.sample()
        self.assertEqual(append([],source,rows),append([],source,rows))
    def test_prefix_preserved(self):
        source,rows=self.sample()
        old=append([],source,rows)
        new=append(old,source,issue(source,requests(1)))
        self.assertEqual(new[:len(old)],old)
    def test_repeated_claimant_source_detected(self):
        source,rows=self.sample()
        old=append([],source,rows)
        new=append(old,source,issue(source,requests(1)))
        self.assertIn("REUSED_SOURCE_RECEIPT",new[-1]["retained_conflicts"])
    def test_cross_session_issuer_reuse_detected(self):
        source,rows=self.sample()
        old=append([],source,rows)
        new=append(old,source,issue(source,requests(1)))
        self.assertIn("REUSED_ISSUER_ID",new[-1]["retained_conflicts"])
    def test_cross_session_challenge_nonce_replay(self):
        source,rows=self.sample()
        old=append([],source,rows)
        new=append(old,source,issue(source,requests()))
        self.assertIn("REPLAYED_CHALLENGE_NONCE",new[-1]["retained_conflicts"])
    def test_cross_session_issuance_replay(self):
        source,rows=self.sample()
        old=append([],source,rows)
        new=append(old,source,issue(source,requests()))
        self.assertIn("REPLAYED_CHALLENGE_ISSUANCE",
                      new[-1]["retained_conflicts"])
    def test_replayed_claimant_response_detected(self):
        source,rows=self.sample()
        old=append([],source,[bind_response(r,response(r)) for r in rows])
        new=append(old,source,[bind_response(r,response(r)) for r in rows])
        self.assertIn("REPLAYED_CLAIMANT_RESPONSE",new[-1]["retained_conflicts"])
    def test_unchanged_history_digest_bound(self):
        source,rows=self.sample()
        ledger=append([],source,rows)
        sealed=report(ledger)
        self.assertEqual(sealed["status"],HOLD)
        self.assertEqual(sealed["independent_witnesses_verified"],0)
        self.assertFalse(sealed["release_authorized"])
    def test_erased_conflicts_rejected(self):
        source,rows=self.sample()
        ledger=append([],source,rows)
        ledger[0]["retained_conflicts"].clear()
        with self.assertRaises(ValueError):validate(ledger)
    def test_rewritten_issuer_rejected(self):
        source,rows=self.sample()
        ledger=append([],source,rows)
        ledger[0]["entries"][0]["issuer_id"]="altered"
        with self.assertRaises(ValueError):validate(ledger)
    def test_invalid_issuance_hash_rejected(self):
        source,rows=self.sample()
        rows[0]["issuance_sha256"]="f"*64
        with self.assertRaises(ValueError):append([],source,rows)
    def test_wrong_source_projection_rejected(self):
        source,rows=self.sample()
        rows[0]["source_receipt_sha256"]="f"*64
        with self.assertRaises(ValueError):append([],source,rows)
    def test_modified_report_rejected(self):
        source,rows=self.sample()
        source["independent_roots_verified"]=1
        with self.assertRaises(ValueError):append([],source,rows)
    def test_missing_three_roots_rejected(self):
        source,rows=self.sample()
        rows.pop()
        with self.assertRaises(ValueError):append([],source,rows)
    def test_rollback_digest_rejected(self):
        source,rows=self.sample()
        old=append([],source,rows)
        new=append(old,source,issue(source,requests(1)))
        new[1]["previous_sha256"]="f"*64
        with self.assertRaises(ValueError):validate(new)
    def test_no_mutation_of_inputs(self):
        source,rows=self.sample()
        freeze=copy.deepcopy((source,rows))
        append([],source,rows)
        self.assertEqual((source,rows),freeze)
    def test_capacity_prevents_overwrite(self):
        import three_root_challenge_rust133 as mod
        source,rows=self.sample()
        history=append([],source,rows)
        old=mod.LIMIT
        try:
            mod.LIMIT=1
            with self.assertRaises(ValueError):
                append(history,source,issue(source,requests(1)))
        finally:mod.LIMIT=old

if __name__=="__main__":unittest.main()
