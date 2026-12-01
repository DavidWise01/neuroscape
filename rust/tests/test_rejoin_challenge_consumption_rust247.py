#!/usr/bin/env python3
"""RUST-247 replay, crash boundary, and historical witness survival tests."""
import copy
import json
import multiprocessing
import tempfile
import unittest
from pathlib import Path
from test_historical_custodian_rejoin_rust246 import HistoricalRejoinCases
from historical_custodian_rejoin_rust246 import rejoin
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from rejoin_challenge_consumption_rust247 import GENESIS,consume,inspect

def race_worker(path,args,q):
    try:
        consume(path,args,GENESIS,0)
        q.put("COMMITTED")
    except ValueError as e:q.put(str(e))

class RejoinConsumptionCases(unittest.TestCase):
    def setUp(self):
        self.fixture=HistoricalRejoinCases("test_original_rejoin_matches_but_still_holds")
        self.fixture.setUp()
        self.tmp=tempfile.TemporaryDirectory(prefix="rust247-")
        self.path=Path(self.tmp.name)/"consumed.json"
        self.args={"rust245_args":self.fixture.rust245,
                   "signed_rejoins":self.fixture.signed,
                   "frozen_rejoin_pins":self.fixture.rejoin_pins,
                   "prior_rejoin_pin":self.fixture.parent}
    def tearDown(self):
        self.tmp.cleanup();self.fixture.tearDown()
    def first(self):
        return consume(self.path,self.args,GENESIS,0)
    def test_consume_holds_without_recovery(self):
        result=self.first()
        self.assertEqual(result["status"],"HOLD_RUST247_EXTERNAL_CONSUMPTION_ANCHOR_MISSING")
        self.assertFalse(result["recovery_authorized"])
        self.assertFalse(result["rejoin_authorized"])
    def test_restart_retains_one_use_challenge(self):
        result=self.first()
        state=inspect(self.path,result["head_sha256"],1)
        self.assertEqual(state["generation"],1)
        self.assertEqual(state["entries"][0]["challenge_sha256"],"e"*64)
    def test_duplicate_challenge_after_restart_rejected(self):
        result=self.first()
        with self.assertRaisesRegex(ValueError,"RUST247_CHALLENGE_REPLAY"):
            consume(self.path,self.args,result["head_sha256"],1)
    def test_stale_starting_head_rejected(self):
        self.first()
        with self.assertRaisesRegex(ValueError,"RUST247_STALE_STARTING_REGISTER"):
            consume(self.path,self.args,GENESIS,0)
    def test_frozen_external_head_conflict(self):
        self.first()
        with self.assertRaisesRegex(ValueError,"RUST247_EXTERNAL_ROLLBACK_CONFLICT"):
            inspect(self.path,GENESIS,0)
    def test_frozen_generation_conflict(self):
        r=self.first()
        with self.assertRaisesRegex(ValueError,"RUST247_EXTERNAL_GENERATION_CONFLICT"):
            inspect(self.path,r["head_sha256"],0)
    def test_crash_before_replace_preserves_absence(self):
        with self.assertRaisesRegex(RuntimeError,"RUST247_PRE_REPLACE_CRASH"):
            consume(self.path,self.args,GENESIS,0,fail_at="before_replace")
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_crash_after_replace_is_visible(self):
        with self.assertRaisesRegex(RuntimeError,"RUST247_POST_REPLACE_CRASH"):
            consume(self.path,self.args,GENESIS,0,fail_at="after_replace")
        state=inspect(self.path)
        self.assertEqual(state["generation"],1)
        with self.assertRaisesRegex(ValueError,"RUST247_CHALLENGE_REPLAY"):
            consume(self.path,self.args,state["head_sha256"],1)
    def test_mutated_historical_pin_refuses_consumption(self):
        self.fixture.rust245["frozen_historical_pins"]["outside-2"]="f"*64
        result=self.first()
        self.assertEqual(result["status"],"HOLD_RUST247_REJOIN_NOT_QUALIFIED")
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_minor_fork_refuses_consumption(self):
        d=copy.deepcopy(self.fixture.docs[0]);d["rejoined_head_sha256"]="f"*64
        self.fixture.resign(d)
        result=self.first()
        self.assertEqual(result["status"],"HOLD_RUST247_REJOIN_NOT_QUALIFIED")
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_forged_signature_is_not_persisted(self):
        self.args["signed_rejoins"][0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.first()
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_local_corruption_quarantined(self):
        self.first();self.path.write_bytes(b"{invalid")
        with self.assertRaisesRegex(ValueError,"RUST247_CORRUPT_REGISTER"):
            inspect(self.path)
    def test_local_ancestry_rewrite_quarantined(self):
        self.first();doc=json.loads(self.path.read_text())
        doc["entries"][0]["previous_sha256"]="f"*64
        self.path.write_text(json.dumps(doc))
        with self.assertRaisesRegex(ValueError,"RUST247_ANCESTRY_CONFLICT"):
            inspect(self.path)
    def test_two_processes_only_one_consumes(self):
        q=multiprocessing.Queue()
        procs=[multiprocessing.Process(target=race_worker,args=(str(self.path),self.args,q))
               for _ in range(2)]
        for p in procs:p.start()
        for p in procs:p.join(12)
        self.assertTrue(all(p.exitcode==0 for p in procs))
        self.assertEqual(sorted(q.get(timeout=3) for _ in procs),
                         ["COMMITTED","RUST247_STALE_STARTING_REGISTER"])
        self.assertEqual(inspect(self.path)["generation"],1)
    def test_new_receipt_original_checkpoint_must_not_change(self):
        self.first()
        original=inspect(self.path)["entries"][0]["original_checkpoint_sha256"]
        self.assertEqual(original,self.fixture.base.pins["outside-2"])
    def test_unchanged_ledger_unqualified_rejoin_does_not_mutate(self):
        self.fixture.rejoin_pins.clear()
        result=self.first()
        self.assertEqual(result["status"],"HOLD_RUST247_REJOIN_NOT_QUALIFIED")
        self.assertEqual(inspect(self.path)["head_sha256"],GENESIS)

if __name__=="__main__":unittest.main()
