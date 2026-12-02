#!/usr/bin/env python3
"""RUST-257 restart, replay, fork preservation and atomic failure boundaries."""
import copy
import json
import multiprocessing
import tempfile
import unittest
from pathlib import Path
from test_historical_fork_rejoin_rust256 import HistoricalForkRejoinCases
from persistent_minority_rejoin_rust257 import consume,inspect,GENESIS
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

def compete(path,args,queue):
    try:
        consume(path,args,GENESIS,0,selection=(2,"issuer-1"))
        queue.put("COMMITTED")
    except ValueError as exc:
        queue.put(str(exc))

class PersistentMinorityRejoinCases(unittest.TestCase):
    def setUp(self):
        self.fixture=HistoricalForkRejoinCases("test_two_returning_issuers_still_hold")
        self.fixture.setUp()
        self.tmp=tempfile.TemporaryDirectory(prefix="rust257-")
        self.path=Path(self.tmp.name)/"minority-ledger.json"
    def tearDown(self):
        self.tmp.cleanup();self.fixture.tearDown()
    def args(self):
        f=self.fixture
        return {"rust255_args":f.check_args(),
                "signed_rejoins":f.rejoins,
                "frozen_rejoin_pins":f.pins}
    def write(self,head=GENESIS,generation=0,selection=(2,"issuer-1"),fail_at=None):
        return consume(self.path,self.args(),head,generation,
                       selection=selection,fail_at=fail_at)
    def test_first_consumption_holds(self):
        x=self.write()
        self.assertEqual(x["status"],"HOLD_RUST257_EXTERNAL_CONSUMPTION_PIN_MISSING")
        self.assertFalse(x["recovery_authorized"])
    def test_restart_readback_preserves_original_pin(self):
        x=self.write()
        r=inspect(self.path,x["head_sha256"],1)
        self.assertEqual(r["entries"][0]["original_receipt_sha256"],
                         self.fixture.rejoins[1]["statement"]["original_receipt_sha256"])
        self.assertEqual(r["generation"],1)
    def test_reused_challenge_after_restart_rejected(self):
        x=self.write()
        with self.assertRaisesRegex(ValueError,"RUST257_CHALLENGE_REPLAY"):
            self.write(x["head_sha256"],1)
    def test_stale_start_rejected(self):
        self.write()
        with self.assertRaisesRegex(ValueError,"RUST257_STALE_STARTING_LEDGER"):
            self.write()
    def test_second_epoch_return_with_fresh_challenge(self):
        a=self.write()
        b=self.write(a["head_sha256"],1,selection=(1,"issuer-0"))
        self.assertEqual(b["generation"],2)
        self.assertEqual(inspect(self.path)["generation"],2)
    def test_external_frozen_head_detects_rollback(self):
        a=self.write()
        with self.assertRaisesRegex(ValueError,"RUST257_EXTERNAL_HIGHWATER_CONFLICT"):
            inspect(self.path,GENESIS,0)
        self.assertEqual(inspect(self.path,a["head_sha256"],1)["generation"],1)
    def test_external_generation_detects_rewrite(self):
        a=self.write()
        with self.assertRaisesRegex(ValueError,"RUST257_EXTERNAL_GENERATION_CONFLICT"):
            inspect(self.path,a["head_sha256"],0)
    def test_pre_replace_crash_writes_nothing(self):
        with self.assertRaisesRegex(RuntimeError,"RUST257_PRE_REPLACE_CRASH"):
            self.write(fail_at="before_replace")
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_post_replace_crash_requires_readback(self):
        with self.assertRaisesRegex(RuntimeError,"RUST257_POST_REPLACE_CRASH"):
            self.write(fail_at="after_replace")
        state=inspect(self.path)
        self.assertEqual(state["generation"],1)
        with self.assertRaisesRegex(ValueError,"RUST257_CHALLENGE_REPLAY"):
            self.write(state["head_sha256"],1)
    def test_corrupt_ledger_fail_closed(self):
        self.write()
        self.path.write_bytes(b"{bad")
        with self.assertRaisesRegex(ValueError,"RUST257_CORRUPT_LEDGER"):
            inspect(self.path)
    def test_ancestry_substitution_fail_closed(self):
        self.write()
        doc=json.loads(self.path.read_text())
        doc["entries"][0]["previous_sha256"]="f"*64
        self.path.write_text(json.dumps(doc))
        with self.assertRaisesRegex(ValueError,"RUST257_ANCESTRY_CONFLICT"):
            inspect(self.path)
    def test_minor_branch_preserved_in_receipt_result(self):
        self.fixture.amend(1,claimed_epoch_head_sha256="f"*64)
        x=self.write()
        self.assertEqual(len([b for b in x["competing_epoch_branches"] if b["epoch"]==2]),2)
    def test_original_minor_receipt_substitution_not_consumed(self):
        self.fixture.amend(1,original_receipt_sha256="f"*64)
        x=self.write()
        self.assertEqual(x["status"],"HOLD_RUST257_UNQUALIFIED_REJOIN")
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_forged_signature_not_consumed(self):
        self.fixture.rejoins[1]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.write()
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_competing_processes_exactly_one_wins(self):
        q=multiprocessing.Queue()
        p=[multiprocessing.Process(target=compete,args=(str(self.path),self.args(),q))
           for _ in range(2)]
        for proc in p:proc.start()
        for proc in p:proc.join(15)
        self.assertTrue(all(proc.exitcode==0 for proc in p))
        self.assertEqual(sorted(q.get(timeout=3) for _ in p),
                         ["COMMITTED","RUST257_STALE_STARTING_LEDGER"])
        self.assertEqual(inspect(self.path)["generation"],1)
    def test_rejoin_receipt_repin_rejected(self):
        self.fixture.amend(1,repin=False,rejoin_challenge_sha256="f"*64)
        x=self.write()
        self.assertEqual(x["status"],"HOLD_RUST257_UNQUALIFIED_REJOIN")
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_wrong_selection_never_consumes(self):
        with self.assertRaisesRegex(ValueError,"RUST257_UNIQUE_SELECTION_REQUIRED"):
            self.write(selection=(5,"issuer-9"))
        self.assertEqual(inspect(self.path)["generation"],0)
if __name__=="__main__":unittest.main()
