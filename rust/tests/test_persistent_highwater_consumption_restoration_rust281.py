#!/usr/bin/env python3
"""RUST-281 exact historical identity, replay, crash and persistence tests."""
import json
import multiprocessing
import tempfile
import unittest
from pathlib import Path
from test_frozen_highwater_consumption_restoration_rust280 import FrozenHighwaterConsumptionRestorationCases
from persistent_highwater_consumption_restoration_rust281 import consume,inspect,GENESIS
from pinned_endpoint_identity_rust239 import canonical

def concurrent(path,args,queue):
    try:
        consume(path,args,GENESIS,0)
        queue.put("COMMITTED")
    except ValueError as exc:queue.put(str(exc))

class RestorationSourceConsumptionCases(unittest.TestCase):
    def setUp(self):
        self.fixture=FrozenHighwaterConsumptionRestorationCases("test_frozen_original_restores_to_hold")
        self.fixture.setUp()
        self.temp=tempfile.TemporaryDirectory(prefix="rust281-")
        self.path=Path(self.temp.name)/"restoration-ledger.json"
    def tearDown(self):
        self.temp.cleanup();self.fixture.tearDown()
    def args(self):
        f=self.fixture;x=f.fixture
        return dict(raw=f.original_bytes,historical_witness_id=f.historical,
                    frozen_envelope_pins=x.envelopes,
                    frozen_statement_pins=x.statements,
                    witness_roots=x.f.roots,signed_source=f.signed,
                    source_roots=f.root,frozen_source_pins=f.source_pins,
                    previous_source_sha256=f.previous)
    def consume(self,head=GENESIS,generation=0,fail_at=None,**changes):
        args=self.args();args.update(changes)
        return consume(self.path,args,head,generation,fail_at=fail_at)
    def test_one_use_source_preserves_original_witness(self):
        x=self.consume()
        self.assertEqual(x["historical_witness_id"],"issuer-1")
        self.assertEqual(x["source_id"],"issuer-0")
        self.assertFalse(x["recovery_authorized"])
    def test_original_history_survives_restart(self):
        x=self.consume()
        doc=inspect(self.path,x["head_sha256"],1)
        self.assertEqual(doc["entries"][0]["historical_witness_id"],"issuer-1")
        self.assertEqual(doc["entries"][0]["original_envelope_sha256"],
                         self.fixture.original_pin)
    def test_same_challenge_after_restart_fails(self):
        x=self.consume()
        with self.assertRaisesRegex(ValueError,"RUST281_CHALLENGE_REPLAY"):
            self.consume(x["head_sha256"],1)
    def test_stale_start_fails(self):
        self.consume()
        with self.assertRaisesRegex(ValueError,"RUST281_STALE_STARTING_INVENTORY"):
            self.consume()
    def test_new_challenge_new_source_claim(self):
        x=self.consume()
        self.fixture.amend(acquisition_challenge_sha256="f"*64)
        y=self.consume(x["head_sha256"],1)
        self.assertEqual(y["generation"],2)
        self.assertEqual(inspect(self.path)["entries"][1]["historical_witness_id"],
                         "issuer-1")
    def test_same_challenge_repackaged_claim_rejected(self):
        x=self.consume()
        self.fixture.amend(acquisition_channel_sha256="f"*64)
        with self.assertRaisesRegex(ValueError,"RUST281_CHALLENGE_REPLAY"):
            self.consume(x["head_sha256"],1)
    def test_historical_identity_change_fails_before_consumption(self):
        self.fixture.amend(historical_witness_id="issuer-0")
        with self.assertRaises(ValueError):self.consume()
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_forged_source_claim_fails_before_consumption(self):
        self.fixture.signed["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.consume()
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_original_receipt_change_fails_before_consumption(self):
        with self.assertRaises(ValueError):
            self.consume(raw=self.fixture.original_bytes+b"tamper")
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_unfrozen_source_repin_fails(self):
        self.fixture.amend(repin=False,acquisition_channel_sha256="f"*64)
        with self.assertRaisesRegex(ValueError,"RUST280_REPINNED_SOURCE_CLAIM"):
            self.consume()
    def test_pre_replace_crash_no_consumption(self):
        with self.assertRaisesRegex(RuntimeError,"RUST281_PRE_REPLACE_CRASH"):
            self.consume(fail_at="before_replace")
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_post_replace_crash_requires_readback(self):
        with self.assertRaisesRegex(RuntimeError,"RUST281_POST_REPLACE_CRASH"):
            self.consume(fail_at="after_replace")
        d=inspect(self.path)
        self.assertEqual(d["generation"],1)
        with self.assertRaisesRegex(ValueError,"RUST281_CHALLENGE_REPLAY"):
            self.consume(d["head_sha256"],1)
    def test_corrupted_ledger_fails_closed(self):
        self.consume();self.path.write_bytes(b"{broken")
        with self.assertRaisesRegex(ValueError,"RUST281_CORRUPT_LEDGER"):
            inspect(self.path)
    def test_parent_rewrite_fails_closed(self):
        self.consume()
        d=json.loads(self.path.read_bytes())
        d["entries"][0]["previous_sha256"]="f"*64
        self.path.write_bytes(canonical(d))
        with self.assertRaisesRegex(ValueError,"RUST281_ANCESTRY_CONFLICT"):
            inspect(self.path)
    def test_fixed_outside_head_detects_local_rollback(self):
        x=self.consume();self.path.unlink()
        with self.assertRaisesRegex(ValueError,"RUST281_EXTERNAL_HIGHWATER_CONFLICT"):
            inspect(self.path,x["head_sha256"],1)
    def test_fixed_outside_generation_detects_replay(self):
        x=self.consume()
        with self.assertRaisesRegex(ValueError,"RUST281_EXTERNAL_GENERATION_CONFLICT"):
            inspect(self.path,x["head_sha256"],0)
    def test_concurrent_writers_one_consumption(self):
        q=multiprocessing.Queue()
        workers=[multiprocessing.Process(target=concurrent,
                 args=(str(self.path),self.args(),q)) for _ in range(2)]
        for p in workers:p.start()
        for p in workers:p.join(20)
        self.assertTrue(all(p.exitcode==0 for p in workers))
        self.assertEqual(sorted(q.get(timeout=3) for _ in workers),
                         ["COMMITTED","RUST281_STALE_STARTING_INVENTORY"])
        self.assertEqual(inspect(self.path)["generation"],1)
    def test_local_history_cannot_claim_independent_custody(self):
        self.consume()
        d=inspect(self.path)
        self.assertFalse(d["independent_custody_verified"])
        self.assertFalse(d["recovery_authorized"])
        self.assertFalse(d["successor_authorized"])
if __name__=="__main__":unittest.main()
