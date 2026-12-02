#!/usr/bin/env python3
"""RUST-261 source consumption replay, crash, corruption and rollback tests."""
import json
import multiprocessing
import tempfile
import unittest
from pathlib import Path
from test_cross_custodian_restoration_rust260 import CrossCustodianRestorationCases
from source_challenge_consumption_rust261 import consume,inspect,GENESIS
from pinned_endpoint_identity_rust239 import canonical

def concurrent_consume(path,args,queue):
    try:
        consume(path=path,**args)
        queue.put("COMMITTED")
    except ValueError as exc:
        queue.put(str(exc))

class SourceConsumptionCases(unittest.TestCase):
    def setUp(self):
        self.f=CrossCustodianRestorationCases("test_exact_restoration_remains_hold")
        self.f.setUp()
        self.tmp=tempfile.TemporaryDirectory(prefix="rust261-")
        self.path=Path(self.tmp.name)/"source-ledger.json"
    def tearDown(self):
        self.tmp.cleanup();self.f.tearDown()
    def args(self,head=GENESIS,generation=0):
        f=self.f
        return dict(raw=f.original_bytes,target_witness_id=f.target,
                    frozen_envelope_pins=f.f.envelope_pins,
                    frozen_statement_pins=f.f.statement_pins,
                    witness_roots=f.f.f.roots,
                    signed_source=f.signed,
                    source_roots=f.source_root,
                    frozen_source_pins=f.source_pins,
                    expected_head=head,expected_generation=generation,
                    previous_source_sha256=f.previous)
    def consume(self,head=GENESIS,generation=0,**kw):
        args=self.args(head,generation)
        args.update(kw)
        return consume(path=self.path,**args)
    def test_frozen_first_consumption_hold(self):
        result=self.consume()
        self.assertEqual(result["status"],"HOLD_RUST261_EXTERNAL_CONSUMPTION_ANCHOR_MISSING")
        self.assertEqual(result["generation"],1)
        self.assertFalse(result["recovery_authorized"])
    def test_restart_readback_reproduces_exact_receipt(self):
        x=self.consume()
        d=inspect(self.path,x["head_sha256"],1)
        self.assertEqual(d["entries"][0]["source_attestation_sha256"],
                         self.f.source_pins[self.f.source])
    def test_replayed_source_challenge_rejected_after_restart(self):
        x=self.consume()
        with self.assertRaisesRegex(ValueError,"RUST261_SOURCE_CHALLENGE_REPLAY"):
            self.consume(x["head_sha256"],1)
    def test_stale_start_inventory_rejected(self):
        self.consume()
        with self.assertRaisesRegex(ValueError,"RUST261_STALE_STARTING_INVENTORY"):
            self.consume()
    def test_fresh_challenge_accepted_without_claiming_independence(self):
        x=self.consume()
        self.f.revise(acquisition_challenge_sha256="f"*64)
        y=self.consume(x["head_sha256"],1)
        self.assertEqual(y["generation"],2)
        self.assertFalse(y["source_independence_verified"])
    def test_reused_challenge_with_new_source_signature_rejected(self):
        x=self.consume()
        self.f.revise(source_channel_sha256="f"*64)
        with self.assertRaisesRegex(ValueError,"RUST261_SOURCE_CHALLENGE_REPLAY"):
            self.consume(x["head_sha256"],1)
    def test_original_bytes_substitution_does_not_consume(self):
        with self.assertRaises(ValueError):
            self.consume(raw=self.f.original_bytes+b"altered")
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_forged_source_attestation_does_not_consume(self):
        self.f.signed["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.consume()
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_frozen_source_pin_conflict_does_not_consume(self):
        self.f.revise(repin=False,source_channel_sha256="f"*64)
        with self.assertRaisesRegex(ValueError,"RUST260_FROZEN_SOURCE_REPIN"):
            self.consume()
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_pre_replace_interruption_writes_nothing(self):
        with self.assertRaisesRegex(RuntimeError,"RUST261_PRE_REPLACE_INTERRUPTION"):
            self.consume(fail_at="before_replace")
        self.assertEqual(inspect(self.path)["generation"],0)
    def test_post_replace_interruption_requires_readback(self):
        with self.assertRaisesRegex(RuntimeError,"RUST261_POST_REPLACE_INTERRUPTION"):
            self.consume(fail_at="after_replace")
        d=inspect(self.path)
        self.assertEqual(d["generation"],1)
        with self.assertRaisesRegex(ValueError,"RUST261_SOURCE_CHALLENGE_REPLAY"):
            self.consume(d["head_sha256"],1)
    def test_corruption_fails_closed(self):
        self.consume()
        self.path.write_bytes(b"{broken")
        with self.assertRaisesRegex(ValueError,"RUST261_CORRUPT_LEDGER"):
            inspect(self.path)
    def test_ancestor_mutation_fails_closed(self):
        self.consume()
        d=json.loads(self.path.read_bytes())
        d["entries"][0]["previous_sha256"]="f"*64
        self.path.write_bytes(canonical(d))
        with self.assertRaisesRegex(ValueError,"RUST261_ANCESTRY_CONFLICT"):
            inspect(self.path)
    def test_independent_fixed_highwater_detects_rollback(self):
        x=self.consume()
        self.path.unlink()
        with self.assertRaisesRegex(ValueError,"RUST261_EXTERNAL_HIGHWATER_CONFLICT"):
            inspect(self.path,x["head_sha256"],1)
    def test_fixed_generation_detects_rollback(self):
        x=self.consume()
        with self.assertRaisesRegex(ValueError,"RUST261_EXTERNAL_GENERATION_CONFLICT"):
            inspect(self.path,x["head_sha256"],0)
    def test_competing_processes_exactly_one_consumes(self):
        queue=multiprocessing.Queue()
        args=self.args()
        procs=[multiprocessing.Process(target=concurrent_consume,
               args=(str(self.path),args,queue)) for _ in range(2)]
        for p in procs:p.start()
        for p in procs:p.join(20)
        self.assertTrue(all(p.exitcode==0 for p in procs))
        results=sorted(queue.get(timeout=3) for _ in procs)
        self.assertEqual(results,["COMMITTED","RUST261_STALE_STARTING_INVENTORY"])
        self.assertEqual(inspect(self.path)["generation"],1)
    def test_no_recovery_or_successor_after_replay(self):
        self.consume()
        d=inspect(self.path)
        self.assertFalse(d["recovery_authorized"])
        self.assertFalse(d["successor_authorized"])
        self.assertFalse(d["source_independence_verified"])

if __name__=="__main__":unittest.main()
