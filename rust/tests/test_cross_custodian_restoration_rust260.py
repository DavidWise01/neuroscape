#!/usr/bin/env python3
"""RUST-260 exact receipt restoration, claimed source and crash adversarial tests."""
import copy
import json
import unittest
from test_external_checkpoint_survival_rust259 import CheckpointSurvivalCases
from cross_custodian_restoration_rust260 import (
    source_claim,verify_package,restore,inspect_after_restoration)
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

class CrossCustodianRestorationCases(unittest.TestCase):
    def setUp(self):
        self.f=CheckpointSurvivalCases("test_exact_receipts_still_hold")
        self.f.setUp()
        f=self.f
        self.target="issuer-1"
        self.source="issuer-0"
        self.original_pin=f.envelope_pins[self.target]
        self.original_bytes=(f.archive/(self.original_pin+".json")).read_bytes()
        (f.archive/(self.original_pin+".json")).unlink()
        self.source_root={self.source:f.f.roots[self.source]}
        self.previous="0"*64
        self.doc=source_claim(self.source,self.target,self.original_pin,
                f.statement_pins[self.target],format(1360,"064x"),
                format(1490,"064x"),self.previous)
        self.signed=f.f.signers.sign(0,self.doc)
        self.source_pins={self.source:sha(canonical(self.doc))}
    def tearDown(self):
        self.f.tearDown()
    def restore(self,raw=None,**overrides):
        args=dict(archive=self.f.archive,
                  raw=self.original_bytes if raw is None else raw,
                  target_witness_id=self.target,
                  frozen_envelope_pins=self.f.envelope_pins,
                  frozen_statement_pins=self.f.statement_pins,
                  witness_roots=self.f.f.roots,
                  signed_source=self.signed,
                  source_roots=self.source_root,
                  frozen_source_pins=self.source_pins,
                  previous_source_sha256=self.previous)
        args.update(overrides)
        return restore(**args)
    def revise(self,repin=True,**changes):
        doc=copy.deepcopy(self.doc);doc.update(changes)
        self.signed=self.f.f.signers.sign(0,doc)
        if repin:self.source_pins[self.source]=sha(canonical(doc))
    def test_exact_restoration_remains_hold(self):
        x=self.restore()
        self.assertEqual(x["status"],"HOLD_RUST260_LOCAL_RESTORATION_ONLY")
        self.assertTrue(x["restored"])
        self.assertFalse(x["recovery_authorized"])
    def test_full_archive_readback_after_restore(self):
        self.restore()
        x=inspect_after_restoration(self.f.archive,self.f.envelope_pins,
                                     self.f.statement_pins,self.f.f.roots)
        self.assertEqual(x["status"],"HOLD_RUST260_READABLE_BYTES_INDEPENDENT_CUSTODY_UNPROVEN")
        self.assertEqual(len(x["verified_envelopes"]),2)
    def test_original_bytes_rechecked(self):
        with self.assertRaisesRegex(ValueError,"RUST260_ORIGINAL_ENVELOPE_CONFLICT"):
            self.restore(raw=self.original_bytes+b"x")
    def test_wrong_frozen_envelope_rejected(self):
        pins=dict(self.f.envelope_pins);pins[self.target]="f"*64
        with self.assertRaisesRegex(ValueError,"RUST260_ORIGINAL_ENVELOPE_CONFLICT"):
            self.restore(frozen_envelope_pins=pins)
    def test_wrong_frozen_statement_rejected(self):
        pins=dict(self.f.statement_pins);pins[self.target]="f"*64
        with self.assertRaisesRegex(ValueError,"RUST260_ORIGINAL_STATEMENT_CONFLICT"):
            self.restore(frozen_statement_pins=pins)
    def test_forged_original_signature_rejected_even_with_new_pin(self):
        altered=json.loads(self.original_bytes)
        altered["signature_b64"]="forged"
        raw=canonical(altered);pins=dict(self.f.envelope_pins);pins[self.target]=sha(raw)
        with self.assertRaises(ValueError):
            self.restore(raw=raw,frozen_envelope_pins=pins)
    def test_forged_source_signature_rejected(self):
        self.signed["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.restore()
    def test_self_source_rejected(self):
        self.revise(source_id=self.target)
        with self.assertRaisesRegex(ValueError,"RUST260_SELF_SOURCE"):
            self.restore()
    def test_wrong_source_receipt_claim(self):
        self.revise(original_envelope_sha256="f"*64)
        with self.assertRaisesRegex(ValueError,"RUST260_SOURCE_ORIGINAL_IDENTITY_CONFLICT"):
            self.restore()
    def test_source_attestation_repin_detected(self):
        self.revise(repin=False,acquisition_challenge_sha256="f"*64)
        with self.assertRaisesRegex(ValueError,"RUST260_FROZEN_SOURCE_REPIN"):
            self.restore()
    def test_replaced_source_pin_still_not_independence(self):
        self.revise(acquisition_challenge_sha256="f"*64)
        x=self.restore()
        self.assertFalse(x["source_independence_verified"])
    def test_shared_source_and_witness_root_rejected(self):
        roots=dict(self.source_root);roots[self.source]=self.f.f.roots[self.target]
        with self.assertRaises(ValueError):self.restore(source_roots=roots)
    def test_source_challenge_replay_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST260_REPLAYED_SOURCE_CHALLENGE"):
            self.restore(consumed_challenges=[self.doc["acquisition_challenge_sha256"]])
    def test_source_parent_conflict(self):
        self.revise(previous_source_sha256="f"*64)
        with self.assertRaisesRegex(ValueError,"RUST260_SOURCE_ANCESTRY_CONFLICT"):
            self.restore()
    def test_existing_conflicting_archive_not_overwritten(self):
        path=self.f.archive/(self.original_pin+".json")
        path.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError,"RUST260_EXISTING_EVIDENCE_CONFLICT"):
            self.restore()
        self.assertEqual(path.read_bytes(),b"tampered")
    def test_atomic_failure_before_replace(self):
        with self.assertRaisesRegex(RuntimeError,"RUST260_PRE_REPLACE_CRASH"):
            self.restore(fail_at="before_replace")
        self.assertFalse((self.f.archive/(self.original_pin+".json")).exists())
    def test_post_replace_failure_readback_resolves_local_copy(self):
        with self.assertRaisesRegex(RuntimeError,"RUST260_POST_REPLACE_CRASH"):
            self.restore(fail_at="after_replace")
        x=self.restore()
        self.assertEqual(x["status"],"HOLD_RUST260_ORIGINAL_ALREADY_PRESENT")
        self.assertEqual((self.f.archive/(self.original_pin+".json")).read_bytes(),
                         self.original_bytes)
if __name__=="__main__":unittest.main()
