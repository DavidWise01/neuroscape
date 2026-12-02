#!/usr/bin/env python3
"""RUST-284 frozen external source restoration, withdrawal and crash tests."""
import copy
import json
import unittest
from test_external_restoration_consumption_survival_rust283 import ExternalRestorationConsumptionSurvivalCases
from frozen_restoration_consumption_receipt_rust284 import provenance,restore,inspect_after_restore
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

class FrozenRestorationConsumptionReceiptCases(unittest.TestCase):
    def setUp(self):
        self.fixture=ExternalRestorationConsumptionSurvivalCases("test_exact_signed_archive_survival_hold")
        self.fixture.setUp()
        f=self.fixture
        self.historical="issuer-1"
        self.source="issuer-0"
        self.original_pin=f.envelopes[self.historical]
        self.original_bytes=(f.archive/(self.original_pin+".json")).read_bytes()
        (f.archive/(self.original_pin+".json")).unlink()
        self.previous="0"*64
        self.root={self.source:f.f.roots[self.source]}
        self.claim=provenance(self.source,self.historical,self.original_pin,
            f.statements[self.historical],format(2841,"064x"),
            format(2842,"064x"),self.previous)
        self.signed=f.f.signers.sign(0,self.claim)
        self.source_pins={self.source:sha(canonical(self.claim))}
    def tearDown(self):self.fixture.tearDown()
    def restore(self,raw=None,**changes):
        f=self.fixture
        args=dict(archive=f.archive,
            raw=self.original_bytes if raw is None else raw,
            historical_witness_id=self.historical,
            frozen_envelope_pins=f.envelopes,
            frozen_statement_pins=f.statements,
            witness_roots=f.f.roots,signed_source=self.signed,
            source_roots=self.root,frozen_source_pins=self.source_pins,
            previous_source_sha256=self.previous)
        args.update(changes)
        return restore(**args)
    def amend(self,repin=True,**changes):
        d=copy.deepcopy(self.claim);d.update(changes)
        self.signed=self.fixture.f.signers.sign(0,d)
        if repin:self.source_pins[self.source]=sha(canonical(d))
    def test_frozen_original_restores_to_hold(self):
        r=self.restore()
        self.assertTrue(r["restored"])
        self.assertEqual(r["status"],"HOLD_RUST284_LOCAL_RESTORATION_ONLY")
    def test_full_archive_readback_and_withdrawal(self):
        self.restore()
        f=self.fixture
        r=inspect_after_restore(f.archive,f.envelopes,
                                f.statements,f.f.roots,["issuer-1"])
        self.assertEqual(r["status"],"HOLD_RUST284_EXACT_READBACK_INDEPENDENCE_UNPROVEN")
        self.assertEqual(len(r["verified_envelopes"]),2)
    def test_repeated_identical_restoration_not_new_custody(self):
        self.restore()
        r=self.restore()
        self.assertFalse(r["restored"])
        self.assertFalse(r["independent_custody_verified"])
    def test_tampered_bytes_not_restored(self):
        with self.assertRaisesRegex(ValueError,"RUST284_FROZEN_ORIGINAL_BYTES_CONFLICT"):
            self.restore(raw=self.original_bytes+b"x")
    def test_original_envelope_pin_not_replaceable(self):
        pinned=dict(self.fixture.envelopes);pinned[self.historical]="f"*64
        with self.assertRaisesRegex(ValueError,"RUST284_FROZEN_ORIGINAL_BYTES_CONFLICT"):
            self.restore(frozen_envelope_pins=pinned)
    def test_original_statement_pin_not_replaceable(self):
        pinned=dict(self.fixture.statements);pinned[self.historical]="f"*64
        with self.assertRaisesRegex(ValueError,"RUST284_FROZEN_ORIGINAL_STATEMENT_CONFLICT"):
            self.restore(frozen_statement_pins=pinned)
    def test_original_historical_signature_forged(self):
        obj=json.loads(self.original_bytes);obj["signature_b64"]="forged"
        raw=canonical(obj);pinned=dict(self.fixture.envelopes)
        pinned[self.historical]=sha(raw)
        with self.assertRaises(ValueError):
            self.restore(raw=raw,frozen_envelope_pins=pinned)
    def test_custodian_identity_not_relabelable(self):
        self.amend(historical_witness_id="issuer-0")
        with self.assertRaises(ValueError):self.restore()
    def test_source_same_as_historical_rejected(self):
        self.amend(source_id=self.historical)
        with self.assertRaisesRegex(ValueError,"RUST284_SELF_RESTORATION_SOURCE"):
            self.restore()
    def test_wrong_source_original_receipt_rejected(self):
        self.amend(original_envelope_sha256="f"*64)
        with self.assertRaisesRegex(ValueError,"RUST284_SOURCE_HISTORICAL_IDENTITY_CONFLICT"):
            self.restore()
    def test_forged_source_signature_rejected(self):
        self.signed["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.restore()
    def test_source_claim_repin_detected(self):
        self.amend(repin=False,acquisition_channel_sha256="f"*64)
        with self.assertRaisesRegex(ValueError,"RUST284_REPINNED_SOURCE_CLAIM"):
            self.restore()
    def test_rewritten_pin_still_not_independent(self):
        self.amend(acquisition_channel_sha256="f"*64)
        r=self.restore()
        self.assertFalse(r["independent_custody_verified"])
    def test_source_challenge_replay_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST284_REPLAYED_RESTORATION_SOURCE"):
            self.restore(consumed_source_challenges=[self.claim["acquisition_challenge_sha256"]])
    def test_source_parent_substitution_rejected(self):
        self.amend(previous_source_sha256="f"*64)
        with self.assertRaisesRegex(ValueError,"RUST284_SOURCE_ANCESTRY_CONFLICT"):
            self.restore()
    def test_conflicting_existing_archive_not_overwritten(self):
        path=self.fixture.archive/(self.original_pin+".json")
        path.write_bytes(b"replaced")
        with self.assertRaisesRegex(ValueError,"RUST284_REFUSE_REPLACE_HISTORICAL_EVIDENCE"):
            self.restore()
        self.assertEqual(path.read_bytes(),b"replaced")
    def test_pre_replace_crash_keeps_original_missing(self):
        with self.assertRaisesRegex(RuntimeError,"RUST284_PRE_REPLACE_CRASH"):
            self.restore(fail_at="before_replace")
        self.assertFalse((self.fixture.archive/(self.original_pin+".json")).exists())
    def test_post_replace_crash_requires_readback(self):
        with self.assertRaisesRegex(RuntimeError,"RUST284_POST_REPLACE_CRASH"):
            self.restore(fail_at="after_replace")
        r=self.restore()
        self.assertEqual(r["status"],"HOLD_RUST284_ORIGINAL_BYTES_ALREADY_PRESENT")
        self.assertEqual((self.fixture.archive/(self.original_pin+".json")).read_bytes(),
                         self.original_bytes)
if __name__=="__main__":unittest.main()
