#!/usr/bin/env python3
"""RUST-251 signed source provenance, laundering, repin and ancestry tests."""
import copy
import unittest
from test_external_receipt_restoration_rust250 import ReceiptRestorationCases
from restoration_source_provenance_rust251 import source_statement,qualify
from external_receipt_acquisition_rust238 import sha
from pinned_endpoint_identity_rust239 import canonical

class SourceProvenanceCases(unittest.TestCase):
    def setUp(self):
        self.fixture=ReceiptRestorationCases("test_missing_receipt_restored_exactly")
        self.fixture.setUp()
        f=self.fixture
        self.signers=f.base.base
        self.roots={k:self.signers.roots[k] for k in ("outside-0","outside-1")}
        self.prior="0"*64
        self.docs=[];self.signed=[];self.pins={}
        for i in range(2):
            custodian=f"outside-{i}"
            doc=source_statement(custodian,"restorer-a",f.wid,f.pin,
                                 f.minority,format(i+80,"064x"),self.prior)
            signed=self.signers.sign(i,doc)
            self.docs.append(doc);self.signed.append(signed)
            self.pins[custodian]=sha(canonical(doc))
    def tearDown(self):self.fixture.tearDown()
    def check(self,**updates):
        f=self.fixture
        args=dict(raw_receipt=f.raw,receipt_custodian_id=f.wid,
                  original_receipt_pin=f.pin,
                  receipt_signing_root=f.base.roots[f.wid],
                  original_checkpoint_pin=f.minority,
                  restoring_custodian_id="restorer-a",
                  source_attestations=self.signed,
                  source_key_roots=self.roots,
                  frozen_attestation_pins=self.pins,
                  prior_provenance_sha256=self.prior)
        args.update(updates)
        return qualify(**args)
    def resign(self,i,doc,re_pin=True):
        self.signed[i]=self.signers.sign(i,doc)
        if re_pin:self.pins[f"outside-{i}"]=sha(canonical(doc))
    def test_matching_signatures_still_hold(self):
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST251_INDEPENDENT_SOURCE_CUSTODY_UNPROVEN")
    def test_never_grants_origin_or_recovery(self):
        result=self.check()
        for k in ("independent_origin_verified","independent_custody_verified",
                  "restoration_finality_authorized","recovery_authorized",
                  "successor_authorized"):
            self.assertFalse(result[k])
    def test_missing_source_is_not_independence(self):
        self.signed=self.signed[:1]
        self.assertEqual(self.check()["status"],"HOLD_RUST251_INSUFFICIENT_ATTESTATIONS")
    def test_original_receipt_byte_change_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST250_FROZEN_PIN_CONFLICT"):
            self.check(raw_receipt=self.fixture.raw+b"changed")
    def test_original_minority_checkpoint_conflict(self):
        self.assertEqual(self.check(original_checkpoint_pin="f"*64)["status"],
                         "HOLD_RUST251_ORIGINAL_CHECKPOINT_CONFLICT")
    def test_forged_signature_rejected(self):
        self.signed[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_self_attestation_rejected(self):
        doc=copy.deepcopy(self.docs[0]);doc["restoring_custodian_id"]="outside-0"
        self.resign(0,doc)
        with self.assertRaisesRegex(ValueError,"RUST251_SELF_ATTESTED_SOURCE"):
            self.check()
    def test_source_identity_replacement(self):
        doc=copy.deepcopy(self.docs[0]);doc["source_custodian_id"]="outsider"
        self.resign(0,doc)
        with self.assertRaisesRegex(ValueError,"RUST251_UNKNOWN_OR_DUPLICATE_SOURCE"):
            self.check()
    def test_source_receipt_replacement(self):
        doc=copy.deepcopy(self.docs[0]);doc["original_receipt_sha256"]="f"*64
        self.resign(0,doc)
        self.assertEqual(self.check()["status"],"HOLD_RUST251_SOURCE_RECEIPT_OR_CHECKPOINT_CONFLICT")
    def test_source_historical_checkpoint_replacement(self):
        doc=copy.deepcopy(self.docs[0]);doc["original_checkpoint_sha256"]="f"*64
        self.resign(0,doc)
        self.assertEqual(self.check()["status"],"HOLD_RUST251_SOURCE_RECEIPT_OR_CHECKPOINT_CONFLICT")
    def test_provenance_parent_rewritten(self):
        doc=copy.deepcopy(self.docs[0]);doc["previous_provenance_sha256"]="f"*64
        self.resign(0,doc)
        self.assertEqual(self.check()["status"],"HOLD_RUST251_PROVENANCE_ANCESTRY_CONFLICT")
    def test_original_pin_detects_repackaging(self):
        doc=copy.deepcopy(self.docs[0]);doc["acquisition_challenge_sha256"]="e"*64
        self.resign(0,doc,re_pin=False)
        self.assertEqual(self.check()["status"],"HOLD_RUST251_ATTESTATION_REPIN_DETECTED")
    def test_repackaged_pins_do_not_prove_independence(self):
        doc=copy.deepcopy(self.docs[0]);doc["acquisition_challenge_sha256"]="e"*64
        self.resign(0,doc)
        self.assertEqual(self.check()["status"],"HOLD_RUST251_INDEPENDENT_SOURCE_CUSTODY_UNPROVEN")
    def test_missing_outside_source_pin(self):
        self.pins.pop("outside-1")
        self.assertEqual(self.check()["status"],"HOLD_RUST251_MISSING_FROZEN_ATTESTATION_PINS")
    def test_consumed_challenge_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST251_REPLAYED_ACQUISITION_CHALLENGE"):
            self.check(consumed_acquisition_challenges=[self.docs[0]["acquisition_challenge_sha256"]])
    def test_duplicate_signer_rejected(self):
        self.signed[1]=copy.deepcopy(self.signed[0])
        with self.assertRaisesRegex(ValueError,"RUST251_UNKNOWN_OR_DUPLICATE_SOURCE"):
            self.check()
    def test_shared_signing_root_rejected(self):
        self.roots["outside-1"]=self.roots["outside-0"]
        with self.assertRaisesRegex(ValueError,"RUST251_DUPLICATE_SIGNING_ROOT"):
            self.check()
if __name__=="__main__":unittest.main()
