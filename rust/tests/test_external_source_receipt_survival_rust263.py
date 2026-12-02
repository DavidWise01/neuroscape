#!/usr/bin/env python3
"""RUST-263 exact archived bytes, witness withdrawal and coordinated repin tests."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from test_external_source_consumption_rust262 import ExternalSourceConsumptionCases
from external_source_receipt_survival_rust263 import inspect_archive,reconcile_archive
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

class ExternalReceiptSurvivalCases(unittest.TestCase):
    def setUp(self):
        self.f=ExternalSourceConsumptionCases("test_two_valid_receipts_still_hold")
        self.f.setUp()
        self.temp=tempfile.TemporaryDirectory(prefix="rust263-")
        self.archive=Path(self.temp.name)
        self.envelope_pins={}
        self.statement_pins=dict(self.f.pins)
        for signed in self.f.signed:
            wid=signed["statement"]["witness_id"]
            raw=canonical(signed);pin=sha(raw)
            self.envelope_pins[wid]=pin
            (self.archive/(pin+".json")).write_bytes(raw)
    def tearDown(self):
        self.temp.cleanup();self.f.tearDown()
    def inspect(self,withdrawn=()):
        return inspect_archive(self.archive,self.envelope_pins,self.statement_pins,
                               self.f.roots,withdrawn)
    def reconcile(self,withdrawn=()):
        return reconcile_archive(self.archive,self.f.base.path,
            self.envelope_pins,self.statement_pins,self.f.roots,
            self.f.consumed["head_sha256"],1,withdrawn)
    def repin(self,index,signed):
        wid=f"issuer-{index}"
        raw=canonical(signed);pin=sha(raw)
        self.envelope_pins[wid]=pin
        self.statement_pins[wid]=sha(canonical(signed["statement"]))
        (self.archive/(pin+".json")).write_bytes(raw)
    def test_exact_survival_still_hold(self):
        x=self.reconcile()
        self.assertEqual(x["status"],"HOLD_RUST263_INDEPENDENT_ARCHIVE_CUSTODY_UNPROVEN")
        self.assertEqual(len(x["verified_envelopes"]),2)
    def test_no_custody_or_recovery_authority(self):
        x=self.reconcile()
        for k in ("independent_custody_verified","external_finality_authorized",
                  "recovery_authorized","successor_authorized"):
            self.assertFalse(x[k])
    def test_one_withdrawn_witness_retained(self):
        x=self.reconcile(["issuer-1"])
        self.assertEqual(x["status"],"HOLD_RUST263_WITHDRAWN_WITNESS_HISTORY_SURVIVES")
        self.assertEqual(len(x["verified_envelopes"]),2)
    def test_all_withdrawn_keep_signed_evidence(self):
        x=self.reconcile(["issuer-0","issuer-1"])
        self.assertEqual(len(x["verified_envelopes"]),2)
        self.assertEqual(len(x["withdrawn_witnesses"]),2)
    def test_missing_receipt_is_not_withdrawal(self):
        (self.archive/(self.envelope_pins["issuer-1"]+".json")).unlink()
        x=self.reconcile(["issuer-1"])
        self.assertEqual(x["status"],"HOLD_RUST263_MISSING_HISTORICAL_SOURCE_RECEIPT")
    def test_tampered_exact_archive_bytes(self):
        (self.archive/(self.envelope_pins["issuer-1"]+".json")).write_bytes(b"tamper")
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST263_CHANGED_OR_REPLACED_ARCHIVE_BYTES")
    def test_missing_original_envelope_pin(self):
        self.envelope_pins.pop("issuer-0")
        self.assertEqual(self.inspect()["status"],"HOLD_RUST263_MISSING_ORIGINAL_OUTSIDE_PINS")
    def test_missing_original_statement_pin(self):
        self.statement_pins.pop("issuer-0")
        self.assertEqual(self.inspect()["status"],"HOLD_RUST263_MISSING_ORIGINAL_OUTSIDE_PINS")
    def test_original_statement_pin_conflict(self):
        self.statement_pins["issuer-1"]="f"*64
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST263_ARCHIVED_SIGNATURE_OR_STATEMENT_CONFLICT")
    def test_replaced_signature_with_recomputed_envelope_pin_fails(self):
        signed=copy.deepcopy(self.f.signed[1])
        signed["signature_b64"]="forged"
        self.repin(1,signed)
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST263_ARCHIVED_SIGNATURE_OR_STATEMENT_CONFLICT")
    def test_source_identity_replacement_rejected(self):
        signed=copy.deepcopy(self.f.signed[1])
        signed["statement"]["witness_id"]="issuer-0"
        self.repin(1,signed)
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST263_ARCHIVED_SIGNATURE_OR_STATEMENT_CONFLICT")
    def test_noncanonical_envelope_rejected_with_matching_byte_hash(self):
        raw=json.dumps(self.f.signed[1],indent=2).encode()
        pin=sha(raw);self.envelope_pins["issuer-1"]=pin
        (self.archive/(pin+".json")).write_bytes(raw)
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST263_ARCHIVED_SIGNATURE_OR_STATEMENT_CONFLICT")
    def test_old_pin_rejects_repackaged_bytes(self):
        path=self.archive/(self.envelope_pins["issuer-1"]+".json")
        altered=copy.deepcopy(self.f.signed[1])
        altered["statement"]["issuance_challenge_sha256"]="f"*64
        path.write_bytes(canonical(altered))
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST263_CHANGED_OR_REPLACED_ARCHIVE_BYTES")
    def test_missing_old_receipt_after_repin_is_not_survival(self):
        signed=copy.deepcopy(self.f.signed[1])
        signed["statement"]["issuance_challenge_sha256"]="f"*64
        signed=self.f.signers.sign(1,signed["statement"])
        self.repin(1,signed)
        self.assertEqual(self.reconcile()["status"],
                         "HOLD_RUST263_INDEPENDENT_ARCHIVE_CUSTODY_UNPROVEN")
    def test_local_consumption_rollback_detected(self):
        self.f.base.path.unlink()
        self.assertEqual(self.reconcile()["status"],"HOLD_RUST262_LOCAL_ROLLBACK")
    def test_competing_signed_heads_preserved(self):
        signed=copy.deepcopy(self.f.signed[1])
        signed["statement"]["consumption_head_sha256"]="f"*64
        signed=self.f.signers.sign(1,signed["statement"])
        self.repin(1,signed)
        x=self.reconcile()
        self.assertEqual(x["status"],"HOLD_RUST262_SIGNED_EXTERNAL_FORK")
        self.assertEqual(len(x["competing_external_heads"]),2)
    def test_duplicate_original_envelope_pin_rejected(self):
        self.envelope_pins["issuer-1"]=self.envelope_pins["issuer-0"]
        with self.assertRaisesRegex(ValueError,"RUST263_REUSED_FROZEN_ENVELOPE_PIN"):
            self.inspect()
    def test_unknown_withdrawn_custodian_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST263_UNKNOWN_WITHDRAWN_WITNESS"):
            self.inspect(["unknown"])
if __name__=="__main__":unittest.main()
