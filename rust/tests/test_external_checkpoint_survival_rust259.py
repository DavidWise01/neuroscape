#!/usr/bin/env python3
"""RUST-259 archived checkpoint byte survival, withdrawal, and rollback cases."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from external_checkpoint_survival_rust259 import inspect_archive,reconcile_archive
from test_external_minority_checkpoint_rust258 import ExternalMinorityCheckpointCases
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

class CheckpointSurvivalCases(unittest.TestCase):
    def setUp(self):
        self.f=ExternalMinorityCheckpointCases("test_two_matching_outside_claims_still_hold")
        self.f.setUp()
        self.temp=tempfile.TemporaryDirectory(prefix="rust259-")
        self.archive=Path(self.temp.name)
        self.envelope_pins={}
        self.statement_pins=dict(self.f.pins)
        for envelope in self.f.signed:
            wid=envelope["statement"]["witness_id"]
            raw=canonical(envelope);pin=sha(raw)
            self.envelope_pins[wid]=pin
            (self.archive/(pin+".json")).write_bytes(raw)
    def tearDown(self):
        self.temp.cleanup();self.f.tearDown()
    def inspect(self,withdrawn=()):
        return inspect_archive(self.archive,self.envelope_pins,
                               self.statement_pins,self.f.roots,withdrawn)
    def reconcile(self,withdrawn=()):
        return reconcile_archive(self.archive,self.f.base.path,
                    self.f.base.args(),self.envelope_pins,
                    self.statement_pins,self.f.roots,self.f.head,1,withdrawn)
    def _replace(self,index,signed,repin=True):
        wid=f"issuer-{index}"
        raw=canonical(signed);pin=sha(raw)
        if repin:
            self.envelope_pins[wid]=pin
            self.statement_pins[wid]=sha(canonical(signed["statement"]))
        (self.archive/(pin+".json")).write_bytes(raw)
    def test_exact_receipts_still_hold(self):
        x=self.reconcile()
        self.assertEqual(x["status"],"HOLD_RUST259_INDEPENDENT_ARCHIVE_CUSTODY_UNPROVEN")
        self.assertEqual(len(x["verified_envelopes"]),2)
    def test_exact_byte_survival_preserves_forks(self):
        x=self.reconcile()
        self.assertTrue(any("FROZEN_ORIGINAL" in b["issuers"]
                            for b in x["competing_historical_branches"]))
    def test_withdrawal_retains_original_signature(self):
        x=self.reconcile(["issuer-1"])
        self.assertEqual(x["status"],"HOLD_RUST259_WITHDRAWN_HISTORICAL_TESTIMONY_RETAINED")
        self.assertEqual(len(x["verified_envelopes"]),2)
    def test_two_withdrawn_never_authorize(self):
        x=self.reconcile(["issuer-0","issuer-1"])
        self.assertEqual(len(x["verified_envelopes"]),2)
        self.assertFalse(x["recovery_authorized"])
        self.assertFalse(x["successor_authorized"])
    def test_missing_archive_is_not_withdrawal(self):
        (self.archive/(self.envelope_pins["issuer-1"]+".json")).unlink()
        x=self.reconcile(["issuer-1"])
        self.assertEqual(x["status"],"HOLD_RUST259_MISSING_HISTORICAL_CHECKPOINT")
        self.assertEqual(x["missing_witnesses"],["issuer-1"])
    def test_altered_archived_bytes_distinguished(self):
        path=self.archive/(self.envelope_pins["issuer-1"]+".json")
        path.write_bytes(b"tamper")
        x=self.reconcile()
        self.assertEqual(x["status"],"HOLD_RUST259_ALTERED_OR_REPLACED_ARCHIVE_BYTES")
    def test_frozen_statement_pin_conflict(self):
        self.statement_pins["issuer-1"]="f"*64
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST259_ARCHIVED_SIGNATURE_OR_STATEMENT_CONFLICT")
    def test_missing_outside_pin_registry(self):
        self.envelope_pins.pop("issuer-1")
        self.assertEqual(self.inspect()["status"],"HOLD_RUST259_MISSING_ORIGINAL_OUTSIDE_PINS")
    def test_forged_signature_even_with_new_byte_pin(self):
        signed=copy.deepcopy(self.f.signed[1]);signed["signature_b64"]="forged"
        self._replace(1,signed)
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST259_ARCHIVED_SIGNATURE_OR_STATEMENT_CONFLICT")
    def test_replaced_issuer_identity_even_with_new_pin(self):
        signed=copy.deepcopy(self.f.signed[1])
        signed["statement"]["witness_id"]="issuer-0"
        self._replace(1,signed)
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST259_ARCHIVED_SIGNATURE_OR_STATEMENT_CONFLICT")
    def test_noncanonical_bytes_even_with_new_pin(self):
        signed=copy.deepcopy(self.f.signed[1])
        raw=json.dumps(signed,indent=2).encode()
        pin=sha(raw)
        self.envelope_pins["issuer-1"]=pin
        (self.archive/(pin+".json")).write_bytes(raw)
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST259_ARCHIVED_SIGNATURE_OR_STATEMENT_CONFLICT")
    def test_local_ledger_rollback_with_intact_archive(self):
        self.f.base.path.unlink()
        self.assertEqual(self.reconcile()["status"],"HOLD_RUST258_LOCAL_ROLLBACK_CONFLICT")
    def test_consistent_forged_archive_head_not_same_as_ledger(self):
        signed=copy.deepcopy(self.f.signed[1])
        signed["statement"]["ledger_head_sha256"]="f"*64
        signed=self.f.signers.sign(1,signed["statement"])
        self._replace(1,signed)
        x=self.reconcile()
        self.assertEqual(x["status"],"HOLD_RUST258_SIGNED_CHECKPOINT_FORK")
        self.assertEqual(len(x["competing_checkpoint_heads"]),2)
    def test_changed_archive_pin_cannot_prove_independence(self):
        signed=copy.deepcopy(self.f.signed[1])
        signed["statement"]["checkpoint_challenge_sha256"]="f"*64
        signed=self.f.signers.sign(1,signed["statement"])
        self._replace(1,signed)
        self.assertEqual(self.reconcile()["status"],
                         "HOLD_RUST259_INDEPENDENT_ARCHIVE_CUSTODY_UNPROVEN")
    def test_original_fixed_pin_rejects_repackaging(self):
        signed=copy.deepcopy(self.f.signed[1])
        signed["statement"]["checkpoint_challenge_sha256"]="f"*64
        signed=self.f.signers.sign(1,signed["statement"])
        pinned=self.archive/(self.envelope_pins["issuer-1"]+".json")
        pinned.write_bytes(canonical(signed))
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST259_ALTERED_OR_REPLACED_ARCHIVE_BYTES")
    def test_unknown_withdrawn_witness_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST259_UNKNOWN_WITHDRAWN_WITNESS"):
            self.inspect(["outsider"])
    def test_duplicate_frozen_envelope_pin_rejected(self):
        self.envelope_pins["issuer-1"]=self.envelope_pins["issuer-0"]
        with self.assertRaisesRegex(ValueError,"RUST259_SHARED_FROZEN_ENVELOPE_PIN"):
            self.inspect()
    def test_recovery_remains_disabled(self):
        x=self.reconcile()
        for k in ("independent_custody_verified","recovery_authorized",
                  "rejoin_authorized","successor_authorized"):
            self.assertFalse(x[k])

if __name__=="__main__":unittest.main()
