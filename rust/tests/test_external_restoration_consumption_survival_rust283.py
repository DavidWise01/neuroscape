#!/usr/bin/env python3
"""RUST-283 historical highwater receipt archival survival regressions."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from test_external_highwater_restoration_consumption_rust282 import ExternalHighwaterRestorationConsumptionCases
from external_restoration_consumption_survival_rust283 import inspect_archive,reconcile
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

class ExternalRestorationConsumptionSurvivalCases(unittest.TestCase):
    def setUp(self):
        self.f=ExternalHighwaterRestorationConsumptionCases("test_two_pinned_signatures_still_hold")
        self.f.setUp()
        self.tmp=tempfile.TemporaryDirectory(prefix="rust283-")
        self.archive=Path(self.tmp.name)
        self.envelopes={}
        self.statements=dict(self.f.pins)
        for signed in self.f.signed:
            wid=signed["statement"]["witness_id"]
            raw=canonical(signed)
            pin=sha(raw)
            self.envelopes[wid]=pin
            (self.archive/(pin+".json")).write_bytes(raw)
    def tearDown(self):
        self.tmp.cleanup();self.f.tearDown()
    def inspect(self,withdrawn=()):
        return inspect_archive(self.archive,self.envelopes,self.statements,
                               self.f.roots,withdrawn)
    def reconcile(self,withdrawn=()):
        return reconcile(self.archive,self.f.base.path,self.envelopes,self.statements,
                         self.f.roots,self.f.consumed["head_sha256"],1,withdrawn)
    def repin(self,index,doc):
        signed=self.f.signers.sign(index,doc)
        raw=canonical(signed);pin=sha(raw);wid=f"issuer-{index}"
        self.envelopes[wid]=pin
        self.statements[wid]=sha(canonical(doc))
        (self.archive/(pin+".json")).write_bytes(raw)
    def test_exact_signed_archive_survival_hold(self):
        x=self.reconcile()
        self.assertEqual(x["status"],"HOLD_RUST283_INDEPENDENT_HIGHWATER_CUSTODY_UNPROVEN")
        self.assertEqual(len(x["verified_envelopes"]),2)
    def test_no_finality_or_recovery_authorized(self):
        x=self.reconcile()
        for name in ("independent_custody_verified","external_finality_authorized",
                     "recovery_authorized","successor_authorized"):
            self.assertFalse(x[name])
    def test_withdrawn_history_survives(self):
        x=self.reconcile(["issuer-1"])
        self.assertEqual(x["status"],"HOLD_RUST283_WITHDRAWN_WITNESS_SIGNATURE_SURVIVES")
        self.assertEqual(len(x["verified_envelopes"]),2)
    def test_both_withdrawn_keep_receipts(self):
        self.assertEqual(len(self.reconcile(["issuer-0","issuer-1"])["verified_envelopes"]),2)
    def test_missing_witness_not_reinterpreted_as_withdrawal(self):
        (self.archive/(self.envelopes["issuer-1"]+".json")).unlink()
        self.assertEqual(self.reconcile(["issuer-1"])["status"],
                         "HOLD_RUST283_MISSING_HISTORICAL_HIGHWATER_RECEIPT")
    def test_changed_original_bytes_rejected(self):
        (self.archive/(self.envelopes["issuer-1"]+".json")).write_bytes(b"tampered")
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST283_CHANGED_OR_REPLACED_ENVELOPE_BYTES")
    def test_missing_frozen_envelope_pin_detected(self):
        self.envelopes.pop("issuer-1")
        self.assertEqual(self.inspect()["status"],"HOLD_RUST283_MISSING_FROZEN_ORIGINAL_PINS")
    def test_missing_statement_pin_detected(self):
        self.statements.pop("issuer-1")
        self.assertEqual(self.inspect()["status"],"HOLD_RUST283_MISSING_FROZEN_ORIGINAL_PINS")
    def test_changed_statement_pin_detected(self):
        self.statements["issuer-1"]="f"*64
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST283_INVALID_ARCHIVED_SIGNATURE_OR_STATEMENT")
    def test_forged_signature_with_recomputed_envelope_pin(self):
        signed=copy.deepcopy(self.f.signed[1]);signed["signature_b64"]="forged"
        raw=canonical(signed);pin=sha(raw);self.envelopes["issuer-1"]=pin
        (self.archive/(pin+".json")).write_bytes(raw)
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST283_INVALID_ARCHIVED_SIGNATURE_OR_STATEMENT")
    def test_relabel_historical_witness_even_with_repin(self):
        doc=copy.deepcopy(self.f.docs[1]);doc["witness_id"]="issuer-0"
        self.repin(1,doc)
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST283_INVALID_ARCHIVED_SIGNATURE_OR_STATEMENT")
    def test_noncanonical_json_even_if_bytes_pinned(self):
        raw=json.dumps(self.f.signed[1],indent=2).encode()
        pin=sha(raw);self.envelopes["issuer-1"]=pin
        (self.archive/(pin+".json")).write_bytes(raw)
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST283_INVALID_ARCHIVED_SIGNATURE_OR_STATEMENT")
    def test_coordinated_repin_does_not_prove_custody(self):
        doc=copy.deepcopy(self.f.docs[1])
        doc["checkpoint_challenge_sha256"]="f"*64
        self.repin(1,doc)
        self.assertEqual(self.reconcile()["status"],
                         "HOLD_RUST283_INDEPENDENT_HIGHWATER_CUSTODY_UNPROVEN")
    def test_original_pin_rejects_rewritten_envelope(self):
        path=self.archive/(self.envelopes["issuer-1"]+".json")
        doc=copy.deepcopy(self.f.docs[1]);doc["checkpoint_challenge_sha256"]="f"*64
        path.write_bytes(canonical(self.f.signers.sign(1,doc)))
        self.assertEqual(self.inspect()["status"],
                         "HOLD_RUST283_CHANGED_OR_REPLACED_ENVELOPE_BYTES")
    def test_local_ledger_rollback_detected(self):
        self.f.base.path.unlink()
        self.assertEqual(self.reconcile()["status"],"HOLD_RUST282_LOCAL_HIGHWATER_ROLLBACK")
    def test_signed_external_fork_preserved(self):
        doc=copy.deepcopy(self.f.docs[1]);doc["ledger_head_sha256"]="f"*64
        self.repin(1,doc)
        x=self.reconcile()
        self.assertEqual(x["status"],"HOLD_RUST282_COMPETING_SIGNED_EXTERNAL_HEADS")
        self.assertEqual(len(x["competing_external_heads"]),2)
    def test_duplicate_frozen_envelope_pin_rejected(self):
        self.envelopes["issuer-1"]=self.envelopes["issuer-0"]
        with self.assertRaisesRegex(ValueError,"RUST283_DUPLICATE_FROZEN_ENVELOPE_PIN"):
            self.inspect()
    def test_unknown_withdrawn_witness_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST283_UNKNOWN_WITHDRAWN_WITNESS"):
            self.inspect(["unknown"])
if __name__=="__main__":unittest.main()
