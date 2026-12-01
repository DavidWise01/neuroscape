#!/usr/bin/env python3
"""RUST-249 archived acknowledgment withdrawal, corruption and recovery tests."""
import copy,json,tempfile,unittest
from pathlib import Path
from test_external_consumption_anchor_rust248 import ConsumptionAnchorCases
from external_ack_survival_rust249 import inspect_archive,reconcile_archives
from external_receipt_acquisition_rust238 import sha
from pinned_endpoint_identity_rust239 import canonical

class AckSurvivalCases(unittest.TestCase):
    def setUp(self):
        self.base=ConsumptionAnchorCases("test_matching_three_witnesses_still_hold")
        self.base.setUp()
        self.tmp=tempfile.TemporaryDirectory(prefix="rust249-")
        self.folder=Path(self.tmp.name)
        self.roots=self.base.roots
        self.signed=self.base.signed
        self.pins={}
        for s in self.signed:
            wid=s["statement"]["custodian_id"]
            data=canonical(s);pin=sha(data)
            self.pins[wid]=pin
            (self.folder/(pin+".json")).write_bytes(data)
    def tearDown(self):
        self.tmp.cleanup();self.base.tearDown()
    def check(self,withdrawn=()):
        return inspect_archive(self.folder,self.pins,self.roots,withdrawn)
    def reconcile(self,withdrawn=()):
        return reconcile_archives(self.base.base.path,1,self.base.head,
                    self.base.minority,self.folder,self.pins,self.roots,withdrawn)
    def test_three_exact_archived_bytes_hold(self):
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST249_INDEPENDENT_ARCHIVE_CUSTODY_UNPROVEN")
        self.assertEqual(len(self.check()["verified_signed_acks"]),3)
    def test_full_reconciliation_still_holds(self):
        self.assertEqual(self.reconcile()["status"],
                         "HOLD_RUST248_INDEPENDENT_ACK_CUSTODY_UNPROVEN")
    def test_one_withdrawn_but_original_bytes_survive(self):
        x=self.reconcile(["outside-2"])
        self.assertEqual(x["status"],"HOLD_RUST249_WITHDRAWN_WITNESSES_HISTORICALLY_READABLE")
        self.assertEqual(len(x["verified_signed_acks"]),3)
    def test_two_withdrawn_but_history_readable(self):
        self.assertEqual(self.reconcile(["outside-1","outside-2"])["status"],
                         "HOLD_RUST249_WITHDRAWN_WITNESSES_HISTORICALLY_READABLE")
    def test_one_missing_archive_not_a_vote(self):
        (self.folder/(self.pins["outside-2"]+".json")).unlink()
        x=self.reconcile(["outside-2"])
        self.assertEqual(x["status"],"HOLD_RUST249_MISSING_ARCHIVED_ACK")
        self.assertEqual(x["missing_custodians"],["outside-2"])
    def test_two_missing_archives_not_a_quorum(self):
        for wid in ("outside-1","outside-2"):
            (self.folder/(self.pins[wid]+".json")).unlink()
        self.assertEqual(self.reconcile()["status"],"HOLD_RUST249_MISSING_ARCHIVED_ACK")
    def test_corrupt_archived_bytes_differ_from_missing(self):
        (self.folder/(self.pins["outside-0"]+".json")).write_bytes(b"corruption")
        self.assertEqual(self.check()["status"],"HOLD_RUST249_ALTERED_ARCHIVE_BYTES")
    def test_wrong_byte_pin_detected(self):
        self.pins["outside-0"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST249_MISSING_ARCHIVED_ACK")
    def test_forged_signature_with_correct_byte_pin(self):
        item=copy.deepcopy(self.signed[0]);item["signature_b64"]="forged"
        data=canonical(item)
        self.pins["outside-0"]=sha(data)
        (self.folder/(self.pins["outside-0"]+".json")).write_bytes(data)
        self.assertEqual(self.check()["status"],"HOLD_RUST249_INVALID_ARCHIVED_ACK")
    def test_custodian_substitution_with_correct_byte_pin(self):
        item=copy.deepcopy(self.signed[0])
        item["statement"]["custodian_id"]="outside-1"
        data=canonical(item);self.pins["outside-0"]=sha(data)
        (self.folder/(self.pins["outside-0"]+".json")).write_bytes(data)
        self.assertEqual(self.check()["status"],"HOLD_RUST249_INVALID_ARCHIVED_ACK")
    def test_noncanonical_bytes_rejected(self):
        item=self.signed[0];data=json.dumps(item,indent=2).encode()
        self.pins["outside-0"]=sha(data)
        (self.folder/(self.pins["outside-0"]+".json")).write_bytes(data)
        self.assertEqual(self.check()["status"],"HOLD_RUST249_INVALID_ARCHIVED_ACK")
    def test_incomplete_historical_pin_registry(self):
        self.pins.pop("outside-2")
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST249_INCOMPLETE_FROZEN_PIN_REGISTRY")
    def test_unknown_withdrawn_identity_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST249_UNKNOWN_WITHDRAWN_CUSTODIAN"):
            self.check(["outsider"])
    def test_external_majority_fork_preserved(self):
        self.base.alter(2,consumption_head_sha256="f"*64)
        item=self.base.signed[2]
        data=canonical(item);self.pins["outside-2"]=sha(data)
        (self.folder/(self.pins["outside-2"]+".json")).write_bytes(data)
        x=self.reconcile()
        self.assertEqual(x["status"],"HOLD_RUST248_SPLIT_BRAIN_EXTERNAL_ACK")
        self.assertEqual(len(x["competing_external_histories"]),2)
    def test_local_rollback_not_hidden_by_archived_receipts(self):
        self.base.base.path.unlink()
        self.assertEqual(self.reconcile()["status"],
                         "HOLD_RUST248_LOCAL_ROLLBACK_OR_CRASH_AMBIGUITY")
    def test_never_authorize_recovery(self):
        result=self.reconcile()
        for key in ("recovery_authorized","rejoin_authorized",
                    "successor_authorized","replacement_authorized"):
            self.assertFalse(result[key])
if __name__=="__main__":unittest.main()
