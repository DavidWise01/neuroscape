#!/usr/bin/env python3
"""RUST-238 offline transport and crash-window acquisition regression."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from test_external_transaction_finality_rust237 import TransactionFinalityCases
from external_receipt_acquisition_rust238 import acquire,reconcile_archive,sha

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()

class ReceiptAcquisitionCases(unittest.TestCase):
    def setUp(self):
        self.base=TransactionFinalityCases("test_matching_ack_holds_external_independence")
        self.base.setUp()
        self.tmp=tempfile.TemporaryDirectory(prefix="rust238-")
        self.folder=Path(self.tmp.name)
        self.urls=[f"https://custodian-{i}.example/receipt.json" for i in range(3)]
        self.data=[canonical(s) for s in self.base.signed]
        self.pins=[sha(d) for d in self.data]
        self.archives=list(zip([f"outside-{i}" for i in range(3)],self.pins))
    def tearDown(self):
        self.tmp.cleanup()
        self.base.tearDown()
    def fetcher(self,index):
        return lambda url,limit:self.data[index]
    def acquire(self,index,**kwargs):
        return acquire(self.urls[index],self.pins[index],self.folder,
                       fetcher=self.fetcher(index),**kwargs)
    def load_all(self):
        for i in range(3):self.acquire(i)
    def check(self):
        return reconcile_archive(self.base.local,self.base.head,self.folder,
               self.archives,self.base.roots,self.base.parent)
    def test_three_acquired_receipts_still_hold(self):
        self.load_all()
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST237_INDEPENDENT_EXTERNAL_CUSTODY_UNPROVEN")
        self.assertFalse(self.check()["recovery_authorized"])
    def test_exact_bytes_persist(self):
        self.acquire(0)
        self.assertEqual((self.folder/(self.pins[0]+".json")).read_bytes(),self.data[0])
    def test_idempotent_reacquisition(self):
        self.acquire(0)
        self.assertEqual(self.acquire(0)["status"],"HOLD_RUST238_ARCHIVED_RECEIPT_REPLAYED")
    def test_wrong_frozen_digest(self):
        self.pins[0]="f"*64
        with self.assertRaisesRegex(ValueError,"RUST238_OUTSIDE_BYTE_PIN_CONFLICT"):
            self.acquire(0)
    def test_non_https_url(self):
        self.urls[0]="http://custodian.example/receipt"
        with self.assertRaisesRegex(ValueError,"RUST238_INVALID_HTTPS_URL"):self.acquire(0)
    def test_embedded_credentials_rejected(self):
        self.urls[0]="https://user:pass@custodian.example/receipt"
        with self.assertRaisesRegex(ValueError,"RUST238_INVALID_HTTPS_URL"):self.acquire(0)
    def test_oversize_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST238_RECEIPT_TOO_LARGE"):
            self.acquire(0,max_bytes=10)
    def test_noncanonical_bytes_rejected(self):
        self.data[0]=json.dumps(self.base.signed[0],indent=2).encode()
        self.pins[0]=sha(self.data[0])
        with self.assertRaisesRegex(ValueError,"RUST238_NONCANONICAL_RECEIPT_BYTES"):
            self.acquire(0)
    def test_invalid_json_rejected(self):
        self.data[0]=b"{bad"
        self.pins[0]=sha(self.data[0])
        with self.assertRaisesRegex(ValueError,"RUST238_INVALID_RECEIPT_JSON"):
            self.acquire(0)
    def test_crash_before_replace_preserves_absence(self):
        with self.assertRaisesRegex(RuntimeError,"RUST238_INJECTED_PRE_REPLACE"):
            self.acquire(0,fail_at="before_replace")
        self.assertFalse((self.folder/(self.pins[0]+".json")).exists())
    def test_crash_after_replace_discoverable(self):
        with self.assertRaisesRegex(RuntimeError,"RUST238_INJECTED_POST_REPLACE"):
            self.acquire(0,fail_at="after_replace")
        self.assertEqual(self.acquire(0)["status"],"HOLD_RUST238_ARCHIVED_RECEIPT_REPLAYED")
    def test_mutation_quarantined(self):
        self.acquire(0)
        (self.folder/(self.pins[0]+".json")).write_bytes(b"altered")
        with self.assertRaisesRegex(ValueError,"RUST238_ARCHIVE_MUTATION_QUARANTINED"):
            self.acquire(0)
    def test_missing_acquisition_hold(self):
        self.acquire(0)
        self.assertEqual(self.check()["status"],"HOLD_RUST238_MISSING_HISTORICAL_RECEIPT")
    def test_archived_receipt_mutation_hold(self):
        self.load_all()
        (self.folder/(self.pins[1]+".json")).write_bytes(b"changed")
        self.assertEqual(self.check()["status"],"HOLD_RUST238_ARCHIVE_MUTATION_QUARANTINED")
    def test_split_brain_held_after_valid_acquisition(self):
        changed=copy.deepcopy(self.base.docs[2])
        changed["local_head_sha256"]="f"*64
        self.base.signed[2]=self.base.sign(2,changed)
        self.data[2]=canonical(self.base.signed[2])
        self.pins[2]=sha(self.data[2])
        self.archives[2]=("outside-2",self.pins[2])
        self.load_all()
        self.assertEqual(self.check()["status"],"HOLD_RUST237_SPLIT_BRAIN_ACK")
    def test_forged_signature_not_admitted(self):
        self.base.signed[0]["signature_b64"]="forged"
        self.data[0]=canonical(self.base.signed[0])
        self.pins[0]=sha(self.data[0])
        self.archives[0]=("outside-0",self.pins[0])
        self.load_all()
        with self.assertRaises(ValueError):self.check()
    def test_custodian_binding_conflict(self):
        self.load_all()
        self.archives[0]=("outside-unknown",self.pins[0])
        with self.assertRaisesRegex(ValueError,"RUST238_CUSTODIAN_BINDING_CONFLICT"):
            self.check()

if __name__=="__main__":unittest.main()
