#!/usr/bin/env python3
"""RUST-195 signed cross-archive reconciliation and fixed outside-anchor cases."""
import base64
import copy
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from evidence_archive_rust194 import load_archive
from cross_archive_rust195 import anchor,archive_digest,reconcile_archive_claims,reconcile_local_archive
from test_evidence_archive_rust194 import ArchiveCases

class CrossArchiveCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):ArchiveCases.setUpClass()
    @classmethod
    def tearDownClass(cls):ArchiveCases.tearDownClass()
    def setUp(self):
        self.base=ArchiveCases("test_commit_full_evidence_and_replay")
        self.base.setUp()
        out=self.base.archived()
        self.head=out["head_sha256"]
        self.keys=self.base.fixture.fixture.fixture.base.keys
        self.snapshot=anchor("neuroscape-test",1,self.head,
                             archive_digest(load_archive(self.base.path)),"f"*64)
        self.outside=hashlib.sha256(canonical(self.snapshot)).hexdigest()
        self.trusted={f"witness-{i}":self.keys[i][2] for i in range(4)}
        self.claims=[self.claim(i) for i in range(3)]
    def tearDown(self):self.base.tearDown()
    def sign(self,doc,i):
        root=self.base.root
        inp=root/f"anchor-{i}.bin";out=root/f"anchor-sig-{i}.bin"
        inp.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",
                        str(self.keys[i][0]),"-rawin","-in",str(inp),
                        "-out",str(out)],check=True,capture_output=True)
        return base64.b64encode(out.read_bytes()).decode()
    def claim(self,i,doc=None):
        d=copy.deepcopy(self.snapshot if doc is None else doc)
        return {"anchor":d,"custodian_id":f"witness-{i}",
                "public_key_pem":self.keys[i][1],
                "key_sha256":self.keys[i][2],"signature_b64":self.sign(d,i)}
    def compare(self,claims=None,outside=None):
        return reconcile_local_archive(self.base.path,
                         self.claims if claims is None else claims,
                         self.trusted,external_anchor_sha256=self.outside if outside is None else outside)
    def test_three_signers_full_archive_replay(self):
        result=self.compare()
        self.assertTrue(result["local_archive_matches"])
        self.assertTrue(result["historical_signatures_reverified"])
        self.assertFalse(result["witness_independence_verified"])
    def test_unanimity_still_hold_not_finality(self):
        result=self.compare()
        self.assertEqual(result["status"],"HOLD_SIGNED_ARCHIVE_AGREEMENT_CUSTODY_UNVERIFIED")
        self.assertFalse(result["succession_finality_verified"])
    def test_missing_external_pin_blocks_candidate(self):
        result=reconcile_archive_claims(self.claims,self.trusted)
        self.assertEqual(result["status"],"HOLD_MISSING_INDEPENDENT_ANCHOR")
        self.assertIsNone(result["candidate"])
    def test_fixed_external_pin_mismatch_holds(self):
        result=self.compare(outside="0"*64)
        self.assertEqual(result["status"],"HOLD_OUTSIDE_ANCHOR_CONFLICT")
        self.assertFalse(result["local_archive_matches"])
    def test_signed_minority_fork_retained(self):
        fork=dict(self.snapshot);fork["archive_sha256"]="e"*64
        claims=[self.claim(0),self.claim(1),self.claim(2,fork)]
        result=self.compare(claims)
        self.assertEqual(result["status"],"HOLD_SIGNED_CROSS_ARCHIVE_SPLIT_BRAIN")
        self.assertEqual(len(result["branches"]),2)
        self.assertIsNone(result["candidate"])
    def test_quorum_with_fourth_fork_still_holds(self):
        fork=dict(self.snapshot);fork["archive_sha256"]="e"*64
        result=self.compare(self.claims+[self.claim(3,fork)])
        self.assertEqual(result["status"],"HOLD_SIGNED_CROSS_ARCHIVE_SPLIT_BRAIN")
    def test_duplicate_signer_rejected(self):
        with self.assertRaisesRegex(ValueError,"DUPLICATE_ARCHIVE_CUSTODIAN"):
            self.compare([self.claims[0],self.claims[1],copy.deepcopy(self.claims[1])])
    def test_reused_key_rejected(self):
        self.trusted["witness-2"]=self.trusted["witness-1"]
        with self.assertRaisesRegex(ValueError,"REUSED_CUSTODIAN_KEY"):
            self.compare()
    def test_trusted_key_substitution_rejected(self):
        self.trusted["witness-0"]="0"*64
        with self.assertRaisesRegex(ValueError,"ARCHIVE_KEY_SUBSTITUTION"):
            self.compare()
    def test_public_key_swap_rejected(self):
        self.claims[0]["public_key_pem"]=self.keys[3][1]
        with self.assertRaisesRegex(ValueError,"PUBLIC_KEY_SUBSTITUTION"):
            self.compare()
    def test_signature_corruption_rejected(self):
        self.claims[1]["signature_b64"]="corrupt"
        with self.assertRaises(ValueError):self.compare()
    def test_tampered_local_archive_rejected(self):
        entries=load_archive(self.base.path)
        entries[0]["evidence"]["proposals"][0]["ballots"][0]["signature_b64"]="forged"
        self.base.path.write_text(json.dumps(entries))
        with self.assertRaises(ValueError):self.compare()
    def test_unchanged_receipt_changed_archive_digest_rejected(self):
        entries=load_archive(self.base.path)
        entries[0]["evidence_sha256"]="0"*64
        self.base.path.write_text(json.dumps(entries))
        with self.assertRaises(ValueError):self.compare()
    def test_missing_archive_with_fixed_pin_rejected(self):
        self.base.path.unlink()
        with self.assertRaises(ValueError):self.compare()
    def test_missing_witness_rejected(self):
        with self.assertRaisesRegex(ValueError,"INSUFFICIENT_ARCHIVE_CLAIMS"):
            self.compare(self.claims[:2])
    def test_tampered_anchor_nonce_rejected(self):
        self.claims[0]["anchor"]["nonce_sha256"]="0"*64
        with self.assertRaises(ValueError):self.compare()
    def test_truncated_archive_replay_rejected(self):
        self.base.path.write_text("[]")
        with self.assertRaises(ValueError):self.compare()
    def test_extra_unsigned_archive_record_rejected(self):
        entries=load_archive(self.base.path)
        entries.append(copy.deepcopy(entries[0]))
        self.base.path.write_text(json.dumps(entries))
        with self.assertRaises(ValueError):self.compare()

if __name__=="__main__":
    unittest.main()
