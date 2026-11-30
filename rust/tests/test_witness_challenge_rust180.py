#!/usr/bin/env python3
"""RUST-180 synthetic challenge, replay and rotation qualification.

No test proves external identity or witness independence.
"""
import hashlib
import unittest
from witness_challenge_rust180 import challenge,bind_transcript,qualify_rotation,identity
from reconcile_external_trace_rust175 import canonical

def fixtures():
    old=identity("A","custodian-A","b"*64,"100")
    c=challenge("101","a"*40,old["anchor_sha256"],"c"*64,"d"*64)
    new=identity("B","custodian-B","e"*64,"101",hashlib.sha256(canonical(old)).hexdigest())
    return old,new,c

class ChallengeTests(unittest.TestCase):
    def test_valid_transcript_is_not_signature(self):
        _,_,c=fixtures()
        result=bind_transcript("B",c,"f"*64)
        self.assertEqual(result["schema"],"rust180-response-v1")
        self.assertEqual(result["challenge_sha256"],hashlib.sha256(canonical(c)).hexdigest())
    def test_valid_rotation_remains_hold(self):
        old,new,c=fixtures()
        r=qualify_rotation(old,new,c,[])
        self.assertEqual(r["status"],"HOLD_CHALLENGE_CRYPTOGRAPHIC_IDENTITY_UNVERIFIED")
        self.assertFalse(r["independent_custody_verified"])
    def test_challenge_replayed(self):
        old,new,c=fixtures()
        with self.assertRaisesRegex(ValueError,"REPLAYED_CHALLENGE"):
            qualify_rotation(old,new,c,[hashlib.sha256(canonical(c)).hexdigest()])
    def test_changed_nonce_changes_challenge(self):
        _,_,c=fixtures()
        cc=dict(c);cc["nonce_sha256"]="0"*64
        self.assertNotEqual(hashlib.sha256(canonical(c)).hexdigest(),hashlib.sha256(canonical(cc)).hexdigest())
    def test_source_changed_changes_challenge(self):
        _,_,c=fixtures()
        cc=dict(c);cc["source_commit"]="f"*40
        self.assertNotEqual(hashlib.sha256(canonical(c)).hexdigest(),hashlib.sha256(canonical(cc)).hexdigest())
    def test_source_invalid(self):
        with self.assertRaises(ValueError):challenge("101","a"*39,"b"*64,"c"*64,"d"*64)
    def test_ancestor_invalid(self):
        with self.assertRaises(ValueError):challenge("101","a"*40,"bad","c"*64,"d"*64)
    def test_bad_response_rejected(self):
        _,_,c=fixtures()
        with self.assertRaises(ValueError):bind_transcript("B",c,"short")
    def test_extra_challenge_field_rejected(self):
        _,_,c=fixtures()
        with self.assertRaises(ValueError):bind_transcript("B",{**c,"forged":True},"f"*64)
    def test_rotation_replaced_parent_rejected(self):
        old,new,c=fixtures();new["parent_rotation_sha256"]="0"*64
        with self.assertRaises(ValueError):qualify_rotation(old,new,c,[])
    def test_rotation_run_backward_rejected(self):
        old,new,c=fixtures();new["run_id"]="99"
        with self.assertRaises(ValueError):qualify_rotation(old,new,c,[])
    def test_rotation_same_identity_rejected(self):
        old,new,c=fixtures();new["identity"]=old["identity"]
        with self.assertRaises(ValueError):qualify_rotation(old,new,c,[])
    def test_rotation_same_controller_rejected(self):
        old,new,c=fixtures();new["controller"]=old["controller"]
        with self.assertRaises(ValueError):qualify_rotation(old,new,c,[])
    def test_rotation_ancestor_mismatch_rejected(self):
        old,new,c=fixtures();c["ancestor_sha256"]="0"*64
        with self.assertRaises(ValueError):qualify_rotation(old,new,c,[])
    def test_rotation_challenge_run_mismatch_rejected(self):
        old,new,c=fixtures();c["run_id"]="102"
        with self.assertRaises(ValueError):qualify_rotation(old,new,c,[])
    def test_invalid_replay_ledger_rejected(self):
        old,new,c=fixtures()
        with self.assertRaises(ValueError):qualify_rotation(old,new,c,None)
if __name__=="__main__":
    unittest.main()
