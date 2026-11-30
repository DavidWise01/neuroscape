#!/usr/bin/env python3
"""RUST-178 synthetic arbitration fixtures; never certify external witnesses."""
import unittest
from fork_quorum_rust178 import arbitrate
from reconcile_provenance_rust176 import digest,make_checkpoint

def fixture():
    root=make_checkpoint("100","origin","a"*40,"1"*64)
    a=make_checkpoint("101","east","b"*40,"2"*64,digest(root))
    b=make_checkpoint("102","west","c"*40,"3"*64,digest(root))
    votes=[{"witness_id":f"w{i}","controller_id":f"controller-{i}",
            "branch_sha256":digest(a)} for i in range(3)]
    pins={v["witness_id"]:v["branch_sha256"] for v in votes}
    return root,[a,b],votes,pins

class ForkCases(unittest.TestCase):
    def test_valid_claimed_quorum_is_hold(self):
        r,b,v,p=fixture();out=arbitrate(r,b,v,p)
        self.assertEqual(out["status"],"HOLD_CLAIMED_QUORUM_PROVENANCE_UNVERIFIED")
        self.assertFalse(out["fork_finality_verified"])
        self.assertEqual(len(out["branches"]),2)
    def test_missing_pins_is_hold(self):
        r,b,v,p=fixture();out=arbitrate(r,b,v,{})
        self.assertEqual(out["status"],"HOLD_NO_QUALIFIED_QUORUM")
    def test_two_witnesses_insufficient(self):
        r,b,v,p=fixture();out=arbitrate(r,b,v,p | {"ghost":"a"*64} if False else
                                           {k:p[k] for k in list(p)[:2]})
        self.assertEqual(out["status"],"HOLD_NO_QUALIFIED_QUORUM")
    def test_competing_quorums_retained(self):
        r,b,v,p=fixture()
        for i in range(3,6):
            v.append({"witness_id":f"w{i}","controller_id":f"controller-{i}","branch_sha256":digest(b[1])})
            p[f"w{i}"]=digest(b[1])
        out=arbitrate(r,b,v,p)
        self.assertEqual(out["status"],"HOLD_CONFLICTING_QUORUM_CLAIMS")
        self.assertIsNone(out["claimed_quorum_branch_sha256"])
    def test_same_controller_rejected(self):
        r,b,v,p=fixture();v[2]["controller_id"]=v[1]["controller_id"]
        with self.assertRaises(ValueError):arbitrate(r,b,v,p)
    def test_duplicate_witness_id_rejected(self):
        r,b,v,p=fixture();v[2]["witness_id"]=v[1]["witness_id"]
        with self.assertRaises(ValueError):arbitrate(r,b,v,p)
    def test_modified_pin_rejected(self):
        r,b,v,p=fixture();p["w2"]="f"*64
        with self.assertRaises(ValueError):arbitrate(r,b,v,p)
    def test_forked_parent_rejected(self):
        r,b,v,p=fixture();b[1]["parent_sha256"]="f"*64
        with self.assertRaises(ValueError):arbitrate(r,b,v,p)
    def test_replaced_ancestor_rejected(self):
        r,b,v,p=fixture();r["trace_sha256"]="f"*64
        with self.assertRaises(ValueError):arbitrate(r,b,v,p)
    def test_duplicate_branch_run_rejected(self):
        r,b,v,p=fixture();b[1]["run_id"]=b[0]["run_id"]
        with self.assertRaises(ValueError):arbitrate(r,b,v,p)
    def test_unknown_branch_vote_rejected(self):
        r,b,v,p=fixture();v[1]["branch_sha256"]="0"*64
        with self.assertRaises(ValueError):arbitrate(r,b,v,p)
    def test_unobserved_pin_rejected(self):
        r,b,v,p=fixture();p["ghost"]="f"*64
        with self.assertRaises(ValueError):arbitrate(r,b,v,p)
    def test_quorum_two_rejected(self):
        r,b,v,p=fixture()
        with self.assertRaises(ValueError):arbitrate(r,b,v,p,quorum=2)
    def test_witness_schema_injection_rejected(self):
        r,b,v,p=fixture();v[0]["verified"]=True
        with self.assertRaises(ValueError):arbitrate(r,b,v,p)
    def test_no_competing_branches_rejected(self):
        r,b,v,p=fixture()
        with self.assertRaises(ValueError):arbitrate(r,b[:1],v,p)
if __name__=="__main__":
    unittest.main()
