#!/usr/bin/env python3
"""RUST-179: deterministic historical identity / duplicate-evidence cases."""
import unittest
from quorum_identity_rust179 import conserve
from reconcile_provenance_rust176 import make_checkpoint,digest

def fixture():
    parent=make_checkpoint("100","root","a"*40,"1"*64)
    branches=[make_checkpoint("101","east","b"*40,"2"*64,digest(parent)),
              make_checkpoint("102","west","c"*40,"3"*64,digest(parent))]
    witnesses=[{"witness_id":f"w{i}","controller_id":f"alias-{i}",
                "branch_sha256":digest(branches[0]),"evidence_sha256":f"{i+4:064x}"}
               for i in range(3)]
    pins={w["witness_id"]:w["branch_sha256"] for w in witnesses}
    registry={"aliases":{f"alias-{i}":f"id-{i}" for i in range(3)},
              "identities":{f"id-{i}":{"controller":f"custodian-{i}",
                                     "anchor_sha256":f"{i+10:064x}"} for i in range(3)}}
    return parent,branches,witnesses,pins,registry

class IdentityCases(unittest.TestCase):
    def test_three_distinct_claimants_still_hold(self):
        out=conserve(*fixture())
        self.assertEqual(out["status"],"HOLD_CLAIMED_QUORUM_PROVENANCE_UNVERIFIED")
        self.assertEqual(out["identity_anchors_checked"],3)
        self.assertFalse(out["independent_custody_verified"])
        self.assertEqual(len(out["branches"]),2)
    def test_alias_same_stable_identity_rejected(self):
        p,b,w,t,r=fixture()
        r["aliases"]["alias-2"]="id-1"
        with self.assertRaisesRegex(ValueError,"RENAMED_IDENTITY_DOUBLE_COUNT"):
            conserve(p,b,w,t,r)
    def test_same_custodian_other_identity_rejected(self):
        p,b,w,t,r=fixture()
        r["identities"]["id-2"]["controller"]="custodian-1"
        with self.assertRaisesRegex(ValueError,"SAME_CUSTODIAN_DIFFERENT_IDENTITY"):
            conserve(p,b,w,t,r)
    def test_same_testimony_new_label_rejected(self):
        p,b,w,t,r=fixture()
        w[2]["evidence_sha256"]=w[1]["evidence_sha256"]
        with self.assertRaisesRegex(ValueError,"REPEATED_TESTIMONY_DIFFERENT_LABEL"):
            conserve(p,b,w,t,r)
    def test_unregistered_alias_rejected(self):
        p,b,w,t,r=fixture()
        w[2]["controller_id"]="unknown"
        with self.assertRaisesRegex(ValueError,"UNREGISTERED_CONTROLLER"):
            conserve(p,b,w,t,r)
    def test_missing_registry_rejected(self):
        p,b,w,t,r=fixture()
        with self.assertRaises(ValueError):conserve(p,b,w,t,{})
    def test_unknown_registry_alias_rejected(self):
        p,b,w,t,r=fixture()
        r["aliases"]["alias-1"]="missing"
        with self.assertRaises(ValueError):conserve(p,b,w,t,r)
    def test_missing_anchor_rejected(self):
        p,b,w,t,r=fixture()
        del r["identities"]["id-1"]["anchor_sha256"]
        with self.assertRaises(ValueError):conserve(p,b,w,t,r)
    def test_bad_testimony_hash_rejected(self):
        p,b,w,t,r=fixture()
        w[0]["evidence_sha256"]="xyz"
        with self.assertRaises(ValueError):conserve(p,b,w,t,r)
    def test_registry_schema_injection_rejected(self):
        p,b,w,t,r=fixture()
        r["externally_verified"]=True
        with self.assertRaises(ValueError):conserve(p,b,w,t,r)
    def test_two_pins_no_quorum(self):
        p,b,w,t,r=fixture()
        del t["w2"]
        out=conserve(p,b,w,t,r)
        self.assertEqual(out["status"],"HOLD_NO_QUALIFIED_QUORUM")
        self.assertEqual(out["identity_anchors_checked"],2)
    def test_conflicting_witness_pin_rejected(self):
        p,b,w,t,r=fixture()
        t["w0"]="f"*64
        with self.assertRaises(ValueError):conserve(p,b,w,t,r)
    def test_conflicting_fork_quorums_preserved(self):
        p,b,w,t,r=fixture()
        for i in range(3,6):
            ident=f"id-{i}"
            alias=f"alias-{i}"
            r["aliases"][alias]=ident
            r["identities"][ident]={"controller":f"custodian-{i}","anchor_sha256":f"{i+10:064x}"}
            w.append({"witness_id":f"w{i}","controller_id":alias,
                      "branch_sha256":digest(b[1]),"evidence_sha256":f"{i+4:064x}"})
            t[f"w{i}"]=digest(b[1])
        out=conserve(p,b,w,t,r)
        self.assertEqual(out["status"],"HOLD_CONFLICTING_QUORUM_CLAIMS")
        self.assertEqual(len(out["branches"]),2)
    def test_unchanged_history_no_finality(self):
        p,b,w,t,r=fixture()
        out=conserve(p,b,w,t,r)
        self.assertFalse(out["fork_finality_verified"])

if __name__=="__main__":
    unittest.main()
