#!/usr/bin/env python3
"""RUST-188 signed survivor / compromised-key / minority-fork cases.

Four temporary Ed25519 keys live only in the inherited synthetic fixture.
The declared custodian domains do not establish actual operator separation.
"""
import unittest
from test_multi_custodian_rust187 import ThreeCustodianCases
from custodian_survivability_rust188 import assess_survivability,observe_survivor_recovery

class SurvivabilityCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ThreeCustodianCases.setUpClass()
    @classmethod
    def tearDownClass(cls):
        ThreeCustodianCases.tearDownClass()
    def setUp(self):
        self.base=ThreeCustodianCases("test_three_signed_agreements_remain_hold")
        self.base.setUp()
        self.claims=[self.base.claim(i) for i in range(4)]
        self.registry={"schema":"rust188-custody-registry-v1",
                       "custodians":{f"custodian-{i}":{"key_sha256":self.base.keys[i][2],
                                      "custody_domain":f"domain-{i}"} for i in range(4)},
                       "compromised_keys":[]}
    def tearDown(self):
        self.base.tearDown()
    def assess(self,claims=None,registry=None):
        return assess_survivability(self.claims if claims is None else claims,
                                   self.registry if registry is None else registry)
    def test_three_survivors_still_hold(self):
        r=self.assess(self.claims[:3])
        self.assertEqual(r["status"],"HOLD_DECLARED_DOMAIN_QUORUM_UNVERIFIED")
        self.assertFalse(r["independent_custody_verified"])
    def test_two_signers_insufficient(self):
        r=self.assess(self.claims[:2])
        self.assertEqual(r["status"],"HOLD_INSUFFICIENT_SURVIVING_WITNESSES")
        self.assertEqual(len(r["absent_custodians"]),2)
    def test_one_missing_fourth_survives(self):
        r=self.assess(self.claims[:3])
        self.assertEqual(r["absent_custodians"],["custodian-3"])
        self.assertEqual(r["branches"][0]["eligible_signatures"],3)
    def test_one_compromised_of_four(self):
        self.registry["compromised_keys"]=[self.base.keys[0][2]]
        r=self.assess()
        self.assertEqual(r["branches"][0]["eligible_signatures"],3)
        self.assertEqual(r["status"],"HOLD_DECLARED_DOMAIN_QUORUM_UNVERIFIED")
    def test_two_compromised_of_four(self):
        self.registry["compromised_keys"]=[self.base.keys[i][2] for i in (0,1)]
        self.assertEqual(self.assess()["status"],"HOLD_INSUFFICIENT_SURVIVING_WITNESSES")
    def test_compromised_signature_retained_as_evidence(self):
        self.registry["compromised_keys"]=[self.base.keys[0][2]]
        r=self.assess()
        self.assertEqual(len(r["evidence"]),4)
        self.assertFalse(r["evidence"][0]["eligible"])
    def test_minority_fork_preserved(self):
        self.claims[3]=self.base.claim(3,head="e"*64)
        r=self.assess()
        self.assertEqual(r["status"],"HOLD_SPLIT_BRAIN_ALL_BRANCHES_RETAINED")
        self.assertEqual(len(r["branches"]),2)
        self.assertIsNone(r["candidate"])
    def test_split_brain_never_promoted_on_recovery(self):
        self.claims[3]=self.base.claim(3,head="e"*64)
        self.base.path.unlink()
        r=observe_survivor_recovery(self.base.path,self.claims,self.registry)
        self.assertFalse(r["local_ledger_matches_candidate"])
    def test_three_compatible_can_observe_ledger(self):
        r=observe_survivor_recovery(self.base.path,self.claims[:3],self.registry)
        self.assertTrue(r["local_ledger_matches_candidate"])
        self.assertFalse(r["recovery_finality_verified"])
    def test_shared_domain_does_not_count_twice(self):
        self.registry["custodians"]["custodian-2"]["custody_domain"]="domain-1"
        self.assertEqual(self.assess(self.claims[:3])["status"],
                         "HOLD_INSUFFICIENT_SURVIVING_WITNESSES")
    def test_registered_key_substitution_rejected(self):
        self.registry["custodians"]["custodian-0"]["key_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"REGISTERED_KEY_SUBSTITUTION"):
            self.assess()
    def test_duplicate_custodian_rejected(self):
        with self.assertRaisesRegex(ValueError,"UNREGISTERED_OR_DUPLICATE_CUSTODIAN"):
            self.assess(self.claims[:3]+[self.claims[1]])
    def test_reused_registry_key_rejected(self):
        self.registry["custodians"]["custodian-2"]["key_sha256"]=self.base.keys[1][2]
        with self.assertRaisesRegex(ValueError,"REGISTRY_KEY_COLLISION"):
            self.assess()
    def test_unregistered_custodian_rejected(self):
        del self.registry["custodians"]["custodian-2"]
        with self.assertRaisesRegex(ValueError,"UNREGISTERED_OR_DUPLICATE_CUSTODIAN"):
            self.assess()
    def test_invalid_signed_claim_rejected(self):
        self.claims[0]["signature_b64"]="invalid"
        with self.assertRaises(ValueError):self.assess()
    def test_compromised_list_duplicate_rejected(self):
        key=self.base.keys[0][2]
        self.registry["compromised_keys"]=[key,key]
        with self.assertRaisesRegex(ValueError,"DUPLICATE_COMPROMISE_ENTRY"):
            self.assess()
    def test_missing_ledger_rejected_for_compatible_quorum(self):
        self.base.path.unlink()
        with self.assertRaises(ValueError):
            observe_survivor_recovery(self.base.path,self.claims[:3],self.registry)
    def test_quorum_below_three_rejected(self):
        with self.assertRaisesRegex(ValueError,"QUORUM_BELOW_THREE"):
            assess_survivability(self.claims,self.registry,2)

if __name__=="__main__":
    unittest.main()
