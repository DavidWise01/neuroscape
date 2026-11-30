#!/usr/bin/env python3
"""RUST-191: authenticated historical voter quorum, revocation and forks."""
import base64
import copy
import hashlib
import subprocess
import unittest
from pathlib import Path
from succession_quorum_rust191 import vote,qualify_ballots,arbitrate_quorum
from test_succession_authority_rust190 import SuccessionCases
from reconcile_external_trace_rust175 import canonical

class QuorumCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):SuccessionCases.setUpClass()
    @classmethod
    def tearDownClass(cls):SuccessionCases.tearDownClass()
    def setUp(self):
        self.fixture=SuccessionCases("test_signed_succession_still_hold")
        self.fixture.setUp()
        self.claim=self.fixture.claim
        self.ballots=self.make_ballots(self.claim)
        self.revoked=[]
    def tearDown(self):self.fixture.tearDown()
    def make_ballots(self,claim,indices=(0,1,2)):
        f=self.fixture
        doc=claim["intent"]
        intent_hash=hashlib.sha256(canonical(doc)).hexdigest()
        statement=vote("id-0",intent_hash,f.pin,doc["absence_head_sha256"],int(doc["run_id"]))
        answer=[]
        for i in indices:
            root=f.fixture.base.folder
            input_file=root/f"ballot-{i}.bin"
            signed=root/f"ballot-{i}.sig"
            input_file.write_bytes(canonical(statement))
            subprocess.run(["openssl","pkeyutl","-sign","-inkey",
                            str(f.fixture.base.keys[i][0]),"-rawin","-in",
                            str(input_file),"-out",str(signed)],check=True,capture_output=True)
            answer.append({"vote":dict(statement),"signer_stable_id":f"id-{i}",
                           "signer_public_pem":f.fixture.base.keys[i][1],
                           "signature_b64":base64.b64encode(signed.read_bytes()).decode("ascii")})
        return answer
    def check(self,claims=None):
        f=self.fixture.fixture
        return qualify_ballots(self.claim,self.ballots,f.prior,f.absence,
                               f.registry,"id-0",f.pin,self.revoked)
    def arbitration(self,proposals):
        f=self.fixture.fixture
        return arbitrate_quorum(proposals,f.prior,f.absence,
                                f.registry,"id-0",f.pin,self.revoked)
    def test_three_historical_signers_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_SIGNED_HISTORICAL_QUORUM_AUTHORITY_UNVERIFIED")
        self.assertEqual(r["eligible_count"],3)
        self.assertFalse(r["succession_finality_verified"])
    def test_only_one_historical_identity_vote(self):
        self.assertEqual(self.check()["historical_identity_votes"],1)
    def test_two_signers_insufficient(self):
        self.ballots=self.ballots[:2]
        self.assertEqual(self.check()["status"],"HOLD_INSUFFICIENT_ELIGIBLE_HISTORICAL_QUORUM")
    def test_revoked_voter_does_not_count(self):
        self.revoked=[self.fixture.fixture.base.keys[1][2]]
        r=self.check()
        self.assertEqual(r["eligible_count"],2)
        self.assertEqual(r["status"],"HOLD_INSUFFICIENT_ELIGIBLE_HISTORICAL_QUORUM")
        self.assertEqual(len(r["ballots"]),3)
    def test_revoked_successor_rejected(self):
        self.revoked=[self.fixture.fixture.base.keys[3][2]]
        with self.assertRaisesRegex(ValueError,"REVOKED_SUCCESSOR_KEY"):self.check()
    def test_duplicate_voter_rejected(self):
        self.ballots[2]=copy.deepcopy(self.ballots[1])
        with self.assertRaisesRegex(ValueError,"DUPLICATE_HISTORICAL_VOTER"):self.check()
    def test_alias_key_collision_rejected(self):
        self.fixture.fixture.registry["identities"]["id-2"]["key_sha256"]=self.fixture.fixture.base.keys[1][2]
        with self.assertRaisesRegex(ValueError,"REUSED_HISTORICAL_VOTER_KEY"):self.check()
    def test_one_controller_domain_cannot_count_twice(self):
        self.fixture.fixture.registry["identities"]["id-2"]["custody_domain"]="domain-1"
        r=self.check()
        self.assertEqual(r["declared_domain_count"],2)
        self.assertEqual(r["status"],"HOLD_INSUFFICIENT_ELIGIBLE_HISTORICAL_QUORUM")
    def test_vote_tamper_rejected(self):
        self.ballots[0]["vote"]["nonce"]="extra"
        with self.assertRaisesRegex(ValueError,"INVALID_VOTE_DOCUMENT"):self.check()
    def test_wrong_vote_intent_rejected(self):
        self.ballots[0]["vote"]["intent_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"VOTE_INTENT_OR_ANCESTRY_MISMATCH"):self.check()
    def test_wrong_prior_anchor_rejected(self):
        self.ballots[0]["vote"]["prior_checkpoint_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"VOTE_INTENT_OR_ANCESTRY_MISMATCH"):self.check()
    def test_wrong_voter_public_key_rejected(self):
        self.ballots[0]["signer_public_pem"]=self.fixture.fixture.base.keys[3][1]
        with self.assertRaisesRegex(ValueError,"PUBLIC_KEY_SUBSTITUTION"):self.check()
    def test_invalid_vote_signature_rejected(self):
        self.ballots[1]["signature_b64"]="invalid"
        with self.assertRaises(ValueError):self.check()
    def test_contested_signed_proposals_retained(self):
        second=self.fixture.make_claim(nonce="f"*64)
        votes=self.make_ballots(second)
        r=self.arbitration([{"claim":self.claim,"ballots":self.ballots},
                            {"claim":second,"ballots":votes}])
        self.assertEqual(r["status"],"HOLD_CONTESTED_SUCCESSION_QUORUM")
        self.assertEqual(len(r["branches"]),2)
        self.assertIsNone(r["selected_successor"])
    def test_replayed_proposal_rejected(self):
        proposal={"claim":self.claim,"ballots":self.ballots}
        with self.assertRaisesRegex(ValueError,"REPLAYED_SUCCESSION_PROPOSAL"):
            self.arbitration([proposal,proposal])
    def test_unsigned_successor_checkpoint_rejected(self):
        self.claim["replacement_claim"]["signature_b64"]="bad"
        with self.assertRaises(ValueError):self.check()
    def test_single_proposal_never_auto_final(self):
        r=self.arbitration([{"claim":self.claim,"ballots":self.ballots}])
        self.assertFalse(r["succession_finality_verified"])
        self.assertIsNone(r["selected_successor"])
    def test_incumbent_historical_key_mismatch_rejected(self):
        self.fixture.fixture.registry["identities"]["id-0"]["key_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"INCUMBENT_HISTORICAL_KEY_MISMATCH"):
            self.check()
    def test_below_three_required_rejected(self):
        f=self.fixture.fixture
        with self.assertRaisesRegex(ValueError,"INSUFFICIENT_REQUIRED_QUORUM"):
            qualify_ballots(self.claim,self.ballots,f.prior,f.absence,
                            f.registry,"id-0",f.pin,required=2)
if __name__=="__main__":
    unittest.main()
