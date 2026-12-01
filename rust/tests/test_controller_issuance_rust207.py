#!/usr/bin/env python3
"""RUST-207 Ed25519 issuer challenge and one-use consumption regression tests."""
import base64
import copy
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from test_controller_challenge_rust206 import ControllerChallengeCases
from controller_issuance_rust207 import GENESIS,issue,qualify,audit,entry

class IssuerCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):ControllerChallengeCases.setUpClass()
    @classmethod
    def tearDownClass(cls):ControllerChallengeCases.tearDownClass()
    def setUp(self):
        self.base=ControllerChallengeCases("test_three_signed_controllers_still_hold")
        self.base.setUp()
        self.temp=tempfile.TemporaryDirectory(prefix="rust207-")
        self.roots={f"issuer-{i}":self.base.keys[i][2] for i in range(3)}
        self.history=[];self.head=GENESIS
        self.envelopes=[self.make(i) for i in range(3)]
    def tearDown(self):
        self.temp.cleanup();self.base.tearDown()
    def make(self,i,**overrides):
        doc=self.base.attestations[i]["statement"]
        fields={"issuer_id":f"issuer-{i}","publisher_id":doc["publisher_id"],
                "controller_id":doc["controller_id"],"session_sha256":doc["session_sha256"],
                "checkpoint_sha256":doc["checkpoint_sha256"],
                "challenge_sha256":doc["challenge_sha256"],
                "prior_challenge_sha256":doc["prior_challenge_sha256"],
                "consumption_head_sha256":self.head,"sequence":len(self.history)+1}
        fields.update(overrides)
        signed=issue(**fields)
        data=Path(self.temp.name)/f"issue-{i}.bin"
        output=Path(self.temp.name)/f"issue-{i}.sig"
        data.write_bytes(canonical(signed))
        run=subprocess.run(["openssl","pkeyutl","-sign","-inkey",
            str(self.base.keys[i][0]),"-rawin","-in",str(data),"-out",str(output)],
            capture_output=True,text=True)
        if run.returncode:raise AssertionError(run.stderr)
        return {"issue":signed,"issuer_public_pem":self.base.keys[i][1],
                "signature_b64":base64.b64encode(output.read_bytes()).decode()}
    def check(self):
        return qualify(self.base.base.sessions,self.base.base.pin,
                self.base.attestations,self.base.roots,self.base.challenges,
                self.base.parents,self.envelopes,self.roots,self.history,self.head)
    def test_three_signed_issuers_prepare_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_PREPARED_ISSUER_CONSUMPTION_NOT_EXTERNALLY_FINAL")
        self.assertEqual(len(r["proposed"]),3)
        self.assertFalse(r["recovery_authorized"])
    def test_issued_challenge_audit_ancestry(self):
        r=self.check()
        self.assertEqual(audit(r["proposed"],r["candidate_head_sha256"])["head_sha256"],r["candidate_head_sha256"])
    def test_quorum_does_not_prove_independent_issuers(self):
        self.assertFalse(self.check()["independent_issuer_custody_verified"])
    def test_forged_issuer_signature_rejected(self):
        self.envelopes[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_substituted_issuer_key_rejected(self):
        self.envelopes[0]["issuer_public_pem"]=self.base.keys[1][1]
        with self.assertRaises(ValueError):self.check()
    def test_unknown_issuer_rejected(self):
        self.envelopes[0]=self.make(0,issuer_id="unregistered")
        with self.assertRaisesRegex(ValueError,"UNREGISTERED_ISSUANCE_AUTHORITY"):self.check()
    def test_shared_signer_key_rejected(self):
        self.roots["issuer-1"]=self.roots["issuer-0"]
        with self.assertRaisesRegex(ValueError,"SHARED_ISSUER_SIGNING_KEY"):self.check()
    def test_stale_highwater_rejected(self):
        self.envelopes[0]=self.make(0,consumption_head_sha256="f"*64)
        with self.assertRaisesRegex(ValueError,"STALE_ISSUER_STARTING_INVENTORY"):self.check()
    def test_wrong_sequence_rejected(self):
        self.envelopes[0]=self.make(0,sequence=2)
        with self.assertRaisesRegex(ValueError,"STALE_ISSUER_STARTING_INVENTORY"):self.check()
    def test_wrong_controller_binding_rejected(self):
        self.envelopes[0]=self.make(0,controller_id="fake")
        with self.assertRaisesRegex(ValueError,"ISSUER_CONTROLLER_BINDING_CONFLICT"):self.check()
    def test_recycled_issuer_target_rejected(self):
        self.envelopes[1]=copy.deepcopy(self.envelopes[0])
        with self.assertRaisesRegex(ValueError,"DUPLICATE_OR_UNKNOWN_ISSUER_TARGET"):self.check()
    def test_missing_issuer_target_rejected(self):
        self.envelopes.pop()
        with self.assertRaisesRegex(ValueError,"MISSING_ISSUER_TARGETS"):self.check()
    def test_fixed_pin_rejects_rollback(self):
        result=self.check()
        with self.assertRaisesRegex(ValueError,"FIXED_ISSUER_CONSUMPTION_HEAD_CONFLICT"):
            audit([],result["candidate_head_sha256"])
    def test_duplicate_consumption_rejected(self):
        r=self.check();one=r["proposed"][0]
        second=entry(2,"publisher-new",one["challenge_sha256"],"f"*64,"e"*64,
                     one["entry_sha256"])
        with self.assertRaisesRegex(ValueError,"ISSUED_CHALLENGE_ALREADY_CONSUMED"):
            audit([one,second],second["entry_sha256"])
    def test_reissuing_consumed_challenge_rejected(self):
        r=self.check()
        self.history=r["proposed"];self.head=r["candidate_head_sha256"]
        self.envelopes=[self.make(i) for i in range(3)]
        with self.assertRaisesRegex(ValueError,"ISSUED_CHALLENGE_ALREADY_CONSUMED"):self.check()
    def test_forged_controller_attestation_rejected(self):
        self.base.attestations[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_missing_controller_attestation_blocks_consumption(self):
        self.base.attestations.pop()
        with self.assertRaisesRegex(ValueError,"ISSUER_WITHOUT_CONTROLLER_ATTESTATION"):self.check()
    def test_distinct_keys_are_not_distinct_custody_proof(self):
        self.assertFalse(self.check()["independent_controller_custody_verified"])

if __name__=="__main__":unittest.main()
