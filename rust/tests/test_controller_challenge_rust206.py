#!/usr/bin/env python3
"""RUST-206 real Ed25519 challenge controls, replay and shared-key tests."""
import base64
import copy
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from test_publication_sessions_rust205 import SessionCases
from controller_challenge_rust206 import statement,qualify_controller_challenge

class ControllerChallengeCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):SessionCases.setUpClass()
    @classmethod
    def tearDownClass(cls):SessionCases.tearDownClass()
    def setUp(self):
        self.base=SessionCases("test_two_session_continuity_still_hold")
        self.base.setUp()
        self.tmp=tempfile.TemporaryDirectory(prefix="rust206-")
        self.keys=[]
        for i in range(3):
            private=Path(self.tmp.name)/f"controller-{i}.key"
            public=Path(self.tmp.name)/f"controller-{i}.pub"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(private)],
                           check=True,capture_output=True)
            subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(public)],
                           check=True,capture_output=True)
            der=subprocess.run(["openssl","pkey","-pubin","-in",str(public),
                                "-pubout","-outform","DER"],check=True,capture_output=True).stdout
            self.keys.append((private,public.read_text(),hashlib.sha256(der).hexdigest()))
        self.names=sorted(self.base.meta)
        self.roots={pid:self.keys[i][2] for i,pid in enumerate(self.names)}
        self.challenges={pid:f"{i+300:064x}" for i,pid in enumerate(self.names)}
        self.parents={pid:f"{i+400:064x}" for i,pid in enumerate(self.names)}
        self.attestations=[self.sign(i) for i in range(3)]
    def tearDown(self):
        self.tmp.cleanup();self.base.tearDown()
    def sign(self,i,**modifiers):
        pid=self.names[i]
        latest=self.base.sessions[-1]["publishers"][pid]
        props={"publisher_id":pid,"controller_id":latest["controller_claim"],
            "session_sha256":self.base.pin,
            "checkpoint_sha256":latest["observation"]["published_head_sha256"],
            "challenge_sha256":self.challenges[pid],
            "prior_challenge_sha256":self.parents[pid],"epoch":1}
        props.update(modifiers)
        doc=statement(**props)
        source=Path(self.tmp.name)/f"source-{i}.bin"
        target=Path(self.tmp.name)/f"signature-{i}.bin"
        source.write_bytes(canonical(doc))
        result=subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(self.keys[i][0]),
                               "-rawin","-in",str(source),"-out",str(target)],
                               capture_output=True,text=True)
        if result.returncode:raise AssertionError(result.stderr)
        return {"statement":doc,"public_key_pem":self.keys[i][1],
                "signature_b64":base64.b64encode(target.read_bytes()).decode()}
    def check(self):
        return qualify_controller_challenge(self.base.sessions,self.base.pin,
                 self.attestations,self.roots,self.challenges,self.parents)
    def test_three_signed_controllers_still_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_SIGNED_CONTROLLER_CHALLENGE_INDEPENDENCE_UNVERIFIED")
        self.assertEqual(len(r["verified"]),3)
        self.assertFalse(r["independent_custody_verified"])
    def test_controller_signatures_do_not_authorize_recovery(self):
        self.assertFalse(self.check()["recovery_authorized"])
    def test_forged_controller_signature_rejected(self):
        self.attestations[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_replayed_challenge_rejected(self):
        self.challenges[self.names[0]]="f"*64
        with self.assertRaisesRegex(ValueError,"STALE_OR_SUBSTITUTED_CONTROLLER_CHALLENGE"):self.check()
    def test_reused_challenge_across_controllers_rejected(self):
        self.challenges[self.names[1]]=self.challenges[self.names[0]]
        with self.assertRaisesRegex(ValueError,"SHARED_CONTROLLER_CHALLENGE"):self.check()
    def test_replaced_signer_key_rejected(self):
        self.attestations[0]["public_key_pem"]=self.keys[2][1]
        with self.assertRaises(ValueError):self.check()
    def test_shared_signer_pinned_key_rejected(self):
        self.roots[self.names[1]]=self.roots[self.names[0]]
        with self.assertRaisesRegex(ValueError,"SHARED_CONTROLLER_SIGNING_KEY"):self.check()
    def test_broken_session_ancestry_rejected(self):
        self.base.sessions[1]["prior_session_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"BROKEN_ACQUISITION_SESSION_ANCESTRY"):self.check()
    def test_controller_identity_claim_conflict(self):
        self.attestations[1]=self.sign(1,controller_id="other")
        with self.assertRaisesRegex(ValueError,"CONTROLLER_SESSION_IDENTITY_CONFLICT"):self.check()
    def test_fixed_prior_challenge_conflict(self):
        self.parents[self.names[0]]="e"*64
        with self.assertRaisesRegex(ValueError,"CONTROLLER_CHALLENGE_ANCESTRY_CONFLICT"):self.check()
    def test_publication_head_substitution(self):
        self.attestations[0]=self.sign(0,checkpoint_sha256="e"*64)
        with self.assertRaisesRegex(ValueError,"CONTROLLER_PUBLICATION_HEAD_CONFLICT"):self.check()
    def test_partial_witness_loss_holds(self):
        self.attestations=self.attestations[:2]
        r=self.check()
        self.assertEqual(r["status"],"HOLD_INSUFFICIENT_CONTROLLER_ATTESTATIONS")
        self.assertEqual(len(r["missing"]),1)
    def test_shared_controller_declared_holds(self):
        # A signed new claim alone cannot change the pinned session.
        self.attestations[1]=self.sign(1,controller_id=self.base.sessions[-1]["publishers"][self.names[0]]["controller_claim"])
        with self.assertRaisesRegex(ValueError,"CONTROLLER_SESSION_IDENTITY_CONFLICT"):self.check()
    def test_duplicate_controller_attestation_rejected(self):
        self.attestations[1]=copy.deepcopy(self.attestations[0])
        with self.assertRaisesRegex(ValueError,"DUPLICATE_OR_UNKNOWN_CONTROLLER"):self.check()
    def test_session_head_repin_detected(self):
        with self.assertRaisesRegex(ValueError,"FIXED_ACQUISITION_SESSION_PIN_CONFLICT"):
            qualify_controller_challenge(self.base.sessions,"f"*64,
                self.attestations,self.roots,self.challenges,self.parents)
    def test_no_verified_external_challenge_issuer(self):
        self.assertFalse(self.check()["externally_observed_challenge_issuers"])
if __name__=="__main__":unittest.main()
