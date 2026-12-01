#!/usr/bin/env python3
"""RUST-228 regression: rollover, externally retained pins, replay and HOLD."""
import copy
import unittest
from publication_sessions_rust205 import digest
from test_inheritance_succession_finality_rust227 import SuccessionFinalityCases
from inheritance_custody_finality_rust228 import checkpoint, qualify

class ExternalCustodyCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls): SuccessionFinalityCases.setUpClass()
    @classmethod
    def tearDownClass(cls): SuccessionFinalityCases.tearDownClass()
    def setUp(self):
        self.base = SuccessionFinalityCases("test_three_signed_finalities_hold")
        self.base.setUp()
        b = self.base.base
        self.args = dict(acquisition_sessions=b.base.base.sessions,
            fixed_acquisition_head=b.base.base.fixed,
            inheritance_statement_pin=b.base.base.base.base.external_pin,
            epochs=b.epochs, fixed_epoch_head=b.pin,
            claims=self.base.claims, witness_roots=self.base.roots,
            fixed_finality_pin=self.base.fixed_pin,
            prior_finality_pin=self.base.prior)
        self.first = self.make(1, "0"*64, "1"*64)
        self.second = self.make(2, digest(self.first["statement"]), "2"*64)
        self.checkpoints = [self.first, self.second]
        self.head = digest(self.second["statement"])
        self.pins = {f"witness-{i}": self.head for i in range(3)}
    def tearDown(self): self.base.tearDown()
    def make(self, n, parent, challenge):
        doc = checkpoint(n, parent, self.base.fixed_pin,
            self.base.base.pin, digest(self.base.base.epochs), challenge)
        return {"statement": doc, "claims": [self.base.sign(i,doc) for i in range(3)]}
    def check(self):
        return qualify(self.args, self.checkpoints, self.base.roots, self.head, self.pins)
    def test_signed_chain_stays_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_RUST228_INDEPENDENT_CUSTODY_UNPROVEN")
        self.assertEqual(len(r["checkpoints"]),2)
    def test_never_activates_successors(self):
        r=self.check()
        self.assertEqual(r["active_successors"],[])
        self.assertFalse(r["recovery_authorized"])
    def test_history_truncation_detected(self):
        self.checkpoints.pop()
        self.assertEqual(self.check()["status"],"HOLD_RUST228_EXTERNAL_ROLLBACK_OR_REPIN")
    def test_external_pin_replacement_detected(self):
        self.pins["witness-0"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST228_CUSTODIAN_PIN_CONFLICT")
    def test_missing_custodian_pin_hold(self):
        self.pins.pop("witness-2")
        self.assertEqual(self.check()["status"],"HOLD_RUST228_MISSING_EXTERNAL_CUSTODIAN_PINS")
    def test_forged_signature_rejected(self):
        self.checkpoints[1]["claims"][1]["signature_b64"]="forged"
        with self.assertRaises(ValueError): self.check()
    def test_ancestry_reversal_rejected(self):
        self.checkpoints.reverse()
        with self.assertRaisesRegex(ValueError,"RUST228_CHECKPOINT_ANCESTRY_CONFLICT"):self.check()
    def test_challenge_replay_rejected(self):
        self.checkpoints[1]=self.make(2,digest(self.first["statement"]),"1"*64)
        with self.assertRaisesRegex(ValueError,"RUST228_REPLAYED_CHALLENGE"):self.check()
    def test_duplicate_custodian_rejected(self):
        self.checkpoints[0]["claims"][2]=copy.deepcopy(self.checkpoints[0]["claims"][0])
        with self.assertRaisesRegex(ValueError,"RUST228_DUPLICATE_OR_UNKNOWN_CUSTODIAN"):self.check()
    def test_coordinated_repin_cannot_prove_independence(self):
        self.head="f"*64
        self.pins={k:self.head for k in self.pins}
        self.assertEqual(self.check()["status"],"HOLD_RUST228_EXTERNAL_ROLLBACK_OR_REPIN")
    def test_historical_rust227_tamper_rejected(self):
        self.args["claims"][0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()

if __name__=="__main__": unittest.main()
