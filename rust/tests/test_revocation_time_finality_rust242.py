#!/usr/bin/env python3
"""RUST-242 revocation-effective sequence, historic validity and pin tests."""
import copy
import unittest
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from historical_rotation_survival_rust241 import receipt
from revocation_time_finality_rust242 import revocation,qualify,GENESIS
from test_historical_rotation_survival_rust241 import HistoricalRotationCases

class RevocationTimeCases(unittest.TestCase):
    def setUp(self):
        self.base=HistoricalRotationCases("test_valid_history_remains_hold")
        self.base.setUp()
        b=self.base
        self.history=b.history
        self.signed=b.signed
        self.identity_pins=b.identity_pins
        self.receipt_pins=b.receipt_pins
        self.doc=revocation(b.pins[0],2,GENESIS,"c"*64)
        self.revocations=[b.sign(0,self.doc)]
        self.revocation_pins={"1":sha(canonical(self.doc))}
        self.revoker_pin=b.pins[0]
    def tearDown(self):self.base.tearDown()
    def check(self,consumed=()):
        return qualify(self.history,self.signed,self.revocations,
             self.revoker_pin,self.identity_pins,self.receipt_pins,
             self.revocation_pins,consumed)
    def test_old_receipt_remains_valid_before_cutoff(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_RUST242_INDEPENDENT_SUCCESSOR_CUSTODY_UNPROVEN")
        self.assertFalse(r["observed_receipts"][0]["revocation_applies"])
    def test_recovery_and_rotation_never_authorized(self):
        r=self.check()
        self.assertFalse(r["recovery_authorized"])
        self.assertFalse(r["rotation_authorized"])
        self.assertEqual(r["active_successors"],[])
    def test_revoked_key_after_effective_sequence(self):
        b=self.base
        new=receipt("custodian-a",2,self.identity_pins["1"],
                    sha(canonical(b.documents[0])),"b"*64)
        self.signed[1]=b.sign(0,new)
        self.receipt_pins["2"]=sha(canonical(new))
        self.assertEqual(self.check()["status"],"HOLD_RUST242_POST_REVOCATION_AUTHORITY_REJECTED")
    def test_cutoff_is_inclusive(self):
        self.doc["effective_sequence"]=1
        self.revocations=[self.base.sign(0,self.doc)]
        self.revocation_pins["1"]=sha(canonical(self.doc))
        self.assertEqual(self.check()["status"],"HOLD_RUST242_POST_REVOCATION_AUTHORITY_REJECTED")
    def test_missing_successor_commitment_holds(self):
        self.signed=self.signed[:1]
        self.receipt_pins=self.receipt_pins.copy()
        self.receipt_pins.pop("2")
        self.assertEqual(self.check()["status"],"HOLD_RUST242_SUCCESSOR_COMMITMENT_MISSING")
    def test_unsigned_revocation_change_rejected(self):
        self.revocations[0]["statement"]["effective_sequence"]=1
        with self.assertRaisesRegex(ValueError,"ED25519_SIGNATURE_INVALID"):self.check()
    def test_revocation_pin_replacement_rejected(self):
        self.revocation_pins["1"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST242_REVOCATION_PIN_CONFLICT")
    def test_revocation_challenge_replay(self):
        with self.assertRaisesRegex(ValueError,"RUST242_REPLAYED_REVOCATION_CHALLENGE"):
            self.check(["c"*64])
    def test_session_challenge_replay(self):
        with self.assertRaisesRegex(ValueError,"RUST242_REPLAYED_SESSION_CHALLENGE"):
            self.check(["a"*64])
    def test_revocation_signature_forgery(self):
        self.revocations[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_revocation_parent_reversal(self):
        self.revocations[0]["statement"]["previous_revocation_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"RUST242_REVOCATION_ANCESTRY_CONFLICT"):
            self.check()
    def test_historical_identity_repin_detected(self):
        self.identity_pins["1"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST242_IDENTITY_PIN_CONFLICT")
    def test_historical_receipt_repin_detected(self):
        self.receipt_pins["1"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST242_EXTERNAL_RECEIPT_PIN_CONFLICT")
    def test_wrong_revoker_key_pin(self):
        self.revoker_pin=self.base.pins[1]
        with self.assertRaises(ValueError):self.check()
    def test_duplicate_revocation_rejected(self):
        second=revocation(self.base.pins[0],3,self.revocation_pins["1"],"d"*64)
        self.revocations.append(self.base.sign(0,second))
        with self.assertRaisesRegex(ValueError,"RUST242_DUPLICATE_REVOCATION"):
            self.check()
    def test_earlier_sequence_cannot_be_reordered(self):
        self.signed.reverse()
        with self.assertRaisesRegex(ValueError,"RUST242_RECEIPT_ANCESTRY_CONFLICT"):
            self.check()

if __name__=="__main__":unittest.main()
