#!/usr/bin/env python3
"""RUST-252 custody controller, shared-device, channel and pin regressions."""
import copy
import unittest
from custody_separation_rust252 import custody_claim,qualify
from test_restoration_source_provenance_rust251 import SourceProvenanceCases
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

class CustodySeparationCases(unittest.TestCase):
    def setUp(self):
        self.fixture=SourceProvenanceCases("test_matching_signatures_still_hold")
        self.fixture.setUp()
        f=self.fixture
        self.roots=f.roots
        self.anchor=f.fixture.minority
        self.docs=[];self.signed=[];self.pins={}
        for i in range(2):
            src=f"outside-{i}"
            doc=custody_claim(src,format(i+1,"064x"),format(i+11,"064x"),
                              format(i+21,"064x"),f.pins[src],self.anchor,
                              format(i+31,"064x"))
            self.docs.append(doc)
            self.signed.append(f.signers.sign(i,doc))
            self.pins[src]=sha(canonical(doc))
    def tearDown(self):self.fixture.tearDown()
    def check(self,**changes):
        f=self.fixture
        args=dict(source_args=dict(raw_receipt=f.fixture.raw,
                    receipt_custodian_id=f.fixture.wid,
                    original_receipt_pin=f.fixture.pin,
                    receipt_signing_root=f.fixture.base.roots[f.fixture.wid],
                    original_checkpoint_pin=f.fixture.minority,
                    restoring_custodian_id="restorer-a",
                    source_attestations=f.signed,
                    source_key_roots=f.roots,
                    frozen_attestation_pins=f.pins,
                    prior_provenance_sha256=f.prior),
                  signed_claims=self.signed,source_signing_roots=self.roots,
                  frozen_claim_pins=self.pins,
                  frozen_historical_anchor=self.anchor)
        args.update(changes)
        return qualify(**args)
    def revise(self,i,repin=True,**fields):
        doc=copy.deepcopy(self.docs[i]);doc.update(fields)
        self.signed[i]=self.fixture.signers.sign(i,doc)
        if repin:self.pins[f"outside-{i}"]=sha(canonical(doc))
    def test_distinct_claims_do_not_establish_independence(self):
        self.assertEqual(self.check()["status"],"HOLD_RUST252_INDEPENDENT_CONTROL_UNPROVEN")
    def test_never_authorizes_finality(self):
        x=self.check()
        self.assertFalse(x["independent_control_verified"])
        self.assertFalse(x["recovery_authorized"])
        self.assertFalse(x["successor_authorized"])
    def test_same_controller_detected(self):
        self.revise(1,controller_commitment_sha256=self.docs[0]["controller_commitment_sha256"])
        x=self.check()
        self.assertEqual(x["status"],"HOLD_RUST252_COMMON_CONTROLLER_CLAIM")
        self.assertEqual(x["shared_claims"]["controllers"],[["outside-0","outside-1"]])
    def test_shared_device_detected(self):
        self.revise(1,device_commitment_sha256=self.docs[0]["device_commitment_sha256"])
        self.assertEqual(self.check()["status"],"HOLD_RUST252_SHARED_DEVICE_CLAIM")
    def test_shared_acquisition_channel_detected(self):
        self.revise(1,acquisition_channel_sha256=self.docs[0]["acquisition_channel_sha256"])
        self.assertEqual(self.check()["status"],"HOLD_RUST252_DUPLICATED_ACQUISITION_CHANNEL")
    def test_source_attestation_replacement(self):
        self.revise(1,source_attestation_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST252_SOURCE_ATTESTATION_SUBSTITUTION")
    def test_original_historical_anchor_replacement(self):
        self.revise(1,historical_anchor_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST252_HISTORICAL_ANCHOR_CONFLICT")
    def test_outside_pin_detects_coordinated_repackaging(self):
        self.revise(1,repin=False,challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST252_COORDINATED_REPIN_DETECTED")
    def test_all_pins_replaced_still_no_independence(self):
        self.revise(1,challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST252_INDEPENDENT_CONTROL_UNPROVEN")
    def test_forged_attestation_signature_rejected(self):
        self.signed[1]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_compromised_source_key_root_rejected(self):
        self.roots["outside-1"]=self.roots["outside-0"]
        with self.assertRaisesRegex(ValueError,"RUST252_REUSED_SIGNING_ROOT"):self.check()
    def test_missing_outside_claim_pin(self):
        self.pins.pop("outside-0")
        self.assertEqual(self.check()["status"],"HOLD_RUST252_MISSING_OUTSIDE_CLAIM_PINS")
    def test_one_claim_cannot_vote_twice(self):
        self.signed.append(copy.deepcopy(self.signed[0]))
        with self.assertRaisesRegex(ValueError,"RUST252_DUPLICATE_OR_UNKNOWN_SOURCE"):self.check()
    def test_one_source_not_quorum(self):
        self.signed=self.signed[:1]
        self.assertEqual(self.check()["status"],"HOLD_RUST252_INCOMPLETE_SEPARATION_CLAIMS")
    def test_replayed_separation_challenge_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST252_REPLAYED_CHALLENGE"):
            self.check(consumed_challenges=[self.docs[0]["challenge_sha256"]])
    def test_unqualified_underlying_source_holds(self):
        self.fixture.pins["outside-0"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST252_SOURCE_PROVENANCE_UNQUALIFIED")
    def test_source_name_substitution_detected(self):
        self.revise(1,source_custodian_id="attacker")
        with self.assertRaisesRegex(ValueError,"RUST252_DUPLICATE_OR_UNKNOWN_SOURCE"):self.check()
if __name__=="__main__":unittest.main()
