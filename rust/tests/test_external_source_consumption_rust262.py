#!/usr/bin/env python3
"""RUST-262 pinned external receipt, custody withdrawal, rollback and fork tests."""
import copy
import unittest
from test_source_challenge_consumption_rust261 import SourceConsumptionCases
from external_source_consumption_rust262 import receipt,qualify,GENESIS
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

class ExternalSourceConsumptionCases(unittest.TestCase):
    def setUp(self):
        self.base=SourceConsumptionCases("test_frozen_first_consumption_hold")
        self.base.setUp()
        self.consumed=self.base.consume()
        f=self.base.f
        self.signers=f.f.f.signers
        self.roots=f.f.f.roots
        self.original=f.original_pin
        self.last=f.signed["statement"]
        self.docs=[];self.signed=[];self.pins={}
        for i in range(2):
            wid=f"issuer-{i}"
            doc=receipt(wid,1,self.consumed["head_sha256"],
                self.last["acquisition_challenge_sha256"],
                f.source_pins[f.source],self.original,
                GENESIS,format(1620+i,"064x"))
            self.docs.append(doc)
            self.signed.append(self.signers.sign(i,doc))
            self.pins[wid]=sha(canonical(doc))
    def tearDown(self):self.base.tearDown()
    def check(self,**changes):
        args=dict(path=self.base.path,signed_receipts=self.signed,
                  witness_signing_roots=self.roots,
                  frozen_receipt_pins=self.pins,
                  expected_head_sha256=self.consumed["head_sha256"],
                  expected_generation=1)
        args.update(changes)
        return qualify(**args)
    def revise(self,i,repin=True,**changes):
        d=copy.deepcopy(self.docs[i]);d.update(changes)
        self.signed[i]=self.signers.sign(i,d)
        if repin:self.pins[f"issuer-{i}"]=sha(canonical(d))
    def test_two_valid_receipts_still_hold(self):
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST262_INDEPENDENT_EXTERNAL_CUSTODY_UNPROVEN")
    def test_no_authority_or_atomicity(self):
        x=self.check()
        for k in ("independent_witness_control_verified","external_atomicity_verified",
                  "recovery_authorized","successor_authorized"):
            self.assertFalse(x[k])
    def test_local_rollback_detected(self):
        self.base.path.unlink()
        self.assertEqual(self.check()["status"],"HOLD_RUST262_LOCAL_ROLLBACK")
    def test_corrupt_local_history_detected(self):
        self.base.path.write_bytes(b"{invalid")
        self.assertEqual(self.check()["status"],"HOLD_RUST262_CORRUPT_LOCAL_CONSUMPTION")
    def test_signed_fork_retained(self):
        self.revise(1,consumption_head_sha256="f"*64)
        result=self.check()
        self.assertEqual(result["status"],"HOLD_RUST262_SIGNED_EXTERNAL_FORK")
        self.assertEqual(len(result["competing_external_heads"]),2)
    def test_generation_fork_retained(self):
        self.revise(1,generation=2)
        self.assertEqual(self.check()["status"],"HOLD_RUST262_SIGNED_EXTERNAL_FORK")
    def test_source_challenge_replacement(self):
        self.revise(1,last_source_challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST262_SOURCE_PROVENANCE_CONFLICT")
    def test_source_attestation_replacement(self):
        self.revise(1,last_source_attestation_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST262_SOURCE_PROVENANCE_CONFLICT")
    def test_original_receipt_replacement(self):
        self.revise(1,original_envelope_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST262_SOURCE_PROVENANCE_CONFLICT")
    def test_external_parent_replacement(self):
        self.revise(1,previous_external_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST262_EXTERNAL_ANCESTRY_CONFLICT")
    def test_missing_witness_insufficient(self):
        self.signed=self.signed[:1]
        self.assertEqual(self.check()["status"],"HOLD_RUST262_INSUFFICIENT_WITNESSES")
    def test_missing_original_frozen_pin(self):
        self.pins.pop("issuer-1")
        self.assertEqual(self.check()["status"],"HOLD_RUST262_MISSING_FROZEN_OUTSIDE_PINS")
    def test_fixed_pin_detects_repackaging(self):
        self.revise(1,repin=False,issuance_challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST262_COORDINATED_REPIN_DETECTED")
    def test_replaced_pins_do_not_prove_independence(self):
        self.revise(1,issuance_challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST262_INDEPENDENT_EXTERNAL_CUSTODY_UNPROVEN")
    def test_withdrawn_witness_still_retained(self):
        result=self.check(withdrawn_witnesses=["issuer-1"])
        self.assertEqual(result["status"],"HOLD_RUST262_WITHDRAWN_HISTORY_RETAINED")
        self.assertEqual(len(result["signed_external_receipts"]),2)
    def test_forged_signature_rejected(self):
        self.signed[1]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_duplicate_witness_rejected(self):
        self.signed[1]=copy.deepcopy(self.signed[0])
        with self.assertRaisesRegex(ValueError,"RUST262_DUPLICATE_OR_UNKNOWN_WITNESS"):
            self.check()
    def test_replayed_outside_issuance_rejected(self):
        ch=self.docs[0]["issuance_challenge_sha256"]
        with self.assertRaisesRegex(ValueError,"RUST262_REPLAYED_ISSUANCE_CHALLENGE"):
            self.check(consumed_issuance_challenges=[ch])
    def test_shared_witness_signing_root_rejected(self):
        roots=dict(self.roots);roots["issuer-1"]=roots["issuer-0"]
        with self.assertRaisesRegex(ValueError,"RUST262_SHARED_SIGNING_ROOT"):
            self.check(witness_signing_roots=roots)
if __name__=="__main__":unittest.main()
