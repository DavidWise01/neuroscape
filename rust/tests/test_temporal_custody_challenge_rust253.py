#!/usr/bin/env python3
"""RUST-253 frozen issuance and correlated custody epoch regression cases."""
import copy
import unittest
from test_custody_separation_rust252 import CustodySeparationCases
from temporal_custody_challenge_rust253 import issuance,response,qualify,GENESIS
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

class TemporalCustodyCases(unittest.TestCase):
    def setUp(self):
        self.base=CustodySeparationCases("test_distinct_claims_do_not_establish_independence")
        self.base.setUp()
        b=self.base;self.issued=[];self.pins={};self.responses=[];self.response_pins={}
        for epoch in (1,2):
            for i in range(2):
                source=f"outside-{i}"
                attestation=b.fixture.pins[source]
                challenge=format(epoch*100+i+1,"064x")
                issued=issuance(epoch,source,challenge,GENESIS,attestation)
                signed_response=response(epoch,source,challenge,GENESIS,attestation,
                                         format(epoch*1000+i+1,"064x"))
                key=f"{epoch}:{source}"
                self.issued.append(issued);self.pins[key]=sha(canonical(issued))
                signed=b.fixture.signers.sign(i,signed_response)
                self.responses.append(signed)
                self.response_pins[key]=sha(canonical(signed_response))
    def tearDown(self):self.base.tearDown()
    def check(self,**kwargs):
        b=self.base
        f=b.fixture
        custody_args=dict(source_args=dict(
                    raw_receipt=f.fixture.raw,receipt_custodian_id=f.fixture.wid,
                    original_receipt_pin=f.fixture.pin,
                    receipt_signing_root=f.fixture.base.roots[f.fixture.wid],
                    original_checkpoint_pin=f.fixture.minority,
                    restoring_custodian_id="restorer-a",
                    source_attestations=f.signed,source_key_roots=f.roots,
                    frozen_attestation_pins=f.pins,prior_provenance_sha256=f.prior),
                  signed_claims=b.signed,source_signing_roots=b.roots,
                  frozen_claim_pins=b.pins,frozen_historical_anchor=b.anchor)
        args=dict(custody_args=custody_args,issued_challenges=self.issued,
                  frozen_issuance_pins=self.pins,
                  signed_responses=self.responses,source_signing_roots=b.roots,
                  frozen_response_pins=self.response_pins)
        args.update(kwargs)
        return qualify(**args)
    def revise_response(self,index,repin=True,**changes):
        d=copy.deepcopy(self.responses[index]["statement"]);d.update(changes)
        i=0 if d["custodian_id"]=="outside-0" else 1
        self.responses[index]=self.base.fixture.signers.sign(i,d)
        if repin:self.response_pins[f'{d["epoch"]}:{d["custodian_id"]}']=sha(canonical(d))
    def test_two_epochs_cryptographic_match_still_hold(self):
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST253_INDEPENDENT_TEMPORAL_CUSTODY_UNPROVEN")
    def test_no_recovery_or_successor(self):
        r=self.check()
        self.assertFalse(r["recovery_authorized"])
        self.assertFalse(r["independent_custody_verified"])
        self.assertFalse(r["successor_authorized"])
    def test_shared_trace_in_same_epoch_detected(self):
        self.revise_response(1,acquisition_trace_sha256=
            self.responses[0]["statement"]["acquisition_trace_sha256"])
        self.assertEqual(self.check()["status"],"HOLD_RUST253_CORRELATED_ACQUISITION_TRACE")
        self.assertEqual(self.check()["correlated_acquisition_traces"][0]["epoch"],1)
    def test_repeated_trace_across_different_epochs_allowed_as_observation(self):
        self.revise_response(2,acquisition_trace_sha256=
            self.responses[0]["statement"]["acquisition_trace_sha256"])
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST253_INDEPENDENT_TEMPORAL_CUSTODY_UNPROVEN")
    def test_unissued_response_rejected(self):
        self.revise_response(3,epoch=3)
        with self.assertRaisesRegex(ValueError,"RUST253_DUPLICATE_OR_UNISSUED_RESPONSE"):
            self.check()
    def test_changed_challenge_invalidates_issuance_binding(self):
        self.revise_response(3,challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST253_RESPONSE_NOT_BOUND_TO_ISSUANCE")
    def test_changed_source_attestation_detected(self):
        self.revise_response(3,source_attestation_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST253_RESPONSE_NOT_BOUND_TO_ISSUANCE")
    def test_issuer_repin_detected(self):
        self.pins["1:outside-0"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST253_ISSUANCE_REPIN_DETECTED")
    def test_response_repin_detected(self):
        self.revise_response(3,repin=False,acquisition_trace_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST253_COORDINATED_RESPONSE_REPIN")
    def test_replaced_response_pin_does_not_prove_independence(self):
        self.revise_response(3,acquisition_trace_sha256="f"*64)
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST253_INDEPENDENT_TEMPORAL_CUSTODY_UNPROVEN")
    def test_consumed_issuance_challenge_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST253_REPLAYED_ISSUED_CHALLENGE"):
            self.check(consumed_challenges=[self.issued[0]["challenge_sha256"]])
    def test_duplicate_issuance_rejected(self):
        self.issued.append(copy.deepcopy(self.issued[0]))
        with self.assertRaisesRegex(ValueError,"RUST253_DUPLICATE_OR_UNKNOWN_ISSUANCE"):
            self.check()
    def test_bad_signed_response_rejected(self):
        self.responses[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_missing_epoch_witness_holds(self):
        self.responses.pop()
        self.assertEqual(self.check()["status"],"HOLD_RUST253_INCOMPLETE_EPOCH_WITNESSES")
    def test_noncontiguous_epochs_holds(self):
        for item in self.issued:
            if item["epoch"]==2:
                item["epoch"]=3
        with self.assertRaisesRegex(ValueError,"RUST253_DUPLICATE_OR_UNISSUED_RESPONSE"):
            self.check()
    def test_frozen_epoch_ancestry_conflict_holds(self):
        for item in self.issued:item["previous_epoch_sha256"]="f"*64
        self.pins={f'{d["epoch"]}:{d["custodian_id"]}':sha(canonical(d)) for d in self.issued}
        self.assertEqual(self.check()["status"],"HOLD_RUST253_RESPONSE_NOT_BOUND_TO_ISSUANCE")
    def test_duplicate_response_rejected(self):
        self.responses.append(copy.deepcopy(self.responses[0]))
        with self.assertRaisesRegex(ValueError,"RUST253_DUPLICATE_OR_UNISSUED_RESPONSE"):
            self.check()
if __name__=="__main__":unittest.main()
