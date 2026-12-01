#!/usr/bin/env python3
"""RUST-254 chained epoch, frozen outside issuance and coordinated rewrite cases."""
import copy
import unittest
from test_temporal_custody_challenge_rust253 import TemporalCustodyCases
from chained_epoch_highwater_rust254 import head,issue_receipt,qualify,GENESIS
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

class ChainedEpochCases(unittest.TestCase):
    def setUp(self):
        self.f=TemporalCustodyCases("test_two_epochs_cryptographic_match_still_hold")
        self.f.setUp()
        f=self.f
        self.signers=f.base.fixture.signers
        self.first_head=head(1,GENESIS,f.issued[:2])
        for d in f.issued[2:]:d["previous_epoch_sha256"]=self.first_head
        for j in (2,3):
            d=copy.deepcopy(f.responses[j]["statement"])
            d["previous_epoch_sha256"]=self.first_head
            f.responses[j]=self.signers.sign(j%2,d)
            f.response_pins[f'{d["epoch"]}:{d["custodian_id"]}']=sha(canonical(d))
        self.second_head=head(2,self.first_head,f.issued[2:])
        self.heads={"1":self.first_head,"2":self.second_head}
        self.receipts=[];self.issuer_pins={};self.issuer_roots={}
        for epoch in (1,2):
            i=epoch-1;issuer=f"issuer-{i}"
            parent=GENESIS if epoch==1 else self.first_head
            doc=issue_receipt(epoch,self.heads[str(epoch)],parent,issuer,format(epoch+700,"064x"))
            self.receipts.append(self.signers.sign(i,doc))
            self.issuer_pins[f"{epoch}:{issuer}"]=sha(canonical(doc))
            self.issuer_roots[issuer]=f.base.roots[f"outside-{i}"]
    def tearDown(self):self.f.tearDown()
    def check(self,**changes):
        f=self.f;b=f.base;src=b.fixture
        upstream=dict(source_args=dict(
            raw_receipt=src.fixture.raw,
            receipt_custodian_id=src.fixture.wid,
            original_receipt_pin=src.fixture.pin,
            receipt_signing_root=src.fixture.base.roots[src.fixture.wid],
            original_checkpoint_pin=src.fixture.minority,
            restoring_custodian_id="restorer-a",
            source_attestations=src.signed,source_key_roots=src.roots,
            frozen_attestation_pins=src.pins,
            prior_provenance_sha256=src.prior),
            signed_claims=b.signed,source_signing_roots=b.roots,
            frozen_claim_pins=b.pins,frozen_historical_anchor=b.anchor)
        args=dict(custody_args=upstream,issued_challenges=f.issued,
                  signed_responses=f.responses,response_roots=b.roots,
                  frozen_response_pins=f.response_pins,
                  frozen_epoch_heads=self.heads,
                  signed_issuer_receipts=self.receipts,
                  issuer_roots=self.issuer_roots,
                  frozen_issuer_receipt_pins=self.issuer_pins)
        args.update(changes)
        return qualify(**args)
    def sign_issuer(self,epoch,**changes):
        i=epoch-1
        d=copy.deepcopy(self.receipts[i]["statement"]);d.update(changes)
        self.receipts[i]=self.signers.sign(i,d)
    def test_valid_two_epoch_chain_still_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_RUST254_INDEPENDENT_ISSUANCE_CUSTODY_UNPROVEN")
        self.assertEqual(r["epoch_history"][1]["previous_epoch_sha256"],self.first_head)
    def test_all_authority_disabled(self):
        r=self.check()
        self.assertFalse(r["recovery_authorized"])
        self.assertFalse(r["finality_authorized"])
        self.assertFalse(r["successor_authorized"])
    def test_frozen_first_epoch_head_tamper(self):
        self.heads["1"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST254_COORDINATED_EPOCH_REPIN")
    def test_frozen_second_epoch_head_tamper(self):
        self.heads["2"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST254_COORDINATED_EPOCH_REPIN")
    def test_second_epoch_parent_reversed(self):
        self.f.issued[2]["previous_epoch_sha256"]=GENESIS
        self.assertEqual(self.check()["status"],"HOLD_RUST254_EPOCH_ANCESTRY_CONFLICT")
    def test_missing_frozen_head(self):
        self.heads.pop("2")
        self.assertEqual(self.check()["status"],"HOLD_RUST254_MISSING_FROZEN_EPOCH_HEAD")
    def test_forged_issuer_signature(self):
        self.receipts[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_issuer_signed_wrong_epoch_head(self):
        self.sign_issuer(2,epoch_head_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST254_ISSUER_ANCESTRY_CONFLICT")
    def test_issuer_receipt_repin_detected(self):
        self.sign_issuer(2,challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST254_ISSUER_RECEIPT_REPIN")
    def test_all_receipt_pins_replaced_not_authority(self):
        self.sign_issuer(2,challenge_sha256="f"*64)
        self.issuer_pins["2:issuer-1"]=sha(canonical(self.receipts[1]["statement"]))
        self.assertEqual(self.check()["status"],"HOLD_RUST254_INDEPENDENT_ISSUANCE_CUSTODY_UNPROVEN")
    def test_missing_issuer_receipt(self):
        self.receipts.pop()
        self.assertEqual(self.check()["status"],"HOLD_RUST254_MISSING_OUTSIDE_ISSUER_RECEIPTS")
    def test_duplicate_issuer_receipt(self):
        self.receipts.append(copy.deepcopy(self.receipts[0]))
        with self.assertRaisesRegex(ValueError,"RUST254_DUPLICATE_OR_UNKNOWN_ISSUER"):self.check()
    def test_replayed_issuer_challenge(self):
        with self.assertRaisesRegex(ValueError,"RUST254_REPLAYED_ISSUER_CHALLENGE"):
            self.check(consumed_challenges=["0"*62+"02bd"]) # 701 decimal = 0x2bd
    def test_source_response_signature_forged(self):
        self.f.responses[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_missing_source_response(self):
        self.f.responses.pop()
        self.assertEqual(self.check()["status"],"HOLD_RUST254_MISSING_SOURCE_RESPONSES")
    def test_response_repin_detected(self):
        self.f.response_pins["2:outside-1"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST254_RESPONSE_REPIN")
    def test_shared_acquisition_trace_detected(self):
        self.f.revise_response(1,acquisition_trace_sha256=
            self.f.responses[0]["statement"]["acquisition_trace_sha256"])
        self.assertEqual(self.check()["status"],"HOLD_RUST254_CORRELATED_ACQUISITION")
if __name__=="__main__":unittest.main()
