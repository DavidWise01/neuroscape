#!/usr/bin/env python3
"""RUST-255 withdrawal, frozen history and competing issuer branch tests."""
import copy
import unittest
from test_chained_epoch_highwater_rust254 import ChainedEpochCases
from issuer_fork_survival_rust255 import reconcile
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

class IssuerForkCases(unittest.TestCase):
    def setUp(self):
        self.f=ChainedEpochCases("test_valid_two_epoch_chain_still_hold")
        self.f.setUp()
        b=self.f; t=b.f; source=b.f.base.fixture
        custody=dict(source_args=dict(
            raw_receipt=source.fixture.raw,
            receipt_custodian_id=source.fixture.wid,
            original_receipt_pin=source.fixture.pin,
            receipt_signing_root=source.fixture.base.roots[source.fixture.wid],
            original_checkpoint_pin=source.fixture.minority,
            restoring_custodian_id="restorer-a",
            source_attestations=source.signed,source_key_roots=source.roots,
            frozen_attestation_pins=source.pins,
            prior_provenance_sha256=source.prior),
            signed_claims=t.base.signed,
            source_signing_roots=t.base.roots,
            frozen_claim_pins=t.base.pins,
            frozen_historical_anchor=t.base.anchor)
        self.core=dict(custody_args=custody,issued_challenges=t.issued,
                       signed_responses=t.responses,response_roots=t.base.roots,
                       frozen_response_pins=t.response_pins,
                       frozen_epoch_heads=b.heads,
                       signed_issuer_receipts=b.receipts,
                       issuer_roots=b.issuer_roots,
                       frozen_issuer_receipt_pins=b.issuer_pins)
        self.claims=copy.deepcopy(b.receipts)
        self.pins=dict(b.issuer_pins)
        self.original=dict(b.heads)
    def tearDown(self):self.f.tearDown()
    def check(self,**updates):
        args=dict(qualification_args=self.core,
                  original_epoch_heads=self.original,
                  signed_historical_receipts=self.claims,
                  issuer_signing_roots=self.f.issuer_roots,
                  frozen_historical_receipt_pins=self.pins)
        args.update(updates)
        return reconcile(**args)
    def amend(self,index,repin=True,**fields):
        old=self.claims[index]["statement"]
        doc=copy.deepcopy(old);doc.update(fields)
        self.claims[index]=self.f.signers.sign(index,doc)
        if repin:self.pins[f'{doc["epoch"]}:{doc["issuer_id"]}']=sha(canonical(doc))
    def test_matching_issuer_claims_still_hold(self):
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST255_INDEPENDENT_HISTORICAL_CUSTODY_UNPROVEN")
    def test_never_recovery_or_successor(self):
        x=self.check()
        self.assertFalse(x["epoch_finality_authorized"])
        self.assertFalse(x["recovery_authorized"])
        self.assertFalse(x["successor_authorized"])
    def test_withdrawn_issuer_original_signature_survives(self):
        x=self.check(withdrawn_issuers=["issuer-1"])
        self.assertEqual(x["status"],"HOLD_RUST255_WITHDRAWN_ISSUER_HISTORY_RETAINED")
        self.assertTrue(x["historical_signed_claims"][1]["withdrawn_issuer"])
    def test_all_withdrawn_keeps_history(self):
        x=self.check(withdrawn_issuers=["issuer-0","issuer-1"])
        self.assertEqual(x["status"],"HOLD_RUST255_WITHDRAWN_ISSUER_HISTORY_RETAINED")
        self.assertEqual(len(x["historical_signed_claims"]),2)
    def test_wrong_epoch_head_preserves_two_branches(self):
        self.amend(1,epoch_head_sha256="f"*64)
        x=self.check()
        self.assertEqual(x["status"],"HOLD_RUST255_SIGNED_COMPETING_EPOCH_BRANCH")
        self.assertEqual(len([r for r in x["competing_epoch_branches"] if r["epoch"]==2]),2)
    def test_wrong_parent_creates_disputed_branch(self):
        self.amend(1,previous_epoch_sha256="f"*64)
        x=self.check()
        self.assertEqual(x["status"],"HOLD_RUST255_SIGNED_COMPETING_EPOCH_BRANCH")
    def test_original_outside_highwater_change_rejected(self):
        self.original["2"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST255_ORIGINAL_HIGHWATER_CONFLICT")
    def test_missing_frozen_historical_receipt_pin(self):
        self.pins.pop("2:issuer-1")
        self.assertEqual(self.check()["status"],"HOLD_RUST255_MISSING_FROZEN_HISTORICAL_RECEIPTS")
    def test_original_frozen_pin_detects_repin(self):
        self.amend(1,repin=False,challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST255_HISTORICAL_RECEIPT_REPIN")
    def test_all_pins_rewritten_never_grants_custody(self):
        self.amend(1,challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST255_INDEPENDENT_HISTORICAL_CUSTODY_UNPROVEN")
    def test_forged_issuer_signature_rejected(self):
        self.claims[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_replayed_issuer_challenge_rejected(self):
        ch=self.claims[0]["statement"]["challenge_sha256"]
        with self.assertRaisesRegex(ValueError,"RUST255_REPLAYED_ISSUER_CHALLENGE"):
            self.check(consumed_issuer_challenges=[ch])
    def test_duplicate_historical_claim_rejected(self):
        self.claims.append(copy.deepcopy(self.claims[0]))
        with self.assertRaisesRegex(ValueError,"RUST255_DUPLICATE_OR_UNKNOWN_ISSUER"):
            self.check()
    def test_unknown_withdrawn_issuer_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST255_UNKNOWN_WITHDRAWN_ISSUER"):
            self.check(withdrawn_issuers=["outsider"])
    def test_original_qualification_failure_is_not_accepted(self):
        self.core["frozen_epoch_heads"]["1"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST255_PREDECESSOR_QUALIFICATION_FAILED")
    def test_no_receipts_does_not_imply_quorum(self):
        self.claims=[];self.pins={}
        self.assertEqual(self.check()["status"],"HOLD_RUST255_ACTIVE_ISSUER_EVIDENCE_MISSING")
if __name__=="__main__":unittest.main()
