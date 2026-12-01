#!/usr/bin/env python3
"""RUST-256 historical issuer rejoin, minority ancestry and fork retention tests."""
import copy
import unittest
from test_issuer_fork_survival_rust255 import IssuerForkCases
from historical_fork_rejoin_rust256 import rejoin,qualify,GENESIS
from external_receipt_acquisition_rust238 import sha
from pinned_endpoint_identity_rust239 import canonical

class HistoricalForkRejoinCases(unittest.TestCase):
    def setUp(self):
        self.f=IssuerForkCases("test_matching_issuer_claims_still_hold")
        self.f.setUp()
        b=self.f
        self.rejoins=[];self.pins={}
        for epoch in (1,2):
            issuer=f"issuer-{epoch-1}"
            parent=GENESIS if epoch==1 else b.original[str(epoch-1)]
            doc=rejoin(epoch,issuer,b.pins[f"{epoch}:{issuer}"],
                       b.original[str(epoch)],b.original[str(epoch)],
                       parent,format(epoch+900,"064x"),GENESIS)
            signed=b.f.signers.sign(epoch-1,doc)
            self.rejoins.append(signed)
            self.pins[f"{epoch}:{issuer}"]=sha(canonical(doc))
    def tearDown(self):self.f.tearDown()
    def check(self,**updates):
        b=self.f
        args=dict(rust255_args=dict(
            qualification_args=b.core,
            original_epoch_heads=b.original,
            signed_historical_receipts=b.claims,
            issuer_signing_roots=b.f.issuer_roots,
            frozen_historical_receipt_pins=b.pins),
            signed_rejoins=self.rejoins,frozen_rejoin_pins=self.pins)
        args.update(updates)
        return qualify(**args)
    def amend(self,index,repin=True,**fields):
        d=copy.deepcopy(self.rejoins[index]["statement"])
        d.update(fields)
        self.rejoins[index]=self.f.f.signers.sign(index,d)
        if repin:self.pins[f'{d["epoch"]}:{d["issuer_id"]}']=sha(canonical(d))
    def test_two_returning_issuers_still_hold(self):
        x=self.check()
        self.assertEqual(x["status"],"HOLD_RUST256_INDEPENDENT_REJOIN_FINALITY_UNPROVEN")
        self.assertEqual(len(x["signed_rejoins"]),2)
    def test_zero_recovery_authority(self):
        x=self.check()
        for key in ("minority_replacement_authorized","rejoin_authorized",
                    "recovery_authorized","successor_authorized"):
            self.assertFalse(x[key])
    def test_original_branch_remains_visible(self):
        x=self.check()
        self.assertTrue(any("FROZEN_ORIGINAL" in b["issuers"] for b in x["competing_epoch_branches"]))
    def test_withdrawn_issuer_may_be_observed(self):
        r=self.check(rust255_args={**self.check_args(), "withdrawn_issuers":["issuer-1"]})
        self.assertEqual(r["status"],"HOLD_RUST256_INDEPENDENT_REJOIN_FINALITY_UNPROVEN")
        self.assertTrue(r["signed_rejoins"][1]["withdrawn_issuer"])
    def check_args(self):
        b=self.f
        return dict(qualification_args=b.core,original_epoch_heads=b.original,
                    signed_historical_receipts=b.claims,
                    issuer_signing_roots=b.f.issuer_roots,
                    frozen_historical_receipt_pins=b.pins)
    def test_claimed_fork_kept_beside_original(self):
        self.amend(1,claimed_epoch_head_sha256="f"*64)
        x=self.check()
        self.assertEqual(x["status"],"HOLD_RUST256_DISPUTED_REJOIN_FORK_RETAINED")
        self.assertEqual(len([v for v in x["competing_epoch_branches"] if v["epoch"]==2]),2)
    def test_wrong_original_receipt_rejected(self):
        self.amend(1,original_receipt_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST256_ORIGINAL_MINORITY_HISTORY_CONFLICT")
    def test_wrong_original_head_rejected(self):
        self.amend(1,original_epoch_head_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST256_ORIGINAL_MINORITY_HISTORY_CONFLICT")
    def test_wrong_parent_rejected(self):
        self.amend(1,historical_parent_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST256_ORIGINAL_MINORITY_HISTORY_CONFLICT")
    def test_wrong_rejoin_parent_rejected(self):
        self.amend(1,previous_rejoin_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST256_REJOIN_ANCESTRY_CONFLICT")
    def test_missing_frozen_rejoin_pin(self):
        self.pins.pop("2:issuer-1")
        self.assertEqual(self.check()["status"],"HOLD_RUST256_MISSING_FROZEN_REJOIN_PINS")
    def test_coordinated_repin_detected(self):
        self.amend(1,repin=False,rejoin_challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST256_REJOIN_RECEIPT_REPIN")
    def test_replaced_external_pin_does_not_grant_control(self):
        self.amend(1,rejoin_challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST256_INDEPENDENT_REJOIN_FINALITY_UNPROVEN")
    def test_consumed_rejoin_challenge_rejected(self):
        ch=self.rejoins[0]["statement"]["rejoin_challenge_sha256"]
        with self.assertRaisesRegex(ValueError,"RUST256_REPLAYED_REJOIN_CHALLENGE"):
            self.check(consumed_rejoin_challenges=[ch])
    def test_duplicate_rejoin_rejected(self):
        self.rejoins.append(copy.deepcopy(self.rejoins[0]))
        with self.assertRaisesRegex(ValueError,"RUST256_DUPLICATE_OR_UNKNOWN_ISSUER"):
            self.check()
    def test_forged_signed_rejoin_rejected(self):
        self.rejoins[1]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_empty_rejoin_does_not_restore(self):
        self.rejoins=[];self.pins={}
        self.assertEqual(self.check()["status"],"HOLD_RUST256_REJOIN_EVIDENCE_MISSING")
    def test_predecessor_fork_never_silently_selected(self):
        b=self.f
        d=copy.deepcopy(b.claims[1]["statement"])
        d["epoch_head_sha256"]="f"*64
        b.claims[1]=b.f.signers.sign(1,d)
        b.pins["2:issuer-1"]=sha(canonical(d))
        # Original rejoin is still bound to historical prior receipt, so
        # the changed original pin is a conflict rather than implicit consent.
        x=self.check()
        self.assertEqual(x["status"],"HOLD_RUST256_ORIGINAL_MINORITY_HISTORY_CONFLICT")
        self.assertTrue(any(branch["head_sha256"]=="f"*64 for branch in x["competing_epoch_branches"]))
if __name__=="__main__":unittest.main()
