"""RUST-155 signed conservation cross-epoch monotonicity and rollback tests."""
import copy
import hashlib
import unittest
from test_cross_fork_conservation_rust154 import fixture as fixture154,mock
from cross_fork_conservation_rust154 import append as append154,checkpoint as checkpoint154
from signed_conservation_highwater_rust155 import (
    ZERO,HOLD,collect,evidence,append,validate,checkpoint,
    verify_signed,report,missing,digest)

def h(text):return hashlib.sha256(text.encode()).hexdigest()

def signed154(history,i):
    pin=h("rust155-source-signer-%d"%i)
    nonce=h("rust155-source-nonce-%d"%i)
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock",
            "signature":"signed:"+pin,
            "payload":checkpoint154(history,pin,nonce)}

def signed155(history,i):
    pin=h("rust155-audit-signer-%d"%i)
    nonce=h("rust155-audit-nonce-%d"%i)
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock",
            "signature":"signed:"+pin,
            "payload":checkpoint(history,pin,nonce)}

def fixture():
    upstream,upstream_sig,challenges=fixture154()
    source=append154([],upstream,upstream_sig,challenges,mock)
    extended=append154(source,upstream,upstream_sig,challenges,mock)
    return source,extended

class SignedConservationHighwaterRUST155(unittest.TestCase):
    def first(self):
        source,extended=fixture()
        first=append([],source,signed154(source,1),mock)
        second=append(first,extended,signed154(extended,2),mock)
        return first,second,source,extended
    def test_empty_zero(self):self.assertEqual(validate([]),ZERO)
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_SIGNED_CONSERVATION_HIGHWATER")
    def test_initial_highwater(self):
        first,*_=self.first()
        self.assertEqual(first[0]["previous_sha256"],ZERO)
    def test_source_growth(self):
        first,second,_,_=self.first()
        self.assertEqual(second[-1]["observation"]["source_epoch_count"],2)
        self.assertEqual(first[0]["observation"]["source_epoch_count"],1)
    def test_no_lost_claims(self):
        first,second,_,_=self.first()
        self.assertTrue(set(first[0]["observation"]["retained"]["rejected_claims"])
                        .issubset(second[-1]["observation"]["retained"]["rejected_claims"]))
    def test_no_lost_revocations(self):
        first,second,_,_=self.first()
        self.assertTrue(set(first[0]["observation"]["retained"]["revocation_roots"])
                        .issubset(second[-1]["observation"]["retained"]["revocation_roots"]))
    def test_no_lost_ancestry(self):
        first,second,_,_=self.first()
        self.assertTrue(set(first[0]["observation"]["retained"]["ancestry_roots"])
                        .issubset(second[-1]["observation"]["retained"]["ancestry_roots"]))
    def test_no_lost_conflicts(self):
        first,second,_,_=self.first()
        self.assertTrue(set(first[0]["observation"]["retained"]["conflict_flags"])
                        .issubset(second[-1]["observation"]["retained"]["conflict_flags"]))
    def test_source_heads_conserved(self):
        first,second,_,_=self.first()
        self.assertEqual(len(second[-1]["observation"]["retained"]["source_heads"]),2)
    def test_retained_claim_count(self):
        first,second,_,_=self.first()
        self.assertEqual(report(second)["conserved_rejected_claims"],3)
    def test_fork_selection_hold(self):
        _,second,_,_=self.first()
        self.assertFalse(report(second)["fork_selected"])
    def test_no_release(self):
        _,second,_,_=self.first()
        self.assertFalse(report(second)["release_authorized"])
    def test_no_recovery(self):
        _,second,_,_=self.first()
        self.assertFalse(report(second)["recovery_authorized"])
    def test_no_independent_witnesses(self):
        _,second,_,_=self.first()
        self.assertEqual(report(second)["independently_authenticated_witnesses"],0)
    def test_status_hold(self):
        _,second,_,_=self.first()
        self.assertEqual(report(second)["status"],HOLD)
    def test_immutable_prefix(self):
        first,second,_,_=self.first()
        self.assertEqual(second[:len(first)],first)
    def test_nonadvancing_replay_detected(self):
        first,_,source,_=self.first()
        repeated=append(first,source,signed154(source,1),mock)
        self.assertIn("REPLAYED_SOURCE_CONSERVATION_EPOCH",
                      repeated[-1]["retained_conflicts"])
    def test_replayed_signer_receipt(self):
        first,_,source,_=self.first()
        repeated=append(first,source,signed154(source,1),mock)
        self.assertIn("REPLAYED_SIGNED_SOURCE_RECEIPT",
                      repeated[-1]["retained_conflicts"])
    def test_backward_source_rejected(self):
        first,second,source,_=self.first()
        with self.assertRaises(ValueError):
            append(second,source,signed154(source,1),mock)
    def test_source_signature_forgery_rejected(self):
        first,_,source,_=self.first()
        signed=signed154(source,1);signed["signature"]="forged"
        with self.assertRaises(ValueError):append(first,source,signed,mock)
    def test_source_signature_authority_forgery_rejected(self):
        first,_,source,_=self.first()
        signed=signed154(source,1);signed["payload"]["fork_selected"]=True
        with self.assertRaises(ValueError):append(first,source,signed,mock)
    def test_source_history_tamper_rejected(self):
        first,_,source,_=self.first()
        source[0]["entry_sha256"]="f"*64
        with self.assertRaises(ValueError):
            append(first,source,signed154(source,1),mock)
    def test_inventory_commitment_tamper_rejected(self):
        first,*_=self.first()
        first[0]["observation"]["retained_sha256"]["rejected_claims"]="f"*64
        with self.assertRaises(ValueError):validate(first)
    def test_inventory_count_tamper_rejected(self):
        first,*_=self.first()
        first[0]["observation"]["counts"]["revocation_roots"]+=1
        with self.assertRaises(ValueError):validate(first)
    def test_history_digest_tamper_rejected(self):
        first,*_=self.first()
        first[0]["entry_sha256"]="f"*64
        with self.assertRaises(ValueError):validate(first)
    def test_conflict_erasure_rejected(self):
        first,*_=self.first()
        first[0]["retained_conflicts"].clear()
        with self.assertRaises(ValueError):validate(first)
    def test_authority_override_rejected(self):
        first,*_=self.first()
        first[0]["authority_hold"]=False
        with self.assertRaises(ValueError):validate(first)
    def test_history_inventory_erasure_rejected(self):
        first,*_=self.first()
        first[0]["observation"]["retained"]["source_heads"].clear()
        with self.assertRaises(ValueError):validate(first)
    def test_signed_checkpoint_valid(self):
        _,second,_,_=self.first()
        payload,receipt=verify_signed(second,signed155(second,1),mock)
        self.assertEqual(payload["epoch_count"],2)
        self.assertEqual(len(receipt),64)
    def test_signed_checkpoint_forgery(self):
        _,second,_,_=self.first()
        token=signed155(second,1);token["signature"]="forged"
        with self.assertRaises(ValueError):verify_signed(second,token,mock)
    def test_signed_checkpoint_promotion(self):
        _,second,_,_=self.first()
        token=signed155(second,1);token["payload"]["fork_selected"]=True
        with self.assertRaises(ValueError):verify_signed(second,token,mock)
    def test_deterministic_replay(self):
        source,_=fixture()
        sig=signed154(source,1)
        self.assertEqual(append([],source,sig,mock),append([],source,sig,mock))
    def test_input_immutability(self):
        first,_,source,_=self.first()
        sig=signed154(source,1)
        frozen=copy.deepcopy((first,source,sig))
        append(first,source,sig,mock)
        self.assertEqual((first,source,sig),frozen)
    def test_capacity_no_overwrite(self):
        import signed_conservation_highwater_rust155 as module
        first,_,source,_=self.first()
        cap=module.CAP
        try:
            module.CAP=1
            with self.assertRaises(ValueError):
                append(first,source,signed154(source,1),mock)
        finally:module.CAP=cap

if __name__=="__main__":unittest.main()
