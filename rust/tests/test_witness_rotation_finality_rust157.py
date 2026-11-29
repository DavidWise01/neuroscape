"""RUST-157 witness identity rotation and cross-session finality regressions."""
import copy
import hashlib
import unittest
from test_witness_conservation_continuity_rust156 import fixture as fixture156,claims as claims156,mock
from witness_conservation_continuity_rust156 import append as append156
from witness_rotation_finality_rust157 import (
    ZERO,HOLD,candidate,source_view,append,validate,checkpoint,
    verify_signed,report,missing,digest)

def h(text):return hashlib.sha256(text.encode()).hexdigest()

def signed(history,epoch):
    from witness_conservation_continuity_rust156 import checkpoint as source_checkpoint
    pin=h("rust157-source-pin-"+str(epoch))
    nonce=h("rust157-source-nonce-"+str(epoch))
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock",
            "signature":"signed:"+pin,
            "payload":source_checkpoint(history,pin,nonce)}

def signed157(history,epoch):
    pin=h("rust157-audit-pin-"+str(epoch))
    nonce=h("rust157-audit-nonce-"+str(epoch))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock","signature":"signed:"+pin,
            "payload":checkpoint(history,pin,nonce)}

def fixture():
    early,late=fixture156()
    sig,claims=claims156(early,1)
    stage1=append156([],early,sig,claims,mock)
    sig2,claims2=claims156(late,2)
    stage2=append156(stage1,late,sig2,claims2,mock)
    one=[candidate(i,stage1[-1]["observation"],1) for i in range(3)]
    two=[candidate(i,stage2[-1]["observation"],2,
                   previous_alias=one[i]["witness_alias"]) for i in range(3)]
    return stage1,stage2,one,two

class WitnessRotationFinalityRUST157(unittest.TestCase):
    def first(self):
        old,new,first_claims,next_claims=fixture()
        first=append([],old,signed(old,1),first_claims,mock)
        second=append(first,new,signed(new,2),next_claims,mock)
        return first,second,old,new,first_claims,next_claims
    def reject_first(self,change):
        old,_,claims,_=fixture()
        sig=signed(old,1)
        change(old,sig,claims)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            append([],old,sig,claims,mock)
    def test_missing_stays_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_INDEPENDENT_WITNESS_ROTATION_CUSTODY")
    def test_empty_history_zero(self):self.assertEqual(validate([]),ZERO)
    def test_three_claimants(self):
        first,*_=self.first()
        self.assertEqual(report(first)["witness_slots"],3)
    def test_initial_anchor_zero(self):
        first,*_=self.first()
        self.assertEqual(first[0]["previous_sha256"],ZERO)
    def test_signed_source_grows(self):
        _,second,*_=self.first()
        self.assertEqual(second[-1]["observation"]["source"]["source_epoch_count"],2)
    def test_rotated_alias_chains(self):
        _,second,*_=self.first()
        self.assertTrue(all(c["previous_alias_sha256"]!=ZERO
                            for c in second[-1]["observation"]["claims"]))
    def test_immutable_source_prefix(self):
        first,second,*_=self.first()
        self.assertEqual(second[:1],first)
    def test_conservation_inventory_retained(self):
        _,second,*_=self.first()
        self.assertEqual(set(second[-1]["observation"]["conserved_roots"]),
                         {"rejected_claims","revocation_roots",
                          "ancestry_roots","conflict_flags"})
    def test_zero_independent_witnesses(self):
        first,*_=self.first()
        self.assertEqual(report(first)["independent_witnesses_verified"],0)
    def test_no_fork_election(self):
        _,second,*_=self.first()
        self.assertFalse(report(second)["fork_selected"])
    def test_no_release(self):
        _,second,*_=self.first()
        self.assertFalse(report(second)["release_authorized"])
    def test_no_recovery(self):
        _,second,*_=self.first()
        self.assertFalse(report(second)["recovery_authorized"])
    def test_hold_status(self):
        first,*_=self.first()
        self.assertEqual(report(first)["status"],HOLD)
    def test_source_responses_advance_with_new_highwater(self):
        first,second,*_=self.first()
        self.assertNotEqual(
            first[0]["observation"]["claims"][0]["source_response_sha256"],
            second[-1]["observation"]["claims"][0]["source_response_sha256"])
    def test_copied_inventory_after_alias_change(self):
        _,second,*_=self.first()
        self.assertIn("COPIED_CONSERVATION_INVENTORY",second[-1]["retained_conflicts"])
    def test_three_claimants_not_independently_verified(self):
        first,*_=self.first()
        self.assertIn("INDEPENDENT_EXTERNAL_WITNESS_IDENTITY_UNVERIFIED",
                      first[0]["retained_conflicts"])
    def test_same_highwater_replay(self):
        first,_,old,_,claims,_=self.first()
        replay=copy.deepcopy(claims)
        for i,c in enumerate(replay):
            c["previous_alias_sha256"]=digest(claims[i]["witness_alias"])
        second=append(first,old,signed(old,1),replay,mock)
        self.assertIn("REUSED_SIGNED_SOURCE_HIGHWATER",
                      second[-1]["retained_conflicts"])
    def test_backwards_source_rejected(self):
        _,second,old,_,claims,_=self.first()
        with self.assertRaises(ValueError):
            append(second,old,signed(old,1),claims,mock)
    def test_missing_alias_predecessor_rejected(self):
        first,_,_,new,_,claims=self.first()
        claims[0]["previous_alias_sha256"]=ZERO
        with self.assertRaises(ValueError):
            append(first,new,signed(new,2),claims,mock)
    def test_wrong_alias_predecessor_rejected(self):
        first,_,_,new,_,claims=self.first()
        claims[0]["previous_alias_sha256"]="f"*64
        with self.assertRaises(ValueError):
            append(first,new,signed(new,2),claims,mock)
    def test_rotated_custodian_does_not_clear_replay(self):
        first,_,old,_,initial,_=self.first()
        replay=copy.deepcopy(initial)
        for i,c in enumerate(replay):
            c["previous_alias_sha256"]=digest(initial[i]["witness_alias"])
            c["custodian_alias"]="replacement-"+str(i)
            c["witness_alias"]="rotated-"+str(i)
        later=append(first,old,signed(old,1),replay,mock)
        self.assertIn("REPLAYED_RESPONSE_FINGERPRINT",later[-1]["retained_conflicts"])
    def test_duplicate_alias_rejected(self):
        self.reject_first(lambda s,p,c:c[1].update(witness_alias=c[0]["witness_alias"]))
    def test_duplicate_nonce_rejected(self):
        self.reject_first(lambda s,p,c:c[1].update(
            acquisition_nonce_sha256=c[0]["acquisition_nonce_sha256"]))
    def test_wrong_slot_rejected(self):
        self.reject_first(lambda s,p,c:c[0].update(slot=1))
    def test_wrong_source_challenge_rejected(self):
        self.reject_first(lambda s,p,c:c[0].update(source_challenge_sha256="f"*64))
    def test_wrong_response_rejected(self):
        self.reject_first(lambda s,p,c:c[0].update(source_response_sha256="f"*64))
    def test_wrong_inventory_rejected(self):
        self.reject_first(lambda s,p,c:c[0].update(source_inventory_sha256="f"*64))
    def test_forged_identity_authentication_rejected(self):
        self.reject_first(lambda s,p,c:c[0].update(external_identity_verified=True))
    def test_forged_custody_rejected(self):
        self.reject_first(lambda s,p,c:c[0].update(independent_custody_verified=True))
    def test_forged_fork_rejected(self):
        self.reject_first(lambda s,p,c:c[0].update(fork_selected=True))
    def test_forged_release_rejected(self):
        self.reject_first(lambda s,p,c:c[0].update(release_authorized=True))
    def test_signed_source_forgery_rejected(self):
        self.reject_first(lambda s,p,c:p.update(signature="forged"))
    def test_signed_source_authority_rejected(self):
        self.reject_first(lambda s,p,c:p["payload"].update(fork_selected=True))
    def test_source_history_tamper_rejected(self):
        self.reject_first(lambda s,p,c:s[0].update(entry_sha256="f"*64))
    def test_missing_third_claim_rejected(self):
        self.reject_first(lambda s,p,c:c.pop())
    def test_extra_claim_rejected(self):
        self.reject_first(lambda s,p,c:c.append(copy.deepcopy(c[0])))
    def test_history_digest_tamper_rejected(self):
        first,*_=self.first()
        first[0]["entry_sha256"]="f"*64
        with self.assertRaises(ValueError):validate(first)
    def test_conflict_erasure_rejected(self):
        first,*_=self.first()
        first[0]["retained_conflicts"].clear()
        with self.assertRaises(ValueError):validate(first)
    def test_hold_erasure_rejected(self):
        first,*_=self.first()
        first[0]["authority_hold"]=False
        with self.assertRaises(ValueError):validate(first)
    def test_signed_checkpoint_roundtrip(self):
        _,second,*_=self.first()
        data,receipt=verify_signed(second,signed157(second,1),mock)
        self.assertEqual(data["epoch_count"],2)
        self.assertEqual(len(receipt),64)
    def test_signed_checkpoint_forgery_rejected(self):
        _,second,*_=self.first()
        bad=signed157(second,1);bad["signature"]="forged"
        with self.assertRaises(ValueError):verify_signed(second,bad,mock)
    def test_signed_checkpoint_promotion_rejected(self):
        _,second,*_=self.first()
        bad=signed157(second,1);bad["payload"]["fork_selected"]=True
        with self.assertRaises(ValueError):verify_signed(second,bad,mock)
    def test_deterministic_replay(self):
        old,_,c,_=fixture()
        self.assertEqual(append([],old,signed(old,1),c,mock),
                         append([],old,signed(old,1),c,mock))
    def test_input_immutability(self):
        first,_,old,_,claims,_=self.first()
        sig=signed(old,1)
        prior=copy.deepcopy((first,old,sig,claims))
        batch=copy.deepcopy(claims)
        for i,c in enumerate(batch):
            c["previous_alias_sha256"]=digest(claims[i]["witness_alias"])
        append(first,old,sig,batch,mock)
        self.assertEqual((first,old,sig,claims),prior)
    def test_capacity_fails_closed(self):
        import witness_rotation_finality_rust157 as mod
        first,_,old,_,claims,_=self.first()
        cap=mod.CAP
        try:
            mod.CAP=1
            with self.assertRaises(ValueError):
                append(first,old,signed(old,1),claims,mock)
        finally:mod.CAP=cap

if __name__=="__main__":unittest.main()
