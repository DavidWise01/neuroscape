"""RUST-156 cross-epoch signed witness conservation continuity regressions."""
import copy
import hashlib
import unittest
from test_signed_conservation_highwater_rust155 import fixture as source154_fixture,signed154,mock
from signed_conservation_highwater_rust155 import append as append155,checkpoint as checkpoint155
from witness_conservation_continuity_rust156 import (
    ZERO,HOLD,challenge,source_observation,append,validate,checkpoint,
    verify_signed,report,missing)

def h(s):return hashlib.sha256(s.encode()).hexdigest()
def signed155(history,epoch):
    pin=h("rust156-source-pin-"+str(epoch))
    nonce=h("rust156-source-nonce-"+str(epoch))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock","signature":"signed:"+pin,
            "payload":checkpoint155(history,pin,nonce)}

def signed156(history,epoch):
    pin=h("rust156-history-pin-"+str(epoch))
    nonce=h("rust156-history-nonce-"+str(epoch))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock","signature":"signed:"+pin,
            "payload":checkpoint(history,pin,nonce)}

def fixture():
    old_source,new_source=source154_fixture()
    one=append155([],old_source,signed154(old_source,1),mock)
    two=append155(one,new_source,signed154(new_source,2),mock)
    return one,two

def claims(source,epoch):
    proof=signed155(source,epoch)
    view=source_observation(source,proof,mock)
    return proof,[challenge(view,i,"acquire-%d"%epoch) for i in range(3)]

class WitnessConservationContinuityRUST156(unittest.TestCase):
    def first(self):
        old_source,new_source=fixture()
        s1,c1=claims(old_source,1)
        first=append([],old_source,s1,c1,mock)
        s2,c2=claims(new_source,2)
        second=append(first,new_source,s2,c2,mock)
        return first,second,old_source,new_source
    def reject(self,mutate,epoch=1):
        old,new=fixture()
        source=old if epoch==1 else new
        signed,rows=claims(source,epoch)
        mutate(source,signed,rows)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            append([],source,signed,rows,mock)
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_INDEPENDENT_WITNESS_CONTINUITY")
    def test_empty_zero(self):self.assertEqual(validate([]),ZERO)
    def test_three_witnesses(self):
        first,*_=self.first()
        self.assertEqual(len(first[0]["observation"]["challenges"]),3)
    def test_initial_head_zero(self):
        first,*_=self.first()
        self.assertEqual(first[0]["previous_sha256"],ZERO)
    def test_source_epoch_advances(self):
        _,second,*_=self.first()
        self.assertEqual(second[-1]["observation"]["source_view"]["source_epoch_count"],2)
    def test_signed_history_prefix_preserved(self):
        first,second,*_=self.first()
        self.assertEqual(second[:1],first)
    def test_zero_independent_witnesses(self):
        _,second,*_=self.first()
        self.assertEqual(report(second)["independent_witnesses_verified"],0)
    def test_no_fork_winner(self):
        _,second,*_=self.first()
        self.assertFalse(report(second)["fork_selected"])
    def test_no_release(self):
        _,second,*_=self.first()
        self.assertFalse(report(second)["release_authorized"])
    def test_no_recovery(self):
        _,second,*_=self.first()
        self.assertFalse(report(second)["recovery_authorized"])
    def test_no_gameplay_promotion(self):
        _,second,*_=self.first()
        self.assertFalse(report(second)["live_gameplay_authorized"])
    def test_status_hold(self):
        _,second,*_=self.first()
        self.assertEqual(report(second)["status"],HOLD)
    def test_duplicate_custodians_detected(self):
        _,second,*_=self.first()
        self.assertIn("REUSED_CUSTODIAN_ID",second[-1]["retained_conflicts"])
    def test_copied_rejection_inventory(self):
        _,second,*_=self.first()
        self.assertIn("COPIED_REJECTION_INVENTORY",second[-1]["retained_conflicts"])
    def test_unverified_three_claimants(self):
        first,*_=self.first()
        self.assertIn("THREE_CLAIMANT_WITNESSES_NOT_INDEPENDENT",
                      first[0]["retained_conflicts"])
    def test_repeated_epoch_detected(self):
        first,_,old,_=self.first()
        s,c=claims(old,1)
        repeated=append(first,old,s,c,mock)
        self.assertIn("REUSED_SOURCE_HIGHWATER",repeated[-1]["retained_conflicts"])
    def test_replayed_nonce_detected(self):
        first,_,old,_=self.first()
        s,c=claims(old,1)
        repeated=append(first,old,s,c,mock)
        self.assertIn("REPLAYED_CHALLENGE_NONCE",repeated[-1]["retained_conflicts"])
    def test_replayed_signed_receipt(self):
        first,_,old,_=self.first()
        s,c=claims(old,1)
        repeated=append(first,old,s,c,mock)
        self.assertIn("REPLAYED_SIGNED_SOURCE_RECEIPT",repeated[-1]["retained_conflicts"])
    def test_identity_rotation_cannot_hide_replay(self):
        first,_,old,_=self.first()
        s,c=claims(old,1)
        for i,row in enumerate(c):
            row["witness_id"]="new-witness-"+str(i)
            row["custodian_id"]="new-custodian-"+str(i)
        repeated=append(first,old,s,c,mock)
        self.assertIn("REPLAYED_RESPONSE_COMMITMENT",repeated[-1]["retained_conflicts"])
    def test_backward_source_rejected(self):
        _,second,old,_=self.first()
        s,c=claims(old,1)
        with self.assertRaises(ValueError):append(second,old,s,c,mock)
    def test_wrong_inventory_sha_rejected(self):
        self.reject(lambda source,s,c:c[0].update(inventory_sha256="f"*64))
    def test_wrong_revocation_sha_rejected(self):
        self.reject(lambda source,s,c:c[0].update(revocation_roots_sha256="f"*64))
    def test_wrong_ancestry_sha_rejected(self):
        self.reject(lambda source,s,c:c[0].update(ancestry_roots_sha256="f"*64))
    def test_wrong_rejections_sha_rejected(self):
        self.reject(lambda source,s,c:c[0].update(rejected_claims_sha256="f"*64))
    def test_wrong_conflicts_sha_rejected(self):
        self.reject(lambda source,s,c:c[0].update(conflict_flags_sha256="f"*64))
    def test_wrong_response_commitment_rejected(self):
        self.reject(lambda source,s,c:c[0].update(response_sha256="f"*64))
    def test_wrong_source_head_rejected(self):
        self.reject(lambda source,s,c:c[0].update(source_head_sha256="f"*64))
    def test_forged_external_provenance_rejected(self):
        self.reject(lambda source,s,c:c[0].update(external_provenance_verified=True))
    def test_forged_custody_rejected(self):
        self.reject(lambda source,s,c:c[0].update(independent_custody_verified=True))
    def test_forged_fork_authority_rejected(self):
        self.reject(lambda source,s,c:c[0].update(fork_selected=True))
    def test_forged_release_rejected(self):
        self.reject(lambda source,s,c:c[0].update(release_authorized=True))
    def test_duplicate_nonce_same_batch_rejected(self):
        self.reject(lambda source,s,c:c[1].update(
            challenge_nonce_sha256=c[0]["challenge_nonce_sha256"]))
    def test_duplicate_witness_same_batch_rejected(self):
        self.reject(lambda source,s,c:c[1].update(witness_id=c[0]["witness_id"]))
    def test_missing_witness_rejected(self):
        self.reject(lambda source,s,c:c.pop())
    def test_fourth_witness_rejected(self):
        self.reject(lambda source,s,c:c.append(copy.deepcopy(c[0])))
    def test_signed_source_forgery_rejected(self):
        self.reject(lambda source,s,c:s.update(signature="forged"))
    def test_signed_source_promotion_rejected(self):
        self.reject(lambda source,s,c:s["payload"].update(fork_selected=True))
    def test_source_history_mutation_rejected(self):
        self.reject(lambda source,s,c:source[0].update(entry_sha256="f"*64))
    def test_ledger_digest_tamper(self):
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
    def test_signed_checkpoint_valid(self):
        _,second,*_=self.first()
        payload,receipt=verify_signed(second,signed156(second,1),mock)
        self.assertEqual(payload["epoch_count"],2)
        self.assertEqual(len(receipt),64)
    def test_signed_checkpoint_forgery(self):
        _,second,*_=self.first()
        bad=signed156(second,1);bad["signature"]="forged"
        with self.assertRaises(ValueError):verify_signed(second,bad,mock)
    def test_signed_checkpoint_authority_forgery(self):
        _,second,*_=self.first()
        bad=signed156(second,1);bad["payload"]["fork_selected"]=True
        with self.assertRaises(ValueError):verify_signed(second,bad,mock)
    def test_capacity_no_overwrite(self):
        import witness_conservation_continuity_rust156 as m
        first,_,old,_=self.first()
        s,c=claims(old,1);cap=m.CAP
        try:
            m.CAP=1
            with self.assertRaises(ValueError):append(first,old,s,c,mock)
        finally:m.CAP=cap
    def test_no_mutation(self):
        first,_,old,_=self.first()
        s,c=claims(old,1)
        snapshot=copy.deepcopy((first,old,s,c))
        append(first,old,s,c,mock)
        self.assertEqual((first,old,s,c),snapshot)

if __name__=="__main__":unittest.main()
