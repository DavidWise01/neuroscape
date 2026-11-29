"""RUST-154 adversarial cross-fork revocation conservation tests."""
import copy
import hashlib
import unittest
from test_revocation_fork_highwater_rust153 import sample as sample153,mock
from revocation_fork_highwater_rust153 import append as append153,checkpoint as checkpoint153
from cross_fork_conservation_rust154 import (
    ZERO,HOLD,inventory,make_challenge,append,validate,
    checkpoint,verify_signed,report,missing,digest)

def h(s):return hashlib.sha256(s.encode()).hexdigest()

def signed153(source,i=1):
    pin=h("rust154-source-pin-"+str(i))
    nonce=h("rust154-source-nonce-"+str(i))
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock",
            "signature":"signed:"+pin,
            "payload":checkpoint153(source,pin,nonce)}

def signed154(history,i=1):
    pin=h("rust154-checkpoint-pin-"+str(i))
    nonce=h("rust154-checkpoint-nonce-"+str(i))
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock",
            "signature":"signed:"+pin,
            "payload":checkpoint(history,pin,nonce)}

def fixture():
    upstream,claims=sample153()
    source=append153([],upstream,claims)
    source=append153(source,upstream,claims)
    challenge=[make_challenge(row,i,2)
               for i,row in enumerate(source[-1]["observation"]["claims"])]
    return source,signed153(source),challenge

class CrossForkConservationRUST154(unittest.TestCase):
    def first(self):
        source,signature,challenges=fixture()
        return append([],source,signature,challenges,mock),source,signature,challenges
    def reject(self,change):
        source,signature,challenges=fixture()
        change(source,signature,challenges)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            append([],source,signature,challenges,mock)
    def test_missing_is_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_INDEPENDENT_FORK_CONSERVATION_CUSTODY")
    def test_empty_chain_zero(self):
        self.assertEqual(validate([]),ZERO)
    def test_fork_claims_conserved(self):
        first,*_=self.first()
        self.assertEqual(report(first)["retained_claims"],6)
    def test_unique_claims_conserved(self):
        first,*_=self.first()
        self.assertEqual(report(first)["unique_rejected_claims"],3)
    def test_all_three_current_challenges(self):
        first,*_=self.first()
        self.assertEqual(len(first[0]["observation"]["challenges"]),3)
    def test_revocation_roots_positive(self):
        first,*_=self.first()
        self.assertGreaterEqual(report(first)["unique_revocation_roots"],2)
    def test_ancestry_roots_positive(self):
        first,*_=self.first()
        self.assertGreaterEqual(report(first)["unique_ancestry_roots"],1)
    def test_inventory_deterministic(self):
        source,_,_=fixture()
        self.assertEqual(inventory(source),inventory(source))
    def test_local_consistency_not_external_trust(self):
        first,*_=self.first()
        self.assertEqual(report(first)["independent_witnesses_verified"],0)
    def test_fork_selection_closed(self):
        first,*_=self.first()
        self.assertFalse(report(first)["fork_selected"])
    def test_release_closed(self):
        first,*_=self.first()
        self.assertFalse(report(first)["release_authorized"])
    def test_recovery_closed(self):
        first,*_=self.first()
        self.assertFalse(report(first)["recovery_authorized"])
    def test_gameplay_closed(self):
        first,*_=self.first()
        self.assertFalse(report(first)["live_gameplay_authorized"])
    def test_status_hold(self):
        first,*_=self.first()
        self.assertEqual(report(first)["status"],HOLD)
    def test_cross_fork_conflict_retained(self):
        first,*_=self.first()
        self.assertIn("CONFLICTING_REVOCATION_ANCESTRY_SAME_EPOCH",
                      first[0]["retained_conflicts"])
    def test_claimant_witness_denial_retained(self):
        first,*_=self.first()
        self.assertIn("THREE_CLAIMANT_WITNESSES_NOT_INDEPENDENT",
                      first[0]["retained_conflicts"])
    def test_append_prefix_immutable(self):
        first,source,sig,ch=self.first()
        second=append(first,source,sig,ch,mock)
        self.assertEqual(second[:len(first)],first)
    def test_replay_nonce_detected(self):
        first,source,sig,ch=self.first()
        later=append(first,source,sig,ch,mock)
        self.assertIn("REPLAYED_CHALLENGE_NONCE",later[-1]["retained_conflicts"])
    def test_repeated_response_detected(self):
        first,source,sig,ch=self.first()
        later=append(first,source,sig,ch,mock)
        self.assertIn("REPLAYED_RESPONSE_COMMITMENT",later[-1]["retained_conflicts"])
    def test_reused_inventory_detected(self):
        first,source,sig,ch=self.first()
        later=append(first,source,sig,ch,mock)
        self.assertIn("REUSED_REJECTED_INVENTORY",later[-1]["retained_conflicts"])
    def test_reused_source_highwater_detected(self):
        first,source,sig,ch=self.first()
        later=append(first,source,sig,ch,mock)
        self.assertIn("REPLAYED_FORK_HIGHWATER",later[-1]["retained_conflicts"])
    def test_deterministic_append(self):
        source,sig,ch=fixture()
        self.assertEqual(append([],source,sig,ch,mock),
                         append([],source,sig,ch,mock))
    def test_wrong_challenge_claim_rejected(self):
        self.reject(lambda s,g,c:c[0].update(claim_sha256="f"*64))
    def test_wrong_revocation_root_rejected(self):
        self.reject(lambda s,g,c:c[0].update(revocations_sha256="f"*64))
    def test_wrong_ancestry_root_rejected(self):
        self.reject(lambda s,g,c:c[0].update(key_ancestry_sha256="f"*64))
    def test_wrong_source_head_rejected(self):
        self.reject(lambda s,g,c:c[0].update(source_head_sha256="f"*64))
    def test_wrong_response_commitment_rejected(self):
        self.reject(lambda s,g,c:c[0].update(response_sha256="f"*64))
    def test_forged_witness_authority_rejected(self):
        self.reject(lambda s,g,c:c[0].update(independent_witness_verified=True))
    def test_forged_external_custody_rejected(self):
        self.reject(lambda s,g,c:c[0].update(external_custody_authenticated=True))
    def test_forged_fork_selection_rejected(self):
        self.reject(lambda s,g,c:c[0].update(fork_selected=True))
    def test_forged_release_rejected(self):
        self.reject(lambda s,g,c:c[0].update(release_authorized=True))
    def test_swapped_challenges_rejected(self):
        self.reject(lambda s,g,c:c.reverse())
    def test_duplicate_nonce_in_batch_rejected(self):
        self.reject(lambda s,g,c:c[1].update(
            challenge_nonce_sha256=c[0]["challenge_nonce_sha256"]))
    def test_duplicate_witness_slot_rejected(self):
        self.reject(lambda s,g,c:c[1].update(witness_slot=c[0]["witness_slot"]))
    def test_missing_third_challenge_rejected(self):
        self.reject(lambda s,g,c:c.pop())
    def test_fourth_challenge_rejected(self):
        self.reject(lambda s,g,c:c.append(copy.deepcopy(c[0])))
    def test_source_history_tamper_rejected(self):
        self.reject(lambda s,g,c:s[0]["observation"]["claims"][0].update(
            revocations_sha256="f"*64))
    def test_signed_source_forgery_rejected(self):
        self.reject(lambda s,g,c:g.update(signature="forged"))
    def test_signed_source_promotion_rejected(self):
        self.reject(lambda s,g,c:g["payload"].update(fork_selected=True))
    def test_history_digest_tamper_rejected(self):
        first,*_=self.first()
        first[0]["entry_sha256"]="f"*64
        with self.assertRaises(ValueError):validate(first)
    def test_conflict_erasure_rejected(self):
        first,*_=self.first()
        first[0]["retained_conflicts"].clear()
        with self.assertRaises(ValueError):validate(first)
    def test_authority_hold_erasure_rejected(self):
        first,*_=self.first()
        first[0]["authority_hold"]=False
        with self.assertRaises(ValueError):validate(first)
    def test_signed_checkpoint_local(self):
        first,*_=self.first()
        payload,receipt=verify_signed(first,signed154(first),mock)
        self.assertEqual(payload["epoch_count"],1)
        self.assertEqual(len(receipt),64)
    def test_signed_checkpoint_forgery_rejected(self):
        first,*_=self.first()
        bad=signed154(first);bad["signature"]="forged"
        with self.assertRaises(ValueError):verify_signed(first,bad,mock)
    def test_signed_checkpoint_promotion_rejected(self):
        first,*_=self.first()
        bad=signed154(first);bad["payload"]["fork_selected"]=True
        with self.assertRaises(ValueError):verify_signed(first,bad,mock)
    def test_inputs_not_mutated(self):
        first,source,sig,ch=self.first()
        frozen=copy.deepcopy((first,source,sig,ch))
        append(first,source,sig,ch,mock)
        self.assertEqual((first,source,sig,ch),frozen)
    def test_capacity_no_overwrite(self):
        import cross_fork_conservation_rust154 as module
        first,source,sig,ch=self.first()
        saved=module.CAP
        try:
            module.CAP=1
            with self.assertRaises(ValueError):append(first,source,sig,ch,mock)
        finally:module.CAP=saved

if __name__=="__main__":unittest.main()
