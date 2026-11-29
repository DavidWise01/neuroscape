"""RUST-152 revoked-key finality and challenge replay adversarial regressions."""
import copy
import hashlib
import unittest
from test_out_of_band_root_custody_rust151 import fixture_history,request
from out_of_band_root_custody_rust151 import append as append151,checkpoint as checkpoint151
from key_revocation_finality_rust152 import (
    ZERO,HOLD,append,validate,report,missing,make_claim,digest,key_state)

def h(s):return hashlib.sha256(s.encode()).hexdigest()

def signed(source,index=1):
    pin=h("rust152-signer-"+str(index))
    nonce=h("rust152-nonce-"+str(index))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock","signature":"signed:"+pin,
            "payload":checkpoint151(source,pin,nonce)}

def mock(key,signature,pin,payload):
    if signature!="signed:"+pin:raise ValueError("mock signature invalid")
    return h(signature)

def fixture(revoke=False):
    first,second,upstream,initial,rotated=fixture_history()
    source=second
    if revoke:
        rev=[request(a,i,"REVOKE",rotated[i]["key_pin"])
             for i,a in enumerate(upstream[-1]["observation"]["attestations"])]
        for i in range(3):rev[i]["key_pin"]=rotated[i]["key_pin"]
        source=append151(second,upstream,rev)
    head=__import__("out_of_band_root_custody_rust151").validate(source)
    entries=source[-1]["observation"]["events"]
    claims=[make_claim(row,head,"session-"+str(int(revoke)),i)
            for i,row in enumerate(entries)]
    return source,signed(source,1+int(revoke)),claims

class KeyRevocationFinalityRUST152(unittest.TestCase):
    def first(self,revoke=False):
        source,sig,claims=fixture(revoke)
        return append([],source,sig,claims,mock),source,sig,claims
    def reject(self,change,revoke=False):
        source,sig,claims=fixture(revoke)
        change(source,sig,claims)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            append([],source,sig,claims,mock)
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_INDEPENDENT_KEY_CUSTODY_CHALLENGES")
    def test_zero_history(self):self.assertEqual(validate([]),ZERO)
    def test_three_challenges(self):
        first,*_=self.first()
        self.assertEqual(report(first)["reviewed_challenges"],3)
    def test_rotated_but_active(self):
        first,*_=self.first()
        self.assertEqual(report(first)["revoked_roots_detected"],0)
    def test_revocation_finality_three(self):
        first,*_=self.first(True)
        self.assertEqual(report(first)["revoked_roots_detected"],3)
    def test_revoked_root_denial_retained(self):
        first,*_=self.first(True)
        self.assertIn("REVOKED_ROOT_FINALITY",first[0]["retained_conflicts"])
    def test_retired_key_denial_retained(self):
        first,*_=self.first(True)
        self.assertIn("RETIRED_KEY_REINTRODUCED",first[0]["retained_conflicts"])
    def test_independent_custody_never_claimed(self):
        first,*_=self.first()
        self.assertFalse(report(first)["independent_external_custody_verified"])
    def test_zero_qualified_witnesses(self):
        first,*_=self.first(True)
        self.assertEqual(report(first)["independently_authenticated_witnesses"],0)
    def test_status_hold(self):
        first,*_=self.first()
        self.assertEqual(report(first)["status"],HOLD)
    def test_recovery_closed(self):
        first,*_=self.first(True)
        self.assertFalse(report(first)["recovery_authorized"])
    def test_fork_selection_closed(self):
        first,*_=self.first(True)
        self.assertFalse(report(first)["fork_selected"])
    def test_gameplay_closed(self):
        first,*_=self.first()
        self.assertFalse(report(first)["live_gameplay_authorized"])
    def test_deterministic_append(self):
        source,sig,claims=fixture()
        self.assertEqual(append([],source,sig,claims,mock),
                         append([],source,sig,claims,mock))
    def test_prefix_retained(self):
        first,source,sig,claims=self.first()
        second=append(first,source,sig,claims,mock)
        self.assertEqual(second[:len(first)],first)
    def test_replayed_nonce_detected(self):
        first,source,sig,claims=self.first()
        second=append(first,source,sig,claims,mock)
        self.assertIn("REPLAYED_CHALLENGE_NONCE",second[-1]["retained_conflicts"])
    def test_replayed_response_detected(self):
        first,source,sig,claims=self.first()
        second=append(first,source,sig,claims,mock)
        self.assertIn("REPLAYED_RESPONSE_BYTES",second[-1]["retained_conflicts"])
    def test_shared_ancestry_detected(self):
        first,source,sig,claims=self.first()
        second=append(first,source,sig,claims,mock)
        self.assertIn("SHARED_ROOT_ANCESTRY",second[-1]["retained_conflicts"])
    def test_reused_source_highwater_detected(self):
        first,source,sig,claims=self.first()
        second=append(first,source,sig,claims,mock)
        self.assertIn("REUSED_SIGNED_CUSTODY_HIGHWATER",
                      second[-1]["retained_conflicts"])
    def test_reused_revocation_commitment(self):
        first,source,sig,claims=self.first(True)
        second=append(first,source,sig,claims,mock)
        self.assertIn("REUSED_REVOCATION_HIGHWATER",second[-1]["retained_conflicts"])
    def test_stale_previous_key_denied_not_promoted(self):
        source,sig,claims=fixture()
        previous=source[0]["observation"]["events"][0]["key_pin"]
        claims[0]["key_pin"]=previous
        claims[0]["signer_pin"]=previous
        ledger=append([],source,sig,claims,mock)
        self.assertIn("STALE_KEY_RESPONSE",ledger[0]["retained_conflicts"])
        self.assertIn("RETIRED_KEY_REINTRODUCED",ledger[0]["retained_conflicts"])
    def test_unknown_key_rejected(self):
        self.reject(lambda s,g,c:c[0].update(key_pin="f"*64,signer_pin="f"*64))
    def test_substituted_signer_rejected(self):
        self.reject(lambda s,g,c:c[0].update(signer_pin="f"*64))
    def test_stale_source_head_rejected(self):
        self.reject(lambda s,g,c:c[0].update(source_head_sha256="f"*64))
    def test_replayed_source_nonce_rejected(self):
        self.reject(lambda s,g,c:c[0].update(
            challenge_nonce_sha256=s[-1]["observation"]["events"][0][
                "challenge_nonce_sha256"]))
    def test_repeated_nonce_same_batch_rejected(self):
        self.reject(lambda s,g,c:c[1].update(
            challenge_nonce_sha256=c[0]["challenge_nonce_sha256"]))
    def test_duplicate_witness_rejected(self):
        self.reject(lambda s,g,c:c[1].update(witness_id=c[0]["witness_id"]))
    def test_wrong_root_rejected(self):
        self.reject(lambda s,g,c:c[0].update(root_id="wrong-root"))
    def test_wrong_ancestry_rejected(self):
        self.reject(lambda s,g,c:c[0]["source_ancestry"].update(root="f"*64))
    def test_missing_ancestry_rejected(self):
        self.reject(lambda s,g,c:c[0]["source_ancestry"].pop("network"))
    def test_forged_custody_ownership_rejected(self):
        self.reject(lambda s,g,c:c[0].update(claimant_key_ownership=True))
    def test_forged_external_authentication_rejected(self):
        self.reject(lambda s,g,c:c[0].update(external_custody_authenticated=True))
    def test_forged_revocation_override_rejected(self):
        self.reject(lambda s,g,c:c[0].update(revocation_override_authorized=True),
                    revoke=True)
    def test_signature_forgery_rejected(self):
        self.reject(lambda s,g,c:g.update(signature="forged"))
    def test_signed_source_head_tamper_rejected(self):
        self.reject(lambda s,g,c:g["payload"].update(head_sha256="f"*64))
    def test_revocation_source_tamper_rejected(self):
        self.reject(lambda s,g,c:s[-1]["observation"]["events"][0].update(
            event="ENROLL"),revoke=True)
    def test_missing_challenge_rejected(self):
        self.reject(lambda s,g,c:c.pop())
    def test_fourth_challenge_rejected(self):
        self.reject(lambda s,g,c:c.append(copy.deepcopy(c[0])))
    def test_history_hash_rewrite_rejected(self):
        first,*_=self.first()
        first[0]["entry_sha256"]="f"*64
        with self.assertRaises(ValueError):validate(first)
    def test_history_denial_erasure_rejected(self):
        first,*_=self.first(True)
        first[0]["observation"]["claims"][0]["retained_flags"].clear()
        with self.assertRaises(ValueError):validate(first)
    def test_conflict_erasure_rejected(self):
        first,*_=self.first()
        first[0]["retained_conflicts"].clear()
        with self.assertRaises(ValueError):validate(first)
    def test_authority_hold_rewrite_rejected(self):
        first,*_=self.first()
        first[0]["authority_hold"]=False
        with self.assertRaises(ValueError):validate(first)
    def test_input_immutability(self):
        first,source,sig,claims=self.first()
        frozen=copy.deepcopy((first,source,sig,claims))
        append(first,source,sig,claims,mock)
        self.assertEqual((first,source,sig,claims),frozen)
    def test_capacity_no_overwrite(self):
        import key_revocation_finality_rust152 as mod
        first,source,sig,claims=self.first();cap=mod.CAP
        try:
            mod.CAP=1
            with self.assertRaises(ValueError):
                append(first,source,sig,claims,mock)
        finally:mod.CAP=cap

if __name__=="__main__":unittest.main()
