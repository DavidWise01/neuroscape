"""RUST-144 deterministic witness response byte and ancestry regression suite."""
import copy
import hashlib
import unittest
from test_custody_challenge_issuance_rust143 import sample as sample143
from witness_response_acquisition_rust144 import (
    DOMAIN,HOLD,ZERO,make_claim,observation,append,validate,report,missing,digest)

def h(value):return hashlib.sha256(value.encode()).hexdigest()

def sample():
    _,challenge_history,_,_=sample143()
    current=challenge_history[-1]["observation"]
    claims=[]
    for index,ch in enumerate(current["challenges"]):
        ancestry={key:h("rust144-"+key+"-"+str(index))
                  for key in ("controller","signer","root","network","acquisition")}
        claims.append(make_claim(ch,current["source_head_sha256"],
                                 "provider-"+str(index),"retrieval-"+str(index),
                                 h("rust144-acquire-"+str(index)),ancestry))
    return challenge_history,claims

class WitnessResponseAcquisitionRUST144(unittest.TestCase):
    def case(self):return sample()
    def first(self):
        challenge,claims=self.case()
        return append([],challenge,claims),challenge,claims
    def reject(self,modify):
        challenge,claims=self.case()
        modify(challenge,claims)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            append([],challenge,claims)
    def test_missing_is_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_INDEPENDENT_WITNESS_RESPONSES")
    def test_zero_initial_head(self):self.assertEqual(validate([]),ZERO)
    def test_three_response_receipts(self):
        first,_,_=self.first()
        self.assertEqual(len(first[0]["observation"]["receipts"]),3)
    def test_source_head_bound(self):
        first,challenge,_=self.first()
        self.assertEqual(first[0]["observation"]["signed_source_head_sha256"],
                         challenge[-1]["observation"]["source_head_sha256"])
    def test_local_byte_parity(self):
        first,_,_=self.first()
        self.assertTrue(report(first)["local_challenge_byte_parity"])
    def test_local_byte_parity_is_not_external_authentication(self):
        first,_,_=self.first()
        outcome=report(first)
        self.assertEqual(outcome["status"],HOLD)
        self.assertEqual(outcome["independently_authenticated_witnesses"],0)
    def test_authority_remains_hold(self):
        first,_,_=self.first()
        r=report(first)
        self.assertFalse(r["release_authorized"])
        self.assertFalse(r["fork_selected"])
        self.assertFalse(r["live_gameplay_authorized"])
    def test_deterministic_observation(self):
        challenge,claims=self.case()
        self.assertEqual(observation(challenge,claims),
                         observation(challenge,claims))
    def test_deterministic_append(self):
        challenge,claims=self.case()
        self.assertEqual(append([],challenge,claims),append([],challenge,claims))
    def test_second_epoch_retains_prefix(self):
        first,ch,claims=self.first()
        later=append(first,ch,claims)
        self.assertEqual(later[:len(first)],first)
    def test_repeat_receipt_detected(self):
        first,ch,claims=self.first()
        later=append(first,ch,claims)
        self.assertIn("REPLAYED_RESPONSE_RECEIPT",later[-1]["retained_conflicts"])
    def test_repeat_bytes_detected(self):
        first,ch,claims=self.first()
        later=append(first,ch,claims)
        self.assertIn("REPLAYED_RESPONSE_BYTES",later[-1]["retained_conflicts"])
    def test_repeat_issuance_detected(self):
        first,ch,claims=self.first()
        later=append(first,ch,claims)
        self.assertIn("REPLAYED_ISSUANCE",later[-1]["retained_conflicts"])
    def test_repeat_nonce_detected(self):
        first,ch,claims=self.first()
        later=append(first,ch,claims)
        self.assertIn("REPLAYED_CHALLENGE_NONCE",later[-1]["retained_conflicts"])
    def test_repeat_session_detected(self):
        first,ch,claims=self.first()
        later=append(first,ch,claims)
        self.assertIn("REUSED_ACQUISITION_SESSION",later[-1]["retained_conflicts"])
    def test_replayed_source_head_detected(self):
        first,ch,claims=self.first()
        later=append(first,ch,claims)
        self.assertIn("REUSED_SIGNED_CUSTODY_HIGHWATER",
                      later[-1]["retained_conflicts"])
    def test_replayed_challenge_ledger_detected(self):
        first,ch,claims=self.first()
        later=append(first,ch,claims)
        self.assertIn("REPLAYED_CHALLENGE_LEDGER_HEAD",
                      later[-1]["retained_conflicts"])
    def test_shared_ancestry_across_epoch(self):
        first,ch,claims=self.first()
        later=append(first,ch,claims)
        self.assertIn("SHARED_SOURCE_ANCESTRY",later[-1]["retained_conflicts"])
    def test_provider_rotation_cannot_erase_byte_replay(self):
        first,ch,claims=self.first()
        rotated=copy.deepcopy(claims)
        for index,item in enumerate(rotated):
            item["provider_id"]="rotated-"+str(index)
            item["retrieval_id"]="rotated-fetch-"+str(index)
            item["acquisition_nonce_sha256"]=h("rotated-acquire-"+str(index))
            item["receipt_sha256"]=digest({
                k:v for k,v in item.items() if k!="receipt_sha256"})
        later=append(first,ch,rotated)
        self.assertIn("REPLAYED_RESPONSE_BYTES",later[-1]["retained_conflicts"])
    def test_bad_receipt_digest_rejected(self):
        self.reject(lambda h,c:c[0].update(receipt_sha256="f"*64))
    def test_substituted_payload_rejected(self):
        def corrupt(h,c):
            c[0]["payload_base64"]="Y29ycnVwdGVk"
            c[0]["receipt_sha256"]=digest({
                k:v for k,v in c[0].items() if k!="receipt_sha256"})
        self.reject(corrupt)
    def test_forged_sha256_rejected(self):
        self.reject(lambda h,c:c[0].update(payload_sha256="f"*64))
    def test_wrong_challenge_binding_rejected(self):
        def corrupt(h,c):
            c[0]["issuance_sha256"]="f"*64
            c[0]["receipt_sha256"]=digest({
                k:v for k,v in c[0].items() if k!="receipt_sha256"})
        self.reject(corrupt)
    def test_wrong_source_head_rejected(self):
        def corrupt(h,c):
            c[0]["source_head_sha256"]="f"*64
            c[0]["receipt_sha256"]=digest({
                k:v for k,v in c[0].items() if k!="receipt_sha256"})
        self.reject(corrupt)
    def test_forged_external_origin_rejected(self):
        self.reject(lambda h,c:c[0].update(acquisition_origin="EXTERNALLY_VERIFIED"))
    def test_forged_independence_rejected(self):
        self.reject(lambda h,c:c[0].update(external_channel_authenticated=True))
    def test_missing_ancestry_dimension_rejected(self):
        self.reject(lambda h,c:c[0]["source_ancestry"].pop("network"))
    def test_swapped_witnesses_rejected(self):
        self.reject(lambda h,c:c.reverse())
    def test_missing_witness_rejected(self):
        self.reject(lambda h,c:c.pop())
    def test_extra_witness_rejected(self):
        self.reject(lambda h,c:c.append(copy.deepcopy(c[0])))
    def test_mutated_challenge_ledger_rejected(self):
        self.reject(lambda h,c:h[0]["observation"]["challenges"][0].update(
            issuer_id="altered"))
    def test_append_history_rewrite_rejected(self):
        first,_,_=self.first()
        first[0]["previous_sha256"]="f"*64
        with self.assertRaises(ValueError):validate(first)
    def test_conflict_erasure_rejected(self):
        first,ch,claims=self.first()
        later=append(first,ch,claims)
        later[-1]["retained_conflicts"].clear()
        with self.assertRaises(ValueError):validate(later)
    def test_unauthorized_hold_change_rejected(self):
        first,_,_=self.first()
        first[0]["authority_hold"]=False
        with self.assertRaises(ValueError):validate(first)
    def test_input_immutability(self):
        first,ch,claims=self.first()
        snap=copy.deepcopy((first,ch,claims))
        append(first,ch,claims)
        self.assertEqual((first,ch,claims),snap)
    def test_cap_never_overwrites(self):
        import witness_response_acquisition_rust144 as mod
        first,ch,claims=self.first();cap=mod.CAP
        try:
            mod.CAP=1
            with self.assertRaises(ValueError):append(first,ch,claims)
        finally:mod.CAP=cap
        self.assertEqual(len(first),1)

if __name__=="__main__":unittest.main()
