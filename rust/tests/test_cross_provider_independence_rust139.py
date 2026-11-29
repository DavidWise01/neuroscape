"""RUST-139 signed retrieval cross-provider qualification adversarial tests."""
import base64
import copy
import hashlib
import unittest
from rotation_rust022 import canonical
from test_signed_retrieval_ledger_rust138 import sample,signed,mock
from cross_provider_independence_rust139 import (
    DOMAIN,HOLD,ANCESTRY,assess,missing)

def h(s):return hashlib.sha256(s.encode()).hexdigest()

def fixture():
    previous,current,probe=sample()
    claims=[]
    for i,history in enumerate((previous,current,current)):
        record=signed(history,i+1)
        raw=canonical(record["payload"])
        claims.append({
            "domain":DOMAIN,
            "provider_id":"provider-"+str(i),
            "retrieval_id":"retrieval-"+str(i),
            "acquisition_nonce_sha256":h("acquisition-"+str(i)),
            "source_ancestry":{key:h(key+"-"+str(i)) for key in ANCESTRY},
            "signed_highwater":record,
            "payload_base64":base64.b64encode(raw).decode("ascii"),
            "payload_sha256":hashlib.sha256(raw).hexdigest(),
            "independent_channel_authenticated":False,
            "witness_qualified":False,
            "release_authorized":False,"fork_selected":False})
    return [previous,current,claims]

def run(parts):return assess(*parts,verifier=mock)

class CrossProviderIndependenceRUST139(unittest.TestCase):
    def case(self):return fixture()
    def reject(self,mutate):
        parts=self.case()
        mutate(parts)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            run(parts)
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],"HOLD_MISSING_CROSS_PROVIDER_ACQUISITION")
    def test_three_claims_still_hold(self):
        r=run(self.case())
        self.assertEqual(r["status"],HOLD)
        self.assertEqual(r["claimed_provider_copies"],3)
        self.assertEqual(r["independently_authenticated_witnesses"],0)
    def test_byte_parity_not_independence(self):
        r=run(self.case())
        self.assertTrue(r["locally_verified_signed_byte_parity"])
        self.assertFalse(r["independent_external_custody_verified"])
    def test_historical_highwater_stale(self):
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",run(self.case())["retained_conflicts"])
    def test_current_copies_share_head(self):
        self.assertIn("DUPLICATED_SIGNED_HIGHWATER_HEAD",
                      run(self.case())["retained_conflicts"])
    def test_current_copies_share_bytes(self):
        self.assertIn("DUPLICATED_SIGNED_HIGHWATER_BYTES",
                      run(self.case())["retained_conflicts"])
    def test_claims_share_one_source(self):
        self.assertIn("COMMON_SIGNED_RETRIEVAL_ANCESTRY",
                      run(self.case())["retained_conflicts"])
    def test_no_release(self):
        self.assertFalse(run(self.case())["release_authorized"])
    def test_no_fork_selection(self):
        self.assertFalse(run(self.case())["fork_selected"])
    def test_deterministic_audit(self):
        parts=self.case();self.assertEqual(run(parts),run(parts))
    def collision(self,key,reason):
        parts=self.case()
        parts[2][1][key]=parts[2][0][key]
        self.assertIn(reason,run(parts)["retained_conflicts"])
    def test_reused_provider_id(self):
        self.collision("provider_id","REUSED_PROVIDER_ID")
    def test_reused_retrieval_id(self):
        self.collision("retrieval_id","REUSED_RETRIEVAL_ID")
    def test_replayed_acquisition_nonce(self):
        self.collision("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE")
    def shared(self,key):
        parts=self.case()
        parts[2][1]["source_ancestry"][key]=parts[2][0]["source_ancestry"][key]
        self.assertIn("SHARED_"+key.upper()+"_ANCESTRY",
                      run(parts)["retained_conflicts"])
    def test_shared_controller(self):self.shared("controller")
    def test_shared_signer(self):self.shared("signer")
    def test_shared_root(self):self.shared("root")
    def test_shared_network(self):self.shared("network")
    def test_shared_acquisition(self):self.shared("acquisition")
    def test_bad_base64_rejected(self):
        self.reject(lambda p:p[2][1].update(payload_base64="!"))
    def test_substituted_bytes_rejected(self):
        self.reject(lambda p:p[2][1].update(
            payload_base64=base64.b64encode(b"incorrect").decode()))
    def test_forged_payload_hash_rejected(self):
        self.reject(lambda p:p[2][1].update(payload_sha256="f"*64))
    def test_bad_old_signature_rejected(self):
        self.reject(lambda p:p[2][0]["signed_highwater"].update(signature="forged"))
    def test_bad_new_signature_rejected(self):
        self.reject(lambda p:p[2][1]["signed_highwater"].update(signature="forged"))
    def test_wrong_signed_head_rejected(self):
        self.reject(lambda p:p[2][1]["signed_highwater"]["payload"].update(
            head_sha256="f"*64))
    def test_wrong_conflict_digest_rejected(self):
        self.reject(lambda p:p[2][2]["signed_highwater"]["payload"].update(
            retained_conflicts_sha256="f"*64))
    def test_prior_history_rollback_rejected(self):
        self.reject(lambda p:p[0].clear())
    def test_prefix_mutation_rejected(self):
        self.reject(lambda p:p[1][0]["observation"].update(observed_count=999))
    def test_erased_fork_conflict_rejected(self):
        self.reject(lambda p:p[1][0]["retained_conflicts"].clear())
    def test_two_providers_rejected(self):
        self.reject(lambda p:p[2].pop())
    def test_four_providers_rejected(self):
        self.reject(lambda p:p[2].append(copy.deepcopy(p[2][0])))
    def test_missing_ancestry_rejected(self):
        self.reject(lambda p:p[2][1]["source_ancestry"].pop("network"))
    def test_claimed_authentication_rejected(self):
        self.reject(lambda p:p[2][1].update(independent_channel_authenticated=True))
    def test_claimed_witness_qualification_rejected(self):
        self.reject(lambda p:p[2][1].update(witness_qualified=True))
    def test_claimed_fork_selection_rejected(self):
        self.reject(lambda p:p[2][1].update(fork_selected=True))
    def test_claimed_release_rejected(self):
        self.reject(lambda p:p[2][1].update(release_authorized=True))
    def test_reused_same_signer_detected(self):
        parts=self.case()
        parts[2][2]["signed_highwater"]=copy.deepcopy(parts[2][1]["signed_highwater"])
        result=run(parts)
        self.assertIn("REUSED_SIGNER_PIN",result["retained_conflicts"])
        self.assertIn("REPLAYED_SIGNING_NONCE",result["retained_conflicts"])
    def test_reused_signature_detected(self):
        parts=self.case()
        parts[2][2]["signed_highwater"]=copy.deepcopy(parts[2][1]["signed_highwater"])
        self.assertIn("REUSED_SIGNATURE_RECEIPT",run(parts)["retained_conflicts"])
    def test_inputs_unchanged(self):
        parts=self.case();prior=copy.deepcopy(parts)
        run(parts);self.assertEqual(prior,parts)

if __name__=="__main__":unittest.main()
