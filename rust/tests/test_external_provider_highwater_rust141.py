"""RUST-141 signed external provider highwater qualification adversarial tests."""
import base64
import copy
import hashlib
import unittest
from rotation_rust022 import canonical
from test_durable_provider_fork_evidence_rust140 import sample,signed,mock
from external_provider_highwater_rust141 import DOMAIN,HOLD,ROOT_FIELDS,assess,missing

def h(x):return hashlib.sha256(x.encode()).hexdigest()

def fixture():
    previous,current,report=sample()
    claims=[]
    for i,history in enumerate((previous,current,current)):
        s=signed(history,i+1)
        raw=canonical(s["payload"])
        claims.append({
            "domain":DOMAIN,
            "custodian_id":"custodian-"+str(i),
            "retrieval_id":"retrieval-"+str(i),
            "acquisition_nonce_sha256":h("acquisition-"+str(i)),
            "challenge_nonce_sha256":h("challenge-"+str(i)),
            "signed_highwater":s,
            "payload_base64":base64.b64encode(raw).decode(),
            "payload_sha256":hashlib.sha256(raw).hexdigest(),
            "source_ancestry":{k:h(k+"-"+str(i)) for k in ROOT_FIELDS},
            "acquisition_origin":"CLAIMANT_SUPPLIED",
            "independent_channel_authenticated":False,
            "fork_selected":False,"release_authorized":False})
    return [previous,current,claims]

def run(values):return assess(*values,verifier=mock)

class ExternalProviderHighwaterRUST141(unittest.TestCase):
    def reject(self,mutate):
        args=fixture()
        mutate(args)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            run(args)
    def test_missing_acquisition_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_EXTERNAL_PROVIDER_HIGHWATER")
    def test_three_claimed_highwaters_remain_hold(self):
        result=run(fixture())
        self.assertEqual(result["status"],HOLD)
        self.assertEqual(result["claimed_external_highwaters"],3)
        self.assertEqual(result["independent_external_highwaters_verified"],0)
    def test_canonical_byte_parity(self):
        self.assertTrue(run(fixture())["locally_verified_checkpoint_byte_parity"])
    def test_conflict_commitment_checked(self):
        self.assertTrue(run(fixture())["locally_verified_conflict_commitments"])
    def test_stale_predecessor_retained(self):
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",
                      run(fixture())["retained_conflicts"])
    def test_common_ancestry_retained(self):
        self.assertIn("COMMON_SIGNED_PROVIDER_FORK_ANCESTRY",
                      run(fixture())["retained_conflicts"])
    def test_duplicate_head_detected(self):
        self.assertIn("DUPLICATED_PROVIDER_FORK_HEAD",
                      run(fixture())["retained_conflicts"])
    def test_duplicate_checkpoint_bytes_detected(self):
        self.assertIn("DUPLICATED_PROVIDER_FORK_BYTES",
                      run(fixture())["retained_conflicts"])
    def test_no_independent_custody(self):
        result=run(fixture())
        self.assertFalse(result["external_channels_authenticated"])
        self.assertFalse(result["independent_external_custody_verified"])
    def test_no_release(self):
        self.assertFalse(run(fixture())["release_authorized"])
    def test_no_fork_winner(self):
        self.assertFalse(run(fixture())["fork_selected"])
    def test_deterministic_report(self):
        args=fixture();self.assertEqual(run(args),run(args))
    def collision(self,key,flag):
        args=fixture()
        args[2][1][key]=args[2][0][key]
        self.assertIn(flag,run(args)["retained_conflicts"])
    def test_repeated_custodian_detected(self):
        self.collision("custodian_id","REUSED_CUSTODIAN_ID")
    def test_reused_retrieval_detected(self):
        self.collision("retrieval_id","REUSED_RETRIEVAL_ID")
    def test_replayed_acquisition_nonce(self):
        self.collision("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE")
    def test_replayed_challenge_nonce(self):
        self.collision("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE")
    def shared(self,key):
        args=fixture()
        args[2][1]["source_ancestry"][key]=args[2][0]["source_ancestry"][key]
        self.assertIn("SHARED_"+key.upper()+"_ANCESTRY",
                      run(args)["retained_conflicts"])
    def test_shared_controller(self):self.shared("controller")
    def test_shared_signer(self):self.shared("signer")
    def test_shared_root(self):self.shared("root")
    def test_shared_network(self):self.shared("network")
    def test_shared_acquisition(self):self.shared("acquisition")
    def test_invalid_base64_rejected(self):
        self.reject(lambda p:p[2][0].update(payload_base64="!!"))
    def test_payload_substitution_rejected(self):
        self.reject(lambda p:p[2][1].update(payload_base64=
            base64.b64encode(b"forged").decode()))
    def test_forged_payload_hash_rejected(self):
        self.reject(lambda p:p[2][1].update(payload_sha256="f"*64))
    def test_old_signature_forgery_rejected(self):
        self.reject(lambda p:p[2][0]["signed_highwater"].update(signature="forged"))
    def test_new_signature_forgery_rejected(self):
        self.reject(lambda p:p[2][1]["signed_highwater"].update(signature="forged"))
    def test_wrong_signed_head_rejected(self):
        self.reject(lambda p:p[2][2]["signed_highwater"]["payload"].update(
            head_sha256="f"*64))
    def test_conflict_digest_rewrite_rejected(self):
        self.reject(lambda p:p[2][2]["signed_highwater"]["payload"].update(
            retained_conflicts_sha256="f"*64))
    def test_history_digest_rewrite_rejected(self):
        self.reject(lambda p:p[2][2]["signed_highwater"]["payload"].update(
            history_sha256="f"*64))
    def test_rollback_rejected(self):
        self.reject(lambda p:p[0].clear())
    def test_prefix_mutation_rejected(self):
        self.reject(lambda p:p[1][0]["retained_conflicts"].clear())
    def test_two_claims_rejected(self):
        self.reject(lambda p:p[2].pop())
    def test_extra_claim_rejected(self):
        self.reject(lambda p:p[2].append(copy.deepcopy(p[2][0])))
    def test_missing_ancestry_rejected(self):
        self.reject(lambda p:p[2][1]["source_ancestry"].pop("controller"))
    def test_faked_external_origin_rejected(self):
        self.reject(lambda p:p[2][1].update(acquisition_origin="EXTERNAL_VERIFIED"))
    def test_faked_independent_channel_rejected(self):
        self.reject(lambda p:p[2][1].update(independent_channel_authenticated=True))
    def test_faked_release_rejected(self):
        self.reject(lambda p:p[2][1].update(release_authorized=True))
    def test_faked_fork_election_rejected(self):
        self.reject(lambda p:p[2][1].update(fork_selected=True))
    def test_reused_signed_checkpoint_detected(self):
        args=fixture()
        args[2][2]["signed_highwater"]=copy.deepcopy(args[2][1]["signed_highwater"])
        result=run(args)
        self.assertIn("REUSED_SIGNER_PIN",result["retained_conflicts"])
        self.assertIn("REPLAYED_SIGNED_NONCE",result["retained_conflicts"])
        self.assertIn("REUSED_SIGNATURE_RECEIPT",result["retained_conflicts"])
    def test_inputs_not_mutated(self):
        args=fixture();before=copy.deepcopy(args)
        run(args);self.assertEqual(args,before)

if __name__=="__main__":unittest.main()
