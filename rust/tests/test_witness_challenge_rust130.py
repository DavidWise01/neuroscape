"""RUST-130 signed fork continuity custody regressions."""
import base64
import copy
import hashlib
import unittest
from rotation_rust022 import canonical
from test_persistent_signed_fork_audit_rust129 import fixture,signed,verify_mock
from persistent_signed_fork_audit_rust129 import append
from witness_challenge_rust130 import assess,missing,DOMAIN,HOLD

def h(s):return hashlib.sha256(s.encode()).hexdigest()

def sample():
    temp,report=fixture()
    previous=append([],report)
    current=append(previous,report)
    copies=[]
    for index,history in enumerate((previous,current)):
        record=signed(history,index+1)
        raw=canonical(record["payload"])
        challenge=h("witness-challenge-"+str(index))
        acquisition=h("acquisition-"+str(index))
        custodian="custodian-"+str(index)
        receipt=hashlib.sha256(canonical({
            "domain":DOMAIN,
            "challenge_nonce_sha256":challenge,
            "payload_sha256":hashlib.sha256(raw).hexdigest(),
            "acquisition_nonce_sha256":acquisition,
            "custodian_id":custodian
        })).hexdigest()
        copies.append({
            "domain":DOMAIN,
            "signed_highwater":record,
            "payload_base64":base64.b64encode(raw).decode("ascii"),
            "payload_sha256":hashlib.sha256(raw).hexdigest(),
            "custodian_id":custodian,
            "retrieval_id":"retrieval-"+str(index),
            "acquisition_nonce_sha256":acquisition,
            "challenge_nonce_sha256":challenge,
            "challenge_receipt_sha256":receipt,
            "custody_ancestry":{k:h(k+"-"+str(index)) for k in (
                "controller","signer","root","network","acquisition")},
            "independent_custody_verified":False,
            "fork_selected":False,"release_authorized":False,
        })
    return temp,[previous,current,copies]

def run(parts):return assess(*parts,verifier=verify_mock)

class WitnessChallengeRUST130(unittest.TestCase):
    def case(self):
        temp,parts=sample()
        self.addCleanup(temp.cleanup)
        return parts
    def reject(self,mutation):
        p=self.case()
        mutation(p)
        with self.assertRaises((ValueError,KeyError,TypeError)):
            run(p)
    def test_missing_evidence_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_SIGNED_WITNESS_CHALLENGE")
    def test_local_signature_does_not_grant_custody(self):
        result=run(self.case())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["locally_verified_signed_byte_parity"])
        self.assertFalse(result["external_channels_authenticated"])
        self.assertFalse(result["independent_external_custody_verified"])
        self.assertFalse(result["release_authorized"])
        self.assertTrue(result["self_claimed_challenge_binding_verified"])
        self.assertFalse(result["witness_independence_proven"])
    def test_deterministic(self):
        p=self.case()
        self.assertEqual(run(p),run(p))
    def test_stale_predecessor_retained(self):
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",run(self.case())["retained_conflicts"])
    def test_different_signed_heads_retained(self):
        self.assertIn("DIFFERENT_SIGNED_FORK_CONTINUITY_HEADS",
                      run(self.case())["retained_conflicts"])
    def test_different_conflict_history_retained(self):
        self.assertIn("DIFFERENT_PRESERVED_FORK_CONFLICTS",
                      run(self.case())["retained_conflicts"])
    def repeated(self,key,marker):
        p=self.case()
        p[2][1][key]=p[2][0][key]
        claim=p[2][1]
        claim["challenge_receipt_sha256"]=hashlib.sha256(canonical({
            "domain":DOMAIN,
            "challenge_nonce_sha256":claim["challenge_nonce_sha256"],
            "payload_sha256":claim["payload_sha256"],
            "acquisition_nonce_sha256":claim["acquisition_nonce_sha256"],
            "custodian_id":claim["custodian_id"]
        })).hexdigest()
        self.assertIn(marker,run(p)["retained_conflicts"])
    def test_custodian_reuse(self):
        self.repeated("custodian_id","REUSED_CUSTODIAN_ID")
    def test_retrieval_reuse(self):
        self.repeated("retrieval_id","REUSED_RETRIEVAL_ID")
    def test_acquisition_nonce_replay(self):
        self.repeated("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE")
    def shared(self,key):
        p=self.case()
        p[2][1]["custody_ancestry"][key]=p[2][0]["custody_ancestry"][key]
        self.assertIn("SHARED_"+key.upper()+"_ANCESTRY",run(p)["retained_conflicts"])
    def test_shared_controller(self):self.shared("controller")
    def test_shared_signer(self):self.shared("signer")
    def test_shared_root(self):self.shared("root")
    def test_shared_network(self):self.shared("network")
    def test_shared_acquisition(self):self.shared("acquisition")
    def test_bad_base64_rejected(self):
        self.reject(lambda p:p[2][0].update(payload_base64="!"))
    def test_byte_substitution_rejected(self):
        self.reject(lambda p:p[2][0].update(
            payload_base64=base64.b64encode(b"not a signed highwater").decode()))
    def test_bad_hash_rejected(self):
        self.reject(lambda p:p[2][0].update(payload_sha256="f"*64))
    def test_bad_signature_rejected(self):
        self.reject(lambda p:p[2][1]["signed_highwater"].update(signature="forged"))
    def test_bad_signed_history_rejected(self):
        self.reject(lambda p:p[2][1]["signed_highwater"]["payload"].update(
            history_sha256="f"*64))
    def test_bad_signed_conflicts_rejected(self):
        self.reject(lambda p:p[2][1]["signed_highwater"]["payload"].update(
            conflicts_sha256="f"*64))
    def test_bad_signed_head_rejected(self):
        self.reject(lambda p:p[2][1]["signed_highwater"]["payload"].update(
            head_sha256="f"*64))
    def test_rollback_rejected(self):
        self.reject(lambda p:p[1].pop())
    def test_history_mutation_rejected(self):
        self.reject(lambda p:p[1][0]["observation"]["claims"][0].update(
            custodian_id="rewritten"))
    def test_history_conflict_erasure_rejected(self):
        self.reject(lambda p:p[1][-1]["retained_conflicts"].clear())
    def test_missing_claim_rejected(self):
        self.reject(lambda p:p[2].pop())
    def test_missing_ancestry_rejected(self):
        self.reject(lambda p:p[2][0]["custody_ancestry"].pop("network"))
    def test_false_custody_rejected(self):
        self.reject(lambda p:p[2][1].update(independent_custody_verified=True))
    def test_false_fork_election_rejected(self):
        self.reject(lambda p:p[2][1].update(fork_selected=True))
    def test_false_release_rejected(self):
        self.reject(lambda p:p[2][1].update(release_authorized=True))
    def test_challenge_receipt_forgery_rejected(self):
        self.reject(lambda p:p[2][1].update(challenge_receipt_sha256="f"*64))
    def test_challenge_nonce_replay_without_receipt_rejected(self):
        self.reject(lambda p:p[2][1].update(
            challenge_nonce_sha256=p[2][0]["challenge_nonce_sha256"]))
    def test_claimant_identity_rotation_without_receipt_rejected(self):
        self.reject(lambda p:p[2][1].update(custodian_id="rotated-without-proof"))
    def test_challenge_binding_is_self_attestation_only(self):
        p=self.case()
        result=run(p)
        self.assertTrue(result["self_claimed_challenge_binding_verified"])
        self.assertFalse(result["external_channels_authenticated"])
        self.assertFalse(result["witness_independence_proven"])
    def test_inputs_not_mutated(self):
        p=self.case()
        before=copy.deepcopy(p)
        run(p)
        self.assertEqual(p,before)

if __name__=="__main__":
    unittest.main()
