"""RUST-135 adversarial external-observation provenance tests."""
import base64
import copy
import hashlib
import unittest
from rotation_rust022 import canonical
from test_acquisition_session_attestation_rust134 import (
    source_fixture,make_challenge_history,attestations)
from acquisition_session_attestation_rust134 import append
from external_acquisition_observation_rust135 import (
    DOMAIN,ANCESTRY,record,assess,missing,HOLD)

def h(value):return hashlib.sha256(value.encode()).hexdigest()

def sample():
    temp,source=source_fixture()
    challenges=make_challenge_history(source)
    acquisition=append([],challenges,attestations(challenges))
    claims=[]
    for i,item in enumerate(acquisition[-1]["observation"]["attestations"]):
        payload=canonical({"source_head_sha256":item["source_highwater_sha256"],
                           "attestation_sha256":item["attestation_sha256"]})
        core={"domain":DOMAIN,"witness_id":item["witness_id"],
              "provider_id":"provider-"+str(i),
              "retrieval_id":"retrieval-"+str(i),
              "acquisition_nonce_sha256":h("acquisition-"+str(i)),
              "challenge_nonce_sha256":item["challenge_nonce_sha256"],
              "source_head_sha256":item["source_highwater_sha256"],
              "payload_base64":base64.b64encode(payload).decode(),
              "payload_sha256":hashlib.sha256(payload).hexdigest(),
              "custody_ancestry":{key:h(key+"-"+str(i)) for key in ANCESTRY},
              "acquisition_channel":"CLAIMANT_SUPPLIED",
              "independent_channel_authenticated":False,
              "release_authorized":False,"fork_selected":False}
        claims.append(record(core))
    return temp,acquisition,claims

def rebind(claim):
    claim["observation_sha256"]=hashlib.sha256(canonical({
        k:v for k,v in claim.items() if k!="observation_sha256"})).hexdigest()

class ExternalAcquisitionObservationRUST135(unittest.TestCase):
    def case(self):
        temp,history,claims=sample()
        self.addCleanup(temp.cleanup)
        return history,claims
    def reject(self,mutate):
        history,claims=self.case()
        mutate(history,claims)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            assess(history,claims)
    def test_missing_external_observation_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_INDEPENDENT_EXTERNAL_OBSERVATIONS")
    def test_three_valid_claims_still_hold(self):
        history,claims=self.case()
        result=assess(history,claims)
        self.assertEqual(result["status"],HOLD)
        self.assertEqual(result["claimed_external_observations"],3)
        self.assertEqual(result["independently_authenticated_observations"],0)
    def test_locally_verified_bytes_not_authority(self):
        history,claims=self.case()
        result=assess(history,claims)
        self.assertTrue(result["locally_verified_byte_parity"])
        self.assertFalse(result["external_channels_authenticated"])
        self.assertFalse(result["release_authorized"])
    def test_common_highwater_detected(self):
        history,claims=self.case()
        self.assertIn("COMMON_SIGNED_HIGHWATER_ANCESTRY",
                      assess(history,claims)["retained_conflicts"])
    def test_upstream_conflicts_retained(self):
        history,claims=self.case()
        self.assertIn("COMMON_SIGNED_HIGHWATER",
                      assess(history,claims)["retained_conflicts"])
    def test_deterministic(self):
        history,claims=self.case()
        self.assertEqual(assess(history,claims),assess(history,claims))
    def collision(self,key,flag):
        history,claims=self.case()
        claims[1][key]=claims[0][key]
        rebind(claims[1])
        self.assertIn(flag,assess(history,claims)["retained_conflicts"])
    def test_provider_reuse(self):
        self.collision("provider_id","REUSED_PROVIDER_ID")
    def test_retrieval_reuse(self):
        self.collision("retrieval_id","REUSED_RETRIEVAL_ID")
    def test_acquisition_nonce_replay(self):
        self.collision("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE")
    def test_shared_five_dimensional_ancestry(self):
        history,claims=self.case()
        claims[1]["custody_ancestry"]=copy.deepcopy(claims[0]["custody_ancestry"])
        rebind(claims[1])
        self.assertIn("SHARED_CUSTODY_ANCESTRY",
                      assess(history,claims)["retained_conflicts"])
    def test_wrong_payload_digest_rejected(self):
        self.reject(lambda h,c:c[1].update(payload_sha256="f"*64))
    def test_forged_receipt_rejected(self):
        self.reject(lambda h,c:c[1].update(observation_sha256="f"*64))
    def test_corrupt_base64_rejected(self):
        def alter(h,c):
            c[1]["payload_base64"]="!!"
            rebind(c[1])
        self.reject(alter)
    def test_byte_substitution_rejected(self):
        def alter(h,c):
            c[1]["payload_base64"]=base64.b64encode(b"substitution").decode()
            rebind(c[1])
        self.reject(alter)
    def test_wrong_witness_rejected(self):
        def alter(h,c):
            c[1]["witness_id"]="impostor"
            rebind(c[1])
        self.reject(alter)
    def test_wrong_challenge_rejected(self):
        def alter(h,c):
            c[1]["challenge_nonce_sha256"]="f"*64
            rebind(c[1])
        self.reject(alter)
    def test_wrong_source_head_rejected(self):
        def alter(h,c):
            c[1]["source_head_sha256"]="f"*64
            rebind(c[1])
        self.reject(alter)
    def test_fake_independent_channel_rejected(self):
        def alter(h,c):
            c[0]["independent_channel_authenticated"]=True
            rebind(c[0])
        self.reject(alter)
    def test_fake_external_channel_rejected(self):
        def alter(h,c):
            c[0]["acquisition_channel"]="EXTERNAL_AUTHENTICATED"
            rebind(c[0])
        self.reject(alter)
    def test_release_claim_rejected(self):
        def alter(h,c):
            c[1]["release_authorized"]=True
            rebind(c[1])
        self.reject(alter)
    def test_fork_election_rejected(self):
        def alter(h,c):
            c[0]["fork_selected"]=True
            rebind(c[0])
        self.reject(alter)
    def test_missing_root_rejected(self):
        self.reject(lambda h,c:c.pop())
    def test_extra_root_rejected(self):
        self.reject(lambda h,c:c.append(copy.deepcopy(c[0])))
    def test_missing_ancestry_dimension_rejected(self):
        def alter(h,c):
            c[0]["custody_ancestry"].pop("network")
            rebind(c[0])
        self.reject(alter)
    def test_upstream_history_rewrite_rejected(self):
        self.reject(lambda h,c:h[0]["observation"]["attestations"][0].update(
            custodian_id="rewritten"))
    def test_upstream_conflict_erasure_rejected(self):
        self.reject(lambda h,c:h[0]["retained_conflicts"].clear())
    def test_input_immutability(self):
        history,claims=self.case()
        frozen=copy.deepcopy((history,claims))
        assess(history,claims)
        self.assertEqual((history,claims),frozen)
    def test_receipt_constructor_rejects_incomplete_schema(self):
        with self.assertRaises(ValueError):record({})
    def test_receipt_constructor_is_deterministic(self):
        _,claims=self.case()
        body={k:v for k,v in claims[0].items() if k!="observation_sha256"}
        self.assertEqual(record(body),claims[0])

if __name__=="__main__":unittest.main()
