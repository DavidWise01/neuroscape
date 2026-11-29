"""RUST-151 unverified root enrollment, rotation and revocation regressions."""
import copy
import hashlib
import unittest
from test_trusted_attestation_intake_rust150 import fixture as fixture150
from trusted_attestation_intake_rust150 import append as append150
from out_of_band_root_custody_rust151 import (
    ZERO,HOLD,request,append,validate,checkpoint,verify_signed,report,missing)

def h(s):return hashlib.sha256(s.encode()).hexdigest()

def fixture():
    source,claims=fixture150()
    upstream=append150([],source,claims)
    attestations=upstream[-1]["observation"]["attestations"]
    initial=[request(a,i) for i,a in enumerate(attestations)]
    return upstream,initial

def fixture_history():
    source,initial=fixture()
    first=append([],source,initial)
    rotated=[request(a,i,"ROTATE",initial[i]["key_pin"])
             for i,a in enumerate(source[-1]["observation"]["attestations"])]
    second=append(first,source,rotated)
    return first,second,source,initial,rotated

def signed(history,index):
    pin=h("rust151-signing-pin-"+str(index))
    nonce=h("rust151-signing-nonce-"+str(index))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock","signature":"signed:"+pin,
            "payload":checkpoint(history,pin,nonce)}

def mock(key,signature,pin,payload):
    if signature!="signed:"+pin:raise ValueError("forged test signature")
    return h(signature)

class OutOfBandRootCustodyRUST151(unittest.TestCase):
    def reject_initial(self,mutate):
        source,events=fixture()
        mutate(source,events)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            append([],source,events)
    def test_missing_is_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_OUT_OF_BAND_ROOT_ENROLLMENT")
    def test_zero_empty_history(self):
        self.assertEqual(validate([]),ZERO)
    def test_three_root_enrollments(self):
        source,events=fixture()
        history=append([],source,events)
        self.assertEqual(len(history[0]["observation"]["events"]),3)
    def test_all_enrollments_unverified(self):
        source,events=fixture()
        history=append([],source,events)
        self.assertTrue(all(e["out_of_band_pin_verified"] is False
                            for e in history[0]["observation"]["events"]))
    def test_initial_predecessor_zero(self):
        first,*_=fixture_history()
        self.assertEqual(first[0]["previous_sha256"],ZERO)
    def test_rotation_maintains_history(self):
        first,second,*_=fixture_history()
        self.assertEqual(second[:len(first)],first)
    def test_rotation_changes_key_pin(self):
        first,second,*_=fixture_history()
        self.assertNotEqual(first[0]["observation"]["events"][0]["key_pin"],
                            second[-1]["observation"]["events"][0]["key_pin"])
    def test_rotation_predecessor_correct(self):
        first,second,*_=fixture_history()
        self.assertEqual(second[-1]["observation"]["events"][0]["predecessor_key_pin"],
                         first[0]["observation"]["events"][0]["key_pin"])
    def test_revocation_admitted_as_record_not_authority(self):
        first,second,source,initial,rotated=fixture_history()
        events=[request(a,i,"REVOKE",rotated[i]["key_pin"])
                for i,a in enumerate(source[-1]["observation"]["attestations"])]
        for i,event in enumerate(events):
            event["key_pin"]=rotated[i]["key_pin"]
        final=append(second,source,events)
        self.assertEqual(report(final)["revoked_root_records"],3)
        self.assertEqual(report(final)["independent_trust_roots_verified"],0)
    def test_revoked_root_cannot_be_rotated(self):
        first,second,source,initial,rotated=fixture_history()
        rev=[request(a,i,"REVOKE",rotated[i]["key_pin"])
             for i,a in enumerate(source[-1]["observation"]["attestations"])]
        for i in range(3):rev[i]["key_pin"]=rotated[i]["key_pin"]
        third=append(second,source,rev)
        future=[request(a,i,"ROTATE",rev[i]["key_pin"])
                for i,a in enumerate(source[-1]["observation"]["attestations"])]
        with self.assertRaises(ValueError):append(third,source,future)
    def test_duplicate_enrollment_rejected(self):
        first,_,source,initial,_=fixture_history()
        with self.assertRaises(ValueError):append(first,source,initial)
    def test_rotation_missing_predecessor_rejected(self):
        first,_,source,initial,rotated=fixture_history()
        rotated[0]["predecessor_key_pin"]=None
        with self.assertRaises(ValueError):append(first,source,rotated)
    def test_wrong_rotation_pin_rejected(self):
        first,_,source,initial,rotated=fixture_history()
        rotated[0]["predecessor_key_pin"]="f"*64
        with self.assertRaises(ValueError):append(first,source,rotated)
    def test_noop_rotation_rejected(self):
        first,_,source,initial,rotated=fixture_history()
        rotated[0]["key_pin"]=rotated[0]["predecessor_key_pin"]
        with self.assertRaises(ValueError):append(first,source,rotated)
    def test_root_identity_reclassification_rejected(self):
        first,_,source,initial,rotated=fixture_history()
        rotated[0]["root_id"]="new-root"
        with self.assertRaises(ValueError):append(first,source,rotated)
    def test_unverified_origin_hold(self):
        first,_,source,_,_=fixture_history()
        self.assertEqual(report(first)["status"],HOLD)
    def test_no_release_authority(self):
        first,*_=fixture_history()
        self.assertFalse(report(first)["release_authorized"])
    def test_no_fork_selection(self):
        first,*_=fixture_history()
        self.assertFalse(report(first)["fork_selected"])
    def test_no_gameplay_authority(self):
        first,*_=fixture_history()
        self.assertFalse(report(first)["live_gameplay_authorized"])
    def test_replayed_source_attestation_retained(self):
        first,second,*_=fixture_history()
        self.assertIn("REUSED_EXTERNAL_ATTESTATION_SOURCE",
                      second[-1]["retained_conflicts"])
    def test_same_ancestry_detected(self):
        first,second,*_=fixture_history()
        self.assertIn("SHARED_ROOT_ANCESTRY",
                      second[-1]["retained_conflicts"])
    def test_reused_provider_key_attestation_detected(self):
        first,second,*_=fixture_history()
        self.assertIn("REUSED_ATTESTATION",second[-1]["retained_conflicts"])
    def test_duplicate_nonce_same_epoch_rejected(self):
        self.reject_initial(lambda s,e:e[1].update(
            challenge_nonce_sha256=e[0]["challenge_nonce_sha256"]))
    def test_duplicate_nonce_prior_epoch_rejected(self):
        first,_,source,initial,rotated=fixture_history()
        rotated[0]["challenge_nonce_sha256"]=initial[0]["challenge_nonce_sha256"]
        with self.assertRaises(ValueError):append(first,source,rotated)
    def test_forged_out_of_band_pin_rejected(self):
        self.reject_initial(lambda s,e:e[0].update(out_of_band_pin_verified=True))
    def test_forged_key_ownership_rejected(self):
        self.reject_initial(lambda s,e:e[0].update(key_ownership_verified=True))
    def test_forged_witness_verification_rejected(self):
        self.reject_initial(lambda s,e:e[0].update(independent_witness_verified=True))
    def test_forged_release_rejected(self):
        self.reject_initial(lambda s,e:e[0].update(release_authorized=True))
    def test_forged_origin_rejected(self):
        self.reject_initial(lambda s,e:e[0].update(origin="VERIFIED_EXTERNAL"))
    def test_wrong_source_attestation_rejected(self):
        self.reject_initial(lambda s,e:e[0].update(attestation_sha256="f"*64))
    def test_wrong_witness_identity_rejected(self):
        self.reject_initial(lambda s,e:e[0].update(witness_id="forged"))
    def test_missing_source_ancestry_rejected(self):
        self.reject_initial(lambda s,e:e[0]["source_ancestry"].pop("root"))
    def test_reclassified_ancestry_rejected(self):
        self.reject_initial(lambda s,e:e[0]["source_ancestry"].update(root="f"*64))
    def test_missing_third_root_rejected(self):
        self.reject_initial(lambda s,e:e.pop())
    def test_fourth_root_rejected(self):
        self.reject_initial(lambda s,e:e.append(copy.deepcopy(e[0])))
    def test_swapped_attestation_roots_rejected(self):
        self.reject_initial(lambda s,e:e.reverse())
    def test_mutated_upstream_refused(self):
        self.reject_initial(lambda s,e:s[0]["observation"]["attestations"][0].update(
            qualification="ACCEPT"))
    def test_history_hash_tamper_detected(self):
        first,*_=fixture_history()
        first[0]["entry_sha256"]="f"*64
        with self.assertRaises(ValueError):validate(first)
    def test_history_conflict_erasure_detected(self):
        first,second,*_=fixture_history()
        second[-1]["retained_conflicts"].clear()
        with self.assertRaises(ValueError):validate(second)
    def test_history_authority_forgery_detected(self):
        first,*_=fixture_history()
        first[0]["authority_hold"]=False
        with self.assertRaises(ValueError):validate(first)
    def test_checkpoint_signed_local_parity(self):
        first,*_=fixture_history()
        payload,receipt=verify_signed(first,signed(first,1),mock)
        self.assertEqual(payload["epoch_count"],1)
        self.assertEqual(len(receipt),64)
    def test_checkpoint_signature_forgery_rejected(self):
        first,*_=fixture_history()
        bad=signed(first,1);bad["signature"]="forged"
        with self.assertRaises(ValueError):verify_signed(first,bad,mock)
    def test_checkpoint_conflict_tamper_rejected(self):
        first,*_=fixture_history()
        bad=signed(first,1);bad["payload"]["conflicts_sha256"]="f"*64
        with self.assertRaises(ValueError):verify_signed(first,bad,mock)
    def test_deterministic_append(self):
        source,events=fixture()
        self.assertEqual(append([],source,events),append([],source,events))
    def test_inputs_immutable(self):
        first,_,source,_,rotated=fixture_history()
        saved=copy.deepcopy((first,source,rotated))
        append(first,source,rotated)
        self.assertEqual((first,source,rotated),saved)
    def test_capacity_refuses_overwrite(self):
        import out_of_band_root_custody_rust151 as m
        first,_,source,_,rotated=fixture_history()
        cap=m.CAP
        try:
            m.CAP=1
            with self.assertRaises(ValueError):append(first,source,rotated)
        finally:m.CAP=cap

if __name__=="__main__":unittest.main()
