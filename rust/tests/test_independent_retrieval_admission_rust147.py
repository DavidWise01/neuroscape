"""RUST-147 strict independent retrieval admission and replay adversarial suite."""
import copy
import hashlib
import unittest
from test_retrieval_session_custody_rust146 import fixture as fixture146
from retrieval_session_custody_rust146 import append as append146
from independent_retrieval_admission_rust147 import (
    ZERO,HOLD,ROOTS,candidate,append,validate,report,missing,digest)

def h(s):return hashlib.sha256(s.encode()).hexdigest()

def fixture():
    upstream,claims=fixture146()
    history=append146([],upstream,claims)
    receipts=history[-1]["observation"]["receipts"]
    candidates=[candidate(row,{key:h(key+"-"+str(i)) for key in ROOTS})
                for i,row in enumerate(receipts)]
    return history,candidates

class IndependentRetrievalAdmissionRUST147(unittest.TestCase):
    def initial(self):
        upstream,claims=fixture()
        return append([],upstream,claims),upstream,claims
    def reject(self,modify):
        upstream,claims=fixture()
        modify(upstream,claims)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            append([],upstream,claims)
    def test_missing_stays_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_INDEPENDENT_RETRIEVAL_ADMISSION")
    def test_empty_history_zero(self):
        self.assertEqual(validate([]),ZERO)
    def test_three_candidates_refused(self):
        ledger,_,_=self.initial()
        self.assertEqual(len(ledger[0]["observation"]["decisions"]),3)
        self.assertTrue(all(x["admission_status"]=="REJECT_INDEPENDENT_CUSTODY"
                            for x in ledger[0]["observation"]["decisions"]))
    def test_none_qualified(self):
        ledger,_,_=self.initial()
        self.assertEqual(report(ledger)["admitted_independent_witnesses"],0)
    def test_three_rejected(self):
        ledger,_,_=self.initial()
        self.assertEqual(report(ledger)["rejected_independent_witnesses"],3)
    def test_hold_status(self):
        ledger,_,_=self.initial()
        self.assertEqual(report(ledger)["status"],HOLD)
    def test_no_fork_authority(self):
        ledger,_,_=self.initial()
        self.assertFalse(report(ledger)["fork_selected"])
    def test_no_recovery_authority(self):
        ledger,_,_=self.initial()
        self.assertFalse(report(ledger)["recovery_authorized"])
    def test_no_release_authority(self):
        ledger,_,_=self.initial()
        self.assertFalse(report(ledger)["release_authorized"])
    def test_claimant_control_rejected(self):
        ledger,_,_=self.initial()
        self.assertIn("CLAIMANT_CONTROLLED_RETRIEVAL_CHANNEL",
                      ledger[0]["observation"]["decisions"][0]["rejection_reasons"])
    def test_provider_signature_absent(self):
        ledger,_,_=self.initial()
        self.assertIn("INDEPENDENT_PROVIDER_SIGNATURE_ABSENT",
                      ledger[0]["observation"]["decisions"][0]["rejection_reasons"])
    def test_ancestry_unproven(self):
        ledger,_,_=self.initial()
        self.assertIn("INDEPENDENT_SOURCE_ANCESTRY_UNPROVEN",
                      ledger[0]["observation"]["decisions"][0]["rejection_reasons"])
    def test_deterministic_admission(self):
        h,c=fixture()
        self.assertEqual(append([],h,c),append([],h,c))
    def test_immutable_prefix(self):
        prior,h,c=self.initial()
        second=append(prior,h,c)
        self.assertEqual(second[:len(prior)],prior)
    def test_replay_same_receipt(self):
        prior,h,c=self.initial()
        later=append(prior,h,c)
        self.assertIn("REPLAYED_SOURCE_RECEIPT",
                      later[-1]["observation"]["decisions"][0]["rejection_reasons"])
    def test_replay_same_bytes(self):
        prior,h,c=self.initial()
        later=append(prior,h,c)
        self.assertIn("REPLAYED_PAYLOAD_BYTES",
                      later[-1]["observation"]["decisions"][0]["rejection_reasons"])
    def test_replay_same_issuance(self):
        prior,h,c=self.initial()
        later=append(prior,h,c)
        self.assertIn("REPLAYED_ISSUANCE",
                      later[-1]["observation"]["decisions"][0]["rejection_reasons"])
    def test_provider_rotation_still_rejected(self):
        prior,h,c=self.initial()
        rotated=copy.deepcopy(c)
        for i,row in enumerate(rotated):
            row["provider_id"]="rotated-"+str(i)
        # source exact identity binding intentionally refuses unverified rotation
        with self.assertRaises(ValueError):append(prior,h,rotated)
    def test_reused_controller_detected(self):
        h,c=fixture()
        c[1]["source_ancestry"]["controller"]=c[0]["source_ancestry"]["controller"]
        later=append([],h,c)
        self.assertIn("SHARED_CONTROLLER_ANCESTRY",
                      later[0]["observation"]["decisions"][1]["rejection_reasons"])
    def test_reused_network_detected(self):
        h,c=fixture()
        c[1]["source_ancestry"]["network"]=c[0]["source_ancestry"]["network"]
        later=append([],h,c)
        self.assertIn("SHARED_NETWORK_ANCESTRY",
                      later[0]["observation"]["decisions"][1]["rejection_reasons"])
    def test_reused_acquisition_detected(self):
        h,c=fixture()
        c[1]["source_ancestry"]["acquisition"]=c[0]["source_ancestry"]["acquisition"]
        later=append([],h,c)
        self.assertIn("SHARED_ACQUISITION_ANCESTRY",
                      later[0]["observation"]["decisions"][1]["rejection_reasons"])
    def test_forged_independent_claim(self):
        self.reject(lambda h,c:c[0].update(independent_custody_claimed=True))
    def test_forged_external_authentication(self):
        self.reject(lambda h,c:c[0].update(externally_authenticated=True))
    def test_forged_origin(self):
        self.reject(lambda h,c:c[0].update(origin="EXTERNAL_PROVIDER"))
    def test_receipt_digest_substitution(self):
        self.reject(lambda h,c:c[0].update(source_receipt_sha256="f"*64))
    def test_payload_substitution(self):
        self.reject(lambda h,c:c[0].update(source_payload_sha256="f"*64))
    def test_source_head_substitution(self):
        self.reject(lambda h,c:c[0].update(source_head_sha256="f"*64))
    def test_challenge_substitution(self):
        self.reject(lambda h,c:c[0].update(challenge_issuance_sha256="f"*64))
    def test_wrong_witness(self):
        self.reject(lambda h,c:c[0].update(witness_id="forged"))
    def test_missing_ancestry(self):
        self.reject(lambda h,c:c[0]["source_ancestry"].pop("signer"))
    def test_missing_candidate(self):
        self.reject(lambda h,c:c.pop())
    def test_fourth_candidate(self):
        self.reject(lambda h,c:c.append(copy.deepcopy(c[0])))
    def test_swapped_candidates(self):
        self.reject(lambda h,c:c.reverse())
    def test_history_sha_tamper(self):
        prior,_,_=self.initial()
        prior[0]["entry_sha256"]="f"*64
        with self.assertRaises(ValueError):validate(prior)
    def test_rejection_reasons_erasure(self):
        prior,_,_=self.initial()
        prior[0]["observation"]["decisions"][0]["rejection_reasons"].clear()
        with self.assertRaises(ValueError):validate(prior)
    def test_authority_hold_erasure(self):
        prior,_,_=self.initial()
        prior[0]["authority_hold"]=False
        with self.assertRaises(ValueError):validate(prior)
    def test_source_history_tamper(self):
        self.reject(lambda h,c:h[0]["observation"]["receipts"][0].update(
            provider_id="altered"))
    def test_no_input_mutation(self):
        prior,h,c=self.initial()
        frozen=copy.deepcopy((prior,h,c))
        append(prior,h,c)
        self.assertEqual((prior,h,c),frozen)
    def test_capacity_never_overwrites(self):
        import independent_retrieval_admission_rust147 as mod
        prior,h,c=self.initial()
        cap=mod.CAP
        try:
            mod.CAP=1
            with self.assertRaises(ValueError):append(prior,h,c)
        finally:mod.CAP=cap

if __name__=="__main__":unittest.main()
