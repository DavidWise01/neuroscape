import copy
import hashlib
import unittest

from test_external_signed_witness_rust112 import sample,check
from witness_continuity_rust113 import (
    append,audit,highwater,validate,missing,HOLD,ZERO,digest)

def h(s):return hashlib.sha256(s.encode()).hexdigest()

def fixture():
    temp,history,copies=sample()
    report=check(history,copies)
    ancestries=[copy.deepcopy(c["custody_ancestry"]) for c in copies]
    return temp,report,ancestries

def signed(ledger,i):
    pin,nonce=h("witness-continuity-signer-"+str(i)),h("witness-nonce-"+str(i))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock-key","signature":"signed:"+pin,
            "payload":highwater(ledger,pin,nonce)}

def verify_mock(key,signature,pin,payload):
    if signature!="signed:"+pin:raise ValueError("invalid mock signature")
    return h(signature)

def report_with_rotation(report,ancestries):
    changed=copy.deepcopy(report)
    new_claims=copy.deepcopy(ancestries)
    for i,row in enumerate(changed["witness_copies"]):
        row["witness_id"]="rotated-"+str(i)
        row["run_id"]="rotation-"+str(i)
        row["acquisition_nonce_sha256"]=h("new-nonce-"+str(i))
        new_claims[i]["controller"]=h("new-controller-"+str(i))
        new_claims[i]["signer"]=h("new-signer-"+str(i))
        changed["custody_ancestry_sha256"][i]=digest(new_claims[i])
    return changed,new_claims

def run(old,new,a,b):
    return audit(old,new,a,b,verifier=verify_mock)

class WitnessContinuityRUST113(unittest.TestCase):
    def case(self):
        temp,report,ancestries=fixture();self.addCleanup(temp.cleanup)
        return report,ancestries
    def history(self):
        report,anc=self.case()
        first=append([],report,anc)
        second=append(first,report,anc)
        return first,second,report,anc
    def signed_history(self):
        old,new,report,anc=self.history()
        return [old,new,signed(old,1),signed(new,2)]
    def reject_audit(self,mutation):
        parts=self.signed_history();mutation(parts)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            run(*parts)
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_SIGNED_WITNESS_CONTINUITY")
    def test_zero_head(self):
        self.assertEqual(validate([]),ZERO)
    def test_initial_append(self):
        old,_,_,_=self.history()
        self.assertEqual(old[0]["previous_sha256"],ZERO)
    def test_replay_determinism(self):
        report,anc=self.case()
        self.assertEqual(append([],report,anc),append([],report,anc))
    def test_history_is_append_only(self):
        old,new,_,_=self.history()
        self.assertEqual(new[:len(old)],old)
    def test_replayed_report_flagged(self):
        old,new,_,_=self.history()
        self.assertIn("REPLAYED_RUST112_REPORT",new[-1]["retained_conflicts"])
    def test_reused_witness_flagged(self):
        old,new,_,_=self.history()
        self.assertIn("REUSED_WITNESS_ID",new[-1]["retained_conflicts"])
    def test_reused_acquisition_flagged(self):
        old,new,_,_=self.history()
        self.assertIn("REUSED_ACQUISITION_RUN",new[-1]["retained_conflicts"])
    def test_replayed_nonce_flagged(self):
        old,new,_,_=self.history()
        self.assertIn("REPLAYED_ACQUISITION_NONCE",new[-1]["retained_conflicts"])
    def test_reused_payload_flagged(self):
        old,new,_,_=self.history()
        self.assertIn("REINTRODUCED_WITNESS_BYTES",new[-1]["retained_conflicts"])
    def test_reused_signature_flagged(self):
        old,new,_,_=self.history()
        self.assertIn("REUSED_SIGNATURE_RECEIPT",new[-1]["retained_conflicts"])
    def test_shared_network_after_rotation(self):
        report,anc=self.case()
        first=append([],report,anc)
        changed,new_anc=report_with_rotation(report,anc)
        second=append(first,changed,new_anc)
        self.assertIn("SHARED_NETWORK_ANCESTRY",second[-1]["retained_conflicts"])
    def test_shared_root_after_rotation(self):
        report,anc=self.case()
        first=append([],report,anc)
        changed,new_anc=report_with_rotation(report,anc)
        second=append(first,changed,new_anc)
        self.assertIn("SHARED_ROOT_ANCESTRY",second[-1]["retained_conflicts"])
    def test_signed_highwater_hold(self):
        result=run(*self.signed_history())
        self.assertEqual(result["status"],HOLD)
        self.assertFalse(result["independent_external_custody_verified"])
        self.assertFalse(result["release_authorized"])
    def test_signed_highwater_determinism(self):
        parts=self.signed_history()
        self.assertEqual(run(*parts),run(*parts))
    def test_rollback_rejected(self):
        self.reject_audit(lambda p:p.__setitem__(1,[]))
    def test_same_history_rejected(self):
        self.reject_audit(lambda p:p.__setitem__(1,p[0]))
    def test_old_observation_rewrite_rejected(self):
        self.reject_audit(lambda p:p[1][0]["observation"]["witnesses"][0].update(
            witness_id="forged"))
    def test_erased_conflict_rejected(self):
        self.reject_audit(lambda p:p[1][-1].update(retained_conflicts=[]))
    def test_wrong_history_digest_rejected(self):
        self.reject_audit(lambda p:p[3]["payload"].update(full_history_sha256="f"*64))
    def test_wrong_conflict_digest_rejected(self):
        self.reject_audit(lambda p:p[3]["payload"].update(all_conflicts_sha256="f"*64))
    def test_replayed_signer_rejected(self):
        self.reject_audit(lambda p:p[3].update(signer_pin=p[2]["signer_pin"]))
    def test_replayed_signature_nonce_rejected(self):
        self.reject_audit(lambda p:p[3].update(nonce_sha256=p[2]["nonce_sha256"]))
    def test_fake_signature_rejected(self):
        self.reject_audit(lambda p:p[3].update(signature="forged"))
    def test_custody_claim_promoted_rejected(self):
        report,anc=self.case()
        report["independent_external_custody_verified"]=True
        with self.assertRaises(ValueError):append([],report,anc)
    def test_unbound_ancestry_rejected(self):
        report,anc=self.case()
        anc[0]["network"]="f"*64
        with self.assertRaises(ValueError):append([],report,anc)
    def test_capacity_without_overwrite(self):
        import witness_continuity_rust113 as m
        old,_,report,anc=self.history()
        cap=m.MAX_ROWS
        try:
            m.MAX_ROWS=1
            with self.assertRaises(ValueError):append(old,report,anc)
        finally:m.MAX_ROWS=cap
        self.assertEqual(len(old),1)
    def test_no_input_mutation(self):
        report,anc=self.case()
        freeze=copy.deepcopy((report,anc))
        append([],report,anc)
        self.assertEqual((report,anc),freeze)

if __name__=="__main__":unittest.main()
