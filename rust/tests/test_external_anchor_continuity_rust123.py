"""RUST-123 external anchor fork retention and signed continuity regressions."""
import copy
import hashlib
import unittest
from test_external_custody_anchor_rust122 import sample,run as run122
from external_anchor_continuity_rust123 import (
    append,validate,checkpoint,audit,missing,HOLD,ZERO)

def h(s):return hashlib.sha256(s.encode()).hexdigest()

def fixture():
    temp,args=sample()
    return temp,run122(args)

def sign(ledger,i):
    pin=h("rust123-signer-"+str(i))
    nonce=h("rust123-nonce-"+str(i))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock","signature":"signed:"+pin,
            "payload":checkpoint(ledger,pin,nonce)}

def mock(pub,signature,pin,payload):
    if signature!="signed:"+pin:raise ValueError("invalid mock signature")
    return h(signature)

def run(items):return audit(*items,verifier=mock)

class ExternalAnchorContinuityRUST123(unittest.TestCase):
    def case(self):
        temp,report=fixture()
        self.addCleanup(temp.cleanup)
        return report
    def history(self):
        report=self.case()
        old=append([],report)
        new=append(old,report)
        return old,new,report
    def signed_case(self):
        old,new,_=self.history()
        return [old,new,sign(old,1),sign(new,2)]
    def reject(self,modify):
        args=self.signed_case()
        modify(args)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            run(args)
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_SIGNED_EXTERNAL_ANCHOR_CONTINUITY")
    def test_zero_history_head(self):
        self.assertEqual(validate([]),ZERO)
    def test_first_entry_binds_zero(self):
        old,_,_=self.history()
        self.assertEqual(old[0]["previous_sha256"],ZERO)
    def test_immutable_prefix(self):
        old,new,_=self.history()
        self.assertEqual(new[:len(old)],old)
    def test_source_stale_head_retained(self):
        old,_,_=self.history()
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",old[0]["retained_conflicts"])
    def test_source_fork_retained(self):
        old,_,_=self.history()
        self.assertIn("COMPETING_OBSERVED_HIGHWATER_HEADS",
                      old[0]["retained_conflicts"])
    def test_replayed_anchor_report(self):
        _,new,_=self.history()
        self.assertIn("REPLAYED_EXTERNAL_ANCHOR_REPORT",
                      new[1]["retained_conflicts"])
    def test_reused_ancestry(self):
        _,new,_=self.history()
        self.assertIn("REUSED_CUSTODY_ANCESTRY",new[1]["retained_conflicts"])
    def test_reused_custodian(self):
        _,new,_=self.history()
        self.assertIn("REUSED_CUSTODIAN_ID",new[1]["retained_conflicts"])
    def test_reused_retrieval(self):
        _,new,_=self.history()
        self.assertIn("REUSED_RETRIEVAL_ID",new[1]["retained_conflicts"])
    def test_replayed_acquisition_nonce(self):
        _,new,_=self.history()
        self.assertIn("REPLAYED_ACQUISITION_NONCE",new[1]["retained_conflicts"])
    def test_reintroduced_signed_bytes(self):
        _,new,_=self.history()
        self.assertIn("REINTRODUCED_SIGNED_ANCHOR_BYTES",
                      new[1]["retained_conflicts"])
    def test_reused_signature_receipt(self):
        _,new,_=self.history()
        self.assertIn("REUSED_SIGNATURE_RECEIPT",new[1]["retained_conflicts"])
    def test_reused_signing_pin(self):
        _,new,_=self.history()
        self.assertIn("REUSED_SIGNER_PIN",new[1]["retained_conflicts"])
    def test_replayed_signed_nonce(self):
        _,new,_=self.history()
        self.assertIn("REPLAYED_SIGNED_NONCE",new[1]["retained_conflicts"])
    def test_rotated_identity_preserves_ancestry_conflict(self):
        old,new,report=self.history()
        changed=copy.deepcopy(report)
        for i,row in enumerate(changed["retained_copies"]):
            row["custodian_id"]="rotated-"+str(i)
            row["retrieval_id"]="rotated-retrieval-"+str(i)
            row["acquisition_nonce_sha256"]=h("new-acquisition-"+str(i))
        newer=append(new,changed)
        self.assertIn("REUSED_CUSTODY_ANCESTRY",
                      newer[-1]["retained_conflicts"])
    def test_locally_signed_audit_stays_hold(self):
        result=run(self.signed_case())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["fork_evidence_retained"])
        self.assertFalse(result["independent_external_custody_verified"])
        self.assertFalse(result["release_authorized"])
    def test_deterministic_append(self):
        old,_,report=self.history()
        self.assertEqual(append(old,report),append(old,report))
    def test_deterministic_audit(self):
        args=self.signed_case()
        self.assertEqual(run(args),run(args))
    def test_rollback_rejected(self):
        self.reject(lambda args:args.__setitem__(1,[]))
    def test_nonadvance_rejected(self):
        self.reject(lambda args:args.__setitem__(1,args[0]))
    def test_prior_history_rewrite_rejected(self):
        self.reject(lambda args:args[1][0]["observation"]["copies"][0].update(
            custodian_id="rewritten"))
    def test_prior_fork_erase_rejected(self):
        self.reject(lambda args:args[1][0]["retained_conflicts"].clear())
    def test_new_fork_erase_rejected(self):
        self.reject(lambda args:args[1][-1]["retained_conflicts"].clear())
    def test_new_signature_forgery_rejected(self):
        self.reject(lambda args:args[3].update(signature="forged"))
    def test_prior_signature_forgery_rejected(self):
        self.reject(lambda args:args[2].update(signature="forged"))
    def test_signed_history_forgery_rejected(self):
        self.reject(lambda args:args[3]["payload"].update(history_sha256="f"*64))
    def test_signed_forks_forgery_rejected(self):
        self.reject(lambda args:args[3]["payload"].update(all_forks_sha256="f"*64))
    def test_signer_reuse_rejected(self):
        self.reject(lambda args:args[3].update(signer_pin=args[2]["signer_pin"]))
    def test_signed_nonce_replay_rejected(self):
        self.reject(lambda args:args[3].update(nonce_sha256=args[2]["nonce_sha256"]))
    def test_custody_authority_forgery_rejected(self):
        self.reject(lambda args:args[3]["payload"].update(
            independent_external_custody_verified=True))
    def test_release_forgery_rejected(self):
        self.reject(lambda args:args[3]["payload"].update(release_authorized=True))
    def test_false_upstream_authority_rejected(self):
        report=self.case()
        report["release_authorized"]=True
        with self.assertRaises(ValueError):append([],report)
    def test_erased_upstream_fork_rejected(self):
        report=self.case()
        report["retained_conflicts"].remove("COMPETING_OBSERVED_HIGHWATER_HEADS")
        with self.assertRaises(ValueError):append([],report)
    def test_full_capacity_rejected_without_overwrite(self):
        import external_anchor_continuity_rust123 as m
        old,_,report=self.history()
        original=m.LIMIT
        try:
            m.LIMIT=1
            with self.assertRaises(ValueError):append(old,report)
        finally:m.LIMIT=original
        self.assertEqual(len(old),1)
    def test_no_mutation(self):
        old,_,report=self.history()
        frozen=copy.deepcopy((old,report))
        append(old,report)
        self.assertEqual((old,report),frozen)

if __name__=="__main__":unittest.main()
