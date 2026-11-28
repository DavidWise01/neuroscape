"""RUST-125 signed fork history continuity regression cases."""
import copy
import hashlib
import unittest
from test_signed_fork_custody_audit_rust124 import sample,run as run124
from durable_signed_fork_audit_rust125 import (
    append,validate,checkpoint,audit,missing,HOLD,ZERO)

def h(text):return hashlib.sha256(text.encode()).hexdigest()

def fixture():
    temp,args=sample()
    return temp,run124(args)

def signed(ledger,n):
    pin=h("rust125-signer-"+str(n))
    nonce=h("rust125-nonce-"+str(n))
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock",
            "signature":"signed:"+pin,
            "payload":checkpoint(ledger,pin,nonce)}

def verify_mock(public_key,signature,pin,payload):
    if signature!="signed:"+pin:raise ValueError("invalid mock signature")
    return h(signature)

def run(args):return audit(*args,verifier=verify_mock)

class DurableSignedForkRUST125(unittest.TestCase):
    def case(self):
        temp,report=fixture()
        self.addCleanup(temp.cleanup)
        return report
    def ledger(self):
        report=self.case()
        old=append([],report)
        new=append(old,report)
        return old,new,report
    def signed_case(self):
        old,new,_=self.ledger()
        return [old,new,signed(old,1),signed(new,2)]
    def reject(self,change):
        parts=self.signed_case()
        change(parts)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            run(parts)
    def test_missing_evidence_holds(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_SIGNED_FORK_CUSTODY_CONTINUITY")
    def test_zero_head(self):
        self.assertEqual(validate([]),ZERO)
    def test_first_entry_zero_predecessor(self):
        old,_,_=self.ledger()
        self.assertEqual(old[0]["previous_sha256"],ZERO)
    def test_append_preserves_history(self):
        old,new,_=self.ledger()
        self.assertEqual(old,new[:len(old)])
    def test_source_stale_predecessor_retained(self):
        old,_,_=self.ledger()
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",old[0]["retained_conflicts"])
    def test_source_competing_head_retained(self):
        old,_,_=self.ledger()
        self.assertIn("COMPETING_SIGNED_FORK_HEADS",old[0]["retained_conflicts"])
    def test_replayed_signed_fork_report(self):
        _,new,_=self.ledger()
        self.assertIn("REPLAYED_SIGNED_FORK_AUDIT",new[-1]["retained_conflicts"])
    def test_reused_custodian_ancestry(self):
        _,new,_=self.ledger()
        self.assertIn("REUSED_CUSTODY_ANCESTRY",new[-1]["retained_conflicts"])
    def test_reused_custodian_id(self):
        _,new,_=self.ledger()
        self.assertIn("REUSED_CUSTODIAN_ID",new[-1]["retained_conflicts"])
    def test_reused_retrieval_id(self):
        _,new,_=self.ledger()
        self.assertIn("REUSED_RETRIEVAL_ID",new[-1]["retained_conflicts"])
    def test_replayed_acquisition_nonce(self):
        _,new,_=self.ledger()
        self.assertIn("REPLAYED_ACQUISITION_NONCE",new[-1]["retained_conflicts"])
    def test_reintroduced_signed_fork_bytes(self):
        _,new,_=self.ledger()
        self.assertIn("REINTRODUCED_SIGNED_FORK_BYTES",new[-1]["retained_conflicts"])
    def test_reused_signature_receipt(self):
        _,new,_=self.ledger()
        self.assertIn("REUSED_SIGNATURE_RECEIPT",new[-1]["retained_conflicts"])
    def test_reused_signer_pin(self):
        _,new,_=self.ledger()
        self.assertIn("REUSED_SIGNER_PIN",new[-1]["retained_conflicts"])
    def test_replayed_signed_nonce(self):
        _,new,_=self.ledger()
        self.assertIn("REPLAYED_SIGNED_NONCE",new[-1]["retained_conflicts"])
    def test_rotated_custodian_ids_do_not_erase_ancestry(self):
        old,new,report=self.ledger()
        rotated=copy.deepcopy(report)
        for i,claim in enumerate(rotated["retained_claims"]):
            claim["custodian_id"]="rotation-"+str(i)
            claim["retrieval_id"]="retrieval-rotation-"+str(i)
            claim["acquisition_nonce_sha256"]=h("rotation-nonce-"+str(i))
        later=append(new,rotated)
        self.assertIn("REUSED_CUSTODY_ANCESTRY",later[-1]["retained_conflicts"])
    def test_signed_checkpoint_still_hold(self):
        result=run(self.signed_case())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["fork_history_retained"])
        self.assertFalse(result["release_authorized"])
        self.assertFalse(result["independent_external_custody_verified"])
    def test_deterministic_replay(self):
        parts=self.signed_case()
        self.assertEqual(run(parts),run(parts))
    def test_deterministic_append(self):
        old,_,report=self.ledger()
        self.assertEqual(append(old,report),append(old,report))
    def test_rollback_rejected(self):
        self.reject(lambda p:p.__setitem__(1,[]))
    def test_same_history_rejected(self):
        self.reject(lambda p:p.__setitem__(1,p[0]))
    def test_prior_row_rewrite_rejected(self):
        self.reject(lambda p:p[1][0]["observation"]["claims"][0].update(
            custodian_id="tampered"))
    def test_prior_conflicts_erasure_rejected(self):
        self.reject(lambda p:p[1][0]["retained_conflicts"].clear())
    def test_current_conflicts_erasure_rejected(self):
        self.reject(lambda p:p[1][-1]["retained_conflicts"].clear())
    def test_forged_new_signature_rejected(self):
        self.reject(lambda p:p[3].update(signature="forged"))
    def test_forged_old_signature_rejected(self):
        self.reject(lambda p:p[2].update(signature="forged"))
    def test_signed_history_tamper_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(history_sha256="f"*64))
    def test_signed_conflicts_tamper_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(all_conflicts_sha256="f"*64))
    def test_signer_replay_rejected(self):
        self.reject(lambda p:p[3].update(signer_pin=p[2]["signer_pin"]))
    def test_nonce_replay_rejected(self):
        self.reject(lambda p:p[3].update(nonce_sha256=p[2]["nonce_sha256"]))
    def test_false_custody_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(
            independent_external_custody_verified=True))
    def test_false_release_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(release_authorized=True))
    def test_false_fork_winner_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(fork_selected=True))
    def test_false_upstream_authority_rejected(self):
        report=self.case()
        report["release_authorized"]=True
        with self.assertRaises(ValueError):append([],report)
    def test_upstream_fork_erasure_rejected(self):
        report=self.case()
        report["retained_conflicts"].remove("COMPETING_SIGNED_FORK_HEADS")
        with self.assertRaises(ValueError):append([],report)
    def test_bounded_capacity_no_overwrite(self):
        import durable_signed_fork_audit_rust125 as module
        old,_,report=self.ledger()
        original=module.CAP
        try:
            module.CAP=1
            with self.assertRaises(ValueError):append(old,report)
        finally:module.CAP=original
        self.assertEqual(len(old),1)
    def test_inputs_unchanged(self):
        old,_,report=self.ledger()
        before=copy.deepcopy((old,report))
        append(old,report)
        self.assertEqual((old,report),before)

if __name__=="__main__":
    unittest.main()
