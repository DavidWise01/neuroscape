"""RUST-131 signed witness issuance and acquisition replay regressions."""
import copy
import hashlib
import unittest
from rotation_rust022 import canonical
from test_witness_challenge_rust130 import sample,run as run130
from witness_acquisition_ledger_rust131 import (
    DOMAIN, ZERO, HOLD, append, checkpoint, audit, validate, missing)

def h(s):return hashlib.sha256(s.encode()).hexdigest()

def issued(report,round=0):
    output=[]
    for index,claim in enumerate(report["retained_claims"]):
        session="declared-session-%d-%d"%(round,index)
        issuer="local-issuer-%d"%(index)
        nonce=claim["challenge_nonce_sha256"]
        output.append({
            "session_id":session,"issuer_id":issuer,
            "challenge_nonce_sha256":nonce,
            "challenge_sha256":hashlib.sha256(canonical({
                "domain":DOMAIN,"session_id":session,"issuer_id":issuer,
                "challenge_nonce_sha256":nonce})).hexdigest(),
            "issuance_channel":"LOCAL_DECLARED",
            "independent_issuer_verified":False})
    return output

def fixture():
    temp,upstream=sample()
    report=run130(upstream)
    return temp,report

def signed(history,i):
    pin=h("rust131-signing-pin-"+str(i))
    nonce=h("rust131-signing-nonce-"+str(i))
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock",
            "signature":"signed:"+pin,
            "payload":checkpoint(history,pin,nonce)}

def mock(key,signature,pin,payload):
    if signature!="signed:"+pin:raise ValueError("rejected mock signature")
    return h(signature)

def check(parts):return audit(*parts,verifier=mock)

class WitnessAcquisitionLedgerRUST131(unittest.TestCase):
    def report(self):
        temp,report=fixture()
        self.addCleanup(temp.cleanup)
        return report
    def ledger(self):
        report=self.report()
        prev=append([],report,issued(report))
        now=append(prev,report,issued(report,1))
        return prev,now,report
    def signed_case(self):
        prev,now,_=self.ledger()
        return [prev,now,signed(prev,1),signed(now,2)]
    def reject(self,mutate):
        values=self.signed_case()
        mutate(values)
        with self.assertRaises((ValueError,KeyError,TypeError)):
            check(values)
    def test_missing_independent_acquisition_hold(self):
        self.assertEqual(missing()["status"],"HOLD_MISSING_INDEPENDENT_WITNESS_ACQUISITION")
    def test_initial_zero_head(self):
        self.assertEqual(validate([]),ZERO)
    def test_zero_predecessor(self):
        old,_,_=self.ledger()
        self.assertEqual(old[0]["previous_sha256"],ZERO)
    def test_strict_prefix_preservation(self):
        old,new,_=self.ledger()
        self.assertEqual(new[:len(old)],old)
    def test_replayed_witness_report_retained(self):
        _,new,_=self.ledger()
        self.assertIn("REPLAYED_WITNESS_REPORT",new[-1]["retained_conflicts"])
    def test_repeated_challenge_nonce_detected(self):
        _,new,_=self.ledger()
        self.assertIn("REPLAYED_ISSUED_CHALLENGE_NONCE",new[-1]["retained_conflicts"])
    def test_repeated_issuer_detected(self):
        _,new,_=self.ledger()
        self.assertIn("REUSED_ISSUER_ID",new[-1]["retained_conflicts"])
    def test_reintroduced_signed_bytes_detected(self):
        _,new,_=self.ledger()
        self.assertIn("REINTRODUCED_SIGNED_HIGHWATER_BYTES",new[-1]["retained_conflicts"])
    def test_reused_custodian_detected(self):
        _,new,_=self.ledger()
        self.assertIn("REUSED_CUSTODIAN_ID",new[-1]["retained_conflicts"])
    def test_reused_retrieval_detected(self):
        _,new,_=self.ledger()
        self.assertIn("REUSED_RETRIEVAL_ID",new[-1]["retained_conflicts"])
    def test_shared_ancestry_detected(self):
        _,new,_=self.ledger()
        self.assertIn("REUSED_CUSTODY_ANCESTRY",new[-1]["retained_conflicts"])
    def test_stale_head_preserved(self):
        old,_,_=self.ledger()
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",old[0]["retained_conflicts"])
    def test_fork_conflict_preserved(self):
        old,_,_=self.ledger()
        self.assertIn("DIFFERENT_SIGNED_FORK_CONTINUITY_HEADS",
                      old[0]["retained_conflicts"])
    def test_rotated_identity_not_independence(self):
        old,new,report=self.ledger()
        changed=copy.deepcopy(report)
        for i,item in enumerate(changed["retained_claims"]):
            item["custodian_id"]="rotated-%d"%i
            item["retrieval_id"]="new-retrieval-%d"%i
            item["acquisition_nonce_sha256"]=h("rotated-acquisition-%d"%i)
        next_ledger=append(new,changed,issued(changed,2))
        self.assertIn("REUSED_CUSTODY_ANCESTRY",next_ledger[-1]["retained_conflicts"])
    def test_issuance_nonce_binding_mismatch_rejected(self):
        report=self.report();rows=issued(report)
        rows[0]["challenge_nonce_sha256"]=h("unissued")
        with self.assertRaises(ValueError):append([],report,rows)
    def test_issuance_commitment_forgery_rejected(self):
        report=self.report();rows=issued(report)
        rows[0]["challenge_sha256"]="f"*64
        with self.assertRaises(ValueError):append([],report,rows)
    def test_claimed_independent_issuer_rejected(self):
        report=self.report();rows=issued(report)
        rows[0]["independent_issuer_verified"]=True
        with self.assertRaises(ValueError):append([],report,rows)
    def test_external_issuance_self_claim_rejected(self):
        report=self.report();rows=issued(report)
        rows[0]["issuance_channel"]="EXTERNAL_VERIFIED"
        with self.assertRaises(ValueError):append([],report,rows)
    def test_missing_second_issuance_rejected(self):
        report=self.report();rows=issued(report)
        rows.pop()
        with self.assertRaises(ValueError):append([],report,rows)
    def test_common_session_detected(self):
        report=self.report();rows=issued(report)
        rows[1]["session_id"]=rows[0]["session_id"]
        rows[1]["challenge_sha256"]=hashlib.sha256(canonical({
            "domain":DOMAIN,"session_id":rows[1]["session_id"],
            "issuer_id":rows[1]["issuer_id"],
            "challenge_nonce_sha256":rows[1]["challenge_nonce_sha256"]})).hexdigest()
        result=append([],report,rows)
        self.assertIn("COMMON_DECLARED_ACQUISITION_SESSION",result[-1]["retained_conflicts"])
    def test_signed_checkpoint_remains_hold(self):
        result=check(self.signed_case())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["challenge_replay_history_retained"])
        self.assertFalse(result["witness_independence_proven"])
        self.assertFalse(result["release_authorized"])
    def test_deterministic_history(self):
        report=self.report();self.assertEqual(append([],report,issued(report)),
                                              append([],report,issued(report)))
    def test_deterministic_audit(self):
        parts=self.signed_case();self.assertEqual(check(parts),check(parts))
    def test_rollback_rejected(self):
        self.reject(lambda p:p.__setitem__(1,[]))
    def test_nonadvance_rejected(self):
        self.reject(lambda p:p.__setitem__(1,p[0]))
    def test_prior_row_rewrite_rejected(self):
        self.reject(lambda p:p[1][0]["observation"]["claims"][0].update(custodian_id="rewritten"))
    def test_prior_issuance_rewrite_rejected(self):
        self.reject(lambda p:p[1][0]["observation"]["issued"][0].update(session_id="rewritten"))
    def test_historical_conflict_erasure_rejected(self):
        self.reject(lambda p:p[1][0]["retained_conflicts"].clear())
    def test_current_conflict_erasure_rejected(self):
        self.reject(lambda p:p[1][-1]["retained_conflicts"].clear())
    def test_bad_old_signature_rejected(self):
        self.reject(lambda p:p[2].update(signature="forged"))
    def test_bad_new_signature_rejected(self):
        self.reject(lambda p:p[3].update(signature="forged"))
    def test_signed_history_digest_forgery_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(history_sha256="f"*64))
    def test_signed_conflict_digest_forgery_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(retained_conflicts_sha256="f"*64))
    def test_signing_pin_replay_rejected(self):
        self.reject(lambda p:p[3].update(signer_pin=p[2]["signer_pin"]))
    def test_signing_nonce_replay_rejected(self):
        self.reject(lambda p:p[3].update(nonce_sha256=p[2]["nonce_sha256"]))
    def test_false_witness_independence_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(witness_independence_proven=True))
    def test_false_release_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(release_authorized=True))
    def test_false_fork_election_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(fork_selected=True))
    def test_false_upstream_independence_rejected(self):
        report=self.report();report["witness_independence_proven"]=True
        with self.assertRaises(ValueError):append([],report,issued(report))
    def test_removed_upstream_fork_rejected(self):
        report=self.report()
        report["retained_conflicts"].remove("DIFFERENT_SIGNED_FORK_CONTINUITY_HEADS")
        with self.assertRaises(ValueError):append([],report,issued(report))
    def test_bounded_capacity_blocks_without_overwrite(self):
        import witness_acquisition_ledger_rust131 as module
        old,_,report=self.ledger()
        limit=module.CAP
        try:
            module.CAP=1
            with self.assertRaises(ValueError):append(old,report,issued(report,2))
        finally:module.CAP=limit
        self.assertEqual(len(old),1)
    def test_no_input_mutation(self):
        old,_,report=self.ledger()
        rows=issued(report,3)
        frozen=copy.deepcopy((old,report,rows))
        append(old,report,rows)
        self.assertEqual((old,report,rows),frozen)

if __name__=="__main__":unittest.main()
