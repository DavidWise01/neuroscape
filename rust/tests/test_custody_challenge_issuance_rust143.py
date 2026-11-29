"""RUST-143 adversarial custody challenge issuance and replay regressions."""
import copy
import hashlib
import unittest
from test_highwater_custody_continuity_rust142 import sample as sample142
from highwater_custody_continuity_rust142 import checkpoint as checkpoint142
from custody_challenge_issuance_rust143 import (
    DOMAIN,HOLD,DIMENSIONS,ZERO,issue,bind_response,append,checkpoint,
    validate,audit,missing,digest)

def h(value):return hashlib.sha256(value.encode()).hexdigest()

def signed_source(history,index):
    pin=h("rust143-source-signer-"+str(index))
    nonce=h("rust143-source-nonce-"+str(index))
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock",
            "signature":"signed:"+pin,
            "payload":checkpoint142(history,pin,nonce)}

def signed(history,index):
    pin=h("rust143-signing-pin-"+str(index))
    nonce=h("rust143-signing-nonce-"+str(index))
    return {"signer_pin":pin,"nonce_sha256":nonce,"public_key":"mock",
            "signature":"signed:"+pin,
            "payload":checkpoint(history,pin,nonce)}

def mock(key,signature,pin,payload):
    if signature!="signed:"+pin:raise ValueError("mock signature verification failed")
    return h(signature)

def requests(index=0):
    return [{"witness_id":"witness-"+str(i),
             "issuer_id":"issuer-"+str(i),
             "session_id":"session-%d-%d"%(index,i),
             "nonce_sha256":h("challenge-%d-%d"%(index,i)),
             "source_ancestry":{dimension:h(dimension+"-"+str(i))
                                for dimension in DIMENSIONS}}
            for i in range(3)]

def response(source_head,row):
    return {"issuance_sha256":row["issuance_sha256"],
            "signed_source_head_sha256":source_head,
            "response_sha256":digest({
                "domain":DOMAIN,"issuance_sha256":row["issuance_sha256"],
                "signed_source_head_sha256":source_head}),
            "origin":"CLAIMANT_SUPPLIED",
            "independent_acquisition_verified":False}

def sample():
    previous,current,upstream=sample142()
    source=current
    source_head=upstream["current_head_sha256"] # not used as RUST-142 ledger head
    rows=issue(source,requests())
    prior=append([],source,signed_source(source,1),rows,source_verifier=mock)
    second_rows=issue(source,requests(1))
    latest=append(prior,source,signed_source(source,1),second_rows,
                  source_verifier=mock)
    return prior,latest,source,rows

def evaluate(items):return audit(*items,verifier=mock)

class CustodyChallengeIssuanceRUST143(unittest.TestCase):
    def bundle(self):
        prev,current,_,_=sample()
        return [prev,current,signed(prev,1),signed(current,2)]
    def reject(self,change):
        args=self.bundle();change(args)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            evaluate(args)
    def test_missing_evidence_holds(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_INDEPENDENT_CUSTODY_CHALLENGE")
    def test_empty_chain_zero(self):
        self.assertEqual(validate([]),ZERO)
    def test_exact_three_challenges(self):
        _,_,source,rows=sample()
        self.assertEqual(len(rows),3)
        self.assertEqual(len({r["issuance_sha256"] for r in rows}),3)
    def test_initial_predecessor_zero(self):
        prev,_,_,_=sample();self.assertEqual(prev[0]["previous_sha256"],ZERO)
    def test_immutable_prefix_retained(self):
        prev,current,_,_=sample();self.assertEqual(current[:len(prev)],prev)
    def test_unanswered_state_explicit(self):
        _,_,_,rows=sample()
        self.assertTrue(all(r["response_origin"]=="NOT_OBSERVED" for r in rows))
    def test_claimant_response_bound_to_issuance(self):
        _,_,source,rows=sample()
        head=__import__("highwater_custody_continuity_rust142").validate(source)
        item=bind_response(head,rows[0],response(head,rows[0]))
        self.assertEqual(item["response_origin"],"CLAIMANT_SUPPLIED")
        self.assertFalse(item["independent_acquisition_verified"])
    def test_repeated_response_rejected(self):
        _,_,source,rows=sample()
        head=__import__("highwater_custody_continuity_rust142").validate(source)
        item=bind_response(head,rows[0],response(head,rows[0]))
        with self.assertRaises(ValueError):
            bind_response(head,item,response(head,item))
    def test_wrong_challenge_response_rejected(self):
        _,_,source,rows=sample()
        head=__import__("highwater_custody_continuity_rust142").validate(source)
        with self.assertRaises(ValueError):
            bind_response(head,rows[0],response(head,rows[1]))
    def test_forged_response_digest_rejected(self):
        _,_,source,rows=sample()
        head=__import__("highwater_custody_continuity_rust142").validate(source)
        bad=response(head,rows[0]);bad["response_sha256"]="f"*64
        with self.assertRaises(ValueError):bind_response(head,rows[0],bad)
    def test_false_external_response_rejected(self):
        _,_,source,rows=sample()
        head=__import__("highwater_custody_continuity_rust142").validate(source)
        bad=response(head,rows[0]);bad["origin"]="EXTERNALLY_AUTHENTICATED"
        with self.assertRaises(ValueError):bind_response(head,rows[0],bad)
    def test_false_response_independence_rejected(self):
        _,_,source,rows=sample()
        head=__import__("highwater_custody_continuity_rust142").validate(source)
        bad=response(head,rows[0]);bad["independent_acquisition_verified"]=True
        with self.assertRaises(ValueError):bind_response(head,rows[0],bad)
    def test_duplicate_signer_source_still_detected(self):
        _,current,_,_=sample()
        self.assertIn("REUSED_SOURCE_SIGNER",current[-1]["retained_conflicts"])
    def test_replayed_source_signature_receipt_detected(self):
        _,current,_,_=sample()
        self.assertIn("REUSED_SOURCE_SIGNATURE_RECEIPT",
                      current[-1]["retained_conflicts"])
    def test_repeated_source_highwater_detected(self):
        _,current,_,_=sample()
        self.assertIn("REPLAYED_SIGNED_CUSTODY_HIGHWATER",
                      current[-1]["retained_conflicts"])
    def test_shared_source_ancestry_detected(self):
        _,current,_,_=sample()
        self.assertIn("SHARED_ROOT_ANCESTRY",current[-1]["retained_conflicts"])
    def test_reused_issuer_detected(self):
        _,current,_,_=sample()
        self.assertIn("SHARED_CHALLENGE_ISSUER",current[-1]["retained_conflicts"])
    def test_reused_witness_id_detected(self):
        _,current,_,_=sample()
        self.assertIn("REUSED_WITNESS_ID",current[-1]["retained_conflicts"])
    def test_replayed_nonce_detected(self):
        _,current,source,_=sample()
        earlier=current
        replay=append(earlier,source,signed_source(source,1),
                      issue(source,requests()),source_verifier=mock)
        self.assertIn("REPLAYED_CHALLENGE_NONCE",replay[-1]["retained_conflicts"])
    def test_session_replay_detected(self):
        _,current,source,_=sample()
        replay=append(current,source,signed_source(source,1),
                      issue(source,requests()),source_verifier=mock)
        self.assertIn("REUSED_ACQUISITION_SESSION",replay[-1]["retained_conflicts"])
    def test_issuance_replay_detected(self):
        _,current,source,_=sample()
        replay=append(current,source,signed_source(source,1),
                      issue(source,requests()),source_verifier=mock)
        self.assertIn("REPLAYED_ISSUANCE_COMMITMENT",
                      replay[-1]["retained_conflicts"])
    def test_failed_source_signature_rejected(self):
        _,current,source,rows=sample()
        bad=signed_source(source,1);bad["signature"]="forged"
        with self.assertRaises(ValueError):
            append(current,source,bad,rows,source_verifier=mock)
    def test_issuance_hash_forgery_rejected(self):
        _,current,source,rows=sample()
        rows[0]["issuance_sha256"]="f"*64
        with self.assertRaises(ValueError):
            append(current,source,signed_source(source,1),rows,
                   source_verifier=mock)
    def test_missing_third_witness_rejected(self):
        _,current,source,rows=sample()
        with self.assertRaises(ValueError):
            append(current,source,signed_source(source,1),rows[:2],
                   source_verifier=mock)
    def test_false_independent_witness_rejected(self):
        _,current,source,rows=sample()
        rows[0]["independent_acquisition_verified"]=True
        with self.assertRaises(ValueError):
            append(current,source,signed_source(source,1),rows,
                   source_verifier=mock)
    def test_signed_audit_remains_hold(self):
        result=evaluate(self.bundle())
        self.assertEqual(result["status"],HOLD)
        self.assertEqual(result["independently_authenticated_witnesses"],0)
        self.assertFalse(result["release_authorized"])
    def test_checkpoint_conflicts_retained(self):
        self.assertTrue(evaluate(self.bundle())["issued_challenges_retained"])
    def test_deterministic_audit(self):
        b=self.bundle();self.assertEqual(evaluate(b),evaluate(b))
    def test_reject_rollback(self):
        self.reject(lambda a:a.__setitem__(1,[]))
    def test_reject_nonadvancing_history(self):
        self.reject(lambda a:a.__setitem__(1,a[0]))
    def test_reject_historical_issuance_rewrite(self):
        self.reject(lambda a:a[1][0]["observation"]["challenges"][0].update(
            issuer_id="rewritten"))
    def test_reject_historical_conflict_erasure(self):
        self.reject(lambda a:a[1][-1]["retained_conflicts"].clear())
    def test_reject_signature_forgery(self):
        self.reject(lambda a:a[3].update(signature="forged"))
    def test_reject_signed_history_rewrite(self):
        self.reject(lambda a:a[3]["payload"].update(history_sha256="f"*64))
    def test_reject_signed_conflict_rewrite(self):
        self.reject(lambda a:a[3]["payload"].update(retained_conflicts_sha256="f"*64))
    def test_reject_signer_replay(self):
        self.reject(lambda a:a[3].update(signer_pin=a[2]["signer_pin"]))
    def test_reject_nonce_replay(self):
        self.reject(lambda a:a[3].update(nonce_sha256=a[2]["nonce_sha256"]))
    def test_reject_false_fork_authority(self):
        self.reject(lambda a:a[3]["payload"].update(fork_selected=True))
    def test_reject_false_custody_authority(self):
        self.reject(lambda a:a[3]["payload"].update(
            independent_external_custody_verified=True))
    def test_capacity_never_overwrites(self):
        import custody_challenge_issuance_rust143 as mod
        prev,_,source,rows=sample()
        saved=mod.CAP
        try:
            mod.CAP=1
            with self.assertRaises(ValueError):
                append(prev,source,signed_source(source,1),rows,
                       source_verifier=mock)
        finally:mod.CAP=saved
    def test_no_input_mutation(self):
        prev,current,source,rows=sample()
        frozen=copy.deepcopy((current,source,rows))
        append(current,source,signed_source(source,1),rows,
               source_verifier=mock)
        self.assertEqual((current,source,rows),frozen)

if __name__=="__main__":unittest.main()
