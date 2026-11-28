import copy
import hashlib
import unittest
from test_cross_run_quarantine_rust110 import sample, add
from signed_cross_run_highwater_rust111 import (
    checkpoint, audit, competing, missing, HOLD)

def h(s): return hashlib.sha256(s.encode()).hexdigest()

def signature(history,i):
    pin=h("rust111-signer-"+str(i))
    nonce=h("rust111-nonce-"+str(i))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mocked-public-key",
            "signature":"signed:"+pin,
            "payload":checkpoint(history,pin,nonce)}

def verify_mock(pub,sig,pin,payload):
    if sig!="signed:"+pin: raise ValueError("invalid signature")
    return h(sig)

def fixture():
    temp,old,new,s1,s2,c1,c2=sample()
    first=add([],old,s1,c1)
    second=add(first,new,s2,c2)
    return temp,[first,second,signature(first,1),signature(second,2)]

def run(p):return audit(*p,verifier=verify_mock)

class SignedCrossRunHighwaterRUST111(unittest.TestCase):
    def case(self):
        tmp,p=fixture();self.addCleanup(tmp.cleanup)
        return p
    def reject(self,mutation):
        parts=self.case()
        mutation(parts)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            run(parts)
    def test_missing_hold(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_SIGNED_CROSS_RUN_HIGHWATER")
    def test_signed_history_hold(self):
        result=run(self.case())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["historic_exclusions_retained"])
        for field in ("independent_external_custody_verified",
                      "global_latest_authenticated","fork_selected",
                      "release_authorized","recovery_authorized",
                      "live_gameplay_authorized"):
            self.assertFalse(result[field])
    def test_deterministic_replay(self):
        p=self.case();self.assertEqual(run(p),run(p))
    def test_reject_empty_previous(self):
        self.reject(lambda p:p.__setitem__(0,[]))
    def test_reject_same_history(self):
        self.reject(lambda p:p.__setitem__(1,p[0]))
    def test_reject_history_rollback(self):
        self.reject(lambda p:p.__setitem__(1,[]))
    def test_reject_old_run_rewrite(self):
        self.reject(lambda p:p[1][0]["observation"].update(run_id="rewritten"))
    def test_reject_erased_conflict(self):
        def mutate(p):
            p[1].append(copy.deepcopy(p[1][-1]))
            p[1][-1]["cross_run_conflicts"]=[]
        self.reject(mutate)
    def test_reject_removed_exclusion(self):
        self.reject(lambda p:p[1][-1]["observation"]["historical_exclusions"].pop())
    def test_reject_old_head(self):
        self.reject(lambda p:p[2]["payload"].update(head_sha256="f"*64))
    def test_reject_new_head(self):
        self.reject(lambda p:p[3]["payload"].update(head_sha256="f"*64))
    def test_reject_rewritten_history_digest(self):
        self.reject(lambda p:p[3]["payload"].update(history_sha256="f"*64))
    def test_reject_rewritten_conflict_digest(self):
        self.reject(lambda p:p[3]["payload"].update(preserved_conflicts_sha256="f"*64))
    def test_reject_replayed_nonce(self):
        self.reject(lambda p:p[3].update(nonce_sha256=p[2]["nonce_sha256"]))
    def test_reject_reused_signer(self):
        self.reject(lambda p:p[3].update(signer_pin=p[2]["signer_pin"]))
    def test_reject_prior_signature_forgery(self):
        self.reject(lambda p:p[2].update(signature="tampered"))
    def test_reject_new_signature_forgery(self):
        self.reject(lambda p:p[3].update(signature="tampered"))
    def test_reject_release_forgery(self):
        self.reject(lambda p:p[3]["payload"].update(release_authorized=True))
    def test_reject_custody_forgery(self):
        self.reject(lambda p:p[3]["payload"].update(
            independent_external_custody_verified=True))
    def test_reject_global_latest_forgery(self):
        self.reject(lambda p:p[3]["payload"].update(global_latest_authenticated=True))
    def test_reject_fork_selection(self):
        self.reject(lambda p:p[3]["payload"].update(fork_selected=True))
    def test_competing_claims_retained(self):
        p=self.case()
        out=competing(p[1],signature(p[1],3),signature(p[1],4),
                      verifier=verify_mock)
        self.assertEqual(len(out["preserved_claims"]),2)
        self.assertFalse(out["fork_selected"])
    def test_competing_identity_replay_rejected(self):
        p=self.case();one=signature(p[1],3)
        with self.assertRaises(ValueError):
            competing(p[1],one,copy.deepcopy(one),verifier=verify_mock)
    def test_no_input_mutation(self):
        p=self.case();saved=copy.deepcopy(p)
        run(p);self.assertEqual(p,saved)

if __name__=="__main__":unittest.main()
