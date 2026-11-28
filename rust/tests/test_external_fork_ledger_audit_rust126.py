"""RUST-126 signed external fork ledger regression tests."""
import base64
import copy
import hashlib
import unittest
from rotation_rust022 import canonical
from test_durable_signed_fork_audit_rust125 import fixture,signed,verify_mock
from durable_signed_fork_audit_rust125 import append
from external_fork_ledger_audit_rust126 import assess,missing,DOMAIN,HOLD

def h(v):return hashlib.sha256(v.encode()).hexdigest()

def sample():
    temp,report=fixture()
    previous=append([],report)
    current=append(previous,report)
    claims=[]
    for i,history in enumerate((previous,current)):
        record=signed(history,i+1)
        raw=canonical(record["payload"])
        claims.append({
            "domain":DOMAIN,"signed_highwater":record,
            "payload_base64":base64.b64encode(raw).decode(),
            "payload_sha256":hashlib.sha256(raw).hexdigest(),
            "custodian_id":"custodian-"+str(i),
            "retrieval_id":"retrieval-"+str(i),
            "acquisition_nonce_sha256":h("acquisition-"+str(i)),
            "custody_ancestry":{key:h(key+"-"+str(i)) for key in (
                "controller","signer","root","network","acquisition")},
            "independent_custody_verified":False,
            "fork_selected":False,"release_authorized":False})
    return temp,[previous,current,claims]

def run(args):return assess(*args,verifier=verify_mock)

class ExternalForkLedgerAuditRUST126(unittest.TestCase):
    def case(self):
        temp,args=sample()
        self.addCleanup(temp.cleanup)
        return args
    def reject(self,mutate):
        args=self.case()
        mutate(args)
        with self.assertRaises((ValueError,KeyError,TypeError)):
            run(args)
    def test_missing_is_hold(self):
        self.assertEqual(missing()["status"],"HOLD_MISSING_EXTERNAL_SIGNED_FORK_LEDGER")
    def test_verified_bytes_are_not_independent_custody(self):
        result=run(self.case())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["locally_verified_signed_byte_parity"])
        self.assertFalse(result["independent_external_custody_verified"])
        self.assertFalse(result["release_authorized"])
    def test_deterministic(self):
        p=self.case()
        self.assertEqual(run(p),run(p))
    def test_stale_predecessor_retained(self):
        self.assertIn("STALE_PREDECESSOR_HIGHWATER",run(self.case())["retained_conflicts"])
    def test_fork_heads_retained(self):
        self.assertIn("DIFFERENT_SIGNED_FORK_LEDGER_HEADS",run(self.case())["retained_conflicts"])
    def test_divergent_conflict_digest_retained(self):
        self.assertIn("DIFFERENT_RETAINED_FORK_CONFLICTS",run(self.case())["retained_conflicts"])
    def repeated(self,key,label):
        p=self.case()
        p[2][1][key]=p[2][0][key]
        self.assertIn(label,run(p)["retained_conflicts"])
    def test_reused_custodian_id(self):self.repeated("custodian_id","REUSED_CUSTODIAN_ID")
    def test_reused_retrieval_id(self):self.repeated("retrieval_id","REUSED_RETRIEVAL_ID")
    def test_replayed_acquisition_nonce(self):self.repeated("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE")
    def ancestry(self,key):
        p=self.case()
        p[2][1]["custody_ancestry"][key]=p[2][0]["custody_ancestry"][key]
        self.assertIn("SHARED_"+key.upper()+"_ANCESTRY",run(p)["retained_conflicts"])
    def test_shared_controller(self):self.ancestry("controller")
    def test_shared_signer(self):self.ancestry("signer")
    def test_shared_root(self):self.ancestry("root")
    def test_shared_network(self):self.ancestry("network")
    def test_shared_acquisition(self):self.ancestry("acquisition")
    def test_invalid_base64(self):
        self.reject(lambda p:p[2][0].update(payload_base64="*bad*"))
    def test_substituted_bytes(self):
        self.reject(lambda p:p[2][0].update(
            payload_base64=base64.b64encode(b"substituted").decode()))
    def test_wrong_payload_digest(self):
        self.reject(lambda p:p[2][0].update(payload_sha256="f"*64))
    def test_signature_forgery(self):
        self.reject(lambda p:p[2][1]["signed_highwater"].update(signature="wrong"))
    def test_signed_history_forgery(self):
        self.reject(lambda p:p[2][1]["signed_highwater"]["payload"].update(
            history_sha256="f"*64))
    def test_signed_conflicts_forgery(self):
        self.reject(lambda p:p[2][1]["signed_highwater"]["payload"].update(
            all_conflicts_sha256="f"*64))
    def test_signed_head_forgery(self):
        self.reject(lambda p:p[2][1]["signed_highwater"]["payload"].update(head_sha256="f"*64))
    def test_history_rollback(self):
        self.reject(lambda p:p[1].pop())
    def test_history_rewrite(self):
        self.reject(lambda p:p[1][0]["observation"]["claims"][0].update(custodian_id="wrong"))
    def test_history_conflict_erasure(self):
        self.reject(lambda p:p[1][-1]["retained_conflicts"].clear())
    def test_missing_claim(self):
        self.reject(lambda p:p[2].pop())
    def test_missing_ancestry(self):
        self.reject(lambda p:p[2][0]["custody_ancestry"].pop("network"))
    def test_false_custody(self):
        self.reject(lambda p:p[2][0].update(independent_custody_verified=True))
    def test_false_fork_selection(self):
        self.reject(lambda p:p[2][0].update(fork_selected=True))
    def test_false_release(self):
        self.reject(lambda p:p[2][1].update(release_authorized=True))
    def test_inputs_unchanged(self):
        p=self.case()
        before=copy.deepcopy(p)
        run(p)
        self.assertEqual(p,before)

if __name__=="__main__":
    unittest.main()
