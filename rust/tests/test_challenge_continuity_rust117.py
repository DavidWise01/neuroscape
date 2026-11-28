import copy
import hashlib
import unittest

from test_custody_challenge_rust116 import example, run as run116
from challenge_continuity_rust117 import (
    append, validate, checkpoint, audit, missing, digest, HOLD, ZERO)

def h(v):return hashlib.sha256(v.encode()).hexdigest()

def fixture():
    tmp,parts=example()
    report=run116(parts)
    ancestries=[copy.deepcopy(r["ancestry"]) for r in parts[3]]
    return tmp,report,ancestries

def sign(ledger,i):
    pin,nonce=h("rust117-signer-"+str(i)),h("rust117-nonce-"+str(i))
    return {"signer_pin":pin,"nonce_sha256":nonce,
            "public_key":"mock","signature":"signed:"+pin,
            "payload":checkpoint(ledger,pin,nonce)}

def mock(key,sig,pin,payload):
    if sig!="signed:"+pin:raise ValueError("bad signature")
    return h(sig)

def check(parts):return audit(*parts,verifier=mock)

class ChallengeContinuityRUST117(unittest.TestCase):
    def case(self):
        tmp,report,ancestries=fixture()
        self.addCleanup(tmp.cleanup)
        return report,ancestries
    def ledger(self):
        report,anc=self.case()
        old=append([],report,anc)
        new=append(old,report,anc)
        return old,new,report,anc
    def signed_case(self):
        old,new,_,_=self.ledger()
        return [old,new,sign(old,1),sign(new,2)]
    def reject(self,mutation):
        parts=self.signed_case()
        mutation(parts)
        with self.assertRaises((ValueError,TypeError,KeyError)):
            check(parts)
    def test_missing_evidence_holds(self):
        self.assertEqual(missing()["status"],
                         "HOLD_MISSING_SIGNED_CHALLENGE_CONTINUITY")
    def test_empty_ledger_head(self):
        self.assertEqual(validate([]),ZERO)
    def test_first_event_binds_zero(self):
        old,_,_,_=self.ledger()
        self.assertEqual(old[0]["previous_sha256"],ZERO)
    def test_append_preserves_prefix(self):
        old,new,_,_=self.ledger()
        self.assertEqual(new[:len(old)],old)
    def test_replayed_source_report_retained(self):
        _,new,_,_=self.ledger()
        self.assertIn("REPLAYED_CHALLENGE_REPORT",new[1]["retained_conflicts"])
    def test_replayed_nonce_retained(self):
        _,new,_,_=self.ledger()
        self.assertIn("REPLAYED_CHALLENGE_NONCE",new[1]["retained_conflicts"])
    def test_reintroduced_challenge_retained(self):
        _,new,_,_=self.ledger()
        self.assertIn("REINTRODUCED_CHALLENGE",new[1]["retained_conflicts"])
    def test_reused_custodian_pin_retained(self):
        _,new,_,_=self.ledger()
        self.assertIn("REUSED_CUSTODIAN_SIGNING_PIN",
                      new[1]["retained_conflicts"])
    def test_reintroduced_signed_highwater_retained(self):
        _,new,_,_=self.ledger()
        self.assertIn("REINTRODUCED_SIGNED_HIGHWATER",
                      new[1]["retained_conflicts"])
    def test_shared_controller_ancestry(self):self.shared("controller")
    def test_shared_operator_ancestry(self):self.shared("operator")
    def test_shared_root_ancestry(self):self.shared("root")
    def test_shared_network_ancestry(self):self.shared("network")
    def test_shared_acquisition_ancestry(self):self.shared("acquisition")
    def shared(self,k):
        _,new,_,_=self.ledger()
        self.assertIn("SHARED_"+k.upper()+"_ANCESTRY",
                      new[1]["retained_conflicts"])
    def test_rotated_identity_shared_root_detected(self):
        old,new,report,anc=self.ledger()
        changed=copy.deepcopy(report)
        lineage=copy.deepcopy(anc)
        for i,row in enumerate(changed["responses"]):
            row["custodian_pin"]=h("rotated-custodian-"+str(i))
            row["challenge_nonce_sha256"]=h("rotated-challenge-"+str(i))
            row["signature_receipt_sha256"]=h("rotated-receipt-"+str(i))
            lineage[i]["controller"]=h("rotated-controller-"+str(i))
            lineage[i]["operator"]=h("rotated-operator-"+str(i))
            lineage[i]["acquisition"]=h("rotated-acquisition-"+str(i))
            changed["ancestry_sha256"][i]=digest(lineage[i])
        third=append(new,changed,lineage)
        self.assertIn("SHARED_ROOT_ANCESTRY",third[-1]["retained_conflicts"])
        self.assertIn("SHARED_NETWORK_ANCESTRY",third[-1]["retained_conflicts"])
    def test_signed_highwater_hold(self):
        result=check(self.signed_case())
        self.assertEqual(result["status"],HOLD)
        self.assertTrue(result["quarantine_retained"])
        self.assertFalse(result["independent_external_custody_verified"])
        self.assertFalse(result["release_authorized"])
    def test_deterministic_replay(self):
        p=self.signed_case()
        self.assertEqual(check(p),check(p))
    def test_rollback_rejected(self):
        self.reject(lambda p:p.__setitem__(1,[]))
    def test_identical_successor_rejected(self):
        self.reject(lambda p:p.__setitem__(1,p[0]))
    def test_history_rewrite_rejected(self):
        self.reject(lambda p:p[1][0]["observation"]["responses"][0].update(
            custodian_pin="f"*64))
    def test_conflict_erase_rejected(self):
        self.reject(lambda p:p[1][-1].update(retained_conflicts=[]))
    def test_signature_forgery_rejected(self):
        self.reject(lambda p:p[3].update(signature="forged"))
    def test_signature_nonce_replay_rejected(self):
        self.reject(lambda p:p[3].update(nonce_sha256=p[2]["nonce_sha256"]))
    def test_signer_reuse_rejected(self):
        self.reject(lambda p:p[3].update(signer_pin=p[2]["signer_pin"]))
    def test_history_digest_forgery_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(history_sha256="f"*64))
    def test_conflict_digest_forgery_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(
            retained_conflicts_sha256="f"*64))
    def test_release_forgery_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(release_authorized=True))
    def test_custody_forgery_rejected(self):
        self.reject(lambda p:p[3]["payload"].update(
            independent_external_custody_verified=True))
    def test_unbound_ancestry_rejected(self):
        report,anc=self.case()
        anc[0]["network"]="f"*64
        with self.assertRaises(ValueError):append([],report,anc)
    def test_false_source_authority_rejected(self):
        report,anc=self.case()
        report["release_authorized"]=True
        with self.assertRaises(ValueError):append([],report,anc)
    def test_capacity_preserves_records(self):
        import challenge_continuity_rust117 as m
        old,_,report,anc=self.ledger()
        limit=m.LIMIT
        try:
            m.LIMIT=1
            with self.assertRaises(ValueError):append(old,report,anc)
        finally:m.LIMIT=limit
        self.assertEqual(len(old),1)
    def test_no_mutation(self):
        old,_,report,anc=self.ledger()
        prior=copy.deepcopy((old,report,anc))
        append(old,report,anc)
        self.assertEqual((old,report,anc),prior)

if __name__=="__main__":unittest.main()
