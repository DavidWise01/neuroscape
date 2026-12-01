#!/usr/bin/env python3
"""RUST-231 replay regression: sessions, pins, signatures, ancestry, and HOLD."""
import copy,base64,subprocess,unittest
from pathlib import Path
from publication_sessions_rust205 import digest
from reconcile_external_trace_rust175 import canonical
from test_inheritance_custody_rejoin_rust230 import RejoinCases
from inheritance_rejoin_sessions_rust231 import qualify,session_statement

class CrossSessionCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):RejoinCases.setUpClass()
    @classmethod
    def tearDownClass(cls):RejoinCases.tearDownClass()
    def setUp(self):
        self.base=RejoinCases("test_valid_rejoin_is_hold")
        self.base.setUp()
        b=self.base
        self.args=dict(rust229_args=b.args,rejoin_claims=b.claims,
                       external_rejoin_head=b.head,historical_rejoin_parent=b.parent)
        self.docs=[
            session_statement(1,"0"*64,b.head,b.base.base.head,"a"*64,"witness-2")]
        self.docs.append(session_statement(2,digest(self.docs[0]),b.head,
                            b.base.base.head,"b"*64,"witness-2"))
        self.sessions=[self.sign(d) for d in self.docs]
        self.highwater=digest(self.docs[-1])
        self.pins={str(i+1):digest(d) for i,d in enumerate(self.docs)}
    def tearDown(self):self.base.tearDown()
    def sign(self,doc):
        key,pub,_=self.base.base.base.base.keys[2]
        folder=Path(self.base.base.base.base.tmp.name)
        inp=folder/"rust231-input.bin";out=folder/"rust231-signature.bin"
        inp.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(key),
                        "-rawin","-in",str(inp),"-out",str(out)],
                       check=True,capture_output=True)
        return {"statement":copy.deepcopy(doc),"public_key_pem":pub,
                "signature_b64":base64.b64encode(out.read_bytes()).decode()}
    def check(self,consumed=()):
        return qualify(self.args,self.sessions,self.highwater,self.pins,consumed)
    def test_two_sessions_stay_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_RUST231_INDEPENDENT_CUSTODY_UNPROVEN")
        self.assertEqual(len(r["sessions"]),2)
    def test_no_recovery_or_activation(self):
        r=self.check();self.assertFalse(r["recovery_authorized"])
        self.assertEqual(r["active_successors"],[])
    def test_historical_truncation_detected(self):
        self.sessions.pop()
        self.assertEqual(self.check()["status"],"HOLD_RUST231_OUTSIDE_HIGHWATER_CONFLICT")
    def test_external_highwater_conflict(self):
        self.highwater="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST231_OUTSIDE_HIGHWATER_CONFLICT")
    def test_history_pin_conflict(self):
        self.pins["1"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST231_SESSION_PIN_CONFLICT")
    def test_missing_history_pin(self):
        self.pins.pop("1")
        self.assertEqual(self.check()["status"],"HOLD_RUST231_HISTORICAL_PIN_INCOMPLETE")
    def test_forged_signature(self):
        self.sessions[1]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_replayed_challenge(self):
        with self.assertRaisesRegex(ValueError,"RUST231_REPLAYED_CHALLENGE"):
            self.check(["a"*64])
    def test_reversed_sessions(self):
        self.sessions.reverse()
        with self.assertRaisesRegex(ValueError,"RUST231_SESSION_ANCESTRY_CONFLICT"):
            self.check()
    def test_retains_split_brain(self):
        changed=session_statement(2,digest(self.docs[0]),self.base.head,
                        "f"*64,"b"*64,"witness-2")
        self.sessions[1]=self.sign(changed)
        self.highwater=digest(changed);self.pins["2"]=self.highwater
        self.assertEqual(self.check()["status"],"HOLD_RUST231_SPLIT_BRAIN_HISTORY")
    def test_predecessor_conflict_holds(self):
        self.args["rust229_args"]["external_receipt_pins"]["witness-0"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST231_PREDECESSOR_CONFLICT")
    def test_wrong_rejoin_head_holds(self):
        changed=session_statement(2,digest(self.docs[0]),"f"*64,
                        self.base.base.base.head,"b"*64,"witness-2")
        self.sessions[1]=self.sign(changed)
        self.highwater=digest(changed);self.pins["2"]=self.highwater
        self.assertEqual(self.check()["status"],"HOLD_RUST231_SPLIT_BRAIN_HISTORY")
if __name__=="__main__":unittest.main()
