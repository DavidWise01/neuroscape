#!/usr/bin/env python3
"""RUST-235 replay, historical pin, consumption binding and rollback regression."""
import copy
import unittest
from publication_sessions_rust205 import digest
from test_inheritance_custody_issuance_rust234 import CustodyIssuanceCases
from inheritance_consumption_ledger_rust235 import consumption,qualify

class ConsumptionCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):CustodyIssuanceCases.setUpClass()
    @classmethod
    def tearDownClass(cls):CustodyIssuanceCases.tearDownClass()
    def setUp(self):
        self.base=CustodyIssuanceCases("test_valid_issuance_stays_hold")
        self.base.setUp()
        b=self.base
        self.args=dict(rust233_args=b.args,signed_issuances=b.signed,
                       issuer_key_roots=b.roots,frozen_issuance_pins=b.pins,
                       prior_issuance_pin=b.parent)
        self.ledger=[]
        parent="0"*64
        for i in range(3):
            doc=b.docs[i]
            entry=consumption(i+1,parent,digest(doc),
                              doc["challenge_sha256"],doc["custodian_id"])
            self.ledger.append(entry)
            parent=digest(entry)
        self.head=parent
        self.pins={str(i+1):digest(x) for i,x in enumerate(self.ledger)}
    def tearDown(self):self.base.tearDown()
    def check(self,preconsumed=()):
        return qualify(self.args,self.ledger,self.head,self.pins,
                       prior_consumed_challenges=preconsumed)
    def test_replay_stays_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_RUST235_DURABILITY_AND_CUSTODY_UNPROVEN")
        self.assertEqual(len(r["consumption_receipts"]),3)
    def test_no_recovery_or_activation(self):
        r=self.check()
        self.assertFalse(r["recovery_authorized"])
        self.assertEqual(r["active_successors"],[])
    def test_consumption_not_forgotten(self):
        with self.assertRaisesRegex(ValueError,"RUST235_CHALLENGE_ALREADY_CONSUMED"):
            self.check([self.ledger[0]["challenge_sha256"]])
    def test_duplicate_consumption_rejected(self):
        altered=copy.deepcopy(self.ledger[0])
        altered["sequence"]=2;altered["prior_receipt_sha256"]=digest(self.ledger[0])
        self.ledger[1]=altered
        with self.assertRaisesRegex(ValueError,"RUST235_CHALLENGE_ALREADY_CONSUMED"):
            self.check()
    def test_unknown_challenge_rejected(self):
        self.ledger[0]["challenge_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"RUST235_UNISSUED_CHALLENGE"):self.check()
    def test_wrong_issuance_binding_rejected(self):
        self.ledger[0]["issuance_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"RUST235_ISSUANCE_BINDING_CONFLICT"):
            self.check()
    def test_reversed_history_rejected(self):
        self.ledger.reverse()
        with self.assertRaisesRegex(ValueError,"RUST235_LEDGER_ANCESTRY_CONFLICT"):
            self.check()
    def test_outside_highwater_mismatch(self):
        self.head="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST235_EXTERNAL_HIGHWATER_CONFLICT")
    def test_truncated_history_mismatch(self):
        self.ledger.pop()
        self.assertEqual(self.check()["status"],"HOLD_RUST235_EXTERNAL_HIGHWATER_CONFLICT")
    def test_missing_frozen_pin(self):
        self.pins.pop("2")
        self.assertEqual(self.check()["status"],"HOLD_RUST235_INCOMPLETE_HISTORICAL_PINS")
    def test_rewritten_frozen_receipt(self):
        self.pins["1"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST235_REWRITTEN_HISTORICAL_RECEIPT")
    def test_non_consume_action_rejected(self):
        self.ledger[0]["action"]="RESET"
        with self.assertRaisesRegex(ValueError,"RUST235_INVALID_ACTION"):self.check()
    def test_predecessor_repin_retains_hold(self):
        self.args["frozen_issuance_pins"]["witness-0"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST235_PREDECESSOR_UNQUALIFIED")
if __name__=="__main__":unittest.main()
