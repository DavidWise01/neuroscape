"""RUST-159 shared three-witness ledger decision parity oracle.

Decision-level parity only: not SHA-256 canonical-byte equivalence with the
whole RUST-157 ledger. Custody stays HOLD for all fixtures.
"""
from pathlib import Path
import unittest

FIXTURE=(Path(__file__).resolve().parents[1]/"neuroscape-core"/"tests"/
         "witness_ledger_parity_rust159.txt")

def base():
    return {
      "epoch":2,"head":"head-two","prior_head":"head-one",
      "retained":{"refusal-1","revocation-1","conflict-1"},
      "witnesses":[
          {"alias":"d","parent":"a","response":"response-d","nonce":"nonce-d","custody":False},
          {"alias":"e","parent":"b","response":"response-e","nonce":"nonce-e","custody":False},
          {"alias":"f","parent":"c","response":"response-f","nonce":"nonce-f","custody":False}],
    }

def decision(event):
    now=base()
    if event=="rollback":now["epoch"]=1
    elif event=="fork":now["prior_head"]="alternate-head"
    elif event=="erase":now["retained"]={"revocation-1"}
    elif event=="alias":now["witnesses"][0]["parent"]="other"
    elif event=="replay":now["witnesses"][0]["response"]="response-a"
    elif event=="nonce":now["witnesses"][0]["nonce"]="nonce-a"
    elif event=="false-custody":now["witnesses"][0]["custody"]=True
    elif event=="duplicate":now["witnesses"][1]["alias"]="d"
    elif event=="duplicate-nonce":now["witnesses"][1]["nonce"]="nonce-d"
    elif event=="copy":now["witnesses"][1]["response"]="response-d"
    elif event=="head":now["head"]="head-one"
    elif event!="growth":raise ValueError("unsupported scenario")
    flags={"INDEPENDENT_WITNESS_CUSTODY_UNVERIFIED"}
    accepted=True
    if now["epoch"]<=1:
        flags.add("SOURCE_EPOCH_NOT_ADVANCING");accepted=False
    if now["prior_head"]!="head-one":
        flags.add("SOURCE_PREFIX_FORK");accepted=False
    if now["head"]=="head-one":
        flags.add("REUSED_SOURCE_HEAD");accepted=False
    if not {"refusal-1","revocation-1"}.issubset(now["retained"]):
        flags.add("CONSERVATION_LOSS");accepted=False
    for index,prior in enumerate(("a","b","c")):
        w=now["witnesses"][index]
        if w["parent"]!=prior:
            flags.add("ALIAS_ANCESTRY_BROKEN");accepted=False
        if w["custody"]:
            flags.add("FALSE_INDEPENDENT_CUSTODY");accepted=False
        if w["response"] in ("response-a","response-b","response-c"):
            flags.add("REPLAYED_RESPONSE")
        if w["nonce"] in ("nonce-a","nonce-b","nonce-c"):
            flags.add("REPLAYED_NONCE")
    witnesses=now["witnesses"]
    if len({w["alias"] for w in witnesses})!=3:
        flags.add("DUPLICATE_ALIAS");accepted=False
    if len({w["nonce"] for w in witnesses})!=3:
        flags.add("DUPLICATE_NONCE");accepted=False
    if len({w["response"] for w in witnesses})!=3:
        flags.add("COPIED_RESPONSE")
    return accepted,flags

def vectors():
    items=[]
    for line in FIXTURE.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):continue
        columns=line.split("|")
        if len(columns)!=4:raise ValueError("fixture column count")
        scenario,accepted,flag,present=columns
        items.append((scenario,accepted=="1",flag,present=="1"))
    return items

class NativeLedgerParityRUST159(unittest.TestCase):
    def test_fixture_present(self):self.assertTrue(FIXTURE.is_file())
    def test_fixture_has_thirteen_vectors(self):self.assertEqual(len(vectors()),13)
    def test_native_and_python_decision_cases(self):
        for scenario,accepted,flag,present in vectors():
            with self.subTest(scenario=scenario,flag=flag):
                actual,flags=decision(scenario)
                self.assertEqual(actual,accepted)
                self.assertEqual(flag in flags,present)
    def test_all_evidence_only_hold(self):
        self.assertTrue(all("INDEPENDENT_WITNESS_CUSTODY_UNVERIFIED" in decision(x[0])[1]
                            for x in vectors()))
    def test_accepted_growth_no_release(self):
        accepted,flags=decision("growth")
        self.assertTrue(accepted)
        self.assertNotIn("RELEASE_AUTHORIZED",flags)
    def test_rollback_rejected(self):
        self.assertFalse(decision("rollback")[0])
    def test_source_fork_rejected(self):
        self.assertFalse(decision("fork")[0])
    def test_refusal_erasure_rejected(self):
        self.assertFalse(decision("erase")[0])
    def test_alias_ancestry_rejected(self):
        self.assertFalse(decision("alias")[0])
    def test_false_custody_rejected(self):
        self.assertFalse(decision("false-custody")[0])
    def test_response_replay_detected_under_rotation(self):
        self.assertIn("REPLAYED_RESPONSE",decision("replay")[1])
    def test_nonce_replay_detected_under_rotation(self):
        self.assertIn("REPLAYED_NONCE",decision("nonce")[1])
    def test_duplicate_alias_rejected(self):
        self.assertFalse(decision("duplicate")[0])
    def test_duplicate_nonce_rejected(self):
        self.assertFalse(decision("duplicate-nonce")[0])
    def test_copied_response_retained_without_authority(self):
        accepted,flags=decision("copy")
        self.assertTrue(accepted)
        self.assertIn("COPIED_RESPONSE",flags)
    def test_duplicate_source_head_rejected(self):
        self.assertFalse(decision("head")[0])
    def test_invalid_fixture_case_rejected(self):
        with self.assertRaises(ValueError):decision("unexpected")
if __name__=="__main__":unittest.main()
