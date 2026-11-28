#!/usr/bin/env python3
"""RUST-110: signed quarantine custody continuity across claimed execution runs.

Signed RUST-109 checkpoints bind locally verified RUST-108 history. Claims of
separate runs or custodians are not proof of independent external custody.
Conflicting branches are retained, never silently selected or released.
"""
import argparse
import json
from pathlib import Path

from external_floor_quarantine_rust108 import validate, hash_obj, need
from signed_quarantine_highwater_rust109 import verify_signed
from rotation_rust022 import verify_key_and_signature

DOMAIN = "NEUROSCAPE_RUST110_CROSS_RUN_QUARANTINE_V1"
HOLD = "HOLD_CROSS_RUN_QUARANTINE_CUSTODY_UNVERIFIED"
ZERO = "0" * 64
LIMIT = 1024
FIELDS = ("controller", "operator", "root", "acquisition")

def sha(s):
    need(isinstance(s, str) and len(s) == 64
         and all(c in "0123456789abcdef" for c in s),
         "lowercase SHA-256 required")
    return s

def observe(history, signed, claim, verifier=verify_key_and_signature):
    head = validate(history)
    payload, signature_receipt = verify_signed(history, signed, verifier)
    need(payload["head_sha256"] == head, "signed quarantine head mismatch")
    need(isinstance(claim, dict) and claim.get("phase") == "RUST-110"
         and claim.get("domain") == DOMAIN, "invalid cross-run claim")
    need(claim.get("signed_payload_sha256") == hash_obj(payload),
         "claimed signature payload digest changed")
    need(claim.get("run_id") and isinstance(claim["run_id"], str)
         and len(claim["run_id"]) <= 128, "run identity required")
    sha(claim.get("run_nonce_sha256"))
    custody = claim.get("custody")
    need(isinstance(custody, dict) and set(custody) == set(FIELDS),
         "complete run custody ancestry required")
    for k in FIELDS: sha(custody[k])
    need(claim.get("independent_custody_verified") is False
         and claim.get("release_authorized") is False
         and claim.get("fork_selected") is False, "unauthorized custody promotion")
    return {
        "run_id": claim["run_id"],
        "run_nonce_sha256": claim["run_nonce_sha256"],
        "custody": {k:custody[k] for k in FIELDS},
        "signed_payload_sha256": hash_obj(payload),
        "signature_receipt_sha256": signature_receipt,
        "signer_pin": payload["signer_pin"],
        "signed_nonce_sha256": payload["nonce_sha256"],
        "history_head_sha256": head,
        "history_sha256": payload["history_sha256"],
        "exclusions_sha256": payload["excluded_history_sha256"],
        "epoch_count": len(history),
        "historical_exclusions": [
            {"epoch": e["index"], "quarantine_reasons": e["quarantine_reasons"],
             "derived_conflicts": e["observation"]["derived_conflicts"]}
            for e in history],
    }

def correlations(history, candidate):
    reasons = set()
    for entry in history:
        prior = entry["observation"]
        for key, reason in (
            ("run_id", "REUSED_RUN_ID"),
            ("run_nonce_sha256", "REPLAYED_RUN_NONCE"),
            ("signed_payload_sha256", "REUSED_SIGNED_PAYLOAD"),
            ("signature_receipt_sha256", "REUSED_SIGNATURE_RECEIPT"),
            ("signed_nonce_sha256", "REPLAYED_SIGNED_NONCE"),
            ("signer_pin", "REUSED_SIGNER_PIN")):
            if prior[key] == candidate[key]:
                reasons.add(reason)
        for field in FIELDS:
            if prior["custody"][field] == candidate["custody"][field]:
                reasons.add("SHARED_" + field.upper() + "_ANCESTRY")
        if prior["epoch_count"] > candidate["epoch_count"]:
            reasons.add("STALE_REINTRODUCED_EPOCH")
        elif prior["epoch_count"] == candidate["epoch_count"]:
            if prior["history_head_sha256"] != candidate["history_head_sha256"]:
                reasons.add("CONFLICTING_HEAD_AT_SAME_EPOCH")
            else:
                reasons.add("REPEATED_HIGHWATER_AT_SAME_EPOCH")
        if (prior["epoch_count"] < candidate["epoch_count"]
                and prior["history_head_sha256"] == candidate["history_head_sha256"]):
            reasons.add("NONADVANCING_HEAD")
        if (prior["epoch_count"] == candidate["epoch_count"]
                and prior["exclusions_sha256"] != candidate["exclusions_sha256"]):
            reasons.add("CONFLICTING_EXCLUSIONS_AT_SAME_EPOCH")
    return sorted(reasons)

def validate_ledger(history):
    need(isinstance(history,list) and len(history)<=LIMIT,"bounded ledger invalid")
    head=ZERO
    for idx,entry in enumerate(history):
        need(isinstance(entry,dict)
             and set(entry)=={"domain","index","previous_sha256","observation",
                   "cross_run_conflicts","quarantine_retained",
                   "independent_external_custody_verified","fork_selected",
                   "release_authorized","recovery_authorized","entry_sha256"},
             "cross-run ledger schema invalid")
        core={k:v for k,v in entry.items() if k!="entry_sha256"}
        need(core["domain"]==DOMAIN and type(core["index"]) is int
             and core["index"]==idx and core["previous_sha256"]==head
             and entry["entry_sha256"]==hash_obj(core),"ledger predecessor rewritten")
        obs=entry["observation"]
        need(isinstance(obs,dict) and set(obs)=={"run_id","run_nonce_sha256",
             "custody","signed_payload_sha256","signature_receipt_sha256",
             "signer_pin","signed_nonce_sha256","history_head_sha256",
             "history_sha256","exclusions_sha256","epoch_count",
             "historical_exclusions"},"stored observation schema changed")
        need(isinstance(obs["run_id"],str) and 0<len(obs["run_id"])<=128,
             "stored run id invalid")
        for key in ("run_nonce_sha256","signed_payload_sha256",
                    "signature_receipt_sha256","signer_pin","signed_nonce_sha256",
                    "history_head_sha256","history_sha256","exclusions_sha256"):
            sha(obs[key])
        need(type(obs["epoch_count"]) is int and 0<obs["epoch_count"]<=LIMIT,
             "stored epoch count invalid")
        ancestry=obs["custody"]
        need(isinstance(ancestry,dict) and set(ancestry)==set(FIELDS),
             "stored custody ancestry invalid")
        for k in FIELDS:sha(ancestry[k])
        exclusions=obs["historical_exclusions"]
        need(isinstance(exclusions,list)
             and len(exclusions)==obs["epoch_count"],
             "historical exclusions count changed")
        for j,item in enumerate(exclusions):
            need(isinstance(item,dict)
                 and set(item)=={"epoch","quarantine_reasons","derived_conflicts"}
                 and type(item["epoch"]) is int and item["epoch"]==j,
                 "exclusion event missing or reordered")
            for k in ("quarantine_reasons","derived_conflicts"):
                values=item[k]
                need(isinstance(values,list) and values==sorted(set(values))
                     and all(isinstance(v,str) and 0<len(v)<128 for v in values),
                     "excluded reason invalid")
        need(entry["cross_run_conflicts"]==correlations(history[:idx],obs),
             "cross-run contradiction erased")
        need(entry["quarantine_retained"] is True
             and all(entry[k] is False for k in (
                "independent_external_custody_verified","fork_selected",
                "release_authorized","recovery_authorized")),
             "illegal custody or release authority")
        head=entry["entry_sha256"]
    return head

def append(ledger, history, signed, claim, verifier=verify_key_and_signature):
    head=validate_ledger(ledger)
    need(len(ledger)<LIMIT,"capacity reached; append refused")
    obs=observe(history,signed,claim,verifier)
    core={"domain":DOMAIN,"index":len(ledger),"previous_sha256":head,
          "observation":obs,"cross_run_conflicts":correlations(ledger,obs),
          "quarantine_retained":True,
          "independent_external_custody_verified":False,"fork_selected":False,
          "release_authorized":False,"recovery_authorized":False}
    output=ledger+[{**core,"entry_sha256":hash_obj(core)}]
    validate_ledger(output)
    return output

def audit(previous,current):
    old,new=validate_ledger(previous),validate_ledger(current)
    need(len(current)>len(previous) and current[:len(previous)]==previous,
         "cross-run ledger rollback or historical rewrite")
    return {"phase":"RUST-110","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":new,
            "run_count":len(current),
            "retained_conflicts":[{"run_index":e["index"],
               "reasons":e["cross_run_conflicts"]} for e in current
               if e["cross_run_conflicts"]],
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-110",
            "status":"HOLD_MISSING_CROSS_RUN_SIGNED_QUARANTINE_CUSTODY",
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--previous");p.add_argument("--current")
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    need(bool(args.previous)==bool(args.current),"partial custody history")
    if args.previous:
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=audit(load(args.previous),load(args.current))
    else:result=missing()
    target=Path(args.output);target.parent.mkdir(parents=True,exist_ok=True)
    with target.open("x",encoding="utf-8") as f:
        json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-110 HOLD: cross-run external custody unverified")

if __name__=="__main__":main()
