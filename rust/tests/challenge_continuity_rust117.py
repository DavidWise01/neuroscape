#!/usr/bin/env python3
"""RUST-117: immutable cross-epoch custody challenge evidence, signed highwater.

RUST-116 source reports are locally verified HOLD observations; claimed witness
ancestry does not establish independent custody. No record grants authority.
"""
import argparse
import hashlib
import json
from pathlib import Path
from century_source_freeze_rust100 import canonical
from operator_continuity_rust105 import need
from rotation_rust022 import verify_key_and_signature

DOMAIN="NEUROSCAPE_RUST117_CHALLENGE_CONTINUITY_V1"
SOURCE="NEUROSCAPE_RUST116_CUSTODY_CHALLENGE_V1"
SOURCE_HOLD="HOLD_CUSTODY_CHALLENGE_EXTERNAL_INDEPENDENCE_UNVERIFIED"
HOLD="HOLD_CHALLENGE_CONTINUITY_INDEPENDENCE_UNVERIFIED"
ZERO="0"*64
LIMIT=1024
FIELDS=("controller","operator","root","network","acquisition")
RESPONSE_FIELDS=("custodian_pin","challenge_nonce_sha256","challenge_sha256",
                 "highwater_sha256","history_head_sha256","history_sha256",
                 "conflicts_sha256","epoch_count","signature_receipt_sha256")

def digest(data):
    return hashlib.sha256(canonical(data)).hexdigest()

def sha(v):
    need(isinstance(v,str) and len(v)==64 and
         all(c in "0123456789abcdef" for c in v),
         "lowercase SHA-256 required")
    return v

def pair_check(report, ancestries):
    need(isinstance(report,dict) and report.get("domain")==SOURCE
         and report.get("phase")=="RUST-116"
         and report.get("status")==SOURCE_HOLD
         and report.get("challenge_signatures_locally_verified") is True,
         "RUST-116 signed challenge HOLD evidence required")
    for f in ("independent_external_custody_verified",
              "globally_authenticated_latest","fork_selected",
              "recovery_authorized","release_authorized",
              "live_gameplay_authorized"):
        need(report.get(f) is False,"unearned source authority")
    old=sha(report.get("previous_head_sha256"))
    new=sha(report.get("current_head_sha256"))
    need(old!=new,"source must contain distinct predecessor/successor")
    responses=report.get("responses")
    pins=report.get("ancestry_sha256")
    conflicts=report.get("retained_conflicts")
    need(isinstance(responses,list) and len(responses)==2
         and isinstance(pins,list) and len(pins)==2
         and isinstance(ancestries,list) and len(ancestries)==2,
         "two challenge responses and ancestry records required")
    need(isinstance(conflicts,list) and conflicts==sorted(set(conflicts))
         and all(isinstance(s,str) and 0<len(s)<128 for s in conflicts),
         "upstream challenge conflicts invalid")
    rows=[]
    for i,(response,ancestry) in enumerate(zip(responses,ancestries)):
        need(isinstance(response,dict) and set(response)==set(RESPONSE_FIELDS),
             "challenge response schema changed")
        need(isinstance(ancestry,dict) and set(ancestry)==set(FIELDS),
             "custody ancestry incomplete")
        for key in FIELDS:sha(ancestry[key])
        need(digest(ancestry)==sha(pins[i]),"custody ancestry digest mismatch")
        for field in RESPONSE_FIELDS:
            if field=="epoch_count":
                need(type(response[field]) is int and 0<response[field]<=LIMIT,
                     "invalid challenge epoch count")
            else:sha(response[field])
        need(response["history_head_sha256"]==(old if i==0 else new),
             "challenge response head changed")
        rows.append({**{field:response[field] for field in RESPONSE_FIELDS},
                     "ancestry":{field:ancestry[field] for field in FIELDS}})
    return {"source_report_sha256":digest(report),
            "previous_head_sha256":old,"current_head_sha256":new,
            "responses":rows,"upstream_conflicts":list(conflicts)}

def correlations(previous, obs):
    reasons=set(obs["upstream_conflicts"])
    for e in previous:
        old=e["observation"]
        if obs["source_report_sha256"]==old["source_report_sha256"]:
            reasons.add("REPLAYED_CHALLENGE_REPORT")
        if obs["current_head_sha256"]!=old["current_head_sha256"]:
            reasons.add("UNVERIFIED_CROSS_EPOCH_HIGHWATER_ORDER")
        if obs["current_head_sha256"]==old["previous_head_sha256"]:
            reasons.add("REINTRODUCED_PREVIOUS_HEAD")
        for a in old["responses"]:
            for b in obs["responses"]:
                for field,label in (
                    ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                    ("challenge_sha256","REINTRODUCED_CHALLENGE"),
                    ("highwater_sha256","REINTRODUCED_SIGNED_HIGHWATER"),
                    ("custodian_pin","REUSED_CUSTODIAN_SIGNING_PIN"),
                    ("signature_receipt_sha256","REUSED_CHALLENGE_SIGNATURE")):
                    if a[field]==b[field]:reasons.add(label)
                for field in FIELDS:
                    if a["ancestry"][field]==b["ancestry"][field]:
                        reasons.add("SHARED_"+field.upper()+"_ANCESTRY")
                if b["epoch_count"]<a["epoch_count"]:
                    reasons.add("STALE_CHALLENGE_EPOCH")
                if (b["epoch_count"]==a["epoch_count"]
                    and b["history_head_sha256"]!=a["history_head_sha256"]):
                    reasons.add("CONFLICTING_HEAD_AT_SAME_EPOCH")
    return sorted(reasons)

def validate(ledger):
    need(isinstance(ledger,list) and len(ledger)<=LIMIT,
         "bounded challenge ledger required")
    head=ZERO
    for i,e in enumerate(ledger):
        need(isinstance(e,dict) and set(e)=={"domain","index","previous_sha256",
             "observation","retained_conflicts","authority_hold","entry_sha256"},
             "challenge continuity schema invalid")
        core={k:v for k,v in e.items() if k!="entry_sha256"}
        need(e["domain"]==DOMAIN and type(e["index"]) is int and e["index"]==i
             and e["previous_sha256"]==head
             and sha(e["entry_sha256"])==digest(core),
             "challenge hash chain rewritten")
        obs=e["observation"]
        need(isinstance(obs,dict) and set(obs)=={
            "source_report_sha256","previous_head_sha256","current_head_sha256",
            "responses","upstream_conflicts"},"stored observation schema invalid")
        for field in ("source_report_sha256","previous_head_sha256",
                      "current_head_sha256"):sha(obs[field])
        need(obs["previous_head_sha256"]!=obs["current_head_sha256"],
             "invalid previous/current highwater heads")
        responses=obs["responses"]
        need(isinstance(responses,list) and len(responses)==2,
             "historic response pair missing")
        for idx,r in enumerate(responses):
            need(isinstance(r,dict) and
                 set(r)==set(RESPONSE_FIELDS)|{"ancestry"},
                 "stored challenge response shape changed")
            for field in RESPONSE_FIELDS:
                if field=="epoch_count":
                    need(type(r[field]) is int and 0<r[field]<=LIMIT,
                         "stored epoch invalid")
                else:sha(r[field])
            need(r["history_head_sha256"]==(
                obs["previous_head_sha256"] if idx==0 else
                obs["current_head_sha256"]), "stored response head mismatch")
            ancestry=r["ancestry"]
            need(isinstance(ancestry,dict) and set(ancestry)==set(FIELDS),
                 "stored custody ancestry invalid")
            for field in FIELDS:sha(ancestry[field])
        conflicts=obs["upstream_conflicts"]
        need(isinstance(conflicts,list) and conflicts==sorted(set(conflicts))
             and all(isinstance(s,str) and 0<len(s)<128 for s in conflicts),
             "historical source conflicts malformed")
        need(e["retained_conflicts"]==correlations(ledger[:i],obs),
             "historical challenge conflict erased")
        need(e["authority_hold"] is True,"unearned challenge authority")
        head=e["entry_sha256"]
    return head

def append(ledger,report,ancestries):
    head=validate(ledger)
    need(len(ledger)<LIMIT,"capacity exhausted without overwrite")
    obs=pair_check(report,ancestries)
    core={"domain":DOMAIN,"index":len(ledger),"previous_sha256":head,
          "observation":obs,"retained_conflicts":correlations(ledger,obs),
          "authority_hold":True}
    result=ledger+[{**core,"entry_sha256":digest(core)}]
    validate(result)
    return result

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(bool(history),"signed history cannot be empty")
    return {"phase":"RUST-117","domain":DOMAIN,
            "epoch_count":len(history),"head_sha256":head,
            "history_sha256":digest(history),
            "retained_conflicts_sha256":digest([
                {"index":e["index"],"conflicts":e["retained_conflicts"]}
                for e in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed challenge highwater required")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed challenge history differs")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def audit(previous,current,old_signed,new_signed,
          verifier=verify_key_and_signature):
    old=validate(previous);new=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "challenge history rollback or altered ancestor")
    first,receipt_a=verify_signed(previous,old_signed,verifier)
    last,receipt_b=verify_signed(current,new_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==old,
         "signed challenge predecessor link broken")
    need(first["signer_pin"]!=last["signer_pin"]
         and first["nonce_sha256"]!=last["nonce_sha256"],
         "replayed signer or signed nonce")
    return {"phase":"RUST-117","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":new,
            "previous_signature_receipt_sha256":receipt_a,
            "current_signature_receipt_sha256":receipt_b,
            "history_sha256":last["history_sha256"],
            "retained_conflicts_sha256":last["retained_conflicts_sha256"],
            "quarantine_retained":True,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-117",
            "status":"HOLD_MISSING_SIGNED_CHALLENGE_CONTINUITY",
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for key in ("previous","current","previous-signed","current-signed"):
        p.add_argument("--"+key)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    a=p.parse_args()
    files=(a.previous,a.current,a.previous_signed,a.current_signed)
    need(all(files) or not any(files),"partial signed challenge continuity evidence")
    if all(files):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=audit(load(a.previous),load(a.current),
                     load(a.previous_signed),load(a.current_signed))
    else:result=missing()
    path=Path(a.output);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("x",encoding="utf-8") as f:
        json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not a.allow_hold_record:
        raise SystemExit("RUST-117 HOLD: independent custody unverified")
if __name__=="__main__":main()
