#!/usr/bin/env python3
"""RUST-156 cross-epoch conservation witness challenge continuity.

Consumes immutable RUST-155 signed conservation highwaters; three claimant
witnesses challenge the same source prefix. Identity rotation never erases
old replay or fork ancestry. A local signed receipt is not external custody.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical,verify_key_and_signature
from operator_continuity_rust105 import need
from signed_conservation_highwater_rust155 import validate as validate155,verify_signed as verify155

DOMAIN="NEUROSCAPE_RUST156_WITNESS_CONSERVATION_CONTINUITY_V1"
HOLD="HOLD_SIGNED_WITNESS_CONTINUITY_EXTERNAL_CUSTODY_UNVERIFIED"
ZERO="0"*64
CAP=1024
CATEGORIES=("rejected_claims","revocation_roots","ancestry_roots","conflict_flags","source_heads")
RECORD_KEYS={"witness_id","custodian_id","acquisition_session_id",
 "challenge_nonce_sha256","response_sha256","source_head_sha256",
 "source_history_sha256","source_epoch_count","inventory_sha256",
 "rejected_claims_sha256","revocation_roots_sha256","ancestry_roots_sha256",
 "conflict_flags_sha256","external_provenance_verified","independent_custody_verified",
 "fork_selected","release_authorized"}

def digest(value):return hashlib.sha256(canonical(value)).hexdigest()
def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(ch in "0123456789abcdef" for ch in value),
         "lowercase sha256 required")
    return value
def ident(value):
    need(isinstance(value,str) and 0<len(value)<=128,"bounded identifier required")
    return value

def source_observation(source,signed,verifier):
    validate155(source)
    need(bool(source),"source must be nonempty")
    payload,receipt=verify155(source,signed,verifier)
    need(payload["head_sha256"]==source[-1]["entry_sha256"]
         and payload["independently_authenticated_witnesses"]==0
         and payload["fork_selected"] is False,
         "source independently promoted without proof")
    latest=source[-1]["observation"]
    return {"source_head_sha256":payload["head_sha256"],
            "source_history_sha256":payload["history_sha256"],
            "signed_receipt_sha256":sha(receipt),
            "source_epoch_count":latest["source_epoch_count"],
            "inventory_sha256":digest(latest["retained"]),
            "retained_sha256":dict(latest["retained_sha256"]),
            "source_claims_sha256":latest["retained_sha256"]["rejected_claims"]}

def challenge(source_view,slot,session):
    body={"source_head_sha256":source_view["source_head_sha256"],
          "source_history_sha256":source_view["source_history_sha256"],
          "inventory_sha256":source_view["inventory_sha256"],
          "nonce":digest({"slot":slot,"session":session,"domain":DOMAIN})}
    return {"witness_id":"claimant-witness-"+str(slot),
            "custodian_id":"claimant-custodian-"+str(slot),
            "acquisition_session_id":session+"-"+str(slot),
            "challenge_nonce_sha256":body["nonce"],
            "response_sha256":digest(body),
            "source_head_sha256":body["source_head_sha256"],
            "source_history_sha256":body["source_history_sha256"],
            "source_epoch_count":source_view["source_epoch_count"],
            "inventory_sha256":body["inventory_sha256"],
            "rejected_claims_sha256":source_view["retained_sha256"]["rejected_claims"],
            "revocation_roots_sha256":source_view["retained_sha256"]["revocation_roots"],
            "ancestry_roots_sha256":source_view["retained_sha256"]["ancestry_roots"],
            "conflict_flags_sha256":source_view["retained_sha256"]["conflict_flags"],
            "external_provenance_verified":False,
            "independent_custody_verified":False,
            "fork_selected":False,
            "release_authorized":False}

def inspect(item,view):
    need(isinstance(item,dict) and set(item)==RECORD_KEYS,
         "witness continuity schema invalid")
    for key in ("witness_id","custodian_id","acquisition_session_id"):ident(item[key])
    for key in RECORD_KEYS:
        if key.endswith("_sha256"):sha(item[key])
    need(type(item["source_epoch_count"]) is int
         and item["source_epoch_count"]>0,"invalid source epoch")
    for key in ("external_provenance_verified","independent_custody_verified",
                "fork_selected","release_authorized"):
        need(item[key] is False,"false independent witness authority")
    for key in ("source_head_sha256","source_history_sha256",
                "source_epoch_count","inventory_sha256"):
        need(item[key]==view[key],"source checkpoint mismatch")
    for category,name in (
        ("rejected_claims","rejected_claims_sha256"),
        ("revocation_roots","revocation_roots_sha256"),
        ("ancestry_roots","ancestry_roots_sha256"),
        ("conflict_flags","conflict_flags_sha256")):
        need(item[name]==view["retained_sha256"][category],
             "retained conservation root changed")
    expected=digest({
        "source_head_sha256":item["source_head_sha256"],
        "source_history_sha256":item["source_history_sha256"],
        "inventory_sha256":item["inventory_sha256"],
        "nonce":item["challenge_nonce_sha256"]})
    need(item["response_sha256"]==expected,"challenge response digest mismatch")
    return {**item,"challenge_commitment_sha256":digest(item),
            "qualification":"HOLD_CLAIMANT_WITNESS_NOT_INDEPENDENT"}

def observation_shape(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "source_view","challenges"},"witness continuity observation schema")
    view=obs["source_view"]
    need(isinstance(view,dict) and set(view)=={
         "source_head_sha256","source_history_sha256",
         "signed_receipt_sha256","source_epoch_count",
         "inventory_sha256","retained_sha256","source_claims_sha256"},
         "source highwater view malformed")
    for key in ("source_head_sha256","source_history_sha256",
                "signed_receipt_sha256","inventory_sha256",
                "source_claims_sha256"):sha(view[key])
    need(type(view["source_epoch_count"]) is int
         and 0<view["source_epoch_count"]<=CAP,"epoch count invalid")
    need(isinstance(view["retained_sha256"],dict)
         and set(view["retained_sha256"])==set(CATEGORIES),
         "conservation roots missing")
    for value in view["retained_sha256"].values():sha(value)
    need(view["source_claims_sha256"]==view["retained_sha256"]["rejected_claims"],
         "rejected claims root substitution")
    rows=obs["challenges"]
    need(isinstance(rows,list) and len(rows)==3,
         "three witness challenges required")
    for row in rows:
        need(isinstance(row,dict) and set(row)==RECORD_KEYS|{
             "challenge_commitment_sha256","qualification"},
             "retained challenge shape invalid")
        plain={k:row[k] for k in RECORD_KEYS}
        inspect(plain,view)
        need(row["challenge_commitment_sha256"]==digest(plain)
             and row["qualification"]=="HOLD_CLAIMANT_WITNESS_NOT_INDEPENDENT",
             "witness commitment or qualification changed")

def correlations(history,obs):
    flags={"THREE_CLAIMANT_WITNESSES_NOT_INDEPENDENT"}
    earlier=[c for row in history for c in row["observation"]["challenges"]]
    for i,a in enumerate(obs["challenges"]):
        for b in obs["challenges"][i+1:]+earlier:
            for key,label in (
                ("witness_id","REUSED_WITNESS_ID"),
                ("custodian_id","REUSED_CUSTODIAN_ID"),
                ("acquisition_session_id","REPLAYED_ACQUISITION_SESSION"),
                ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                ("response_sha256","REPLAYED_RESPONSE_COMMITMENT"),
                ("challenge_commitment_sha256","REPLAYED_CHALLENGE_RECORD"),
                ("rejected_claims_sha256","COPIED_REJECTION_INVENTORY"),
                ("revocation_roots_sha256","SHARED_REVOCATION_ROOTS")):
                if a[key]==b[key]:flags.add(label)
    if history:
        previous=history[-1]["observation"]["source_view"]
        current=obs["source_view"]
        if current["source_head_sha256"]==previous["source_head_sha256"]:
            flags.add("REUSED_SOURCE_HIGHWATER")
        if current["signed_receipt_sha256"]==previous["signed_receipt_sha256"]:
            flags.add("REPLAYED_SIGNED_SOURCE_RECEIPT")
    return sorted(flags)

def continuity(history,obs):
    if not history:return
    old=history[-1]["observation"]["source_view"]
    now=obs["source_view"]
    need(now["source_epoch_count"]>=old["source_epoch_count"],
         "cross-epoch highwater rollback")
    if now["source_epoch_count"]==old["source_epoch_count"]:
        need(now["source_head_sha256"]==old["source_head_sha256"]
             and now["source_history_sha256"]==old["source_history_sha256"],
             "equal-epoch conflicting claimant source")
    # Source inventory is committed in RUST-155; historical proof must persist.
    if now["source_epoch_count"]>old["source_epoch_count"]:
        need(now["source_head_sha256"]!=old["source_head_sha256"],
             "source epoch advanced without new head")

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded immutable witness continuity history required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "retained_conflicts","authority_hold","entry_sha256"},
             "continuity ledger schema invalid")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "continuity chain SHA256 mismatch")
        observation_shape(row["observation"])
        continuity(history[:index],row["observation"])
        need(row["retained_conflicts"]==correlations(history[:index],
             row["observation"]),"replay history erased")
        need(row["authority_hold"] is True,"witness elevated without custody")
        head=row["entry_sha256"]
    return head

def append(history,source,signed,claims,verifier=verify_key_and_signature):
    head=validate(history)
    need(len(history)<CAP,"witness history full; no overwrite")
    view=source_observation(source,signed,verifier)
    need(isinstance(claims,list) and len(claims)==3,
         "exactly three witness challenges required")
    rows=[inspect(c,view) for c in claims]
    need(len({r["witness_id"] for r in rows})==3,
         "duplicate witness identity within challenge")
    need(len({r["challenge_nonce_sha256"] for r in rows})==3,
         "duplicate nonce within challenge")
    obs={"source_view":view,"challenges":rows}
    continuity(history,obs)
    # New source must preserve exact signed previous RUST-155 history head.
    if history:
        prior=history[-1]["observation"]["source_view"]
        previous_epoch=prior["source_epoch_count"]
        need(len(source)>=previous_epoch and
             source[previous_epoch-1]["entry_sha256"]==prior["source_head_sha256"],
             "source signed ancestry forked across epochs")
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":correlations(history,obs),
          "authority_hold":True}
    out=history+[{**body,"entry_sha256":digest(body)}]
    validate(out)
    return out

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(history,"cannot sign empty witness history")
    return {"phase":"RUST-156","domain":DOMAIN,"epoch_count":len(history),
            "head_sha256":head,"history_sha256":digest(history),
            "conflicts_sha256":digest([
                {"index":r["index"],"flags":r["retained_conflicts"]}
                for r in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_witnesses_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"release_authorized":False,
            "recovery_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed continuity checkpoint absent")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed continuity payload changed")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def report(history):
    head=validate(history)
    need(history,"empty witness continuity history")
    return {"phase":"RUST-156","domain":DOMAIN,"status":HOLD,
            "head_sha256":head,"history_sha256":digest(history),
            "challenge_slots":3,"independent_witnesses_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"release_authorized":False,
            "recovery_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-156",
            "status":"HOLD_MISSING_INDEPENDENT_WITNESS_CONTINUITY",
            "challenge_slots":0,"independent_witnesses_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"release_authorized":False,
            "recovery_authorized":False,"live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for key in ("previous","source-history","signed-source","challenges"):
        p.add_argument("--"+key)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    a=p.parse_args()
    fields=(a.previous,a.source_history,a.signed_source,a.challenges)
    need(all(fields) or not any(fields),"partial witness continuity evidence")
    if all(fields):
        read=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=report(append(read(a.previous),read(a.source_history),
                             read(a.signed_source),read(a.challenges)))
    else:result=missing()
    dest=Path(a.output);dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open("x",encoding="utf-8") as file:
        json.dump(result,file,sort_keys=True,indent=2);file.write("\n")
    print(json.dumps({"phase":result["phase"],"status":result["status"]},sort_keys=True))
    if not a.allow_hold_record:
        raise SystemExit("RUST-156 HOLD: external witness custody not verified")
if __name__=="__main__":main()
