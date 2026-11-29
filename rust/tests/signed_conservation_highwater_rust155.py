#!/usr/bin/env python3
"""RUST-155 — signed cross-epoch conservation highwater audit.

Accounts for RUST-154 claim, revocation, ancestry, and conflict commitments
across immutable source prefixes. No claimant-local signature establishes
independent external witness custody or authorizes fork election.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical,verify_key_and_signature
from operator_continuity_rust105 import need
from cross_fork_conservation_rust154 import validate as validate154,verify_signed as verify154

DOMAIN="NEUROSCAPE_RUST155_SIGNED_CONSERVATION_HIGHWATER_V1"
HOLD="HOLD_CROSS_EPOCH_CONSERVATION_INDEPENDENCE_UNVERIFIED"
ZERO="0"*64
CAP=1024
CATEGORIES=("rejected_claims","revocation_roots","ancestry_roots","conflict_flags","source_heads")

def digest(value):return hashlib.sha256(canonical(value)).hexdigest()
def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(c in "0123456789abcdef" for c in value),
         "lowercase SHA-256 required")
    return value

def collect(source):
    validate154(source)
    need(source,"RUST-154 source history required")
    values={k:set() for k in CATEGORIES}
    for row in source:
        values["source_heads"].add(row["entry_sha256"])
        values["conflict_flags"].update(row["retained_conflicts"])
        for item in row["observation"]["challenges"]:
            values["rejected_claims"].add(item["claim_sha256"])
            values["revocation_roots"].add(item["revocations_sha256"])
            values["ancestry_roots"].add(item["key_ancestry_sha256"])
    return {key:sorted(values[key]) for key in CATEGORIES}

def evidence(source,signed,verifier):
    head=validate154(source)
    need(source,"missing source highwater")
    signed_payload,receipt=verify154(source,signed,verifier)
    need(signed_payload["head_sha256"]==head
         and signed_payload["independent_witnesses_verified"]==0
         and signed_payload["fork_selected"] is False,
         "signed source authority must remain HOLD")
    keys=collect(source)
    return {"source_head_sha256":head,
            "source_history_sha256":digest(source),
            "source_signed_receipt_sha256":sha(receipt),
            "source_epoch_count":len(source),
            "retained":keys,
            "counts":{k:len(v) for k,v in keys.items()},
            "retained_sha256":{k:digest(v) for k,v in keys.items()}}

def flags(previous,obs):
    conditions={"INDEPENDENT_EXTERNAL_WITNESS_CUSTODY_UNVERIFIED"}
    earlier=previous[-1]["observation"] if previous else None
    if earlier is not None:
        for category in CATEGORIES:
            need(set(earlier["retained"][category]).issubset(
                 set(obs["retained"][category])),
                 "cross-epoch conservation lost "+category)
        need(obs["source_epoch_count"]>=earlier["source_epoch_count"],
             "source epoch rolled backward")
        if obs["source_epoch_count"]==earlier["source_epoch_count"]:
            need(obs["source_history_sha256"]==earlier["source_history_sha256"],
                 "equal-length source fork cannot replace frozen prefix")
            conditions.add("REPLAYED_SOURCE_CONSERVATION_EPOCH")
        if obs["source_head_sha256"]==earlier["source_head_sha256"]:
            conditions.add("REUSED_CONSERVATION_HIGHWATER")
        if obs["source_signed_receipt_sha256"]==earlier["source_signed_receipt_sha256"]:
            conditions.add("REPLAYED_SIGNED_SOURCE_RECEIPT")
    return sorted(conditions)

def observe_shape(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "source_head_sha256","source_history_sha256",
         "source_signed_receipt_sha256","source_epoch_count",
         "retained","counts","retained_sha256"},
         "conservation observation schema invalid")
    for name in ("source_head_sha256","source_history_sha256",
                 "source_signed_receipt_sha256"):sha(obs[name])
    need(type(obs["source_epoch_count"]) is int
         and 0<obs["source_epoch_count"]<=CAP,"invalid source epoch count")
    need(all(isinstance(obs[name],dict) and set(obs[name])==set(CATEGORIES)
             for name in ("retained","counts","retained_sha256")),
         "conservation categories missing")
    for key in CATEGORIES:
        values=obs["retained"][key]
        need(isinstance(values,list) and values==sorted(set(values)),
             "conservation inventory rewritten")
        need(type(obs["counts"][key]) is int
             and obs["counts"][key]==len(values),
             "conservation count mismatch")
        need(sha(obs["retained_sha256"][key])==digest(values),
             "conservation inventory commitment mismatch")
        if key!="conflict_flags":
            for value in values:sha(value)
        else:
            for value in values:
                need(isinstance(value,str) and 0<len(value)<=128,
                     "invalid retained conflict")

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded immutable conservation ledger required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
            "domain","index","previous_sha256","observation",
            "retained_conflicts","authority_hold","entry_sha256"},
            "signed conservation row schema mismatch")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "signed conservation SHA-256 chain altered")
        obs=row["observation"];observe_shape(obs)
        need(row["retained_conflicts"]==flags(history[:index],obs),
             "conservation conflicts lost")
        need(row["authority_hold"] is True,"fork authority illegally promoted")
        head=row["entry_sha256"]
    return head

def append(history,source,signed,verifier=verify_key_and_signature):
    head=validate(history)
    need(len(history)<CAP,"conservation history reached capacity")
    obs=evidence(source,signed,verifier)
    prior=history[-1]["observation"] if history else None
    if prior:
        need(obs["source_epoch_count"]>=prior["source_epoch_count"],
             "backward highwater prohibited")
        # Source commitments are cumulative only when the exact prefix matches.
        need(source[:prior["source_epoch_count"]][-1]["entry_sha256"]
             ==prior["source_head_sha256"],"source chain diverged from prior epoch")
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":flags(history,obs),
          "authority_hold":True}
    out=history+[{**body,"entry_sha256":digest(body)}]
    validate(out)
    return out

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(history,"empty ledger cannot be signed")
    return {"phase":"RUST-155","domain":DOMAIN,
            "epoch_count":len(history),"head_sha256":head,
            "history_sha256":digest(history),
            "retained_conflicts_sha256":digest([
                {"index":r["index"],"flags":r["retained_conflicts"]}
                for r in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed conservation checkpoint required")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed conservation checkpoint rewritten")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def report(history):
    head=validate(history)
    need(history,"missing conservation highwater")
    last=history[-1]["observation"]
    return {"phase":"RUST-155","domain":DOMAIN,"status":HOLD,
            "head_sha256":head,"history_sha256":digest(history),
            "source_epoch_count":last["source_epoch_count"],
            "conserved_rejected_claims":last["counts"]["rejected_claims"],
            "conserved_revocation_roots":last["counts"]["revocation_roots"],
            "conserved_ancestry_roots":last["counts"]["ancestry_roots"],
            "conserved_conflict_flags":last["counts"]["conflict_flags"],
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-155",
            "status":"HOLD_MISSING_SIGNED_CONSERVATION_HIGHWATER",
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for key in ("previous","source-history","signed-source"):
        p.add_argument("--"+key)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    fields=(args.previous,args.source_history,args.signed_source)
    need(all(fields) or not any(fields),"partial conservation highwater evidence")
    if all(fields):
        read=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=report(append(read(args.previous),read(args.source_history),
                             read(args.signed_source)))
    else:result=missing()
    out=Path(args.output);out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps({"phase":result["phase"],"status":result["status"]},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-155 HOLD: external custody still unverified")
if __name__=="__main__":main()
