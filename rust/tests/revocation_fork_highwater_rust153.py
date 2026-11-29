#!/usr/bin/env python3
"""RUST-153 signed revocation highwater and claimant fork-conflict custody.

Retains three conflicting copies without electing a winner. A cryptographic
history commitment or claimant highwater cannot authenticate external custody.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical,verify_key_and_signature
from operator_continuity_rust105 import need
from key_revocation_finality_rust152 import validate as validate152,report as report152

DOMAIN="NEUROSCAPE_RUST153_REVOCATION_FORK_HIGHWATER_V1"
HOLD="HOLD_REVOCATION_FORK_EXTERNAL_CUSTODY_UNVERIFIED"
ZERO="0"*64
CAP=1024
KEYS={"custodian_id","retrieval_id","acquisition_nonce_sha256",
      "challenge_nonce_sha256","source_head_sha256","source_history_sha256",
      "revocations_sha256","key_ancestry_sha256","claimed_epoch_count",
      "origin","independent_acquisition_verified","fork_selection_authorized"}
MANDATORY=("CLAIMANT_HIGHWATER_NOT_INDEPENDENT",
           "FORK_ORDER_NOT_AUTHENTICATED")

def digest(value):return hashlib.sha256(canonical(value)).hexdigest()
def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(ch in "0123456789abcdef" for ch in value),
         "lowercase SHA-256 required")
    return value
def ident(value):
    need(isinstance(value,str) and 0<len(value)<=128,"bounded identity required")
    return value

def claim(source,index,variant="CURRENT"):
    need(variant in ("CURRENT","STALE","CONFLICT"),"unknown fork fixture variant")
    head=validate152(source)
    need(source,"source history must be nonempty")
    row=source[-1]
    prev=source[-2] if len(source)>1 else None
    selected=prev if variant=="STALE" and prev else row
    history_commit=digest(source[:-1]) if selected is prev else digest(source)
    rev_commit=selected["observation"]["source_revocations_sha256"]
    if variant=="CONFLICT":rev_commit=digest({"claimed_fork":rev_commit})
    return {"custodian_id":"claimed-custodian-"+str(index),
            "retrieval_id":"claimant-retrieval-"+str(index),
            "acquisition_nonce_sha256":digest({"acquire":index}),
            "challenge_nonce_sha256":digest({"challenge":index}),
            "source_head_sha256":selected["entry_sha256"],
            "source_history_sha256":history_commit,
            "revocations_sha256":rev_commit,
            "key_ancestry_sha256":digest([
                c["source_ancestry"] for c in selected["observation"]["claims"]]),
            "claimed_epoch_count":len(source)-int(selected is prev),
            "origin":"CLAIMANT_SUPPLIED",
            "independent_acquisition_verified":False,
            "fork_selection_authorized":False}

def inspect(item):
    need(isinstance(item,dict) and set(item)==KEYS,
         "fork highwater claimant schema mismatch")
    for key in ("custodian_id","retrieval_id"):ident(item[key])
    for key in ("acquisition_nonce_sha256","challenge_nonce_sha256",
                "source_head_sha256","source_history_sha256",
                "revocations_sha256","key_ancestry_sha256"):
        sha(item[key])
    need(type(item["claimed_epoch_count"]) is int
         and 0<item["claimed_epoch_count"]<=CAP,
         "invalid claimed epoch count")
    need(item["origin"]=="CLAIMANT_SUPPLIED"
         and item["independent_acquisition_verified"] is False
         and item["fork_selection_authorized"] is False,
         "unearned authority in fork claim")

def source_anchors(source):
    validate152(source)
    need(source,"missing revocation source history")
    return {(i+1,r["entry_sha256"]):{
        "history_sha256":digest(source[:i+1]),
        "revocations_sha256":r["observation"]["source_revocations_sha256"],
        "key_ancestry_sha256":digest([
            c["source_ancestry"] for c in r["observation"]["claims"]])}
        for i,r in enumerate(source)}

def observations(source,claims):
    anchors=source_anchors(source)
    need(isinstance(claims,list) and len(claims)==3,"three claimed copies required")
    rows=[]
    for item in claims:
        inspect(item)
        anchor=anchors.get((item["claimed_epoch_count"],item["source_head_sha256"]))
        flags=set(MANDATORY)
        if anchor is None:
            flags.add("UNRECOGNIZED_SOURCE_HIGHWATER")
        else:
            if item["source_history_sha256"]!=anchor["history_sha256"]:
                flags.add("HISTORY_COMMITMENT_CONFLICT")
            if item["revocations_sha256"]!=anchor["revocations_sha256"]:
                flags.add("REVOCATION_ANCESTRY_FORK")
            if item["key_ancestry_sha256"]!=anchor["key_ancestry_sha256"]:
                flags.add("KEY_ANCESTRY_FORK")
        if item["claimed_epoch_count"]<len(source):
            flags.add("STALE_PREDECESSOR_HIGHWATER")
        rows.append({**item,"claim_sha256":digest(item),"flags":sorted(flags)})
    return {"source_head_sha256":validate152(source),
            "source_history_sha256":digest(source),
            "claims":rows}

def validate_observation(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "source_head_sha256","source_history_sha256","claims"},
         "fork observation shape invalid")
    sha(obs["source_head_sha256"]);sha(obs["source_history_sha256"])
    need(isinstance(obs["claims"],list) and len(obs["claims"])==3,
         "three retained highwater claims required")
    for item in obs["claims"]:
        need(isinstance(item,dict) and set(item)==KEYS|{"claim_sha256","flags"},
             "retained fork claim schema invalid")
        plain={key:item[key] for key in KEYS}
        inspect(plain)
        need(sha(item["claim_sha256"])==digest(plain),
             "claimed fork commitment changed")
        flags=item["flags"]
        need(isinstance(flags,list) and flags==sorted(set(flags))
             and all(x in flags for x in MANDATORY),
             "mandatory untrusted-fork reasons erased")

def conflicts(history,obs):
    flags={"THREE_CLAIMANT_COPIES_NO_FORK_WINNER"}
    current=obs["claims"]
    previous=[c for row in history for c in row["observation"]["claims"]]
    for claim in current:
        flags.update(claim["flags"])
    for i,item in enumerate(current):
        for other in current[i+1:]+previous:
            for key,label in (
                ("custodian_id","REUSED_CUSTODIAN_ID"),
                ("retrieval_id","REUSED_RETRIEVAL_ID"),
                ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                ("claim_sha256","REPLAYED_HIGHWATER_CLAIM")):
                if item[key]==other[key]:flags.add(label)
            if (item["claimed_epoch_count"]==other["claimed_epoch_count"]
                and item["revocations_sha256"]!=other["revocations_sha256"]):
                flags.add("CONFLICTING_REVOCATION_HEAD_SAME_EPOCH")
            if (item["source_head_sha256"]==other["source_head_sha256"]
                and item["revocations_sha256"]==other["revocations_sha256"]):
                flags.add("COPIED_HIGHWATER_NOT_INDEPENDENT_WITNESS")
    return sorted(flags)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded append-only fork ledger required")
    head=ZERO
    for i,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "retained_conflicts","authority_hold","entry_sha256"},
             "fork ledger row schema mismatch")
        body={key:value for key,value in row.items() if key!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==i and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "fork ledger SHA256 chain modified")
        validate_observation(row["observation"])
        need(row["retained_conflicts"]==conflicts(history[:i],row["observation"]),
             "historical fork conflicts erased")
        need(row["authority_hold"] is True,"fork selection illegally authorized")
        head=row["entry_sha256"]
    return head

def append(history,source,claims):
    head=validate(history)
    need(len(history)<CAP,"fork ledger capacity reached")
    obs=observations(source,claims)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":conflicts(history,obs),
          "authority_hold":True}
    result=history+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(history,"cannot sign empty fork ledger")
    return {"phase":"RUST-153","domain":DOMAIN,"epoch_count":len(history),
            "head_sha256":head,"history_sha256":digest(history),
            "retained_conflicts_sha256":digest([
                {"index":r["index"],"flags":r["retained_conflicts"]}
                for r in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_witnesses_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed fork checkpoint required")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed fork checkpoint changed")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def report(history):
    head=validate(history)
    need(history,"cannot report empty fork history")
    return {"phase":"RUST-153","domain":DOMAIN,"status":HOLD,
            "history_sha256":digest(history),"head_sha256":head,
            "retained_conflicts_sha256":digest([
                {"index":r["index"],"flags":r["retained_conflicts"]}
                for r in history]),
            "claimed_highwaters":3,"independent_witnesses_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-153","status":"HOLD_MISSING_INDEPENDENT_REVOCATION_CUSTODY",
            "claimed_highwaters":0,"independent_witnesses_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    for name in ("previous","source-history","claims"):
        parser.add_argument("--"+name)
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    args=parser.parse_args()
    given=(args.previous,args.source_history,args.claims)
    need(all(given) or not any(given),"partial revocation fork evidence")
    if all(given):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=report(append(load(args.previous),load(args.source_history),
                             load(args.claims)))
    else:result=missing()
    out=Path(args.output);out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf-8") as file:
        json.dump(result,file,sort_keys=True,indent=2);file.write("\n")
    print(json.dumps({"phase":result["phase"],"status":result["status"]},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-153 HOLD: independently controlled revocation custody absent")

if __name__=="__main__":main()
