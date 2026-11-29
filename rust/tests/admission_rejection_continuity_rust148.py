#!/usr/bin/env python3
"""RUST-148 — signed append-only independent evidence rejection continuity.

Every epoch retains exact RUST-147 refusal decisions, ancestry pins, and
cross-epoch replay conflicts. Cryptographic local signatures authenticate
history continuity, not independent source custody or witness admission.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from operator_continuity_rust105 import need
from independent_retrieval_admission_rust147 import validate as validate147,report as report147

DOMAIN="NEUROSCAPE_RUST148_ADMISSION_REJECTION_CONTINUITY_V1"
HOLD="HOLD_SIGNED_ADMISSION_REJECTION_CONTINUITY"
ZERO="0"*64
CAP=1024
DENIALS=("CLAIMANT_CONTROLLED_RETRIEVAL_CHANNEL",
         "INDEPENDENT_PROVIDER_SIGNATURE_ABSENT",
         "INDEPENDENT_SOURCE_ANCESTRY_UNPROVEN")
ROOTS=("controller","signer","root","network","acquisition")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(c in "0123456789abcdef" for c in value),
         "lowercase sha256 required")
    return value

def observation_shape(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "upstream_head_sha256","upstream_history_sha256",
         "upstream_source_head_sha256","decisions","ancestry_sha256"},
         "refusal observation schema invalid")
    for key in ("upstream_head_sha256","upstream_history_sha256",
                "upstream_source_head_sha256"):sha(obs[key])
    rows=obs["decisions"]
    pins=obs["ancestry_sha256"]
    need(isinstance(rows,list) and len(rows)==3
         and isinstance(pins,list) and len(pins)==3,
         "three withheld witness decisions required")
    for item,pin in zip(rows,pins):
        need(isinstance(item,dict),"refusal decision must be an object")
        need(item.get("admission_status")=="REJECT_INDEPENDENT_CUSTODY"
             and item.get("origin")=="CLAIMANT_SUPPLIED"
             and item.get("independent_custody_claimed") is False
             and item.get("externally_authenticated") is False,
             "refused candidate was promoted")
        reasons=item.get("rejection_reasons")
        need(isinstance(reasons,list) and reasons==sorted(set(reasons))
             and all(reason in reasons for reason in DENIALS),
             "mandatory rejection reason erased")
        ancestry=item.get("source_ancestry")
        need(isinstance(ancestry,dict) and set(ancestry)==set(ROOTS),
             "five-dimensional source ancestry erased")
        need(sha(pin)==digest(ancestry),"ancestry commitment changed")
        for root in ROOTS:sha(ancestry[root])
        need(sha(item.get("candidate_sha256"))==digest({
             k:v for k,v in item.items()
             if k not in ("candidate_sha256","admission_status","rejection_reasons")}),
             "refused candidate content altered")
        for key in ("source_receipt_sha256","source_payload_sha256",
                    "source_head_sha256","challenge_issuance_sha256",
                    "acquisition_nonce_sha256"):sha(item.get(key))

def observe(source):
    head=validate147(source)
    need(bool(source),"cannot observe empty upstream admission history")
    state=report147(source)
    need(state["status"]=="HOLD_INDEPENDENT_RETRIEVAL_ADMISSION_UNVERIFIED"
         and state["admitted_independent_witnesses"]==0
         and state["rejected_independent_witnesses"]==3,
         "upstream admission has unearned witness authority")
    row=source[-1]["observation"]
    obs={"upstream_head_sha256":head,
         "upstream_history_sha256":digest(source),
         "upstream_source_head_sha256":row["source_head_sha256"],
         "decisions":[dict(d) for d in row["decisions"]],
         "ancestry_sha256":[digest(d["source_ancestry"]) for d in row["decisions"]]}
    observation_shape(obs)
    return obs

def correlations(previous,obs):
    flags={"INDEPENDENT_WITNESS_ADMISSION_REMAINS_REJECTED"}
    for prior in previous:
        old=prior["observation"]
        if obs["upstream_head_sha256"]==old["upstream_head_sha256"]:
            flags.add("REPLAYED_UPSTREAM_ADMISSION_HEAD")
        if obs["upstream_history_sha256"]==old["upstream_history_sha256"]:
            flags.add("REPLAYED_UPSTREAM_ADMISSION_HISTORY")
        if obs["upstream_source_head_sha256"]==old["upstream_source_head_sha256"]:
            flags.add("REUSED_SOURCE_CUSTODY_HEAD")
        if set(obs["ancestry_sha256"]) & set(old["ancestry_sha256"]):
            flags.add("REUSED_SOURCE_ANCESTRY")
        for item in obs["decisions"]:
            for former in old["decisions"]:
                for key,label in (
                    ("witness_id","REUSED_WITNESS_ID"),
                    ("provider_id","REUSED_PROVIDER_ID"),
                    ("retrieval_id","REUSED_RETRIEVAL_ID"),
                    ("session_id","REPLAYED_RETRIEVAL_SESSION"),
                    ("source_receipt_sha256","REINTRODUCED_REFUSED_RECEIPT"),
                    ("source_payload_sha256","REINTRODUCED_REFUSED_BYTES"),
                    ("challenge_issuance_sha256","REPLAYED_ISSUANCE"),
                    ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                    ("candidate_sha256","REINTRODUCED_REFUSED_CANDIDATE")):
                    if item[key]==former[key]:flags.add(label)
                for key in ROOTS:
                    if (item["source_ancestry"][key]
                        ==former["source_ancestry"][key]):
                        flags.add("SHARED_"+key.upper()+"_ANCESTRY")
    return sorted(flags)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded immutable refusal history required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "retained_conflicts","authority_hold","entry_sha256"},
             "refusal ledger row schema invalid")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "refusal history predecessor/hash mismatch")
        observation_shape(row["observation"])
        need(row["retained_conflicts"]==correlations(history[:index],
             row["observation"]),"cross-epoch refusal conflicts erased")
        need(row["authority_hold"] is True,"witness promotion from HOLD")
        head=row["entry_sha256"]
    return head

def append(history,source):
    head=validate(history)
    need(len(history)<CAP,"no overwrite at refusal-ledger capacity")
    obs=observe(source)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":correlations(history,obs),
          "authority_hold":True}
    out=history+[{**body,"entry_sha256":digest(body)}]
    validate(out)
    return out

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(bool(history),"empty refusal history cannot be signed")
    return {"phase":"RUST-148","domain":DOMAIN,"epoch_count":len(history),
            "head_sha256":head,"history_sha256":digest(history),
            "retained_conflicts_sha256":digest([
                {"index":row["index"],"conflicts":row["retained_conflicts"]}
                for row in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independently_admitted_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed refusal checkpoint missing")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed refusal history modified")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def audit(previous,current,old_signed,new_signed,verifier=verify_key_and_signature):
    old=validate(previous);new=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "refusal history rollback or immutable prefix altered")
    a,old_receipt=verify_signed(previous,old_signed,verifier)
    b,new_receipt=verify_signed(current,new_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==old,
         "signed refusal continuity broken")
    need(a["signer_pin"]!=b["signer_pin"]
         and a["nonce_sha256"]!=b["nonce_sha256"],
         "signed refusal key or nonce replay")
    return {"phase":"RUST-148","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":new,
            "history_sha256":b["history_sha256"],
            "retained_conflicts_sha256":b["retained_conflicts_sha256"],
            "previous_signature_receipt_sha256":old_receipt,
            "current_signature_receipt_sha256":new_receipt,
            "historical_rejection_evidence_retained":True,
            "independently_admitted_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-148",
            "status":"HOLD_MISSING_SIGNED_REJECTION_CONTINUITY",
            "independently_admitted_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    for name in ("previous","current","old-signed","new-signed"):
        parser.add_argument("--"+name)
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    args=parser.parse_args()
    provided=(args.previous,args.current,args.old_signed,args.new_signed)
    need(all(provided) or not any(provided),"partial signed refusal continuity")
    if all(provided):
        read=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=audit(read(args.previous),read(args.current),
                     read(args.old_signed),read(args.new_signed))
    else:result=missing()
    target=Path(args.output);target.parent.mkdir(parents=True,exist_ok=True)
    with target.open("x",encoding="utf-8") as file:
        json.dump(result,file,indent=2,sort_keys=True);file.write("\n")
    print(json.dumps({"phase":result["phase"],"status":result["status"]},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-148 HOLD: independently authenticated witnesses absent")
if __name__=="__main__":main()
