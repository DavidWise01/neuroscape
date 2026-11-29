#!/usr/bin/env python3
"""RUST-140 — durable cross-provider fork evidence, signed HOLD continuity.

RUST-139 provider copies are unverified claimant evidence. Historical conflicts
are recomputed for every immutable prefix. A local signature binds evidence,
but never proves independent acquisition, latest fork or release authority.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST140_DURABLE_PROVIDER_FORK_EVIDENCE_V1"
SOURCE="NEUROSCAPE_RUST139_CROSS_PROVIDER_INDEPENDENCE_V1"
SOURCE_HOLD="HOLD_CROSS_PROVIDER_INDEPENDENCE_UNVERIFIED"
HOLD="HOLD_DURABLE_PROVIDER_FORK_INDEPENDENCE_UNVERIFIED"
ZERO="0"*64
CAP=1024
COPY_KEYS=("provider_id","retrieval_id","acquisition_nonce_sha256",
           "epoch_count","head_sha256","history_sha256",
           "retained_conflicts_sha256","payload_sha256",
           "signature_receipt_sha256","signer_pin","signed_nonce_sha256")
AUTHORITY=("independent_external_custody_verified","external_channels_authenticated",
           "globally_authenticated_latest","fork_selected","recovery_authorized",
           "release_authorized","live_gameplay_authorized")
MANDATORY=("STALE_PREDECESSOR_HIGHWATER","COMMON_SIGNED_RETRIEVAL_ANCESTRY",
           "CLAIMED_PROVIDER_COPIES_NOT_INDEPENDENT")

def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(x in "0123456789abcdef" for x in value),"lowercase SHA256 required")
    return value

def validate_copy(item):
    need(isinstance(item,dict) and set(item)==set(COPY_KEYS),
         "cross-provider copy schema invalid")
    for field in ("provider_id","retrieval_id"):
        need(isinstance(item[field],str) and 0<len(item[field])<=128,
             "bounded provider identity required")
    need(type(item["epoch_count"]) is int and 0<item["epoch_count"]<=CAP,
         "signed epoch invalid")
    for field in COPY_KEYS:
        if field not in ("provider_id","retrieval_id","epoch_count"):sha(item[field])

def validate_observation(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "report_sha256","previous_head_sha256","current_head_sha256",
         "claims","ancestry_sha256","upstream_conflicts"},
         "provider observation schema invalid")
    sha(obs["report_sha256"])
    old=sha(obs["previous_head_sha256"]);new=sha(obs["current_head_sha256"])
    need(old!=new,"nonadvancing signed provider heads")
    claims=obs["claims"];pins=obs["ancestry_sha256"]
    need(isinstance(claims,list) and len(claims)==3 and
         isinstance(pins,list) and len(pins)==3,
         "three signed copies and ancestry pins required")
    for item in claims:validate_copy(item)
    for pin in pins:sha(pin)
    need(claims[0]["head_sha256"]==old
         and claims[1]["head_sha256"]==new
         and claims[2]["head_sha256"]==new
         and claims[0]["epoch_count"]<claims[1]["epoch_count"]
         and claims[1]["epoch_count"]==claims[2]["epoch_count"],
         "stale/current signed provider ordering invalid")
    flags=obs["upstream_conflicts"]
    need(isinstance(flags,list) and flags==sorted(set(flags))
         and all(isinstance(f,str) and 0<len(f)<128 for f in flags)
         and all(flag in flags for flag in MANDATORY),
         "required RUST-139 ancestry/fork exclusions erased")

def observe(report):
    need(isinstance(report,dict) and report.get("phase")=="RUST-139"
         and report.get("domain")==SOURCE and report.get("status")==SOURCE_HOLD
         and report.get("locally_verified_signed_byte_parity") is True
         and report.get("claimed_provider_copies")==3
         and report.get("independently_authenticated_witnesses")==0,
         "RUST-139 locally signed provider HOLD evidence required")
    for field in AUTHORITY:
        need(report.get(field) is False,"unearned external authority")
    obs={"report_sha256":digest(report),
         "previous_head_sha256":report.get("previous_head_sha256"),
         "current_head_sha256":report.get("current_head_sha256"),
         "claims":report.get("retained_claims"),
         "ancestry_sha256":report.get("ancestry_sha256"),
         "upstream_conflicts":report.get("retained_conflicts")}
    validate_observation(obs)
    return obs

def correlations(history,obs):
    flags=set(obs["upstream_conflicts"])
    for prior in history:
        past=prior["observation"]
        if obs["report_sha256"]==past["report_sha256"]:
            flags.add("REPLAYED_PROVIDER_FORK_AUDIT")
        if obs["current_head_sha256"]==past["previous_head_sha256"]:
            flags.add("REINTRODUCED_STALE_PROVIDER_HIGHWATER")
        if obs["current_head_sha256"]!=past["current_head_sha256"]:
            flags.add("UNPROVEN_CROSS_EPOCH_FORK_ORDER")
        if set(obs["ancestry_sha256"]) & set(past["ancestry_sha256"]):
            flags.add("REUSED_PROVIDER_CUSTODY_ANCESTRY")
        for old in past["claims"]:
            for new in obs["claims"]:
                for key,label in (
                    ("provider_id","REUSED_PROVIDER_ID"),
                    ("retrieval_id","REUSED_RETRIEVAL_ID"),
                    ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                    ("payload_sha256","REPLAYED_SIGNED_HIGHWATER_BYTES"),
                    ("signature_receipt_sha256","REPLAYED_SIGNATURE_RECEIPT"),
                    ("signer_pin","REUSED_SIGNER_PIN"),
                    ("signed_nonce_sha256","REPLAYED_SIGNED_NONCE")):
                    if old[key]==new[key]:flags.add(label)
                if new["epoch_count"]<old["epoch_count"]:
                    flags.add("REINTRODUCED_STALE_SIGNED_EPOCH")
                if (new["epoch_count"]==old["epoch_count"]
                    and new["head_sha256"]!=old["head_sha256"]):
                    flags.add("CONFLICTING_SIGNED_HEAD_SAME_EPOCH")
    return sorted(flags)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded immutable provider history required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
            "domain","index","previous_sha256","observation",
            "retained_conflicts","authority_hold","entry_sha256"},
            "provider history row schema invalid")
        body={key:value for key,value in row.items() if key!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "provider evidence chain predecessor/digest changed")
        validate_observation(row["observation"])
        need(row["retained_conflicts"]==correlations(history[:index],
             row["observation"]),"historical provider conflicts erased")
        need(row["authority_hold"] is True,"provider history authority promotion")
        head=row["entry_sha256"]
    return head

def append(history,report):
    head=validate(history)
    need(len(history)<CAP,"append-only capacity reached: no overwrite")
    obs=observe(report)
    body={"domain":DOMAIN,"index":len(history),
          "previous_sha256":head,"observation":obs,
          "retained_conflicts":correlations(history,obs),"authority_hold":True}
    result=history+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(bool(history),"empty provider history cannot be signed")
    return {"phase":"RUST-140","domain":DOMAIN,"epoch_count":len(history),
            "head_sha256":head,"history_sha256":digest(history),
            "retained_conflicts_sha256":digest([
                {"index":row["index"],"flags":row["retained_conflicts"]}
                for row in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed provider highwater required")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,
         "signed history or retained conflict digest altered")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def audit(previous,current,prior_signed,new_signed,
          verifier=verify_key_and_signature):
    old=validate(previous);new=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "historical provider fork rollback or rewrite")
    a,receipt_a=verify_signed(previous,prior_signed,verifier)
    b,receipt_b=verify_signed(current,new_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==old,
         "provider highwater predecessor broken")
    need(a["signer_pin"]!=b["signer_pin"]
         and a["nonce_sha256"]!=b["nonce_sha256"],
         "reused signing pin or nonce")
    return {"phase":"RUST-140","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":new,
            "previous_signature_receipt_sha256":receipt_a,
            "current_signature_receipt_sha256":receipt_b,
            "history_sha256":b["history_sha256"],
            "retained_conflicts_sha256":b["retained_conflicts_sha256"],
            "historical_provider_conflicts_retained":True,
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-140",
            "status":"HOLD_MISSING_SIGNED_PROVIDER_FORK_HISTORY",
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    for key in ("previous","current","prior-signed","new-signed"):
        parser.add_argument("--"+key)
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    args=parser.parse_args()
    fields=(args.previous,args.current,args.prior_signed,args.new_signed)
    need(all(fields) or not any(fields),"partial signed provider evidence")
    if all(fields):
        read=lambda p:json.loads(Path(p).read_text(encoding="utf-8"))
        result=audit(read(args.previous),read(args.current),
                     read(args.prior_signed),read(args.new_signed))
    else:result=missing()
    dest=Path(args.output);dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open("x",encoding="utf-8") as file:
        json.dump(result,file,sort_keys=True,indent=2);file.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-140 HOLD: independent provider custody unverified")
if __name__=="__main__":main()
