#!/usr/bin/env python3
"""RUST-136: immutable external observation replay and independence proof boundary.

Input consists of locally checked RUST-135 CLAIMANT_SUPPLIED observations.
The ledger retains all observations, replay conflicts, and unverified evidence
requirements. It does not manufacture independent custody from repeated bytes.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST136_EXTERNAL_OBSERVATION_REPLAY_V1"
SOURCE="NEUROSCAPE_RUST135_EXTERNAL_ACQUISITION_OBSERVATION_V1"
SOURCE_HOLD="HOLD_INDEPENDENT_EXTERNAL_OBSERVATION_UNVERIFIED"
HOLD="HOLD_EXTERNAL_OBSERVATION_INDEPENDENCE_UNVERIFIED"
ZERO="0"*64
LIMIT=1024
CLAIM_FIELDS=("witness_id","provider_id","retrieval_id","acquisition_nonce_sha256",
              "challenge_nonce_sha256","source_head_sha256","payload_sha256",
              "observation_sha256","ancestry_sha256")
AUTHORITY=("external_channels_authenticated","independent_external_custody_verified",
           "globally_authenticated_latest","fork_selected","recovery_authorized",
           "release_authorized","live_gameplay_authorized")
REQUIRED=("EXTERNALLY_CONTROLLED_ACQUISITION_CHANNEL",
          "INDEPENDENT_RETRIEVAL_PROVENANCE",
          "SOURCE_ANCESTRY_SEPARATION",
          "CHALLENGE_RESPONSE_FROM_ACQUISITION",
          "IMMUTABLE_HOSTED_SOURCE_BYTES")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(ch in "0123456789abcdef" for ch in value),
         "lowercase SHA-256 required")
    return value

def identifier(value):
    need(isinstance(value,str) and 0<len(value)<=128,
         "bounded identity required")
    return value

def validate_claim(item):
    need(isinstance(item,dict) and set(item)==set(CLAIM_FIELDS),
         "RUST-135 claim projection shape invalid")
    for field in ("witness_id","provider_id","retrieval_id"):
        identifier(item[field])
    for field in CLAIM_FIELDS:
        if field not in ("witness_id","provider_id","retrieval_id"):
            sha(item[field])

def validate_observation(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "report_sha256","source_head_sha256","source_history_sha256",
         "claimed_observations","prior_conflicts"},
         "RUST-136 observation shape invalid")
    sha(obs["report_sha256"])
    sha(obs["source_head_sha256"])
    sha(obs["source_history_sha256"])
    claims=obs["claimed_observations"]
    need(isinstance(claims,list) and len(claims)==3,
         "three RUST-135 observations required")
    for item in claims:
        validate_claim(item)
    flags=obs["prior_conflicts"]
    need(isinstance(flags,list) and flags==sorted(set(flags))
         and all(isinstance(f,str) and 0<len(f)<128 for f in flags)
         and "COMMON_SIGNED_HIGHWATER_ANCESTRY" in flags,
         "historical common-source evidence absent")

def observe(report):
    need(isinstance(report,dict) and report.get("phase")=="RUST-135"
         and report.get("domain")==SOURCE
         and report.get("status")==SOURCE_HOLD
         and report.get("locally_verified_byte_parity") is True
         and report.get("claimed_external_observations")==3
         and report.get("independently_authenticated_observations")==0,
         "source must be RUST-135 claimant-only HOLD")
    for field in AUTHORITY:
        need(report.get(field) is False,"unearned independent witness authority")
    obs={"report_sha256":digest(report),
         "source_head_sha256":report.get("upstream_head_sha256"),
         "source_history_sha256":report.get("upstream_history_sha256"),
         "claimed_observations":report.get("retained_observations"),
         "prior_conflicts":report.get("retained_conflicts")}
    validate_observation(obs)
    return obs

def correlations(history,obs):
    found=set(obs["prior_conflicts"])
    current=obs["claimed_observations"]
    for prior_row in history:
        past=prior_row["observation"]
        if obs["report_sha256"]==past["report_sha256"]:
            found.add("REPLAYED_EXTERNAL_OBSERVATION_REPORT")
        if obs["source_head_sha256"]==past["source_head_sha256"]:
            found.add("REPEATED_SOURCE_HIGHWATER")
        for a in current:
            for b in past["claimed_observations"]:
                for field,flag in (
                    ("witness_id","REUSED_WITNESS_ID"),
                    ("provider_id","REUSED_PROVIDER_ID"),
                    ("retrieval_id","REUSED_RETRIEVAL_ID"),
                    ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                    ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                    ("source_head_sha256","COMMON_SOURCE_HEAD"),
                    ("payload_sha256","REPLAYED_RETRIEVAL_BYTES"),
                    ("observation_sha256","REPLAYED_OBSERVATION_RECEIPT"),
                    ("ancestry_sha256","SHARED_CUSTODY_ANCESTRY")):
                    if a[field]==b[field]:
                        found.add(flag)
    for index,a in enumerate(current):
        for b in current[index+1:]:
            if a["source_head_sha256"]==b["source_head_sha256"]:
                found.add("INTRA_REPORT_COMMON_SOURCE_HEAD")
            if a["ancestry_sha256"]==b["ancestry_sha256"]:
                found.add("INTRA_REPORT_SHARED_ANCESTRY")
    return sorted(found)

def validate(history):
    need(isinstance(history,list) and len(history)<=LIMIT,
         "bounded append-only observation history required")
    head=ZERO
    for i,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation","retained_conflicts",
             "authority_hold","entry_sha256"},
             "observation ledger row schema invalid")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==i and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "observation ledger history rewritten")
        validate_observation(row["observation"])
        need(row["retained_conflicts"]==correlations(history[:i],row["observation"]),
             "historical observation conflicts erased")
        need(row["authority_hold"] is True,"unearned release authority")
        head=row["entry_sha256"]
    return head

def append(history,report):
    head=validate(history)
    need(len(history)<LIMIT,"capacity reached; no overwrite")
    obs=observe(report)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":correlations(history,obs),
          "authority_hold":True}
    result=history+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(bool(history),"nonempty evidence history required")
    return {"phase":"RUST-136","domain":DOMAIN,"epoch_count":len(history),
            "head_sha256":head,"history_sha256":digest(history),
            "retained_conflicts_sha256":digest([
                {"index":r["index"],"conflicts":r["retained_conflicts"]}
                for r in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"release_authorized":False,
            "recovery_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed external observation checkpoint required")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,
         "signed evidence history or conflict digest altered")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def audit(previous,current,previous_signed,current_signed,
          verifier=verify_key_and_signature):
    old=validate(previous)
    latest=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "signed observation ledger rollback or rewrite")
    a,receipt_a=verify_signed(previous,previous_signed,verifier)
    b,receipt_b=verify_signed(current,current_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==old,
         "broken append-only predecessor")
    need(a["signer_pin"]!=b["signer_pin"]
         and a["nonce_sha256"]!=b["nonce_sha256"],
         "reused signer or signed nonce")
    return {"phase":"RUST-136","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":latest,
            "previous_signature_receipt_sha256":receipt_a,
            "current_signature_receipt_sha256":receipt_b,
            "history_sha256":b["history_sha256"],
            "retained_conflicts_sha256":b["retained_conflicts_sha256"],
            "unmet_independence_requirements":list(REQUIRED),
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-136",
            "status":"HOLD_MISSING_EXTERNAL_OBSERVATION_REPLAY_EVIDENCE",
            "unmet_independence_requirements":list(REQUIRED),
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for key in ("previous","current","previous-signed","current-signed"):
        p.add_argument("--"+key)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    paths=(args.previous,args.current,args.previous_signed,args.current_signed)
    need(all(paths) or not any(paths),"partial signed external observation bundle")
    if all(paths):
        read=lambda name:json.loads(Path(name).read_text(encoding="utf-8"))
        result=audit(read(args.previous),read(args.current),
                     read(args.previous_signed),read(args.current_signed))
    else:result=missing()
    out=Path(args.output);out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf-8") as file:
        json.dump(result,file,sort_keys=True,indent=2);file.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-136 HOLD: independent acquisition proof absent")

if __name__=="__main__":
    main()
