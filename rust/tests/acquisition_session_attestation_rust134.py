#!/usr/bin/env python3
"""RUST-134 — acquisition-session attestations and replay-resistant retention.

Only claimant-supplied acquisitions are accepted in this phase. They may be
locally consistent but do not authenticate control of an independent channel.
History is bounded, append-only, conflict-preserving and permanently HOLD.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical
from operator_continuity_rust105 import need
from three_root_challenge_rust133 import validate as validate_challenges, digest as challenge_digest

DOMAIN="NEUROSCAPE_RUST134_ACQUISITION_SESSION_ATTESTATION_V1"
HOLD="HOLD_INDEPENDENT_ACQUISITION_SESSION_UNVERIFIED"
ZERO="0"*64
LIMIT=1024
FIELDS=("witness_id","issuer_id","session_id","challenge_nonce_sha256",
        "issuance_sha256","response_sha256","source_ancestry_sha256",
        "source_highwater_sha256")
ATTEST=("custodian_id","acquisition_id","acquisition_nonce_sha256",
        "witness_id","issuer_id","session_id","challenge_nonce_sha256",
        "issuance_sha256","response_sha256","source_ancestry_sha256",
        "source_highwater_sha256","acquisition_channel",
        "independent_channel_authenticated","attestation_sha256")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(ch in "0123456789abcdef" for ch in value),
         "lowercase SHA-256 required")
    return value

def identity(value):
    need(isinstance(value,str) and 0<len(value)<=128,
         "bounded identity required")
    return value

def attest_shape(attestation):
    need(isinstance(attestation,dict) and set(attestation)==set(ATTEST),
         "attestation schema mismatch")
    for key in ("custodian_id","acquisition_id","witness_id","issuer_id","session_id"):
        identity(attestation[key])
    for key in ("acquisition_nonce_sha256","challenge_nonce_sha256",
                "issuance_sha256","response_sha256",
                "source_ancestry_sha256","source_highwater_sha256"):
        sha(attestation[key])
    need(attestation["acquisition_channel"]=="CLAIMANT_DECLARED",
         "external channel authentication must not be self-declared")
    need(attestation["independent_channel_authenticated"] is False,
         "unverified channel cannot be promoted")
    core={k:v for k,v in attestation.items() if k!="attestation_sha256"}
    need(sha(attestation["attestation_sha256"])==digest(core),
         "acquisition attestation binding invalid")

def source_entries(challenge_history):
    validate_challenges(challenge_history)
    need(bool(challenge_history),"challenge ledger cannot be empty")
    return challenge_history[-1]["entries"]

def observation(challenge_history,attestations):
    entries=source_entries(challenge_history)
    need(isinstance(attestations,list) and len(attestations)==3,
         "exactly three acquisition attestations required")
    output=[]
    for challenge,att in zip(entries,attestations):
        need(challenge["response_origin"]=="CLAIMANT_SUPPLIED"
             and challenge["response_sha256"] is not None
             and challenge["independent_acquisition_verified"] is False,
             "signed challenge must have locally bound claimant response")
        attest_shape(att)
        for key in FIELDS:
            need(att[key]==challenge[key],
                 "attestation does not bind exact challenged witness")
        output.append(dict(att))
    return {"challenge_head_sha256":validate_challenges(challenge_history),
            "challenge_history_sha256":digest(challenge_history),
            "attestations":output,
            "upstream_conflicts":list(challenge_history[-1]["retained_conflicts"])}

def observe_shape(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "challenge_head_sha256","challenge_history_sha256",
         "attestations","upstream_conflicts"},
         "stored acquisition observation schema mismatch")
    sha(obs["challenge_head_sha256"]);sha(obs["challenge_history_sha256"])
    rows=obs["attestations"]
    need(isinstance(rows,list) and len(rows)==3,"three source attestations required")
    for row in rows:attest_shape(row)
    reasons=obs["upstream_conflicts"]
    need(isinstance(reasons,list) and reasons==sorted(set(reasons))
         and "COMMON_SIGNED_HIGHWATER_ANCESTRY" in reasons,
         "upstream shared ancestry evidence erased")

def correlations(history,obs):
    found=set(obs["upstream_conflicts"])
    records=obs["attestations"]
    for i,a in enumerate(records):
        for b in records[i+1:]:
            for key,flag in (
                ("custodian_id","INTRA_SESSION_SHARED_CUSTODIAN"),
                ("acquisition_id","INTRA_SESSION_REUSED_ACQUISITION_ID"),
                ("acquisition_nonce_sha256","INTRA_SESSION_REPLAYED_NONCE"),
                ("source_ancestry_sha256","INTRA_SESSION_SHARED_ANCESTRY"),
                ("source_highwater_sha256","COMMON_SIGNED_HIGHWATER")):
                if a[key]==b[key]:found.add(flag)
    for old in history:
        prior=old["observation"]
        if obs["challenge_head_sha256"]==prior["challenge_head_sha256"]:
            found.add("REPLAYED_CHALLENGE_HISTORY_HEAD")
        for a in records:
            for b in prior["attestations"]:
                for key,flag in (
                    ("custodian_id","REUSED_CUSTODIAN_ID"),
                    ("acquisition_id","REUSED_ACQUISITION_ID"),
                    ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                    ("session_id","REUSED_SESSION_ID"),
                    ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                    ("issuance_sha256","REINTRODUCED_CHALLENGE_ISSUANCE"),
                    ("response_sha256","REINTRODUCED_CLAIMANT_RESPONSE"),
                    ("attestation_sha256","REPLAYED_ATTESTATION"),
                    ("source_ancestry_sha256","SHARED_ACQUISITION_SOURCE_ANCESTRY")):
                    if a[key]==b[key]:found.add(flag)
    return sorted(found)

def validate(history):
    need(isinstance(history,list) and len(history)<=LIMIT,
         "bounded append-only acquisition history required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
            "domain","index","previous_sha256","observation",
            "retained_conflicts","authority_hold","entry_sha256"},
            "acquisition ledger schema mismatch")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "acquisition ledger chain rewritten")
        observe_shape(row["observation"])
        need(row["retained_conflicts"]==correlations(history[:index],row["observation"]),
             "historical acquisition conflict erased")
        need(row["authority_hold"] is True,"HOLD authority changed")
        head=row["entry_sha256"]
    return head

def append(history,challenge_history,attestations):
    head=validate(history)
    need(len(history)<LIMIT,"immutable acquisition ledger full")
    obs=observation(challenge_history,attestations)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":correlations(history,obs),
          "authority_hold":True}
    result=history+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def report(history):
    head=validate(history)
    need(bool(history),"cannot report empty acquisition history")
    return {"phase":"RUST-134","domain":DOMAIN,"status":HOLD,
            "head_sha256":head,"history_sha256":digest(history),
            "conflicts_sha256":digest([
                {"index":row["index"],"conflicts":row["retained_conflicts"]}
                for row in history]),
            "claimed_acquisition_sessions":len(history),
            "independent_witness_roots_verified":0,
            "external_channels_authenticated":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-134",
            "status":"HOLD_MISSING_AUTHENTICATED_ACQUISITION_SESSIONS",
            "independent_witness_roots_verified":0,
            "external_channels_authenticated":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for name in ("previous","challenge-history","attestations"):
        p.add_argument("--"+name)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    args_list=(args.previous,args.challenge_history,args.attestations)
    need(all(args_list) or not any(args_list),"partial acquisition evidence bundle")
    if all(args_list):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        outcome=report(append(load(args.previous),load(args.challenge_history),
                              load(args.attestations)))
    else:outcome=missing()
    path=Path(args.output);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("x",encoding="utf-8") as file:
        json.dump(outcome,file,sort_keys=True,indent=2);file.write("\n")
    print(json.dumps(outcome,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-134 HOLD: independent acquisition unverified")

if __name__=="__main__":
    main()
