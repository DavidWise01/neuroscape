#!/usr/bin/env python3
"""RUST-135 — external acquisition observation boundary.

A user-supplied "external observation" record is a CLAIM until its acquisition
channel is independently authenticated. Compare exact source bytes and
provenance, retain every conflicting observation and never infer release.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical
from acquisition_session_attestation_rust134 import validate as validate134
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST135_EXTERNAL_ACQUISITION_OBSERVATION_V1"
HOLD="HOLD_INDEPENDENT_EXTERNAL_OBSERVATION_UNVERIFIED"
MAX_BYTES=1048576
ROOTS=3
ANCESTRY=("controller","signer","root","network","acquisition")
FIELDS={"domain","witness_id","provider_id","retrieval_id","acquisition_nonce_sha256",
        "challenge_nonce_sha256","source_head_sha256","payload_base64",
        "payload_sha256","observation_sha256","custody_ancestry",
        "acquisition_channel","independent_channel_authenticated",
        "release_authorized","fork_selected"}

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def hash_obj(obj):
    return digest(canonical(obj))

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(c in "0123456789abcdef" for c in value),
         "lowercase SHA-256 required")
    return value

def identity(value):
    need(isinstance(value,str) and 0<len(value)<=128,
         "bounded nonempty identity required")
    return value

def record(core):
    """Construct a claimant receipt. This function never grants independence."""
    need(isinstance(core,dict) and set(core)==FIELDS-{"observation_sha256"},
         "acquisition receipt body schema invalid")
    return {**core,"observation_sha256":hash_obj(core)}

def inspect_one(entry,claim,upstream):
    need(isinstance(claim,dict) and set(claim)==FIELDS
         and claim["domain"]==DOMAIN,"invalid observation receipt schema")
    for key in ("witness_id","provider_id","retrieval_id"):identity(claim[key])
    for key in ("acquisition_nonce_sha256","challenge_nonce_sha256",
                "source_head_sha256","payload_sha256","observation_sha256"):
        sha(claim[key])
    need(claim["acquisition_channel"]=="CLAIMANT_SUPPLIED",
         "externally authenticated channel is not established")
    for key in ("independent_channel_authenticated","release_authorized",
                "fork_selected"):
        need(claim[key] is False,"unsupported independent custody authority")
    ancestry=claim["custody_ancestry"]
    need(isinstance(ancestry,dict) and set(ancestry)==set(ANCESTRY),
         "complete acquisition lineage required")
    for value in ancestry.values():sha(value)
    committed={k:v for k,v in claim.items() if k!="observation_sha256"}
    need(hash_obj(committed)==claim["observation_sha256"],
         "acquisition observation commitment mismatch")
    need(claim["witness_id"]==upstream["witness_id"]
         and claim["challenge_nonce_sha256"]==upstream["challenge_nonce_sha256"]
         and claim["source_head_sha256"]==upstream["source_highwater_sha256"],
         "observation not bound to challenged witness")
    encoded=claim["payload_base64"]
    need(isinstance(encoded,str) and 0<len(encoded)<=1400000,
         "bounded acquisition payload required")
    try:raw=base64.b64decode(encoded,validate=True)
    except (binascii.Error,ValueError):
        raise ValueError("malformed observation byte encoding") from None
    need(0<len(raw)<=MAX_BYTES and digest(raw)==claim["payload_sha256"],
         "acquired payload digest mismatch")
    need(raw==canonical({"source_head_sha256":entry["source_highwater_sha256"],
                         "attestation_sha256":entry["attestation_sha256"]}),
         "observation bytes not bound to frozen acquisition attestation")
    return {"witness_id":claim["witness_id"],
            "provider_id":claim["provider_id"],
            "retrieval_id":claim["retrieval_id"],
            "acquisition_nonce_sha256":claim["acquisition_nonce_sha256"],
            "challenge_nonce_sha256":claim["challenge_nonce_sha256"],
            "source_head_sha256":claim["source_head_sha256"],
            "payload_sha256":claim["payload_sha256"],
            "observation_sha256":claim["observation_sha256"],
            "ancestry_sha256":hash_obj(ancestry)}

def conflicts(rows):
    flags=set()
    for i,a in enumerate(rows):
        for b in rows[i+1:]:
            for key,flag in (
                ("provider_id","REUSED_PROVIDER_ID"),
                ("retrieval_id","REUSED_RETRIEVAL_ID"),
                ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                ("payload_sha256","DUPLICATED_OBSERVED_BYTES"),
                ("observation_sha256","REPLAYED_OBSERVATION_RECEIPT"),
                ("source_head_sha256","COMMON_SIGNED_HIGHWATER_ANCESTRY"),
                ("ancestry_sha256","SHARED_CUSTODY_ANCESTRY")):
                if a[key]==b[key]:flags.add(flag)
    return sorted(flags)

def assess(history,claims):
    head=validate134(history)
    need(bool(history),"acquisition history required")
    upstream=history[-1]["observation"]["attestations"]
    need(isinstance(claims,list) and len(claims)==ROOTS,
         "exactly three claimed external observations required")
    rows=[inspect_one(entry,claim,up)
          for entry,claim,up in zip(upstream,claims,upstream)]
    flags=set(conflicts(rows))
    flags.update(history[-1]["retained_conflicts"])
    return {"phase":"RUST-135","domain":DOMAIN,"status":HOLD,
            "upstream_head_sha256":head,
            "upstream_history_sha256":hash_obj(history),
            "retained_observations":rows,
            "retained_conflicts":sorted(flags),
            "locally_verified_byte_parity":True,
            "claimed_external_observations":ROOTS,
            "independently_authenticated_observations":0,
            "external_channels_authenticated":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-135",
            "status":"HOLD_MISSING_INDEPENDENT_EXTERNAL_OBSERVATIONS",
            "claimed_external_observations":0,
            "independently_authenticated_observations":0,
            "external_channels_authenticated":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--history")
    parser.add_argument("--claims")
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    args=parser.parse_args()
    need(bool(args.history)==bool(args.claims),"partial external observation bundle")
    if args.history:
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=assess(load(args.history),load(args.claims))
    else:result=missing()
    dest=Path(args.output);dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open("x",encoding="utf-8") as file:
        json.dump(result,file,indent=2,sort_keys=True);file.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-135 HOLD: externally authenticated acquisition absent")

if __name__=="__main__":main()
