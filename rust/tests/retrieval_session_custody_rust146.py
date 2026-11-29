#!/usr/bin/env python3
"""RUST-146 — observed retrieval-session receipts, custody and replay audit.

All externally sourced bytes must be explicitly supplied in a manifest.
A caller's assertion about HTTP origin or transport security is retained
as a claim, never certified as independently acquired evidence.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical
from operator_continuity_rust105 import need
from response_origin_attestation_rust145 import validate as validate145,report as report145

DOMAIN="NEUROSCAPE_RUST146_RETRIEVAL_SESSION_CUSTODY_V1"
HOLD="HOLD_EXTERNAL_RETRIEVAL_SESSION_UNVERIFIED"
ZERO="0"*64
CAP=1024
MAX_BYTES=65536
ORIGINS=("CLAIMANT_SUPPLIED",)
FIELDS=("provider_id","session_id","retrieval_id","witness_id",
        "source_head_sha256","origin_attestation_sha256",
        "challenge_issuance_sha256","response_sha256",
        "acquisition_nonce_sha256","http_status","etag_sha256",
        "body_base64","body_sha256","origin","externally_authenticated",
        "receipt_sha256")
PROJECT=("provider_id","session_id","retrieval_id","witness_id",
         "source_head_sha256","origin_attestation_sha256",
         "challenge_issuance_sha256","response_sha256",
         "acquisition_nonce_sha256","http_status","etag_sha256",
         "body_sha256","origin","receipt_sha256")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(c in "0123456789abcdef" for c in value),
         "lowercase SHA-256 required")
    return value

def identity(value):
    need(isinstance(value,str) and 0<len(value)<=128,
         "bounded identity required")
    return value

def make_receipt(origin_claim,provider,session,nonce,raw):
    need(isinstance(raw,bytes) and 0<len(raw)<=MAX_BYTES,
         "bounded positive evidence bytes required")
    body={"provider_id":identity(provider),
          "session_id":identity(session),
          "retrieval_id":origin_claim["retrieval_id"],
          "witness_id":origin_claim["witness_id"],
          "source_head_sha256":origin_claim["source_head_sha256"],
          "origin_attestation_sha256":origin_claim["origin_attestation_sha256"],
          "challenge_issuance_sha256":origin_claim["issuance_sha256"],
          "response_sha256":origin_claim["response_sha256"],
          "acquisition_nonce_sha256":sha(nonce),
          "http_status":"CLAIMED_200",
          "etag_sha256":origin_claim["etag_sha256"],
          "body_base64":base64.b64encode(raw).decode("ascii"),
          "body_sha256":hashlib.sha256(raw).hexdigest(),
          "origin":"CLAIMANT_SUPPLIED",
          "externally_authenticated":False}
    return {**body,"receipt_sha256":digest(body)}

def check_one(source,receipt):
    need(isinstance(receipt,dict) and set(receipt)==set(FIELDS),
         "retrieval receipt schema mismatch")
    for key in ("provider_id","session_id","retrieval_id","witness_id"):
        identity(receipt[key])
    for key in ("source_head_sha256","origin_attestation_sha256",
                "challenge_issuance_sha256","response_sha256",
                "acquisition_nonce_sha256","etag_sha256","body_sha256",
                "receipt_sha256"):
        sha(receipt[key])
    need(receipt["http_status"]=="CLAIMED_200"
         and receipt["origin"] in ORIGINS
         and receipt["externally_authenticated"] is False,
         "unearned transport authentication")
    for src,target in (
        ("witness_id","witness_id"),("retrieval_id","retrieval_id"),
        ("source_head_sha256","source_head_sha256"),
        ("origin_attestation_sha256","origin_attestation_sha256"),
        ("challenge_issuance_sha256","issuance_sha256"),
        ("response_sha256","response_sha256"),
        ("etag_sha256","etag_sha256")):
        need(receipt[src]==source[target],"receipt does not match frozen origin")
    payload=receipt["body_base64"]
    need(isinstance(payload,str) and 0<len(payload)<=4*((MAX_BYTES+2)//3),
         "retrieval byte cap exceeded")
    try:
        raw=base64.b64decode(payload,validate=True)
    except (binascii.Error,ValueError):
        raise ValueError("malformed acquisition bytes") from None
    need(0<len(raw)<=MAX_BYTES and
         hashlib.sha256(raw).hexdigest()==receipt["body_sha256"],
         "acquired bytes invalid")
    need(raw==canonical({
        "domain":DOMAIN,
        "origin_attestation_sha256":source["origin_attestation_sha256"],
        "response_sha256":source["response_sha256"],
        "source_head_sha256":source["source_head_sha256"]}),
        "retrieval bytes do not commit to source-origin claim")
    body={k:v for k,v in receipt.items() if k!="receipt_sha256"}
    need(digest(body)==receipt["receipt_sha256"],
         "retrieval receipt commitment mismatch")
    return {key:receipt[key] for key in PROJECT}

def response_bytes(source):
    return canonical({"domain":DOMAIN,
                      "origin_attestation_sha256":source["origin_attestation_sha256"],
                      "response_sha256":source["response_sha256"],
                      "source_head_sha256":source["source_head_sha256"]})

def observe(source_history,receipts):
    validate145(source_history)
    need(bool(source_history),"missing RUST-145 origin history")
    source=report145(source_history)
    need(source["status"]=="HOLD_RESPONSE_ORIGIN_INDEPENDENCE_UNVERIFIED"
         and source["independent_origin_attestations_verified"]==0,
         "source independence status invalid")
    origins=source_history[-1]["observation"]["claims"]
    need(isinstance(receipts,list) and len(receipts)==3,
         "three acquisition receipt slots required")
    rows=[check_one(origin,receipt)
          for origin,receipt in zip(origins,receipts)]
    return {"source_history_sha256":source["history_sha256"],
            "source_head_sha256":source["head_sha256"],
            "source_conflicts_sha256":source["conflicts_sha256"],
            "receipts":rows,
            "upstream_conflicts":list(source_history[-1]["retained_conflicts"])}

def observation_shape(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "source_history_sha256","source_head_sha256",
         "source_conflicts_sha256","receipts","upstream_conflicts"},
         "retrieval observation schema invalid")
    for key in ("source_history_sha256","source_head_sha256",
                "source_conflicts_sha256"):sha(obs[key])
    rows=obs["receipts"]
    need(isinstance(rows,list) and len(rows)==3,"three retained receipts required")
    for row in rows:
        need(isinstance(row,dict) and set(row)==set(PROJECT),
             "retained retrieval projection schema invalid")
        for key in ("provider_id","session_id","retrieval_id","witness_id"):
            identity(row[key])
        for key in PROJECT:
            if key.endswith("_sha256"):sha(row[key])
        need(row["http_status"]=="CLAIMED_200"
             and row["origin"]=="CLAIMANT_SUPPLIED",
             "retained observation claimed independent origin")
    flags=obs["upstream_conflicts"]
    need(isinstance(flags,list) and flags==sorted(set(flags)),
         "source replay conflicts not preserved")

def conflicts(history,obs):
    flags=set(obs["upstream_conflicts"])
    flags.add("SELF_DECLARED_HTTP_METADATA_NOT_INDEPENDENT_CUSTODY")
    earlier=[c for entry in history for c in entry["observation"]["receipts"]]
    current=obs["receipts"]
    for index,a in enumerate(current):
        for b in current[index+1:]+earlier:
            for key,flag in (
                ("provider_id","REUSED_PROVIDER_ID"),
                ("session_id","REUSED_RETRIEVAL_SESSION"),
                ("retrieval_id","REUSED_RETRIEVAL_ID"),
                ("witness_id","REUSED_WITNESS"),
                ("source_head_sha256","SHARED_SIGNED_SOURCE_HEAD"),
                ("origin_attestation_sha256","REPLAYED_ORIGIN_ATTESTATION"),
                ("challenge_issuance_sha256","REPLAYED_CHALLENGE_ISSUANCE"),
                ("response_sha256","REPLAYED_CHALLENGE_RESPONSE"),
                ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                ("etag_sha256","REUSED_CLAIMED_ETAG"),
                ("body_sha256","REPLAYED_RETRIEVAL_BYTES"),
                ("receipt_sha256","REPLAYED_ACQUISITION_RECEIPT")):
                if a[key]==b[key]:flags.add(flag)
    for entry in history:
        prior=entry["observation"]
        if obs["source_head_sha256"]==prior["source_head_sha256"]:
            flags.add("REUSED_ORIGIN_EVIDENCE_HEAD")
        if obs["source_conflicts_sha256"]==prior["source_conflicts_sha256"]:
            flags.add("REUSED_ORIGIN_CONFLICT_DIGEST")
    return sorted(flags)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded immutable acquisition history required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
            "domain","index","previous_sha256","observation",
            "retained_conflicts","authority_hold","entry_sha256"},
            "retrieval history row schema mismatch")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "immutable acquisition predecessor/digest invalid")
        observation_shape(row["observation"])
        need(row["retained_conflicts"]==conflicts(history[:index],row["observation"]),
             "historical acquisition conflicts erased")
        need(row["authority_hold"] is True,"custody HOLD changed")
        head=row["entry_sha256"]
    return head

def append(history,source_history,receipts):
    head=validate(history)
    need(len(history)<CAP,"ledger capacity reached; no overwrite")
    obs=observe(source_history,receipts)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":conflicts(history,obs),
          "authority_hold":True}
    latest=history+[{**body,"entry_sha256":digest(body)}]
    validate(latest)
    return latest

def report(history):
    head=validate(history)
    need(bool(history),"cannot report empty acquisition history")
    return {"phase":"RUST-146","domain":DOMAIN,"status":HOLD,
            "head_sha256":head,"history_sha256":digest(history),
            "conflicts_sha256":digest([
                {"index":row["index"],"conflicts":row["retained_conflicts"]}
                for row in history]),
            "claimant_response_receipts":3,
            "authenticated_retrieval_sessions":0,
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-146",
            "status":"HOLD_MISSING_AUTHENTICATED_RETRIEVAL_SESSION",
            "claimant_response_receipts":0,
            "authenticated_retrieval_sessions":0,
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    for key in ("previous","source-history","receipts"):
        parser.add_argument("--"+key)
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    args=parser.parse_args()
    provided=(args.previous,args.source_history,args.receipts)
    need(all(provided) or not any(provided),"partial retrieval evidence bundle")
    if all(provided):
        read=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=report(append(read(args.previous),read(args.source_history),
                             read(args.receipts)))
    else:result=missing()
    path=Path(args.output);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps({"phase":"RUST-146","status":result["status"]},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-146 HOLD: independently authenticated retrieval absent")
if __name__=="__main__":main()
