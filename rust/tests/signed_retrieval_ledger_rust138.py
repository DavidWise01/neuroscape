#!/usr/bin/env python3
"""RUST-138: signed, append-only, bounded public-acquisition evidence ledger.

Retains RUST-137 byte receipts and failures without interpreting GitHub mirrors
as independent witnesses. A signature authenticates the *local* history, not
the external acquisition channel. No live retrieval without --requests.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from operator_continuity_rust105 import need
from external_acquisition_probe_rust137 import (
    audit as acquire_public, object_hash, MAX_BYTES)

DOMAIN="NEUROSCAPE_RUST138_SIGNED_RETRIEVAL_EVIDENCE_V1"
SOURCE="NEUROSCAPE_RUST137_EXTERNAL_ACQUISITION_PROBE_V1"
HOLD="HOLD_SIGNED_RETRIEVAL_INDEPENDENCE_UNVERIFIED"
ZERO="0"*64
LIMIT=1024
RECEIPT_KEYS=("request_sha256","url","witness_id","challenge_nonce_sha256",
              "declared_source_root","response_status","content_type","etag",
              "byte_length","payload_sha256","payload_base64",
              "expected_digest_matches","acquisition_state","receipt_sha256")
STATES=("NOT_ACQUIRED","BOUNDED_BYTES_OBSERVED","SOURCE_DIGEST_MISMATCH",
        "HTTP_STATUS_OR_EMPTY_BODY","ACQUISITION_FAILED")
AUTHORITY=("external_channel_independence_verified",
           "globally_authenticated_latest","fork_selected",
           "recovery_authorized","release_authorized","live_gameplay_authorized")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(v):
    need(isinstance(v,str) and len(v)==64 and
         all(ch in "0123456789abcdef" for ch in v),"lowercase sha256 required")
    return v

def receipt_shape(r):
    need(isinstance(r,dict) and set(r) in (
        set(RECEIPT_KEYS),set(RECEIPT_KEYS)|{"failure_type"}),
        "RUST-137 retrieval receipt schema invalid")
    sha(r["request_sha256"]);sha(r["challenge_nonce_sha256"])
    sha(r["receipt_sha256"])
    need(isinstance(r["witness_id"],str) and 0<len(r["witness_id"])<=128,
         "witness identity missing")
    need(isinstance(r["url"],str) and r["url"].startswith("https://"),
         "public HTTPS retrieval URL required")
    need(r["declared_source_root"]=="GITHUB_PUBLIC_CORPUS",
         "retrieval source ancestry substitution")
    need(r["acquisition_state"] in STATES,"unknown retrieval state")
    need(type(r["byte_length"]) is int and 0<=r["byte_length"]<=MAX_BYTES,
         "bounded retained byte length required")
    need(r["expected_digest_matches"] in (True,False,None),
         "expected byte parity state invalid")
    if r["response_status"] is not None:
        need(type(r["response_status"]) is int and 100<=r["response_status"]<=599,
             "invalid HTTP status")
    for name in ("content_type","etag"):
        need(r[name] is None or (isinstance(r[name],str) and len(r[name])<=256),
             "bounded response metadata required")
    if r["acquisition_state"] in ("BOUNDED_BYTES_OBSERVED","SOURCE_DIGEST_MISMATCH"):
        need(r["response_status"]==200 and r["byte_length"]>0,
             "successful observation must contain a 200 response body")
        sha(r["payload_sha256"])
        encoded=r["payload_base64"]
        need(isinstance(encoded,str) and len(encoded)<=4*((MAX_BYTES+2)//3),
             "base64 payload cap exceeded")
        try:raw=base64.b64decode(encoded,validate=True)
        except (binascii.Error,ValueError):
            raise ValueError("retrieval bytes malformed") from None
        need(len(raw)==r["byte_length"] and
             hashlib.sha256(raw).hexdigest()==r["payload_sha256"],
             "retained byte length or digest mismatch")
        need((r["expected_digest_matches"] is False)==
             (r["acquisition_state"]=="SOURCE_DIGEST_MISMATCH"),
             "expected source digest mismatch misclassified")
    else:
        need(r["payload_base64"] is None and r["payload_sha256"] is None
             and r["byte_length"]==0,"failed acquisition has unearned bytes")
    if r["acquisition_state"]=="ACQUISITION_FAILED":
        need(isinstance(r.get("failure_type"),str)
             and 0<len(r["failure_type"])<=128,"failure reason missing")
    else:
        need("failure_type" not in r,"failure reason on successful response")
    body={k:v for k,v in r.items() if k!="receipt_sha256"}
    need(r["receipt_sha256"]==object_hash(body),"retrieval receipt modified")

def observation_shape(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "probe_sha256","receipts","upstream_conflicts","observed_count"},
         "retrieval observation schema invalid")
    sha(obs["probe_sha256"])
    need(isinstance(obs["receipts"],list) and len(obs["receipts"])==3,
         "three bounded receipt slots required")
    for r in obs["receipts"]:receipt_shape(r)
    flags=obs["upstream_conflicts"]
    need(isinstance(flags,list) and flags==sorted(set(flags))
         and "COMMON_GITHUB_SOURCE_ANCESTRY" in flags,
         "shared GitHub source ancestry erased")
    count=sum(r["acquisition_state"]=="BOUNDED_BYTES_OBSERVED"
              for r in obs["receipts"])
    need(type(obs["observed_count"]) is int and obs["observed_count"]==count,
         "download evidence count incorrectly claimed")

def observe(probe):
    need(isinstance(probe,dict) and probe.get("phase")=="RUST-137"
         and probe.get("domain")==SOURCE and probe.get("status")==
         "HOLD_INDEPENDENT_CHANNEL_AUTHENTICATION_UNVERIFIED"
         and probe.get("independently_authenticated_witnesses")==0,
         "RUST-137 public-only HOLD probe required")
    for flag in AUTHORITY:
        need(probe.get(flag) is False,"external channel incorrectly promoted")
    obs={"probe_sha256":digest(probe),"receipts":probe.get("receipts"),
         "upstream_conflicts":probe.get("retained_conflicts"),
         "observed_count":probe.get("bounded_public_retrievals_observed")}
    observation_shape(obs)
    return obs

def conflicts(previous,obs):
    flags=set(obs["upstream_conflicts"])
    for row in previous:
        earlier=row["observation"]
        if obs["probe_sha256"]==earlier["probe_sha256"]:
            flags.add("REPLAYED_PROBE_REPORT")
        for r in obs["receipts"]:
            for s in earlier["receipts"]:
                for field,reason in (
                    ("request_sha256","REPLAYED_REQUEST_DIGEST"),
                    ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                    ("witness_id","REUSED_WITNESS_ID"),
                    ("url","REUSED_RETRIEVAL_URL"),
                    ("receipt_sha256","REPLAYED_RETRIEVAL_RECEIPT")):
                    if r[field]==s[field]:flags.add(reason)
                if (r["payload_sha256"] is not None and
                    r["payload_sha256"]==s["payload_sha256"]):
                    flags.add("REPLAYED_RETRIEVED_BYTES")
    return sorted(flags)

def validate(history):
    need(isinstance(history,list) and len(history)<=LIMIT,
         "bounded immutable retrieval history required")
    head=ZERO
    for i,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
            "domain","index","previous_sha256","observation",
            "retained_conflicts","authority_hold","entry_sha256"},
            "retrieval ledger row schema invalid")
        body={key:val for key,val in row.items() if key!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==i and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "retrieval history predecessor or digest altered")
        observation_shape(row["observation"])
        need(row["retained_conflicts"]==conflicts(history[:i],row["observation"]),
             "historical replay evidence erased")
        need(row["authority_hold"] is True,"retrieval history granted authority")
        head=row["entry_sha256"]
    return head

def append(history,probe):
    head=validate(history)
    need(len(history)<LIMIT,"ledger capacity reached: no overwrite")
    obs=observe(probe)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":conflicts(history,obs),
          "authority_hold":True}
    result=history+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(bool(history),"cannot sign empty retrieval history")
    return {"phase":"RUST-138","domain":DOMAIN,"epoch_count":len(history),
            "head_sha256":head,"history_sha256":digest(history),
            "retained_conflicts_sha256":digest([
                {"index":r["index"],"conflicts":r["retained_conflicts"]}
                for r in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed retrieval highwater required")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed retrieval evidence modified")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def audit(previous,current,prior_signed,new_signed,
          verifier=verify_key_and_signature):
    old=validate(previous);new=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "retrieval evidence rollback or rewrite")
    a,receipt_a=verify_signed(previous,prior_signed,verifier)
    b,receipt_b=verify_signed(current,new_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==old,
         "signed retrieval chain discontinuity")
    need(a["signer_pin"]!=b["signer_pin"]
         and a["nonce_sha256"]!=b["nonce_sha256"],
         "signing nonce or key reused")
    return {"phase":"RUST-138","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":new,
            "history_sha256":b["history_sha256"],
            "retained_conflicts_sha256":b["retained_conflicts_sha256"],
            "previous_signature_receipt_sha256":receipt_a,
            "current_signature_receipt_sha256":receipt_b,
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-138",
            "status":"HOLD_MISSING_SIGNED_RETRIEVAL_EVIDENCE",
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--previous")
    p.add_argument("--probe")
    p.add_argument("--requests")
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    supplied=(args.previous,args.probe,args.requests)
    need((not any(supplied)) or (args.previous is not None and
         (args.probe is not None)!=(args.requests is not None)),
         "require prior ledger with exactly one explicit probe or requests input")
    if not any(supplied):out=missing()
    else:
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        prior=load(args.previous)
        probe=load(args.probe) if args.probe else acquire_public(load(args.requests))
        latest=append(prior,probe)
        out={"phase":"RUST-138","domain":DOMAIN,"status":HOLD,
             "history":latest,"head_sha256":validate(latest),
             "history_sha256":digest(latest),
             "independently_authenticated_witnesses":0,
             "independent_external_custody_verified":False,
             "globally_authenticated_latest":False,"fork_selected":False,
             "recovery_authorized":False,"release_authorized":False,
             "live_gameplay_authorized":False}
    dest=Path(args.output);dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open("x",encoding="utf-8") as file:
        json.dump(out,file,sort_keys=True,indent=2);file.write("\n")
    print(json.dumps({"phase":"RUST-138","status":HOLD,
                      "head_sha256":out.get("head_sha256")},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-138 HOLD: independent acquisition unverified")

if __name__=="__main__":
    main()
