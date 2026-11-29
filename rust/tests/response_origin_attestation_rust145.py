#!/usr/bin/env python3
"""RUST-145 claimant response-origin attestation and immutable replay ledger.

Consumes RUST-144 claimant-only reports. A declared acquisition origin is not
an authenticated external provider, even when HTTP metadata and payload
fingerprints agree. Never promotes independent custody or release.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical
from operator_continuity_rust105 import need
from witness_response_acquisition_rust144 import validate as validate144,report as report144

DOMAIN="NEUROSCAPE_RUST145_RESPONSE_ORIGIN_ATTESTATION_V1"
HOLD="HOLD_RESPONSE_ORIGIN_INDEPENDENCE_UNVERIFIED"
ZERO="0"*64
CAP=1024
ORIGIN_FIELDS=("witness_id","provider_id","retrieval_id","session_id",
               "issuance_sha256","response_sha256","source_head_sha256",
               "acquisition_nonce_sha256","transport_status",
               "etag_sha256","response_origin","origin_attestation_sha256",
               "independent_channel_authenticated")
AUTHORITY=("independent_external_custody_verified","globally_authenticated_latest",
           "fork_selected","recovery_authorized","release_authorized",
           "live_gameplay_authorized")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()
def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(x in "0123456789abcdef" for x in value),
         "lowercase sha256 required")
    return value
def ident(value):
    need(isinstance(value,str) and 0<len(value)<=128,"bounded identity required")
    return value

def origin_body(receipt,provider,session,etag):
    return {"witness_id":receipt["witness_id"],
            "provider_id":ident(provider),"retrieval_id":receipt["retrieval_id"],
            "session_id":ident(session),
            "issuance_sha256":receipt["issuance_sha256"],
            "response_sha256":receipt["payload_sha256"],
            "source_head_sha256":receipt["source_head_sha256"],
            "acquisition_nonce_sha256":receipt["acquisition_nonce_sha256"],
            "transport_status":"CLAIMANT_DECLARED_HTTP_200",
            "etag_sha256":sha(etag),
            "response_origin":"CLAIMANT_SUPPLIED",
            "independent_channel_authenticated":False}

def claim(receipt,provider,session,etag):
    body=origin_body(receipt,provider,session,etag)
    return {**body,"origin_attestation_sha256":digest(body)}

def check_claim(receipt,item):
    need(isinstance(item,dict) and set(item)==set(ORIGIN_FIELDS),
         "response-origin attestation schema invalid")
    for key in ("witness_id","provider_id","retrieval_id","session_id"):
        ident(item[key])
    for key in ("issuance_sha256","response_sha256","source_head_sha256",
                "acquisition_nonce_sha256","etag_sha256",
                "origin_attestation_sha256"):
        sha(item[key])
    need(item["transport_status"]=="CLAIMANT_DECLARED_HTTP_200"
         and item["response_origin"]=="CLAIMANT_SUPPLIED"
         and item["independent_channel_authenticated"] is False,
         "claimant metadata is not independently authenticated")
    for key,prior_key in (
        ("witness_id","witness_id"),("retrieval_id","retrieval_id"),
        ("issuance_sha256","issuance_sha256"),("response_sha256","payload_sha256"),
        ("source_head_sha256","source_head_sha256"),
        ("acquisition_nonce_sha256","acquisition_nonce_sha256")):
        need(item[key]==receipt[prior_key],"origin not bound to receipt")
    body={key:value for key,value in item.items()
          if key!="origin_attestation_sha256"}
    need(item["origin_attestation_sha256"]==digest(body),
         "origin attestation digest changed")

def observation(source_history,claims):
    validate144(source_history)
    need(bool(source_history),"RUST-144 evidence history missing")
    source=report144(source_history)
    need(source["status"]=="HOLD_INDEPENDENT_WITNESS_RESPONSE_UNVERIFIED"
         and source["independently_authenticated_witnesses"]==0,
         "source was promoted outside custody HOLD")
    receipts=source_history[-1]["observation"]["receipts"]
    need(isinstance(claims,list) and len(claims)==3,
         "three origin claims required")
    for receipt,item in zip(receipts,claims):check_claim(receipt,item)
    return {"source_history_sha256":source["history_sha256"],
            "source_head_sha256":source["head_sha256"],
            "source_conflicts_sha256":source["retained_conflicts_sha256"],
            "claims":[dict(c) for c in claims],
            "upstream_conflicts":list(source_history[-1]["retained_conflicts"])}

def validate_observation(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "source_history_sha256","source_head_sha256",
         "source_conflicts_sha256","claims","upstream_conflicts"},
         "origin observation shape mismatch")
    for key in ("source_history_sha256","source_head_sha256",
                "source_conflicts_sha256"):sha(obs[key])
    need(isinstance(obs["claims"],list) and len(obs["claims"])==3,
         "three source-bound claims required")
    for item in obs["claims"]:
        need(isinstance(item,dict) and set(item)==set(ORIGIN_FIELDS),
             "retained attestation shape invalid")
        for key in ("witness_id","provider_id","retrieval_id","session_id"):
            ident(item[key])
        for key in ("issuance_sha256","response_sha256","source_head_sha256",
                    "acquisition_nonce_sha256","etag_sha256",
                    "origin_attestation_sha256"):sha(item[key])
        need(item["transport_status"]=="CLAIMANT_DECLARED_HTTP_200"
             and item["response_origin"]=="CLAIMANT_SUPPLIED"
             and item["independent_channel_authenticated"] is False,
             "retained witness elevated without evidence")
        need(item["origin_attestation_sha256"]==digest({
             key:value for key,value in item.items()
             if key!="origin_attestation_sha256"}),
             "retained attestation tampered")
    flags=obs["upstream_conflicts"]
    need(isinstance(flags,list) and flags==sorted(set(flags)),
         "upstream replay evidence erased or reordered")

def conflicts(history,obs):
    flags=set(obs["upstream_conflicts"])
    all_rows=[c for entry in history for c in entry["observation"]["claims"]]
    for i,a in enumerate(obs["claims"]):
        for b in obs["claims"][i+1:]+all_rows:
            for field,label in (
                ("witness_id","REUSED_WITNESS_ID"),
                ("provider_id","REUSED_PROVIDER_ID"),
                ("retrieval_id","REUSED_RETRIEVAL_ID"),
                ("session_id","REPLAYED_ORIGIN_SESSION"),
                ("issuance_sha256","REPLAYED_ISSUANCE"),
                ("response_sha256","REPLAYED_RESPONSE_BYTES"),
                ("source_head_sha256","SHARED_SIGNED_SOURCE_HEAD"),
                ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                ("etag_sha256","REUSED_DECLARED_ETAG"),
                ("origin_attestation_sha256","REPLAYED_ORIGIN_ATTESTATION")):
                if a[field]==b[field]:flags.add(label)
    for row in history:
        if obs["source_head_sha256"]==row["observation"]["source_head_sha256"]:
            flags.add("REUSED_RUST144_EVIDENCE_HEAD")
        if obs["source_conflicts_sha256"]==row["observation"]["source_conflicts_sha256"]:
            flags.add("REUSED_SOURCE_CONFLICT_COMMITMENT")
    flags.add("CLAIMANT_HTTP_METADATA_NOT_EXTERNAL_AUTHENTICATION")
    return sorted(flags)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded append-only origin history required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "retained_conflicts","authority_hold","entry_sha256"},
             "origin history schema mismatch")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "origin history SHA-256 chain invalid")
        validate_observation(row["observation"])
        need(row["retained_conflicts"]==conflicts(history[:index],row["observation"]),
             "origin conflict history modified")
        need(row["authority_hold"] is True,"independent authority forged")
        head=row["entry_sha256"]
    return head

def append(history,source_history,claims):
    head=validate(history)
    need(len(history)<CAP,"origin history full; no overwrite")
    obs=observation(source_history,claims)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":conflicts(history,obs),
          "authority_hold":True}
    latest=history+[{**body,"entry_sha256":digest(body)}]
    validate(latest)
    return latest

def report(history):
    head=validate(history)
    need(bool(history),"nonempty origin history required")
    return {"phase":"RUST-145","domain":DOMAIN,"status":HOLD,
            "head_sha256":head,"history_sha256":digest(history),
            "conflicts_sha256":digest([
                {"index":r["index"],"conflicts":r["retained_conflicts"]}
                for r in history]),
            "claimed_origin_attestations":3,
            "independent_origin_attestations_verified":0,
            "authenticated_http_acquisitions":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-145",
            "status":"HOLD_MISSING_AUTHENTICATED_ORIGIN_ACQUISITION",
            "claimed_origin_attestations":0,
            "independent_origin_attestations_verified":0,
            "authenticated_http_acquisitions":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    for name in ("previous","source-history","claims"):
        parser.add_argument("--"+name)
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    args=parser.parse_args()
    provided=(args.previous,args.source_history,args.claims)
    need(all(provided) or not any(provided),"partial origin acquisition bundle")
    if all(provided):
        read=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=report(append(read(args.previous),read(args.source_history),
                             read(args.claims)))
    else:result=missing()
    out=Path(args.output);out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf-8") as file:
        json.dump(result,file,sort_keys=True,indent=2);file.write("\n")
    print(json.dumps({"phase":result["phase"],"status":result["status"]},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-145 HOLD: external response origin unverified")

if __name__=="__main__":main()
