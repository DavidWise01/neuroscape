#!/usr/bin/env python3
"""RUST-144 — bounded claimant response acquisition and immutable replay ledger.

A response is eligible for local parity only if actual retained bytes commit
to the RUST-143 challenge and source head. This module accepts imported
acquisition receipts; it does NOT authenticate an independent acquisition
channel, private signing keys, or release authority.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical
from custody_challenge_issuance_rust143 import validate as validate143
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST144_WITNESS_RESPONSE_ACQUISITION_V1"
HOLD="HOLD_INDEPENDENT_WITNESS_RESPONSE_UNVERIFIED"
ZERO="0"*64
CAP=1024
MAX_BYTES=65536
ANCESTRY=("controller","signer","root","network","acquisition")
RECEIPT_FIELDS=("witness_id","session_id","issuer_id","nonce_sha256",
                "issuance_sha256","source_head_sha256",
                "provider_id","retrieval_id","acquisition_nonce_sha256",
                "source_ancestry","payload_base64","payload_sha256",
                "acquisition_origin","external_channel_authenticated",
                "receipt_sha256")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(v):
    need(isinstance(v,str) and len(v)==64
         and all(c in "0123456789abcdef" for c in v),"lowercase SHA256 required")
    return v

def ident(v):
    need(isinstance(v,str) and 0<len(v)<=128,"bounded identity required")
    return v

def response_bytes(challenge,source_head):
    """Exact deterministic testable challenge response preimage, not a signature."""
    return canonical({"domain":DOMAIN,"witness_id":challenge["witness_id"],
                      "session_id":challenge["session_id"],
                      "issuance_sha256":challenge["issuance_sha256"],
                      "nonce_sha256":challenge["nonce_sha256"],
                      "source_head_sha256":source_head})

def make_claim(challenge,source_head,provider_id,retrieval_id,acquisition_nonce,ancestry):
    """Produce claimant-side fixture/manifest material, never external proof."""
    raw=response_bytes(challenge,source_head)
    body={"witness_id":challenge["witness_id"],
          "session_id":challenge["session_id"],
          "issuer_id":challenge["issuer_id"],
          "nonce_sha256":challenge["nonce_sha256"],
          "issuance_sha256":challenge["issuance_sha256"],
          "source_head_sha256":source_head,
          "provider_id":provider_id,"retrieval_id":retrieval_id,
          "acquisition_nonce_sha256":acquisition_nonce,
          "source_ancestry":ancestry,
          "payload_base64":base64.b64encode(raw).decode(),
          "payload_sha256":hashlib.sha256(raw).hexdigest(),
          "acquisition_origin":"CLAIMANT_SUPPLIED",
          "external_channel_authenticated":False}
    return {**body,"receipt_sha256":digest(body)}

def inspect(challenge,source_head,claim):
    need(isinstance(claim,dict) and set(claim)==set(RECEIPT_FIELDS),
         "acquisition response schema invalid")
    for key in ("witness_id","session_id","issuer_id","provider_id","retrieval_id"):
        ident(claim[key])
    for key in ("nonce_sha256","issuance_sha256","source_head_sha256",
                "acquisition_nonce_sha256","payload_sha256","receipt_sha256"):
        sha(claim[key])
    need(claim["acquisition_origin"]=="CLAIMANT_SUPPLIED"
         and claim["external_channel_authenticated"] is False,
         "self-asserted independence is prohibited")
    provenance=claim["source_ancestry"]
    need(isinstance(provenance,dict) and set(provenance)==set(ANCESTRY),
         "five-dimensional provenance required")
    for val in provenance.values():sha(val)
    for key in ("witness_id","session_id","issuer_id","nonce_sha256",
                "issuance_sha256"):
        need(claim[key]==challenge[key],"response bound to wrong challenge")
    need(claim["source_head_sha256"]==source_head,"response bound to stale source")
    body={k:v for k,v in claim.items() if k!="receipt_sha256"}
    need(digest(body)==claim["receipt_sha256"],"receipt commitment modified")
    encoded=claim["payload_base64"]
    need(isinstance(encoded,str) and 0<len(encoded)<=4*((MAX_BYTES+2)//3),
         "retained response byte cap exceeded")
    try:raw=base64.b64decode(encoded,validate=True)
    except (binascii.Error,ValueError):
        raise ValueError("response base64 malformed") from None
    need(0<len(raw)<=MAX_BYTES
         and hashlib.sha256(raw).hexdigest()==claim["payload_sha256"],
         "response body digest mismatch")
    need(raw==response_bytes(challenge,source_head),
         "response bytes do not bind challenge preimage")
    return {"witness_id":claim["witness_id"],
            "session_id":claim["session_id"],"issuer_id":claim["issuer_id"],
            "provider_id":claim["provider_id"],
            "retrieval_id":claim["retrieval_id"],
            "nonce_sha256":claim["nonce_sha256"],
            "issuance_sha256":claim["issuance_sha256"],
            "source_head_sha256":claim["source_head_sha256"],
            "acquisition_nonce_sha256":claim["acquisition_nonce_sha256"],
            "payload_sha256":claim["payload_sha256"],
            "receipt_sha256":claim["receipt_sha256"],
            "ancestry_sha256":digest(provenance),
            "source_ancestry":dict(provenance),
            "acquisition_origin":"CLAIMANT_SUPPLIED"}

def observation(challenge_history,claims):
    validate143(challenge_history)
    need(bool(challenge_history),"nonempty custody challenge history required")
    source=challenge_history[-1]["observation"]
    challenges=source["challenges"]
    need(isinstance(claims,list) and len(claims)==3,
         "exactly three bounded witness response receipts required")
    rows=[inspect(challenge,source["source_head_sha256"],claim)
          for challenge,claim in zip(challenges,claims)]
    return {"challenge_head_sha256":validate143(challenge_history),
            "challenge_history_sha256":digest(challenge_history),
            "signed_source_head_sha256":source["source_head_sha256"],
            "receipts":rows,
            "upstream_conflicts":list(challenge_history[-1]["retained_conflicts"])}

def observation_shape(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "challenge_head_sha256","challenge_history_sha256",
         "signed_source_head_sha256","receipts","upstream_conflicts"},
         "response observation shape invalid")
    for key in ("challenge_head_sha256","challenge_history_sha256",
                "signed_source_head_sha256"):sha(obs[key])
    rows=obs["receipts"]
    need(isinstance(rows,list) and len(rows)==3,"three response slots required")
    for row in rows:
        need(isinstance(row,dict) and set(row)=={
             "witness_id","session_id","issuer_id","provider_id","retrieval_id",
             "nonce_sha256","issuance_sha256","source_head_sha256",
             "acquisition_nonce_sha256","payload_sha256","receipt_sha256",
             "ancestry_sha256","source_ancestry","acquisition_origin"},
             "response projection schema invalid")
        for key in ("witness_id","session_id","issuer_id","provider_id","retrieval_id"):
            ident(row[key])
        for key in ("nonce_sha256","issuance_sha256","source_head_sha256",
                    "acquisition_nonce_sha256","payload_sha256","receipt_sha256",
                    "ancestry_sha256"):sha(row[key])
        need(row["acquisition_origin"]=="CLAIMANT_SUPPLIED"
             and isinstance(row["source_ancestry"],dict)
             and set(row["source_ancestry"])==set(ANCESTRY)
             and all(sha(v) for v in row["source_ancestry"].values())
             and digest(row["source_ancestry"])==row["ancestry_sha256"],
             "forged source ancestry projection")
        need(row["source_head_sha256"]==obs["signed_source_head_sha256"],
             "source-head projection inconsistent")
    conflicts=obs["upstream_conflicts"]
    need(isinstance(conflicts,list) and conflicts==sorted(set(conflicts)),
         "upstream conflict ordering invalid")

def conflicts(history,obs):
    flags=set(obs["upstream_conflicts"])
    current=obs["receipts"]
    past=[r for entry in history for r in entry["observation"]["receipts"]]
    for i,a in enumerate(current):
        for b in current[i+1:]+past:
            for key,flag in (
                ("witness_id","REUSED_WITNESS_ID"),
                ("session_id","REUSED_ACQUISITION_SESSION"),
                ("issuer_id","REUSED_ISSUER"),
                ("provider_id","REUSED_PROVIDER_ID"),
                ("retrieval_id","REUSED_RETRIEVAL_ID"),
                ("nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                ("issuance_sha256","REPLAYED_ISSUANCE"),
                ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                ("payload_sha256","REPLAYED_RESPONSE_BYTES"),
                ("receipt_sha256","REPLAYED_RESPONSE_RECEIPT"),
                ("ancestry_sha256","SHARED_SOURCE_ANCESTRY")):
                if a[key]==b[key]:flags.add(flag)
            for dim in ANCESTRY:
                if a["source_ancestry"][dim]==b["source_ancestry"][dim]:
                    flags.add("SHARED_"+dim.upper()+"_ANCESTRY")
    for entry in history:
        earlier=entry["observation"]
        if obs["challenge_head_sha256"]==earlier["challenge_head_sha256"]:
            flags.add("REPLAYED_CHALLENGE_LEDGER_HEAD")
        if obs["signed_source_head_sha256"]==earlier["signed_source_head_sha256"]:
            flags.add("REUSED_SIGNED_CUSTODY_HIGHWATER")
    return sorted(flags)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded append-only response ledger required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "retained_conflicts","authority_hold","entry_sha256"},
             "response history schema invalid")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "response ledger predecessor or commitment altered")
        observation_shape(row["observation"])
        need(row["retained_conflicts"]==conflicts(history[:index],row["observation"]),
             "retained response conflict erased")
        need(row["authority_hold"] is True,"independence HOLD promoted")
        head=row["entry_sha256"]
    return head

def append(history,challenge_history,claims):
    head=validate(history)
    need(len(history)<CAP,"response history at capacity: no overwrite")
    obs=observation(challenge_history,claims)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":conflicts(history,obs),
          "authority_hold":True}
    result=history+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def report(history):
    head=validate(history)
    need(bool(history),"empty history has no observations")
    return {"phase":"RUST-144","domain":DOMAIN,"status":HOLD,
            "history_sha256":digest(history),"head_sha256":head,
            "retained_conflicts_sha256":digest([
                {"index":e["index"],"flags":e["retained_conflicts"]}
                for e in history]),
            "local_challenge_byte_parity":True,
            "claimed_witness_responses":3,
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-144",
            "status":"HOLD_MISSING_INDEPENDENT_WITNESS_RESPONSES",
            "claimed_witness_responses":0,
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for key in ("previous","challenge-history","claims"):
        p.add_argument("--"+key)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    supplied=(args.previous,args.challenge_history,args.claims)
    need(all(supplied) or not any(supplied),"partial witness response bundle")
    if all(supplied):
        read=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=report(append(read(args.previous),read(args.challenge_history),
                             read(args.claims)))
    else:result=missing()
    out=Path(args.output);out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf-8") as file:
        json.dump(result,file,indent=2,sort_keys=True);file.write("\n")
    print(json.dumps({"phase":result["phase"],"status":result["status"]},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-144 HOLD: independent acquisition not authenticated")

if __name__=="__main__":main()
