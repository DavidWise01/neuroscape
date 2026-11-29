#!/usr/bin/env python3
"""RUST-139: cross-provider signed retrieval independence challenge.

Three claimant-supplied highwater copies are locally checked against frozen
RUST-138 history. Distinct labels, signatures and response hashes do not
authenticate independent channels or create three independent witnesses.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical,verify_key_and_signature
from signed_retrieval_ledger_rust138 import validate,verify_signed
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST139_CROSS_PROVIDER_INDEPENDENCE_V1"
HOLD="HOLD_CROSS_PROVIDER_INDEPENDENCE_UNVERIFIED"
ANCESTRY=("controller","signer","root","network","acquisition")
MAX_BYTES=1048576
FIELDS={"domain","provider_id","retrieval_id","acquisition_nonce_sha256",
        "source_ancestry","signed_highwater","payload_base64","payload_sha256",
        "independent_channel_authenticated","witness_qualified",
        "release_authorized","fork_selected"}

def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(ch in "0123456789abcdef" for ch in value),
         "lowercase SHA-256 required")
    return value

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def identity(value):
    need(isinstance(value,str) and 0<len(value)<=128,"bounded identity required")
    return value

def inspect(history,claim,verifier):
    need(isinstance(claim,dict) and set(claim)==FIELDS
         and claim["domain"]==DOMAIN,"cross-provider claim schema invalid")
    for name in ("provider_id","retrieval_id"):identity(claim[name])
    for flag in ("independent_channel_authenticated","witness_qualified",
                 "release_authorized","fork_selected"):
        need(claim[flag] is False,"claim cannot promote independent custody")
    provenance=claim["source_ancestry"]
    need(isinstance(provenance,dict) and set(provenance)==set(ANCESTRY),
         "five-dimensional source provenance required")
    for key in ANCESTRY:sha(provenance[key])
    signed=claim["signed_highwater"]
    payload,receipt=verify_signed(history,signed,verifier)
    encoded=claim["payload_base64"]
    need(isinstance(encoded,str) and 0<len(encoded)<=1400000,
         "bounded signed highwater bytes required")
    try:raw=base64.b64decode(encoded,validate=True)
    except (binascii.Error,ValueError):
        raise ValueError("malformed highwater encoding") from None
    need(0<len(raw)<=MAX_BYTES and raw==canonical(payload),
         "signed retrieval checkpoint byte mismatch")
    need(hashlib.sha256(raw).hexdigest()==sha(claim["payload_sha256"]),
         "retrieval highwater digest mismatch")
    return {"provider_id":claim["provider_id"],
            "retrieval_id":claim["retrieval_id"],
            "acquisition_nonce_sha256":sha(claim["acquisition_nonce_sha256"]),
            "epoch_count":payload["epoch_count"],
            "head_sha256":payload["head_sha256"],
            "history_sha256":payload["history_sha256"],
            "retained_conflicts_sha256":payload["retained_conflicts_sha256"],
            "payload_sha256":sha(claim["payload_sha256"]),
            "signature_receipt_sha256":sha(receipt),
            "signer_pin":payload["signer_pin"],
            "signed_nonce_sha256":payload["nonce_sha256"],
            "source_ancestry":{key:provenance[key] for key in ANCESTRY}}

def assess(previous,current,claims,verifier=verify_key_and_signature):
    prev=validate(previous);now=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "RUST-138 signed history rollback or rewrite")
    need(isinstance(claims,list) and len(claims)==3,
         "exactly three claimed provider copies required")
    # Previous highwater is deliberately retained as a stale witness;
    # the other two copies bind to the same current source ancestry.
    rows=[inspect(previous,claims[0],verifier),
          inspect(current,claims[1],verifier),
          inspect(current,claims[2],verifier)]
    need(rows[0]["head_sha256"]==prev and
         rows[1]["head_sha256"]==now and
         rows[2]["head_sha256"]==now,
         "provider highwater not bound to frozen source history")
    need(rows[0]["epoch_count"]<rows[1]["epoch_count"]
         and rows[1]["epoch_count"]==rows[2]["epoch_count"],
         "predecessor/current epoch mismatch")
    flags={"STALE_PREDECESSOR_HIGHWATER",
           "COMMON_SIGNED_RETRIEVAL_ANCESTRY",
           "CLAIMED_PROVIDER_COPIES_NOT_INDEPENDENT"}
    for index,a in enumerate(rows):
        for b in rows[index+1:]:
            for field,label in (
                ("provider_id","REUSED_PROVIDER_ID"),
                ("retrieval_id","REUSED_RETRIEVAL_ID"),
                ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                ("head_sha256","DUPLICATED_SIGNED_HIGHWATER_HEAD"),
                ("payload_sha256","DUPLICATED_SIGNED_HIGHWATER_BYTES"),
                ("signature_receipt_sha256","REUSED_SIGNATURE_RECEIPT"),
                ("signer_pin","REUSED_SIGNER_PIN"),
                ("signed_nonce_sha256","REPLAYED_SIGNING_NONCE")):
                if a[field]==b[field]:flags.add(label)
            for key in ANCESTRY:
                if a["source_ancestry"][key]==b["source_ancestry"][key]:
                    flags.add("SHARED_"+key.upper()+"_ANCESTRY")
    return {"phase":"RUST-139","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":prev,"current_head_sha256":now,
            "retained_claims":[{k:v for k,v in row.items() if k!="source_ancestry"}
                               for row in rows],
            "ancestry_sha256":[digest(row["source_ancestry"]) for row in rows],
            "retained_conflicts":sorted(flags),
            "locally_verified_signed_byte_parity":True,
            "claimed_provider_copies":3,
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "external_channels_authenticated":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-139",
            "status":"HOLD_MISSING_CROSS_PROVIDER_ACQUISITION",
            "claimed_provider_copies":0,
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "external_channels_authenticated":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    for field in ("previous","current","claims"):
        parser.add_argument("--"+field)
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    args=parser.parse_args()
    provided=(args.previous,args.current,args.claims)
    need(all(provided) or not any(provided),"partial cross-provider evidence")
    if all(provided):
        load=lambda p:json.loads(Path(p).read_text(encoding="utf-8"))
        output=assess(load(args.previous),load(args.current),load(args.claims))
    else:output=missing()
    path=Path(args.output);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("x",encoding="utf-8") as stream:
        json.dump(output,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps({"phase":output["phase"],"status":output["status"]},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-139 HOLD: cross-provider independence unverified")
if __name__=="__main__":main()
