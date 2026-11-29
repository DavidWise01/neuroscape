#!/usr/bin/env python3
"""RUST-141 externally claimed provider-fork highwater qualification.

Checks canonical RUST-140 signed checkpoint bytes and retained conflict
commitments against frozen histories. Claimed externally obtained copies are
not proof of independently controlled external custody. Authority remains HOLD.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from durable_provider_fork_evidence_rust140 import validate, verify_signed
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST141_PROVIDER_HIGHWATER_QUALIFICATION_V1"
HOLD="HOLD_EXTERNAL_PROVIDER_HIGHWATER_UNVERIFIED"
ROOT_FIELDS=("controller","signer","root","network","acquisition")
MAX_BYTES=1048576
CLAIM_KEYS={"domain","custodian_id","retrieval_id","acquisition_nonce_sha256",
            "challenge_nonce_sha256","signed_highwater","payload_base64",
            "payload_sha256","source_ancestry","acquisition_origin",
            "independent_channel_authenticated","fork_selected","release_authorized"}

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(c in "0123456789abcdef" for c in value),
         "lowercase sha256 required")
    return value

def ident(value):
    need(isinstance(value,str) and 0<len(value)<=128,
         "nonempty bounded identifier required")
    return value

def inspect(history,claim,verifier):
    need(isinstance(claim,dict) and set(claim)==CLAIM_KEYS
         and claim["domain"]==DOMAIN,"signed highwater claim schema mismatch")
    for key in ("custodian_id","retrieval_id"):ident(claim[key])
    for key in ("acquisition_nonce_sha256","challenge_nonce_sha256"):sha(claim[key])
    need(claim["acquisition_origin"]=="CLAIMANT_SUPPLIED",
         "claimed copies cannot authenticate acquisition origin")
    for flag in ("independent_channel_authenticated","fork_selected","release_authorized"):
        need(claim[flag] is False,"unearned provider authority")
    ancestry=claim["source_ancestry"]
    need(isinstance(ancestry,dict) and set(ancestry)==set(ROOT_FIELDS),
         "five-dimensional custody ancestry required")
    for value in ancestry.values():sha(value)
    payload,receipt_sha=verify_signed(history,claim["signed_highwater"],verifier)
    encoded=claim["payload_base64"]
    need(isinstance(encoded,str) and 0<len(encoded)<=1400000,
         "bounded canonical signed checkpoint bytes required")
    try:raw=base64.b64decode(encoded,validate=True)
    except (binascii.Error,ValueError):
        raise ValueError("invalid canonical highwater encoding") from None
    need(0<len(raw)<=MAX_BYTES and raw==canonical(payload),
         "signed highwater bytes do not match the frozen history")
    need(hashlib.sha256(raw).hexdigest()==sha(claim["payload_sha256"]),
         "provider highwater payload digest mismatch")
    return {"custodian_id":claim["custodian_id"],
            "retrieval_id":claim["retrieval_id"],
            "acquisition_nonce_sha256":claim["acquisition_nonce_sha256"],
            "challenge_nonce_sha256":claim["challenge_nonce_sha256"],
            "head_sha256":payload["head_sha256"],
            "history_sha256":payload["history_sha256"],
            "retained_conflicts_sha256":payload["retained_conflicts_sha256"],
            "epoch_count":payload["epoch_count"],
            "payload_sha256":claim["payload_sha256"],
            "signer_pin":payload["signer_pin"],
            "signed_nonce_sha256":payload["nonce_sha256"],
            "signature_receipt_sha256":sha(receipt_sha),
            "source_ancestry":{key:ancestry[key] for key in ROOT_FIELDS}}

def assess(previous,current,claims,verifier=verify_key_and_signature):
    previous_head=validate(previous)
    current_head=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "RUST-140 history not an immutable extension")
    need(isinstance(claims,list) and len(claims)==3,
         "exactly three claimed external highwater copies required")
    rows=[inspect(history,item,verifier)
          for history,item in zip((previous,current,current),claims)]
    need(rows[0]["head_sha256"]==previous_head
         and rows[1]["head_sha256"]==current_head
         and rows[2]["head_sha256"]==current_head
         and rows[0]["epoch_count"]<rows[1]["epoch_count"]
         and rows[1]["epoch_count"]==rows[2]["epoch_count"],
         "stale/current provider highwaters not correctly anchored")
    flags={"STALE_PREDECESSOR_HIGHWATER",
           "COMMON_SIGNED_PROVIDER_FORK_ANCESTRY",
           "EXTERNAL_ACQUISITION_UNVERIFIED"}
    for i,a in enumerate(rows):
        for b in rows[i+1:]:
            for key,flag in (
                ("custodian_id","REUSED_CUSTODIAN_ID"),
                ("retrieval_id","REUSED_RETRIEVAL_ID"),
                ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                ("head_sha256","DUPLICATED_PROVIDER_FORK_HEAD"),
                ("payload_sha256","DUPLICATED_PROVIDER_FORK_BYTES"),
                ("signature_receipt_sha256","REUSED_SIGNATURE_RECEIPT"),
                ("signer_pin","REUSED_SIGNER_PIN"),
                ("signed_nonce_sha256","REPLAYED_SIGNED_NONCE")):
                if a[key]==b[key]:flags.add(flag)
            for key in ROOT_FIELDS:
                if a["source_ancestry"][key]==b["source_ancestry"][key]:
                    flags.add("SHARED_"+key.upper()+"_ANCESTRY")
    return {"phase":"RUST-141","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":previous_head,
            "current_head_sha256":current_head,
            "retained_claims":[{k:v for k,v in row.items() if k!="source_ancestry"}
                               for row in rows],
            "ancestry_sha256":[digest(row["source_ancestry"]) for row in rows],
            "retained_conflicts":sorted(flags),
            "locally_verified_checkpoint_byte_parity":True,
            "locally_verified_conflict_commitments":True,
            "claimed_external_highwaters":3,
            "independent_external_highwaters_verified":0,
            "external_channels_authenticated":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-141",
            "status":"HOLD_MISSING_EXTERNAL_PROVIDER_HIGHWATER",
            "claimed_external_highwaters":0,
            "independent_external_highwaters_verified":0,
            "external_channels_authenticated":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for name in ("previous","current","claims"):p.add_argument("--"+name)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    a=p.parse_args()
    inputs=(a.previous,a.current,a.claims)
    need(all(inputs) or not any(inputs),"partial highwater qualification inputs")
    if all(inputs):
        read=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        outcome=assess(read(a.previous),read(a.current),read(a.claims))
    else:outcome=missing()
    path=Path(a.output);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("x",encoding="utf-8") as stream:
        json.dump(outcome,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps({"phase":outcome["phase"],"status":outcome["status"]},sort_keys=True))
    if not a.allow_hold_record:
        raise SystemExit("RUST-141 HOLD: independent external highwater acquisition not established")

if __name__=="__main__":main()
