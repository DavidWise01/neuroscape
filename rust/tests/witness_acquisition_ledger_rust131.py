#!/usr/bin/env python3
"""RUST-131 challenge issuance and acquisition replay ledger.

Retains claimed RUST-130 witness responses and local challenge issuance.
Neither a claimant's hash receipt nor a purported retrieval proves independent
custody. This phase never grants external witness, fork, or release authority.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST131_CHALLENGE_ACQUISITION_LEDGER_V1"
SOURCE="NEUROSCAPE_RUST130_WITNESS_CHALLENGE_V1"
SOURCE_HOLD="HOLD_WITNESS_INDEPENDENCE_UNVERIFIED"
HOLD="HOLD_INDEPENDENT_WITNESS_ACQUISITION_UNVERIFIED"
ZERO="0"*64
CAP=1024
COPY=("custodian_id","retrieval_id","acquisition_nonce_sha256","epoch_count",
      "head_sha256","history_sha256","conflicts_sha256","payload_sha256",
      "signature_receipt_sha256","signer_pin","signed_nonce_sha256",
      "challenge_nonce_sha256","challenge_receipt_sha256")
AUTHORITY=("independent_external_custody_verified","external_channels_authenticated",
           "globally_authenticated_latest","fork_selected","release_authorized",
           "recovery_authorized","live_gameplay_authorized","witness_independence_proven")

def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def sha(x):
    need(isinstance(x,str) and len(x)==64 and
         all(c in "0123456789abcdef" for c in x),"lowercase SHA-256 required")
    return x

def token(x):
    need(isinstance(x,str) and 0<len(x)<=128,"nonempty bounded identity required")
    return x

def copy_shape(item):
    need(isinstance(item,dict) and set(item)==set(COPY),"signed witness copy schema")
    for field in ("custodian_id","retrieval_id"):token(item[field])
    need(type(item["epoch_count"]) is int and 0<item["epoch_count"]<=CAP,
         "invalid signed epoch")
    for field in COPY:
        if field not in ("custodian_id","retrieval_id","epoch_count"):sha(item[field])

def issued_shape(issued):
    need(isinstance(issued,list) and len(issued)==2,"exactly two local challenges")
    for item in issued:
        need(isinstance(item,dict) and set(item)=={
            "session_id","issuer_id","challenge_nonce_sha256","challenge_sha256",
            "issuance_channel","independent_issuer_verified"},
            "challenge issuance schema mismatch")
        token(item["session_id"]);token(item["issuer_id"])
        need(item["issuance_channel"]=="LOCAL_DECLARED",
             "unverified external issuance channel forbidden")
        need(item["independent_issuer_verified"] is False,
             "issuance independence cannot be self-attested")
        nonce=sha(item["challenge_nonce_sha256"])
        sha(item["challenge_sha256"])
        need(item["challenge_sha256"]==digest({
            "domain":DOMAIN,"session_id":item["session_id"],
            "issuer_id":item["issuer_id"],"challenge_nonce_sha256":nonce}),
            "issued challenge digest does not match declared issuance")

def observation_shape(obs):
    need(isinstance(obs,dict) and set(obs)=={
        "report_sha256","previous_head_sha256","current_head_sha256",
        "claims","ancestry_sha256","upstream_conflicts","issued"},
        "stored witness observation shape mismatch")
    sha(obs["report_sha256"])
    a=sha(obs["previous_head_sha256"]);b=sha(obs["current_head_sha256"])
    need(a!=b,"stale and current highwater indistinguishable")
    claims=obs["claims"];pins=obs["ancestry_sha256"]
    need(isinstance(claims,list) and len(claims)==2
         and isinstance(pins,list) and len(pins)==2,
         "two witness claims and provenance digests required")
    for item in claims:copy_shape(item)
    for pin in pins:sha(pin)
    need(claims[0]["head_sha256"]==a
         and claims[1]["head_sha256"]==b
         and claims[0]["epoch_count"]<claims[1]["epoch_count"],
         "signed witness highwater order invalid")
    reasons=obs["upstream_conflicts"]
    need(isinstance(reasons,list) and reasons==sorted(set(reasons))
         and all(isinstance(r,str) and 0<len(r)<128 for r in reasons)
         and "STALE_PREDECESSOR_HIGHWATER" in reasons
         and "DIFFERENT_SIGNED_FORK_CONTINUITY_HEADS" in reasons,
         "source fork conflicts missing")
    issued_shape(obs["issued"])
    for item,claim in zip(obs["issued"],claims):
        need(item["challenge_nonce_sha256"]==claim["challenge_nonce_sha256"],
             "challenge issuance and claimed response mismatch")

def observe(report,issued):
    need(isinstance(report,dict) and report.get("phase")=="RUST-130"
         and report.get("domain")==SOURCE and report.get("status")==SOURCE_HOLD
         and report.get("locally_verified_signed_byte_parity") is True
         and report.get("self_claimed_challenge_binding_verified") is True,
         "RUST-130 locally consistent HOLD evidence required")
    for flag in AUTHORITY:
        need(report.get(flag) is False,"unproven witness authority promoted")
    obs={"report_sha256":digest(report),
         "previous_head_sha256":report.get("previous_head_sha256"),
         "current_head_sha256":report.get("current_head_sha256"),
         "claims":report.get("retained_claims"),
         "ancestry_sha256":report.get("ancestry_sha256"),
         "upstream_conflicts":report.get("retained_conflicts"),
         "issued":issued}
    observation_shape(obs)
    return obs

def conflicts(history,obs):
    found=set(obs["upstream_conflicts"])
    issued=obs["issued"]
    if issued[0]["challenge_nonce_sha256"]==issued[1]["challenge_nonce_sha256"]:
        found.add("INTRA_SESSION_CHALLENGE_NONCE_REUSE")
    if issued[0]["session_id"]==issued[1]["session_id"]:
        found.add("COMMON_DECLARED_ACQUISITION_SESSION")
    if issued[0]["issuer_id"]==issued[1]["issuer_id"]:
        found.add("SHARED_CHALLENGE_ISSUER")
    for row in history:
        old=row["observation"]
        if old["report_sha256"]==obs["report_sha256"]:
            found.add("REPLAYED_WITNESS_REPORT")
        if obs["current_head_sha256"]==old["previous_head_sha256"]:
            found.add("REINTRODUCED_STALE_WITNESS_HIGHWATER")
        if obs["current_head_sha256"]!=old["current_head_sha256"]:
            found.add("UNPROVEN_CROSS_SESSION_HIGHWATER_ORDER")
        if set(obs["ancestry_sha256"]) & set(old["ancestry_sha256"]):
            found.add("REUSED_CUSTODY_ANCESTRY")
        for prev in old["issued"]:
            for curr in issued:
                for field,label in (
                    ("session_id","REUSED_ACQUISITION_SESSION"),
                    ("issuer_id","REUSED_ISSUER_ID"),
                    ("challenge_nonce_sha256","REPLAYED_ISSUED_CHALLENGE_NONCE"),
                    ("challenge_sha256","REPLAYED_ISSUANCE_COMMITMENT")):
                    if prev[field]==curr[field]:found.add(label)
        for prev in old["claims"]:
            for curr in obs["claims"]:
                for field,label in (
                    ("custodian_id","REUSED_CUSTODIAN_ID"),
                    ("retrieval_id","REUSED_RETRIEVAL_ID"),
                    ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                    ("payload_sha256","REINTRODUCED_SIGNED_HIGHWATER_BYTES"),
                    ("signature_receipt_sha256","REPLAYED_SIGNATURE_RECEIPT"),
                    ("signer_pin","REUSED_SIGNER_PIN"),
                    ("challenge_receipt_sha256","REPLAYED_CHALLENGE_RESPONSE")):
                    if prev[field]==curr[field]:found.add(label)
                if curr["epoch_count"]<prev["epoch_count"]:
                    found.add("REINTRODUCED_STALE_SIGNED_EPOCH")
                if (curr["epoch_count"]==prev["epoch_count"]
                    and curr["head_sha256"]!=prev["head_sha256"]):
                    found.add("CONFLICTING_WITNESS_HEAD_SAME_EPOCH")
    return sorted(found)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded append-only challenge ledger required")
    head=ZERO
    for i,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
            "domain","index","previous_sha256","observation",
            "retained_conflicts","authority_hold","entry_sha256"},
            "challenge ledger row shape mismatch")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int and
             row["index"]==i and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "historical challenge ledger rewritten")
        observation_shape(row["observation"])
        need(row["retained_conflicts"]==conflicts(history[:i],row["observation"]),
             "historical challenge replay/fork conflict erased")
        need(row["authority_hold"] is True,"witness independence improperly promoted")
        head=row["entry_sha256"]
    return head

def append(history,report,issued):
    head=validate(history)
    need(len(history)<CAP,"challenge ledger full: no overwrite")
    obs=observe(report,issued)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":conflicts(history,obs),
          "authority_hold":True}
    output=history+[{**body,"entry_sha256":digest(body)}]
    validate(output)
    return output

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(bool(history),"empty challenge history cannot be signed")
    return {"phase":"RUST-131","domain":DOMAIN,
            "epoch_count":len(history),"head_sha256":head,
            "history_sha256":digest(history),
            "retained_conflicts_sha256":digest([
                {"index":row["index"],"flags":row["retained_conflicts"]}
                for row in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "witness_independence_proven":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed challenge continuity highwater required")
    payload=checkpoint(history,sha(signed.get("signer_pin")),
                       sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==payload,"signed challenge payload changed")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     payload["signer_pin"],canonical(payload))
    return payload,sha(receipt)

def audit(previous,current,old_signed,new_signed,verifier=verify_key_and_signature):
    prior=validate(previous);new=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "challenge history rollback or altered immutable prefix")
    old,receipt_a=verify_signed(previous,old_signed,verifier)
    latest,receipt_b=verify_signed(current,new_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==prior,
         "signed challenge chain predecessor invalid")
    need(old["signer_pin"]!=latest["signer_pin"]
         and old["nonce_sha256"]!=latest["nonce_sha256"],
         "reused signer or signing nonce")
    return {"phase":"RUST-131","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":prior,"current_head_sha256":new,
            "previous_signature_receipt_sha256":receipt_a,
            "current_signature_receipt_sha256":receipt_b,
            "history_sha256":latest["history_sha256"],
            "retained_conflicts_sha256":latest["retained_conflicts_sha256"],
            "challenge_replay_history_retained":True,
            "witness_independence_proven":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-131",
            "status":"HOLD_MISSING_INDEPENDENT_WITNESS_ACQUISITION",
            "witness_independence_proven":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for key in ("previous","current","old-signed","new-signed"):
        p.add_argument("--"+key)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    fields=(args.previous,args.current,args.old_signed,args.new_signed)
    need(all(fields) or not any(fields),"partial signed challenge evidence bundle")
    if all(fields):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=audit(load(args.previous),load(args.current),
                     load(args.old_signed),load(args.new_signed))
    else:result=missing()
    dest=Path(args.output);dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-131 HOLD: independent witness acquisition absent")

if __name__=="__main__":
    main()
