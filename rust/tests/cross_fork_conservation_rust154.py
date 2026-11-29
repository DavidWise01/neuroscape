#!/usr/bin/env python3
"""RUST-154 — cross-fork revocation conservation and three-root challenge HOLD.

Account for every RUST-153 claimed highwater, every retained fork conflict,
and each rejected witness slot. Locally signed copies are never independent
external custodians. All evidence is retained in a bounded SHA-256 chain.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from operator_continuity_rust105 import need
from revocation_fork_highwater_rust153 import validate as validate153,verify_signed as verify153

DOMAIN="NEUROSCAPE_RUST154_CROSS_FORK_REVOCATION_CONSERVATION_V1"
HOLD="HOLD_CROSS_FORK_REVOCATION_CUSTODY_UNVERIFIED"
ZERO="0"*64
CAP=1024
KEYS={"witness_slot","claim_sha256","source_head_sha256",
      "revocations_sha256","key_ancestry_sha256",
      "challenge_nonce_sha256","response_sha256",
      "acquisition_session_id","claimed_epoch_count",
      "external_custody_authenticated","independent_witness_verified",
      "fork_selected","release_authorized"}

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(ch in "0123456789abcdef" for ch in value),
         "lowercase SHA-256 required")
    return value

def ident(value):
    need(isinstance(value,str) and 0<len(value)<=128,
         "bounded witness/session identifier required")
    return value

def all_claims(source):
    return [item for row in source for item in row["observation"]["claims"]]

def inventory(source):
    need(bool(source),"missing RUST-153 source history")
    validate153(source)
    claims=all_claims(source)
    need(bool(claims),"empty source fork inventory")
    conflicts=sorted({flag for row in source for flag in row["retained_conflicts"]})
    heads=sorted({row["entry_sha256"] for row in source})
    revoked=sorted({c["revocations_sha256"] for c in claims})
    ancestry=sorted({c["key_ancestry_sha256"] for c in claims})
    refused=sorted({c["claim_sha256"] for c in claims})
    return {"source_head_sha256":validate153(source),
            "source_history_sha256":digest(source),
            "source_claim_count":len(claims),
            "fork_heads_sha256":digest(heads),
            "revocation_roots_sha256":digest(revoked),
            "key_ancestry_roots_sha256":digest(ancestry),
            "rejected_claims_sha256":digest(refused),
            "retained_conflicts_sha256":digest(conflicts),
            "unique_claims":len(refused),
            "unique_revocation_roots":len(revoked),
            "unique_ancestry_roots":len(ancestry)}

def make_challenge(claim,slot,epoch):
    nonce=digest({"phase":DOMAIN,"slot":slot,"epoch":epoch,
                  "claim_sha256":claim["claim_sha256"]})
    body={"claim_sha256":claim["claim_sha256"],
          "source_head_sha256":claim["source_head_sha256"],
          "revocations_sha256":claim["revocations_sha256"],
          "key_ancestry_sha256":claim["key_ancestry_sha256"],
          "nonce_sha256":nonce}
    return {"witness_slot":"witness-"+str(slot),
            **{key:value for key,value in body.items() if key!="nonce_sha256"},
            "challenge_nonce_sha256":nonce,
            "response_sha256":digest(body),
            "acquisition_session_id":"claimant-session-%d-%d"%(epoch,slot),
            "claimed_epoch_count":claim["claimed_epoch_count"],
            "external_custody_authenticated":False,
            "independent_witness_verified":False,
            "fork_selected":False,"release_authorized":False}

def inspect(claim,challenge):
    need(isinstance(challenge,dict) and set(challenge)==KEYS,
         "conservation challenge schema invalid")
    ident(challenge["witness_slot"])
    ident(challenge["acquisition_session_id"])
    for key in ("claim_sha256","source_head_sha256",
                "revocations_sha256","key_ancestry_sha256",
                "challenge_nonce_sha256","response_sha256"):sha(challenge[key])
    need(type(challenge["claimed_epoch_count"]) is int
         and challenge["claimed_epoch_count"]>0,"invalid epoch")
    for field in ("external_custody_authenticated",
                  "independent_witness_verified","fork_selected",
                  "release_authorized"):
        need(challenge[field] is False,"unauthenticated fork promotion")
    for field in ("claim_sha256","source_head_sha256",
                  "revocations_sha256","key_ancestry_sha256",
                  "claimed_epoch_count"):
        need(challenge[field]==claim[field],
             "challenge detached from immutable highwater claim")
    body={"claim_sha256":challenge["claim_sha256"],
          "source_head_sha256":challenge["source_head_sha256"],
          "revocations_sha256":challenge["revocations_sha256"],
          "key_ancestry_sha256":challenge["key_ancestry_sha256"],
          "nonce_sha256":challenge["challenge_nonce_sha256"]}
    need(challenge["response_sha256"]==digest(body),
         "response commitment mismatch")
    return {**challenge,"commitment_sha256":digest(challenge),
            "status":"HOLD_NO_INDEPENDENT_CUSTODY"}

def observation_shape(obs):
    needed={"inventory","source_signature_receipt_sha256","challenges"}
    need(isinstance(obs,dict) and set(obs)==needed,
         "conservation observation schema invalid")
    inv=obs["inventory"]
    need(isinstance(inv,dict) and set(inv)=={
         "source_head_sha256","source_history_sha256",
         "source_claim_count","fork_heads_sha256",
         "revocation_roots_sha256","key_ancestry_roots_sha256",
         "rejected_claims_sha256","retained_conflicts_sha256",
         "unique_claims","unique_revocation_roots",
         "unique_ancestry_roots"},"inventory schema mismatch")
    for key in inv:
        if key.endswith("_sha256"):sha(inv[key])
        else:
            need(type(inv[key]) is int and 1<=inv[key]<=CAP*3,
                 "conservation count malformed")
    sha(obs["source_signature_receipt_sha256"])
    rows=obs["challenges"]
    need(isinstance(rows,list) and len(rows)==3,
         "three-root challenge batch required")
    for row in rows:
        need(isinstance(row,dict) and set(row)==KEYS|{
             "commitment_sha256","status"},
             "retained challenge schema mismatch")
        basic={key:row[key] for key in KEYS}
        for key in ("claim_sha256","source_head_sha256",
                    "revocations_sha256","key_ancestry_sha256",
                    "challenge_nonce_sha256","response_sha256"):sha(basic[key])
        need(row["commitment_sha256"]==digest(basic)
             and row["status"]=="HOLD_NO_INDEPENDENT_CUSTODY",
             "retained challenge modified")
        need(all(row[k] is False for k in (
            "external_custody_authenticated","independent_witness_verified",
            "fork_selected","release_authorized")),
             "unearned external custody authority")

def observe(source,signed_source,challenges,verifier):
    inv=inventory(source)
    signed,receipt=verify153(source,signed_source,verifier)
    need(signed["head_sha256"]==inv["source_head_sha256"]
         and signed["independent_witnesses_verified"]==0
         and signed["fork_selected"] is False,
         "signed source highwater promoted")
    latest=source[-1]["observation"]["claims"]
    need(isinstance(challenges,list) and len(challenges)==3,
         "three bounded challenge responses required")
    rows=[inspect(claim,challenge) for claim,challenge in zip(latest,challenges)]
    need(len({c["witness_slot"] for c in rows})==3,
         "witness slots cannot be duplicated")
    need(len({c["challenge_nonce_sha256"] for c in rows})==3,
         "reused nonce in same challenge batch")
    return {"inventory":inv,"source_signature_receipt_sha256":sha(receipt),
            "challenges":rows}

def conflicts(history,obs):
    flags={"CROSS_FORK_CONSERVATION_UNAUTHENTICATED",
           "THREE_CLAIMANT_WITNESSES_NOT_INDEPENDENT"}
    old=[c for row in history for c in row["observation"]["challenges"]]
    current=obs["challenges"]
    for i,a in enumerate(current):
        for b in current[i+1:]+old:
            for key,name in (
                ("claim_sha256","REUSED_REJECTED_FORK_CLAIM"),
                ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                ("response_sha256","REPLAYED_RESPONSE_COMMITMENT"),
                ("acquisition_session_id","REPLAYED_ACQUISITION_SESSION"),
                ("revocations_sha256","SHARED_REVOCATION_ANCESTRY"),
                ("key_ancestry_sha256","SHARED_KEY_ANCESTRY")):
                if a[key]==b[key]:flags.add(name)
            if (a["claimed_epoch_count"]==b["claimed_epoch_count"]
                and a["revocations_sha256"]!=b["revocations_sha256"]):
                flags.add("CONFLICTING_REVOCATION_ANCESTRY_SAME_EPOCH")
    for row in history:
        earlier=row["observation"]["inventory"]
        if earlier["source_head_sha256"]==obs["inventory"]["source_head_sha256"]:
            flags.add("REPLAYED_FORK_HIGHWATER")
        if earlier["rejected_claims_sha256"]==obs["inventory"]["rejected_claims_sha256"]:
            flags.add("REUSED_REJECTED_INVENTORY")
    return sorted(flags)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded append-only conservation history required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "retained_conflicts","authority_hold","entry_sha256"},
             "conservation ledger row schema invalid")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "conservation ledger SHA-256 chain rewritten")
        observation_shape(row["observation"])
        need(row["retained_conflicts"]==conflicts(history[:index],row["observation"]),
             "cross-fork conflicts erased")
        need(row["authority_hold"] is True,"fork evidence improperly promoted")
        head=row["entry_sha256"]
    return head

def append(history,source,signed_source,challenges,
           verifier=verify_key_and_signature):
    head=validate(history)
    need(len(history)<CAP,"conservation ledger at capacity")
    obs=observe(source,signed_source,challenges,verifier)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":conflicts(history,obs),
          "authority_hold":True}
    out=history+[{**body,"entry_sha256":digest(body)}]
    validate(out)
    return out

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(bool(history),"cannot sign empty conservation history")
    return {"phase":"RUST-154","domain":DOMAIN,"epoch_count":len(history),
            "head_sha256":head,"history_sha256":digest(history),
            "conflicts_sha256":digest([
                {"index":r["index"],"flags":r["retained_conflicts"]}
                for r in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_witnesses_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed conservation checkpoint required")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed conservation history changed")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def report(history):
    head=validate(history)
    need(bool(history),"empty conservation ledger cannot qualify")
    latest=history[-1]["observation"]["inventory"]
    return {"phase":"RUST-154","domain":DOMAIN,"status":HOLD,
            "head_sha256":head,"history_sha256":digest(history),
            "retained_claims":latest["source_claim_count"],
            "unique_rejected_claims":latest["unique_claims"],
            "unique_revocation_roots":latest["unique_revocation_roots"],
            "unique_ancestry_roots":latest["unique_ancestry_roots"],
            "independent_witnesses_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-154",
            "status":"HOLD_MISSING_INDEPENDENT_FORK_CONSERVATION_CUSTODY",
            "retained_claims":0,"independent_witnesses_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for name in ("previous","source-history","signed-source","challenges"):
        p.add_argument("--"+name)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    given=(args.previous,args.source_history,args.signed_source,args.challenges)
    need(all(given) or not any(given),"partial conservation evidence bundle")
    if all(given):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=report(append(load(args.previous),load(args.source_history),
                             load(args.signed_source),load(args.challenges)))
    else:result=missing()
    target=Path(args.output);target.parent.mkdir(parents=True,exist_ok=True)
    with target.open("x",encoding="utf-8") as f:
        json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps({"phase":result["phase"],"status":result["status"]},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-154 HOLD: independent fork custody unavailable")
if __name__=="__main__":main()
