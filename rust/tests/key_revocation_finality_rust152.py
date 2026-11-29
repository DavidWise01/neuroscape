#!/usr/bin/env python3
"""RUST-152 revocation finality and challenge replay over RUST-151 key custody.

Historical roots are irrevocably terminated after REVOKE in the supplied
append-only source history. Challenge claims and key signatures supplied by
claimants are not independent witness authentication. Fail closed.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from operator_continuity_rust105 import need
from out_of_band_root_custody_rust151 import validate as validate151, verify_signed as verify151

DOMAIN="NEUROSCAPE_RUST152_KEY_REVOCATION_FINALITY_V1"
HOLD="HOLD_INDEPENDENT_REVOCATION_CHALLENGE_UNVERIFIED"
ZERO="0"*64
CAP=1024
DIMENSIONS=("controller","signer","root","network","acquisition")
CLAIM_KEYS={"witness_id","root_id","key_pin","challenge_nonce_sha256",
            "response_sha256","source_head_sha256","custody_session_id",
            "retrieval_id","signer_pin","source_ancestry",
            "claimant_key_ownership","external_custody_authenticated",
            "revocation_override_authorized"}

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(ch in "0123456789abcdef" for ch in value),
         "lowercase sha256 required")
    return value

def ident(value):
    need(isinstance(value,str) and 0<len(value)<=128,
         "bounded nonempty identifier required")
    return value

def key_state(history):
    validate151(history)
    need(bool(history),"nonempty RUST-151 key custody source required")
    state={}
    retired=set()
    nonces=set()
    for row in history:
        for event in row["observation"]["events"]:
            witness=event["witness_id"]
            if event["event"]=="ROTATE":
                retired.add((witness,event["predecessor_key_pin"]))
            if event["event"]=="REVOKE":
                retired.add((witness,event["key_pin"]))
            state[witness]={"root_id":event["root_id"],
                            "key_pin":event["key_pin"],
                            "event":event["event"],
                            "source_ancestry":event["source_ancestry"]}
            nonces.add(event["challenge_nonce_sha256"])
    return state,retired,nonces

def make_claim(entry,source_head,session,index):
    return {"witness_id":entry["witness_id"],
            "root_id":entry["root_id"],
            "key_pin":entry["key_pin"],
            "challenge_nonce_sha256":digest({
                "domain":DOMAIN,"challenge":index,"session":session}),
            "response_sha256":digest({
                "domain":DOMAIN,"key_pin":entry["key_pin"],
                "source_head":source_head,"session":session}),
            "source_head_sha256":source_head,
            "custody_session_id":session+"-"+str(index),
            "retrieval_id":"claimant-retrieval-"+str(index),
            "signer_pin":entry["key_pin"],
            "source_ancestry":dict(entry["source_ancestry"]),
            "claimant_key_ownership":False,
            "external_custody_authenticated":False,
            "revocation_override_authorized":False}

def inspect(item,source_head,current,retired,source_nonces):
    need(isinstance(item,dict) and set(item)==CLAIM_KEYS,
         "key challenge claim schema mismatch")
    for key in ("witness_id","root_id","custody_session_id","retrieval_id"):
        ident(item[key])
    for key in ("key_pin","challenge_nonce_sha256","response_sha256",
                "source_head_sha256","signer_pin"):
        sha(item[key])
    need(item["source_head_sha256"]==source_head,
         "stale signed root custody highwater")
    need(item["challenge_nonce_sha256"] not in source_nonces,
         "replayed original custody nonce")
    need(item["claimant_key_ownership"] is False
         and item["external_custody_authenticated"] is False
         and item["revocation_override_authorized"] is False,
         "unearned external key custody authority")
    provenance=item["source_ancestry"]
    need(isinstance(provenance,dict) and set(provenance)==set(DIMENSIONS),
         "five-dimensional source ancestry required")
    for value in provenance.values():sha(value)
    state=current.get(item["witness_id"])
    need(state is not None,"unknown witness root in signed source")
    need(item["root_id"]==state["root_id"]
         and provenance==state["source_ancestry"],
         "root reclassification or source ancestry substitution")
    need(item["signer_pin"]==item["key_pin"],
         "signer substituted away from challenged key")
    revoked=state["event"]=="REVOKE"
    stale=(item["witness_id"],item["key_pin"]) in retired
    current_pin=item["key_pin"]==state["key_pin"]
    flags={"EXTERNAL_KEY_OWNERSHIP_UNVERIFIED"}
    if revoked:flags.add("REVOKED_ROOT_FINALITY")
    if stale:flags.add("RETIRED_KEY_REINTRODUCED")
    if not current_pin:flags.add("STALE_KEY_RESPONSE")
    need(revoked or stale or current_pin,
         "unknown uncommitted key pin cannot be challenged")
    return {**item,"challenge_sha256":digest(item),
            "review_status":"HOLD_NO_INDEPENDENT_CUSTODY",
            "revoked":revoked,"stale":stale,
            "retained_flags":sorted(flags)}

def observation_shape(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "source_head_sha256","source_history_sha256",
         "signed_source_receipt_sha256","claims","source_revocations_sha256"},
         "key finality observation schema mismatch")
    for key in ("source_head_sha256","source_history_sha256",
                "signed_source_receipt_sha256","source_revocations_sha256"):
        sha(obs[key])
    claims=obs["claims"]
    need(isinstance(claims,list) and len(claims)==3,
         "three custody challenge claims required")
    for item in claims:
        need(isinstance(item,dict)
             and set(item)==CLAIM_KEYS|{"challenge_sha256","review_status",
                                       "revoked","stale","retained_flags"},
             "retained key challenge schema mismatch")
        raw={k:v for k,v in item.items() if k in CLAIM_KEYS}
        need(digest(raw)==sha(item["challenge_sha256"])
             and item["review_status"]=="HOLD_NO_INDEPENDENT_CUSTODY",
             "challenge commitment or HOLD modified")
        need(item["external_custody_authenticated"] is False
             and item["claimant_key_ownership"] is False
             and item["revocation_override_authorized"] is False,
             "external custody falsely qualified")
        need(type(item["revoked"]) is bool and type(item["stale"]) is bool,
             "revocation flags must be boolean")
        need(isinstance(item["retained_flags"],list)
             and item["retained_flags"]==sorted(set(item["retained_flags"]))
             and "EXTERNAL_KEY_OWNERSHIP_UNVERIFIED" in item["retained_flags"],
             "mandatory custody denial omitted")
        if item["revoked"]:
            need("REVOKED_ROOT_FINALITY" in item["retained_flags"],
                 "revocation denial erased")
        if item["stale"]:
            need("RETIRED_KEY_REINTRODUCED" in item["retained_flags"],
                 "retired key denial erased")

def observe(source,signed,claims,verifier):
    state,retired,nonces=key_state(source)
    head=validate151(source)
    payload,receipt=verify151(source,signed,verifier)
    need(payload["head_sha256"]==head
         and payload["independent_trust_roots_verified"]==0,
         "signed source falsely promoted")
    need(isinstance(claims,list) and len(claims)==3,
         "exactly three source-bound challenges required")
    current=[inspect(c,head,state,retired,nonces) for c in claims]
    need(len({c["witness_id"] for c in current})==3,
         "challenge must cover distinct witnesses")
    need(len({c["challenge_nonce_sha256"] for c in current})==3,
         "nonce replay inside challenge batch")
    return {"source_head_sha256":head,
            "source_history_sha256":digest(source),
            "signed_source_receipt_sha256":sha(receipt),
            "source_revocations_sha256":digest(sorted(retired)),
            "claims":current}

def correlations(history,obs):
    flags={"INDEPENDENT_KEY_CUSTODY_UNVERIFIED"}
    for item in obs["claims"]:
        flags.update(item["retained_flags"])
    past=[c for row in history for c in row["observation"]["claims"]]
    for i,item in enumerate(obs["claims"]):
        for other in obs["claims"][i+1:]+past:
            for key,label in (
                ("key_pin","REUSED_CHALLENGE_KEY_PIN"),
                ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                ("response_sha256","REPLAYED_RESPONSE_BYTES"),
                ("custody_session_id","REUSED_CUSTODY_SESSION"),
                ("retrieval_id","REUSED_RETRIEVAL"),
                ("challenge_sha256","REPLAYED_CHALLENGE_COMMITMENT")):
                if item[key]==other[key]:flags.add(label)
            for dim in DIMENSIONS:
                if item["source_ancestry"][dim]==other["source_ancestry"][dim]:
                    flags.add("SHARED_"+dim.upper()+"_ANCESTRY")
    for row in history:
        if row["observation"]["source_head_sha256"]==obs["source_head_sha256"]:
            flags.add("REUSED_SIGNED_CUSTODY_HIGHWATER")
        if row["observation"]["source_revocations_sha256"]==obs["source_revocations_sha256"]:
            flags.add("REUSED_REVOCATION_HIGHWATER")
    return sorted(flags)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded immutable key finality history required")
    head=ZERO
    for i,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "retained_conflicts","authority_hold","entry_sha256"},
             "finality history row schema mismatch")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==i and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "immutable finality digest/prefix altered")
        observation_shape(row["observation"])
        need(row["retained_conflicts"]==correlations(history[:i],row["observation"]),
             "cross-epoch key rejection erased")
        need(row["authority_hold"] is True,"revoked key promoted")
        head=row["entry_sha256"]
    return head

def append(history,source,signed,claims,verifier=verify_key_and_signature):
    head=validate(history)
    need(len(history)<CAP,"key finality ledger at capacity")
    obs=observe(source,signed,claims,verifier)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":correlations(history,obs),
          "authority_hold":True}
    result=history+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def report(history):
    head=validate(history)
    need(bool(history),"no finality observations")
    latest=history[-1]["observation"]["claims"]
    return {"phase":"RUST-152","domain":DOMAIN,"status":HOLD,
            "head_sha256":head,"history_sha256":digest(history),
            "reviewed_challenges":3,
            "revoked_roots_detected":sum(c["revoked"] for c in latest),
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-152",
            "status":"HOLD_MISSING_INDEPENDENT_KEY_CUSTODY_CHALLENGES",
            "reviewed_challenges":0,"revoked_roots_detected":0,
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    for name in ("previous","source-history","signed-source","claims"):
        parser.add_argument("--"+name)
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    a=parser.parse_args()
    supplied=(a.previous,a.source_history,a.signed_source,a.claims)
    need(all(supplied) or not any(supplied),"partial key finality bundle")
    if all(supplied):
        load=lambda f:json.loads(Path(f).read_text(encoding="utf-8"))
        result=report(append(load(a.previous),load(a.source_history),
                             load(a.signed_source),load(a.claims)))
    else:result=missing()
    target=Path(a.output);target.parent.mkdir(parents=True,exist_ok=True)
    with target.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps({"phase":result["phase"],"status":result["status"]},sort_keys=True))
    if not a.allow_hold_record:
        raise SystemExit("RUST-152 HOLD: independent key custody challenge absent")
if __name__=="__main__":main()
