#!/usr/bin/env python3
"""RUST-221: pinned finality witness inheritance checkpoints, read-only HOLD.

Every claim signs a fixed RUST-220 epoch history, disputed branch inventory,
RUST-217 session head and the preceding finality anchor. Each witness uses a
pre-pinned Ed25519 key. Competing statements remain separate signed branches:
signatures alone never prove independent ownership or grant succession authority.
"""
from reconcile_external_trace_rust175 import canonical
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash,_verify
from finality_succession_epochs_rust220 import replay_epochs

DOCUMENT_KEYS={"schema","namespace","epoch_head_sha256","history_sha256",
               "contested_sha256","session_head_sha256","finality_pin",
               "prior_anchor_sha256","challenge_sha256","epoch_count"}
CLAIM_KEYS={"witness_id","statement","public_key_pem","signature_b64"}

def finality_statement(namespace,epoch_head_sha256,history_sha256,contested_sha256,
                       session_head_sha256,finality_pin,prior_anchor_sha256,
                       challenge_sha256,epoch_count):
    if not isinstance(namespace,str) or not namespace.strip():
        raise ValueError("INVALID_INHERITANCE_NAMESPACE")
    if type(epoch_count) is not int or epoch_count<1:
        raise ValueError("INVALID_INHERITANCE_EPOCH_COUNT")
    for label,value in (("EPOCH",epoch_head_sha256),("HISTORY",history_sha256),
                        ("DISPUTES",contested_sha256),("SESSION",session_head_sha256),
                        ("FINALITY",finality_pin),("ANCESTOR",prior_anchor_sha256),
                        ("CHALLENGE",challenge_sha256)):
        _hash(value,label)
    return {"schema":"rust221-witness-inheritance-finality-v1",
            "namespace":namespace,"epoch_head_sha256":epoch_head_sha256,
            "history_sha256":history_sha256,"contested_sha256":contested_sha256,
            "session_head_sha256":session_head_sha256,"finality_pin":finality_pin,
            "prior_anchor_sha256":prior_anchor_sha256,
            "challenge_sha256":challenge_sha256,"epoch_count":epoch_count}

def qualify_inheritance(history,fixed_session_head,finality_pin,epochs,epoch_head,
                        claims,key_pins,fixed_statement_pin,prior_anchor_pin,
                        consumed_challenges=(),required=3):
    replay=replay_epochs(history,fixed_session_head,finality_pin,epochs,epoch_head,required)
    _hash(fixed_statement_pin,"OUTSIDE_INHERITANCE_STATEMENT_PIN")
    _hash(prior_anchor_pin,"OUTSIDE_INHERITANCE_PARENT")
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    if not isinstance(claims,list) or len(claims)<required or not isinstance(key_pins,dict):
        raise ValueError("INSUFFICIENT_INHERITANCE_WITNESSES")
    if not isinstance(consumed_challenges,(list,tuple,set)):
        raise ValueError("INVALID_INHERITANCE_CHALLENGE_HISTORY")
    for value in consumed_challenges:_hash(value,"CONSUMED_INHERITANCE_CHALLENGE")
    seen=set();seen_keys=set();branches={}
    for claim in claims:
        if not isinstance(claim,dict) or set(claim)!=CLAIM_KEYS:
            raise ValueError("INVALID_INHERITANCE_WITNESS_CLAIM")
        wid=claim["witness_id"]
        if not isinstance(wid,str) or wid not in key_pins or wid in seen:
            raise ValueError("UNKNOWN_OR_DUPLICATE_INHERITANCE_WITNESS")
        key_pin=key_pins[wid]
        _hash(key_pin,"INHERITANCE_WITNESS_KEY")
        if key_pin in seen_keys:
            raise ValueError("REUSED_INHERITANCE_SIGNING_KEY")
        document=claim["statement"]
        if not isinstance(document,dict) or set(document)!=DOCUMENT_KEYS:
            raise ValueError("INVALID_INHERITANCE_FINALITY_STATEMENT")
        expected=finality_statement(**{k:document[k] for k in
                 ("namespace","epoch_head_sha256","history_sha256","contested_sha256",
                  "session_head_sha256","finality_pin","prior_anchor_sha256",
                  "challenge_sha256","epoch_count")})
        if expected!=document:
            raise ValueError("NONCANONICAL_INHERITANCE_FINALITY")
        if document["prior_anchor_sha256"]!=prior_anchor_pin:
            raise ValueError("INHERITANCE_FINALITY_PARENT_CONFLICT")
        if document["challenge_sha256"] in consumed_challenges:
            raise ValueError("REPLAYED_INHERITANCE_FINALITY_CHALLENGE")
        if not isinstance(claim["public_key_pem"],str):
            raise ValueError("INVALID_INHERITANCE_WITNESS_PUBLIC_KEY")
        _verify(canonical(document),claim["signature_b64"],
                claim["public_key_pem"].encode("ascii"),key_pin)
        seen.add(wid);seen_keys.add(key_pin)
        branch=digest(document)
        branches.setdefault(branch,{"statement":document,
                 "statement_sha256":branch,"witnesses":[]})["witnesses"].append(wid)
    observed=[{**entry,"witnesses":sorted(entry["witnesses"])}
              for _,entry in sorted(branches.items())]
    if len(observed)>1:
        status="HOLD_COMPETING_INHERITANCE_FINALITY_BRANCHES"
    else:
        d=observed[0]["statement"]
        if digest(d)!=fixed_statement_pin:
            status="HOLD_INHERITANCE_OUTSIDE_PIN_CONFLICT"
        elif (d["epoch_head_sha256"]!=epoch_head or
              d["history_sha256"]!=digest(epochs) or
              d["contested_sha256"]!=digest(replay["contested"]) or
              d["session_head_sha256"]!=fixed_session_head or
              d["finality_pin"]!=finality_pin or
              d["epoch_count"]!=len(epochs)):
            status="HOLD_INHERITANCE_HISTORY_MISMATCH"
        elif replay["contested"]:
            status="HOLD_CONTESTED_INHERITANCE_RETAINED"
        else:
            status="HOLD_INHERITANCE_INDEPENDENT_CUSTODY_UNVERIFIED"
    return {"status":status,"signed_branches":observed,
            "historical_contested_branches":replay["contested"],
            "historical_signatures_reverified":True,
            "witness_signatures_verified":len(seen),
            "independent_custody_verified":False,
            "active_successors":[],"replacement_authorized":False,
            "recovery_authorized":False}
