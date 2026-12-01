#!/usr/bin/env python3
"""RUST-231 — cross-session rejoin finality and externally frozen highwater.

Observation only: signed continuity and retained comparison pins do not prove
independent beneficial control. Recovery and successor activation are forbidden.
"""
from reconcile_external_trace_rust175 import canonical
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash, _verify
from inheritance_custody_rejoin_rust230 import qualify as qualify_230

FIELDS={"schema","session","prior_session_sha256","rejoin_head_sha256",
        "historical_checkpoint_sha256","challenge_sha256","custodian_id"}
SIGNED={"statement","public_key_pem","signature_b64"}
GENESIS="0"*64

def session_statement(session, prior_session_sha256, rejoin_head_sha256,
                      historical_checkpoint_sha256, challenge_sha256, custodian_id):
    if type(session) is not int or session<1:
        raise ValueError("RUST231_INVALID_SESSION")
    if not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("RUST231_INVALID_CUSTODIAN")
    for label,val in (("PARENT",prior_session_sha256),("REJOIN",rejoin_head_sha256),
                      ("HISTORY",historical_checkpoint_sha256),
                      ("CHALLENGE",challenge_sha256)):
        _hash(val,"RUST231_"+label)
    return {"schema":"rust231-cross-session-rejoin-v1","session":session,
            "prior_session_sha256":prior_session_sha256,
            "rejoin_head_sha256":rejoin_head_sha256,
            "historical_checkpoint_sha256":historical_checkpoint_sha256,
            "challenge_sha256":challenge_sha256,"custodian_id":custodian_id}

def qualify(rust230_args, sessions, external_highwater_pin,
            historical_session_pins, consumed_challenges=()):
    predecessor=qualify_230(**rust230_args)
    _hash(external_highwater_pin,"RUST231_OUTSIDE_HIGHWATER")
    if (not isinstance(sessions,list) or not sessions or
        not isinstance(historical_session_pins,dict) or
        not isinstance(consumed_challenges,(list,tuple,set))):
        raise ValueError("RUST231_INVALID_HISTORY")
    used=set(consumed_challenges)
    for c in used:_hash(c,"RUST231_CONSUMED_CHALLENGE")
    frozen_checkpoint=rust230_args["rust229_args"]["rust228_args"]["fixed_external_head"]
    rejoin_head=rust230_args["external_rejoin_head"]
    keys=rust230_args["rust229_args"]["custodian_key_roots"]
    previous=GENESIS;replayed=[];seen_ids=set();branches={}
    for number,record in enumerate(sessions,1):
        if not isinstance(record,dict) or set(record)!=SIGNED:
            raise ValueError("RUST231_INVALID_SIGNED_SESSION")
        doc=record["statement"]
        if not isinstance(doc,dict) or set(doc)!=FIELDS:
            raise ValueError("RUST231_INVALID_SESSION_STATEMENT")
        expected=session_statement(**{k:doc[k] for k in (
            "session","prior_session_sha256","rejoin_head_sha256",
            "historical_checkpoint_sha256","challenge_sha256","custodian_id")})
        if doc!=expected or doc["session"]!=number or doc["prior_session_sha256"]!=previous:
            raise ValueError("RUST231_SESSION_ANCESTRY_CONFLICT")
        wid=doc["custodian_id"]
        if wid not in keys:
            raise ValueError("RUST231_UNKNOWN_CUSTODIAN")
        if doc["challenge_sha256"] in used:
            raise ValueError("RUST231_REPLAYED_CHALLENGE")
        used.add(doc["challenge_sha256"])
        if not isinstance(record["public_key_pem"],str):
            raise ValueError("RUST231_INVALID_PUBLIC_KEY")
        _verify(canonical(doc),record["signature_b64"],
                record["public_key_pem"].encode("ascii"),keys[wid])
        previous=digest(doc);seen_ids.add(wid)
        branches.setdefault(doc["historical_checkpoint_sha256"],[]).append(number)
        replayed.append({"session":number,"session_sha256":previous,
                         "custodian_id":wid,
                         "checkpoint_sha256":doc["historical_checkpoint_sha256"]})
    if predecessor["status"]!="HOLD_RUST230_INDEPENDENT_REJOIN_UNPROVEN":
        status="HOLD_RUST231_PREDECESSOR_CONFLICT"
    elif len(branches)>1 or frozen_checkpoint not in branches or any(
            x["statement"]["rejoin_head_sha256"]!=rejoin_head for x in sessions):
        status="HOLD_RUST231_SPLIT_BRAIN_HISTORY"
    elif previous!=external_highwater_pin:
        status="HOLD_RUST231_OUTSIDE_HIGHWATER_CONFLICT"
    elif set(historical_session_pins)!={str(n) for n in range(1,len(sessions)+1)}:
        status="HOLD_RUST231_HISTORICAL_PIN_INCOMPLETE"
    else:
        for p in historical_session_pins.values():_hash(p,"RUST231_HISTORICAL_SESSION_PIN")
        status=("HOLD_RUST231_SESSION_PIN_CONFLICT"
                if any(historical_session_pins[str(r["session"])]!=r["session_sha256"]
                       for r in replayed)
                else "HOLD_RUST231_INDEPENDENT_CUSTODY_UNPROVEN")
    return {"status":status,"rust230_status":predecessor["status"],
            "sessions":replayed,"competing_checkpoint_histories":[
                {"checkpoint_sha256":k,"sessions":v} for k,v in sorted(branches.items())],
            "historical_signatures_reverified":True,
            "independent_custody_verified":False,"recovery_authorized":False,
            "replacement_authorized":False,"active_successors":[]}
