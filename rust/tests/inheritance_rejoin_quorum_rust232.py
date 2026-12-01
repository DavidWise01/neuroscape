#!/usr/bin/env python3
"""RUST-232: cross-session custodian quorum survivability, observation-only.

Cryptographic signatures authenticate declared witnesses; they do not prove
independent custody. The external receipt pins must be retained outside the
controller to serve as rollback-protective comparison baselines.
"""
from reconcile_external_trace_rust175 import canonical
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash, _verify
from inheritance_rejoin_sessions_rust231 import qualify as qualify_231

FIELDS={"schema","custodian_id","session_highwater_sha256",
        "original_checkpoint_sha256","prior_quorum_sha256",
        "challenge_sha256","quorum_epoch"}
SIGNED={"statement","public_key_pem","signature_b64"}

def vote(custodian_id,session_highwater_sha256,original_checkpoint_sha256,
         prior_quorum_sha256,challenge_sha256,quorum_epoch):
    if not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("RUST232_INVALID_CUSTODIAN")
    if type(quorum_epoch) is not int or quorum_epoch<1:
        raise ValueError("RUST232_INVALID_QUORUM_EPOCH")
    for label,value in (("SESSION",session_highwater_sha256),
                        ("ORIGIN",original_checkpoint_sha256),
                        ("PARENT",prior_quorum_sha256),
                        ("CHALLENGE",challenge_sha256)):
        _hash(value,"RUST232_"+label)
    return {"schema":"rust232-cross-session-quorum-v1",
            "custodian_id":custodian_id,
            "session_highwater_sha256":session_highwater_sha256,
            "original_checkpoint_sha256":original_checkpoint_sha256,
            "prior_quorum_sha256":prior_quorum_sha256,
            "challenge_sha256":challenge_sha256,
            "quorum_epoch":quorum_epoch}

def qualify(rust231_args,signed_votes,witness_key_roots,
            externally_retained_vote_pins,prior_quorum_pin,
            offline_custodians=(),consumed_challenges=(),required_survivors=2):
    predecessor=qualify_231(**rust231_args)
    _hash(prior_quorum_pin,"RUST232_PRIOR_QUORUM_PIN")
    if (not isinstance(signed_votes,list) or
        not isinstance(witness_key_roots,dict) or
        not isinstance(externally_retained_vote_pins,dict) or
        not isinstance(offline_custodians,(tuple,list,set)) or
        not isinstance(consumed_challenges,(tuple,list,set)) or
        type(required_survivors) is not int or required_survivors<2):
        raise ValueError("RUST232_INVALID_QUORUM_INPUT")
    if len(offline_custodians)!=len(set(offline_custodians)):
        raise ValueError("RUST232_DUPLICATE_OUTAGE")
    for p in externally_retained_vote_pins.values():
        _hash(p,"RUST232_RETAINED_VOTE_PIN")
    used=set(consumed_challenges)
    for value in used:_hash(value,"RUST232_CONSUMED_CHALLENGE")
    seen_ids=set();seen_keys=set();verified=[];branches={}
    session_head=rust231_args["external_highwater_pin"]
    original=rust231_args["rust230_args"]["rust229_args"]["rust228_args"]["fixed_external_head"]
    for record in signed_votes:
        if not isinstance(record,dict) or set(record)!=SIGNED:
            raise ValueError("RUST232_INVALID_SIGNED_VOTE")
        doc=record["statement"]
        if not isinstance(doc,dict) or set(doc)!=FIELDS:
            raise ValueError("RUST232_INVALID_VOTE")
        expected=vote(**{k:doc[k] for k in (
            "custodian_id","session_highwater_sha256","original_checkpoint_sha256",
            "prior_quorum_sha256","challenge_sha256","quorum_epoch")})
        if doc!=expected:
            raise ValueError("RUST232_NONCANONICAL_VOTE")
        wid=doc["custodian_id"]
        if wid in seen_ids or wid not in witness_key_roots:
            raise ValueError("RUST232_DUPLICATE_OR_UNKNOWN_WITNESS")
        seen_ids.add(wid)
        key_pin=witness_key_roots[wid]
        _hash(key_pin,"RUST232_WITNESS_KEY")
        if key_pin in seen_keys:
            raise ValueError("RUST232_REUSED_SIGNING_KEY")
        seen_keys.add(key_pin)
        if doc["challenge_sha256"] in used:
            raise ValueError("RUST232_REPLAYED_CHALLENGE")
        used.add(doc["challenge_sha256"])
        if not isinstance(record["public_key_pem"],str):
            raise ValueError("RUST232_INVALID_PUBLIC_KEY")
        _verify(canonical(doc),record["signature_b64"],
                record["public_key_pem"].encode("ascii"),key_pin)
        pin=digest(doc)
        verified.append({"custodian_id":wid,"vote_sha256":pin,
                         "survived":wid not in offline_custodians,
                         "session_highwater_sha256":doc["session_highwater_sha256"],
                         "original_checkpoint_sha256":doc["original_checkpoint_sha256"]})
        branches.setdefault(doc["session_highwater_sha256"],[]).append(wid)
    survivors=[v for v in verified if v["survived"]]
    if predecessor["status"]!="HOLD_RUST231_INDEPENDENT_CUSTODY_UNPROVEN":
        status="HOLD_RUST232_PREDECESSOR_UNQUALIFIED"
    elif any(v["session_highwater_sha256"]!=session_head or
             v["original_checkpoint_sha256"]!=original for v in verified):
        status="HOLD_RUST232_COMPETING_HIGHWATER"
    elif any(x["statement"]["prior_quorum_sha256"]!=prior_quorum_pin
             for x in signed_votes):
        status="HOLD_RUST232_QUORUM_PARENT_CONFLICT"
    elif any(x["statement"]["quorum_epoch"]!=1 for x in signed_votes):
        status="HOLD_RUST232_QUORUM_EPOCH_CONFLICT"
    elif set(offline_custodians)-set(witness_key_roots):
        status="HOLD_RUST232_UNKNOWN_OUTAGE"
    elif len(survivors)<required_survivors:
        status="HOLD_RUST232_SURVIVOR_QUORUM_LOST"
    elif set(externally_retained_vote_pins)!=seen_ids:
        status="HOLD_RUST232_MISSING_HISTORICAL_VOTE_PINS"
    elif any(externally_retained_vote_pins[v["custodian_id"]]!=v["vote_sha256"]
             for v in verified):
        status="HOLD_RUST232_EXTERNAL_VOTE_CONFLICT"
    else:
        status="HOLD_RUST232_INDEPENDENT_QUORUM_UNPROVEN"
    return {"status":status,"rust231_status":predecessor["status"],
            "verified_votes":verified,
            "surviving_witnesses":sorted(v["custodian_id"] for v in survivors),
            "competing_session_heads":[{"sha256":k,"witnesses":sorted(ids)}
                                      for k,ids in sorted(branches.items())],
            "independent_custody_verified":False,"recovery_authorized":False,
            "replacement_authorized":False,"active_successors":[]}
