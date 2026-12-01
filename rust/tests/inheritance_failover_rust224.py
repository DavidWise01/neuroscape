#!/usr/bin/env python3
"""RUST-224: surviving original inheritance-finality witnesses, no promotion.

Replay the fixed RUST-223 acquisition history first; then re-acquire the
surviving subset using exclusively ORIGINAL endpoint URLs, exact body SHA-256
pins, and Ed25519 trust roots from the frozen first session. Three original
signers are required. An outage, even with authentic surviving signatures,
never confers independent custody, successor authority, or recovery rights.
"""
from inheritance_sessions_rust223 import audit_sessions
from inheritance_acquisition_rust222 import reconcile_external_inheritance
from key_rotation_rust182 import _hash

def qualify_survivors(witness_history,witness_session_head,finality_pin,epochs,
                      epoch_head,acquisition_sessions,fixed_acquisition_head,
                      statement_pin,prior_anchor_pin,available_witnesses,
                      fetch=None,required=3):
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    history=audit_sessions(acquisition_sessions,fixed_acquisition_head,required)
    _hash(statement_pin,"FIXED_INHERITANCE_STATEMENT_PIN")
    _hash(prior_anchor_pin,"FIXED_INHERITANCE_ANCESTOR")
    original=acquisition_sessions[0]
    if (original["witness_session_head"]!=witness_session_head or
        original["finality_pin"]!=finality_pin or
        original["epoch_head"]!=epoch_head or
        original["statement_pin"]!=statement_pin or
        original["prior_anchor_pin"]!=prior_anchor_pin):
        raise ValueError("INHERITANCE_FAILOVER_FROZEN_ANCESTRY_CONFLICT")
    if (not isinstance(available_witnesses,(list,tuple,set)) or
        any(not isinstance(w,str) for w in available_witnesses)):
        raise ValueError("INVALID_INHERITANCE_FAILOVER_SELECTION")
    if len(set(available_witnesses))!=len(available_witnesses):
        raise ValueError("DUPLICATE_INHERITANCE_FAILOVER_WITNESS")
    survivors=set(available_witnesses);registered=set(original["sources"])
    if not survivors<=registered:
        raise ValueError("UNREGISTERED_INHERITANCE_REPLACEMENT_WITNESS")
    common={"survivors":sorted(survivors),"unavailable":sorted(registered-survivors),
            "fixed_acquisition_head_sha256":history["session_head_sha256"],
            "independent_custody_verified":False,"active_successors":[],
            "replacement_authorized":False,"recovery_authorized":False}
    if len(survivors)<required:
        return {"status":"HOLD_INHERITANCE_WITNESS_QUORUM_LOST",
                "historical_signatures_reverified":False,
                "live_https_retrieval":False,**common}
    ids=sorted(survivors)
    result=reconcile_external_inheritance(
        witness_history,witness_session_head,finality_pin,epochs,epoch_head,
        {w:original["sources"][w] for w in ids},
        {w:original["body_pins"][w] for w in ids},
        {w:original["key_pins"][w] for w in ids},
        statement_pin,prior_anchor_pin,fetch,required)
    if result["status"]=="HOLD_INHERITANCE_INDEPENDENT_CUSTODY_UNVERIFIED":
        status="HOLD_ORIGINAL_INHERITANCE_WITNESS_SURVIVORS"
    elif result["status"]=="HOLD_COMPETING_INHERITANCE_FINALITY_BRANCHES":
        status="HOLD_CONTESTED_SURVIVING_INHERITANCE_WITNESSES"
    else:
        status=result["status"]
    return {"status":status,
            "historical_signatures_reverified":result["historical_signatures_reverified"],
            "verified_witnesses":result["witness_signatures_verified"],
            "signed_branches":result["signed_branches"],
            "live_https_retrieval":result["live_https_retrieval"],**common}
