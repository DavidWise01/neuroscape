#!/usr/bin/env python3
"""RUST-218 — read-only survival of originally pinned finality witnesses.

The original RUST-217 cross-session registry is immutable during failover.
Surviving witnesses must be a subset of that registry, and signed RUST-215
finality is reverified against fixed epoch, finality and source ancestry.
Outage tolerance is NOT independent custody, recovery, or witness replacement.
"""
from finality_sessions_rust217 import audit_history
from finality_acquisition_rust216 import reconcile_finality
from key_rotation_rust182 import _hash

def qualify_survivors(custody_sessions,custody_session_head,checkpoint_pin,
                      epochs,epoch_head,history,fixed_finality_session_head,
                      finality_pin,prior_finality_pin,available_witnesses,
                      fetch=None,required=3):
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    audit=audit_history(history,fixed_finality_session_head,required)
    _hash(finality_pin,"FIXED_FAILOVER_FINALITY")
    _hash(prior_finality_pin,"FIXED_FAILOVER_FINALITY_PARENT")
    first=history[0]
    original=set(first["sources"])
    if (first["checkpoint_pin"]!=checkpoint_pin or first["epoch_head"]!=epoch_head or
        first["finality_pin"]!=finality_pin or
        first["custody_session_head"]!=custody_session_head):
        raise ValueError("FINALITY_FAILOVER_FROZEN_ANCESTRY_CONFLICT")
    if (not isinstance(available_witnesses,(list,tuple,set)) or
        any(not isinstance(w,str) for w in available_witnesses)):
        raise ValueError("INVALID_FINALITY_WITNESS_SELECTION")
    if len(set(available_witnesses))!=len(available_witnesses):
        raise ValueError("DUPLICATE_FINALITY_FAILOVER_WITNESS")
    survivors=set(available_witnesses)
    if not survivors<=original:
        raise ValueError("UNREGISTERED_FINALITY_REPLACEMENT_WITNESS")
    common={"survivors":sorted(survivors),"unavailable":sorted(original-survivors),
            "fixed_session_head_sha256":audit["session_head_sha256"],
            "independent_custody_verified":False,
            "active_successors":[],"replacement_authorized":False,
            "recovery_authorized":False}
    if len(survivors)<required:
        return {"status":"HOLD_FINALITY_WITNESS_QUORUM_LOST",
                "historical_signatures_reverified":False,
                "live_https_retrieval":False,**common}
    sources={w:first["sources"][w] for w in sorted(survivors)}
    pins={w:first["body_pins"][w] for w in sorted(survivors)}
    roots={w:first["witness_key_pins"][w] for w in sorted(survivors)}
    result=reconcile_finality(custody_sessions,custody_session_head,checkpoint_pin,
              epochs,epoch_head,sources,pins,roots,finality_pin,
              prior_finality_pin,fetch,required)
    if result["status"]=="HOLD_COMPETING_SIGNED_FINALITY_BRANCHES":
        status="HOLD_SURVIVING_WITNESS_BRANCH_CONFLICT"
    elif result["status"]=="HOLD_SIGNED_FINALITY_INDEPENDENCE_UNPROVEN":
        status="HOLD_SURVIVING_ORIGINAL_WITNESSES_NO_RECOVERY_FINALITY"
    else:
        status=result["status"]
    return {"status":status,"historical_signatures_reverified":
            result["historical_signatures_reverified"],
            "live_https_retrieval":result["live_https_retrieval"],
            "signed_branches":result["signed_branches"],
            "verified_witnesses":result["witness_signatures_verified"],
            **common}
