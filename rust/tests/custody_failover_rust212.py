#!/usr/bin/env python3
"""RUST-212 — pinned custodian survival and read-only failover qualification.

Audits frozen RUST-211 acquisition ancestry before evaluating a surviving
subset of previously registered custodians. Remaining original identities,
source URLs, exact body pins, key fingerprints and checkpoint epoch must remain
unchanged. The independently held history head is supplied by the caller.
The signed RUST-209 archive is replayed with the remaining claim quorum.
This module NEVER replaces a custodian, changes an authority pin, or authorizes
recovery. A successful fixture-based quorum is not independent external custody.
"""
from custody_sessions_rust211 import audit_sessions
from checkpoint_retrieval_rust210 import reconcile_live_checkpoint
from key_rotation_rust182 import _hash

def qualify_failover(archive_path,sessions,fixed_session_head,available_ids,
                     checkpoint_pin,prior_checkpoint_pin,fetch=None,required=3):
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    historic=audit_sessions(sessions,fixed_session_head,required)
    _hash(checkpoint_pin,"FIXED_FAILOVER_CHECKPOINT")
    _hash(prior_checkpoint_pin,"FIXED_FAILOVER_ANCESTOR")
    registry=sessions[0]
    registered=set(registry["sources"])
    if not isinstance(available_ids,(list,tuple,set)) or any(not isinstance(x,str) for x in available_ids):
        raise ValueError("INVALID_FAILOVER_SELECTION")
    if len(set(available_ids))!=len(available_ids):
        raise ValueError("DUPLICATE_FAILOVER_CUSTODIAN")
    present=set(available_ids)
    if not present<=registered:
        raise ValueError("UNREGISTERED_FAILOVER_CUSTODIAN")
    if registry["checkpoint_sha256"]!=checkpoint_pin:
        raise ValueError("FAILOVER_CHECKPOINT_REPIN")
    if len(present)<required:
        return {"status":"HOLD_CUSTODIAN_QUORUM_LOST",
                "survivors":sorted(present),"unavailable":sorted(registered-present),
                "archive_signature_replay_verified":False,
                "independent_custody_verified":False,
                "recovery_authorized":False}
    sources={i:registry["sources"][i] for i in sorted(present)}
    body_pins={i:registry["body_pins"][i] for i in sorted(present)}
    key_pins={i:registry["key_pins"][i] for i in sorted(present)}
    result=reconcile_live_checkpoint(archive_path,sources,body_pins,key_pins,
                                     checkpoint_pin,prior_checkpoint_pin,fetch,required)
    if not result.get("archive_signature_replay_verified"):
        return {"status":result["status"],"survivors":sorted(present),
                "unavailable":sorted(registered-present),
                "archive_signature_replay_verified":False,
                "independent_custody_verified":False,"recovery_authorized":False}
    return {"status":"HOLD_SURVIVING_CUSTODIAN_QUORUM_NOT_RECOVERY_FINALITY",
            "survivors":sorted(present),"unavailable":sorted(registered-present),
            "verified_claims":len(result["acquisition_receipts"]),
            "archive_signature_replay_verified":True,
            "historical_session_head_sha256":historic["head_sha256"],
            "live_https_retrieval":result["live_https_retrieval"],
            "replacement_authorized":False,
            "independent_custody_verified":False,"recovery_authorized":False}
