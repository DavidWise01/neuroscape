#!/usr/bin/env python3
"""RUST-220: multi-epoch finality witness succession ledger, read-only HOLD.

Replays each RUST-219 predecessor/successor Ed25519 pair from the immutable
RUST-217 witness registry. Epochs are SHA-256 linked and externally head-pinned.
All valid contested branches remain visible; no candidate becomes active.
"""
from finality_succession_rust219 import qualify
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash

GENESIS="0"*64
FIELDS={"schema","epoch","prior_epoch_sha256","claims",
        "successor_roots","epoch_sha256"}

def epoch_record(epoch,prior_epoch_sha256,claims,successor_roots):
    if type(epoch) is not int or epoch<1:
        raise ValueError("INVALID_FINALITY_WITNESS_EPOCH")
    _hash(prior_epoch_sha256,"FINALITY_SUCCESSION_EPOCH_PARENT")
    if not isinstance(claims,list) or not claims or not isinstance(successor_roots,dict):
        raise ValueError("INVALID_FINALITY_WITNESS_EPOCH_CONTENT")
    body={"schema":"rust220-witness-succession-epoch-v1","epoch":epoch,
          "prior_epoch_sha256":prior_epoch_sha256,"claims":claims,
          "successor_roots":successor_roots}
    return {**body,"epoch_sha256":digest(body)}

def replay_epochs(history,fixed_session_head,finality_pin,epochs,fixed_epoch_head,
                  required=3):
    _hash(fixed_epoch_head,"OUTSIDE_FINALITY_WITNESS_EPOCH_HEAD")
    if not isinstance(epochs,list) or not epochs:
        raise ValueError("MISSING_FINALITY_WITNESS_EPOCHS")
    head=GENESIS;consumed=set();successors=set();known_successor_keys=set()
    observations=[];contested=[];baseline_roots=None
    for i,record in enumerate(epochs):
        if not isinstance(record,dict) or set(record)!=FIELDS:
            raise ValueError("INVALID_FINALITY_WITNESS_EPOCH_RECORD")
        expected=epoch_record(record["epoch"],record["prior_epoch_sha256"],
                              record["claims"],record["successor_roots"])
        if (record!=expected or record["epoch"]!=i+1 or
            record["prior_epoch_sha256"]!=head):
            raise ValueError("FINALITY_WITNESS_EPOCH_ANCESTRY_CONFLICT")
        if baseline_roots is None:
            baseline_roots=record["successor_roots"]
        elif record["successor_roots"]!=baseline_roots:
            raise ValueError("FINALITY_WITNESS_SUCCESSOR_POLICY_REPIN")
        result=qualify(history,fixed_session_head,finality_pin,
                       record["claims"],record["successor_roots"],head,
                       consumed,expected_epoch=i+1,required=required)
        for claim in record["claims"]:
            d=claim["statement"]
            if d["successor_id"] in successors:
                raise ValueError("REUSED_FINALITY_WITNESS_SUCCESSOR_ACROSS_EPOCHS")
            if d["successor_key_sha256"] in known_successor_keys:
                raise ValueError("REUSED_FINALITY_WITNESS_KEY_ACROSS_EPOCHS")
            consumed.add(d["challenge_sha256"])
            successors.add(d["successor_id"])
            known_successor_keys.add(d["successor_key_sha256"])
        if result["contested_predecessors"]:
            contested.append({"epoch":i+1,"branches":result["contested_predecessors"]})
        observations.append({"epoch":i+1,"epoch_sha256":record["epoch_sha256"],
                             "candidates":result["candidates"]})
        head=record["epoch_sha256"]
    if head!=fixed_epoch_head:
        raise ValueError("FIXED_FINALITY_WITNESS_EPOCH_HEAD_CONFLICT")
    return {"status":"HOLD_CONTESTED_FINALITY_WITNESS_INHERITANCE" if contested
            else "HOLD_MULTI_EPOCH_FINALITY_WITNESS_AUTHORITY_UNVERIFIED",
            "epochs":observations,"contested":contested,
            "head_sha256":head,"all_historical_signatures_reverified":True,
            "independent_custody_verified":False,
            "active_successors":[],"replacement_authorized":False,
            "recovery_authorized":False}
