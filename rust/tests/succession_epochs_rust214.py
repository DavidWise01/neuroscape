#!/usr/bin/env python3
"""RUST-214 — multi-epoch succession ancestry; no automatic custodian promotion.

Each frozen epoch retains the entire dual-signed RUST-213 claim set, the
externally supplied predecessor and successor key policy, and a chronological
epoch anchor. Every historical signature and RUST-211 custody session is
reverified on replay. An additional claim is an observation, not authority.
Competing succession claims and missing external custody keep a HOLD state.
"""
from custody_succession_rust213 import qualify_succession,GENESIS
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash

FIELDS={"schema","epoch","prior_epoch_sha256","claim_set","predecessor_key_pins",
        "successor_key_pins","epoch_sha256"}
def epoch_record(epoch,prior_epoch_sha256,claim_set,predecessor_key_pins,successor_key_pins):
    if type(epoch) is not int or epoch<1:
        raise ValueError("INVALID_SUCCESSION_LEDGER_EPOCH")
    _hash(prior_epoch_sha256,"PREVIOUS_SUCCESSION_EPOCH")
    if not isinstance(claim_set,list) or not claim_set:
        raise ValueError("EMPTY_SUCCESSION_EPOCH")
    if not isinstance(predecessor_key_pins,dict) or not isinstance(successor_key_pins,dict):
        raise ValueError("INVALID_SUCCESSION_EPOCH_KEYS")
    body={"schema":"rust214-succession-epoch-v1","epoch":epoch,
          "prior_epoch_sha256":prior_epoch_sha256,"claim_set":claim_set,
          "predecessor_key_pins":predecessor_key_pins,
          "successor_key_pins":successor_key_pins}
    return {**body,"epoch_sha256":digest(body)}

def replay_epochs(sessions,fixed_session_head,checkpoint_pin,epochs,
                  fixed_epoch_head,required=3):
    _hash(fixed_epoch_head,"FIXED_SUCCESSION_EPOCH_HEAD")
    if not isinstance(epochs,list) or not epochs:
        raise ValueError("MISSING_SUCCESSION_EPOCH_HISTORY")
    seen_challenges=set();seen_claims=set();seen_successor_ids=set()
    head=GENESIS;observed=[];contested=[]
    baseline_predecessors=None
    for index,record in enumerate(epochs):
        if not isinstance(record,dict) or set(record)!=FIELDS:
            raise ValueError("INVALID_SUCCESSION_EPOCH_RECORD")
        rebuilt=epoch_record(record["epoch"],record["prior_epoch_sha256"],
                             record["claim_set"],record["predecessor_key_pins"],
                             record["successor_key_pins"])
        if record!=rebuilt or record["epoch"]!=index+1 or record["prior_epoch_sha256"]!=head:
            raise ValueError("SUCCESSION_EPOCH_REWRITE")
        if baseline_predecessors is None:
            baseline_predecessors=record["predecessor_key_pins"]
        elif record["predecessor_key_pins"]!=baseline_predecessors:
            raise ValueError("HISTORICAL_PREDECESSOR_POLICY_REPIN")
        result=qualify_succession(sessions,fixed_session_head,checkpoint_pin,
                     record["claim_set"],record["predecessor_key_pins"],
                     record["successor_key_pins"],head,seen_challenges,
                     expected_epoch=index+1,required=required)
        for signed in record["claim_set"]:
            document=signed["statement"];claim_hash=digest(document)
            if claim_hash in seen_claims:
                raise ValueError("REPLAYED_SUCCESSION_STATEMENT")
            if document["successor_id"] in seen_successor_ids:
                raise ValueError("REUSED_SUCCESSOR_ACROSS_EPOCHS")
            seen_claims.add(claim_hash)
            seen_challenges.add(document["challenge_sha256"])
            seen_successor_ids.add(document["successor_id"])
        if result["competing_predecessors"]:
            contested.append({"epoch":record["epoch"],"branches":result["competing_predecessors"]})
        observed.append({"epoch":record["epoch"],"epoch_sha256":record["epoch_sha256"],
                         "qualified_candidates":result["qualified_candidates"]})
        head=record["epoch_sha256"]
    if head!=fixed_epoch_head:
        raise ValueError("FIXED_SUCCESSION_EPOCH_HEAD_CONFLICT")
    # Successful signatures are observations; no active successor exists.
    return {"status":"HOLD_CONTESTED_MULTI_EPOCH_SUCCESSION" if contested
                     else "HOLD_MULTI_EPOCH_SUCCESSION_INDEPENDENCE_UNVERIFIED",
            "epochs":observed,"contested":contested,"head_sha256":head,
            "historical_signatures_reverified":True,
            "active_successors":[],"succession_finality_verified":False,
            "replacement_authorized":False,"recovery_authorized":False,
            "independent_custody_verified":False}
