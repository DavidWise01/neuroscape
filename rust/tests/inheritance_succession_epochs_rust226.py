#!/usr/bin/env python3
"""RUST-226: multi-epoch inheritance witness succession replay, no activation.

Each epoch is a complete SHA-256 commitment to RUST-225 dual-signed claims
and the original pre-pinned successor-key policy. The RUST-223 acquisition
history is re-audited in every epoch. Competing successor candidates remain
visible; no historical witness is replaced and no recovery is authorized.
Caller-held final heads are only protective while independently retained.
"""
from inheritance_succession_rust225 import qualify_succession
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash

GENESIS="0"*64
FIELDS={"schema","epoch","prior_epoch_sha256","claims","successor_key_pins",
        "epoch_sha256"}

def epoch_record(epoch,prior_epoch_sha256,claims,successor_key_pins):
    if type(epoch) is not int or epoch<1:
        raise ValueError("INVALID_INHERITANCE_SUCCESSION_LEDGER_EPOCH")
    _hash(prior_epoch_sha256,"INHERITANCE_SUCCESSION_LEDGER_PARENT")
    if not isinstance(claims,list) or not claims or not isinstance(successor_key_pins,dict):
        raise ValueError("INVALID_INHERITANCE_SUCCESSION_LEDGER_CONTENT")
    for value in successor_key_pins.values():
        _hash(value,"PINNED_INHERITANCE_SUCCESSOR_KEY")
    body={"schema":"rust226-inheritance-succession-epoch-v1",
          "epoch":epoch,"prior_epoch_sha256":prior_epoch_sha256,
          "claims":claims,"successor_key_pins":successor_key_pins}
    return {**body,"epoch_sha256":digest(body)}

def replay_epochs(acquisition_sessions,fixed_acquisition_head,
                  inheritance_statement_pin,epochs,fixed_epoch_head,required=3):
    _hash(fixed_epoch_head,"FROZEN_INHERITANCE_SUCCESSION_EPOCH_HEAD")
    if not isinstance(epochs,list) or not epochs:
        raise ValueError("MISSING_INHERITANCE_SUCCESSION_EPOCHS")
    previous=GENESIS;consumed=set();successor_ids=set();successor_keys=set()
    root_policy=None;observations=[];disputes=[]
    for i,entry in enumerate(epochs):
        if not isinstance(entry,dict) or set(entry)!=FIELDS:
            raise ValueError("INVALID_INHERITANCE_SUCCESSION_EPOCH_RECORD")
        rebuilt=epoch_record(entry["epoch"],entry["prior_epoch_sha256"],
                             entry["claims"],entry["successor_key_pins"])
        if (entry!=rebuilt or entry["epoch"]!=i+1 or
            entry["prior_epoch_sha256"]!=previous):
            raise ValueError("INHERITANCE_SUCCESSION_EPOCH_ANCESTRY_CONFLICT")
        if root_policy is None:
            root_policy=entry["successor_key_pins"]
        elif entry["successor_key_pins"]!=root_policy:
            raise ValueError("INHERITANCE_SUCCESSOR_KEY_POLICY_REPIN")
        result=qualify_succession(acquisition_sessions,fixed_acquisition_head,
              inheritance_statement_pin,entry["claims"],
              entry["successor_key_pins"],previous,consumed,
              expected_epoch=i+1,required=required)
        for claim in entry["claims"]:
            doc=claim["statement"]
            if doc["successor_id"] in successor_ids:
                raise ValueError("REUSED_INHERITANCE_SUCCESSOR_ACROSS_EPOCHS")
            if doc["successor_key_sha256"] in successor_keys:
                raise ValueError("REUSED_INHERITANCE_SUCCESSOR_KEY_ACROSS_EPOCHS")
            consumed.add(doc["challenge_sha256"])
            successor_ids.add(doc["successor_id"])
            successor_keys.add(doc["successor_key_sha256"])
        if result["contested_predecessors"]:
            disputes.append({"epoch":i+1,
                             "branches":result["contested_predecessors"]})
        observations.append({"epoch":i+1,"epoch_sha256":entry["epoch_sha256"],
                             "qualified_candidates":result["candidates"]})
        previous=entry["epoch_sha256"]
    if previous!=fixed_epoch_head:
        raise ValueError("FIXED_INHERITANCE_SUCCESSION_EPOCH_HEAD_CONFLICT")
    return {"status":("HOLD_CONTESTED_MULTI_EPOCH_INHERITANCE_SUCCESSION" if disputes
                      else "HOLD_MULTI_EPOCH_INHERITANCE_AUTHORITY_UNVERIFIED"),
            "epochs":observations,"contested":disputes,
            "head_sha256":previous,
            "historical_dual_signatures_reverified":True,
            "independent_custody_verified":False,"active_successors":[],
            "replacement_authorized":False,"recovery_authorized":False}
