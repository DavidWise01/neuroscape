#!/usr/bin/env python3
"""RUST-227 — signed inheritance-succession finality; observation only.

The RUST-226 ledger is fully replayed before any signature is evaluated.
Witness signatures cover the epoch head, complete epoch history, contested
branch inventory, original RUST-223 acquisition head, inheritance commitment,
previous finality anchor and a replay-resistant challenge. Distinct signing
keys are not evidence of independent beneficial control. No witness is
activated and no recovery is authorized.
"""
from reconcile_external_trace_rust175 import canonical
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash,_verify
from inheritance_succession_epochs_rust226 import replay_epochs

DOCUMENT_KEYS={"schema","namespace","epoch_head_sha256","epoch_history_sha256",
               "dispute_inventory_sha256","acquisition_head_sha256",
               "inheritance_statement_sha256","prior_finality_sha256",
               "challenge_sha256","epoch_count"}
CLAIM_KEYS={"witness_id","statement","public_key_pem","signature_b64"}

def statement(namespace,epoch_head_sha256,epoch_history_sha256,
              dispute_inventory_sha256,acquisition_head_sha256,
              inheritance_statement_sha256,prior_finality_sha256,
              challenge_sha256,epoch_count):
    if not isinstance(namespace,str) or not namespace.strip():
        raise ValueError("INVALID_SUCCESSION_FINALITY_NAMESPACE")
    if type(epoch_count) is not int or epoch_count<1:
        raise ValueError("INVALID_SUCCESSION_FINALITY_EPOCH_COUNT")
    for label,value in (("EPOCH",epoch_head_sha256),("HISTORY",epoch_history_sha256),
        ("DISPUTES",dispute_inventory_sha256),("ACQUISITION",acquisition_head_sha256),
        ("INHERITANCE",inheritance_statement_sha256),
        ("PARENT",prior_finality_sha256),("CHALLENGE",challenge_sha256)):
        _hash(value,label)
    return {"schema":"rust227-inheritance-succession-finality-v1",
            "namespace":namespace,"epoch_head_sha256":epoch_head_sha256,
            "epoch_history_sha256":epoch_history_sha256,
            "dispute_inventory_sha256":dispute_inventory_sha256,
            "acquisition_head_sha256":acquisition_head_sha256,
            "inheritance_statement_sha256":inheritance_statement_sha256,
            "prior_finality_sha256":prior_finality_sha256,
            "challenge_sha256":challenge_sha256,"epoch_count":epoch_count}

def qualify(acquisition_sessions,fixed_acquisition_head,inheritance_statement_pin,
            epochs,fixed_epoch_head,claims,witness_roots,fixed_finality_pin,
            prior_finality_pin,consumed_challenges=(),required=3):
    replay=replay_epochs(acquisition_sessions,fixed_acquisition_head,
                         inheritance_statement_pin,epochs,fixed_epoch_head,required)
    _hash(fixed_finality_pin,"FIXED_OUTSIDE_SUCCESSION_FINALITY")
    _hash(prior_finality_pin,"PRIOR_INHERITANCE_FINALITY")
    if (type(required) is not int or required<3 or
        not isinstance(claims,list) or len(claims)<required or
        not isinstance(witness_roots,dict)):
        raise ValueError("INSUFFICIENT_SUCCESSION_FINALITY_WITNESSES")
    if not isinstance(consumed_challenges,(list,tuple,set)):
        raise ValueError("INVALID_SUCCESSION_FINALITY_CHALLENGE_HISTORY")
    for c in consumed_challenges:_hash(c,"CONSUMED_FINALITY_CHALLENGE")
    seen_ids=set();seen_keys=set();branches={}
    for claim in claims:
        if not isinstance(claim,dict) or set(claim)!=CLAIM_KEYS:
            raise ValueError("INVALID_SUCCESSION_FINALITY_CLAIM")
        wid=claim["witness_id"]
        if not isinstance(wid,str) or wid not in witness_roots or wid in seen_ids:
            raise ValueError("UNKNOWN_OR_DUPLICATE_SUCCESSION_FINALITY_WITNESS")
        key_pin=witness_roots[wid];_hash(key_pin,"SUCCESSION_FINALITY_WITNESS_KEY")
        if key_pin in seen_keys:
            raise ValueError("REUSED_SUCCESSION_FINALITY_SIGNING_KEY")
        doc=claim["statement"]
        if not isinstance(doc,dict) or set(doc)!=DOCUMENT_KEYS:
            raise ValueError("INVALID_SUCCESSION_FINALITY_STATEMENT")
        expected=statement(**{k:doc[k] for k in (
             "namespace","epoch_head_sha256","epoch_history_sha256",
             "dispute_inventory_sha256","acquisition_head_sha256",
             "inheritance_statement_sha256","prior_finality_sha256",
             "challenge_sha256","epoch_count")})
        if doc!=expected:
            raise ValueError("NONCANONICAL_SUCCESSION_FINALITY_STATEMENT")
        if doc["prior_finality_sha256"]!=prior_finality_pin:
            raise ValueError("SUCCESSION_FINALITY_PARENT_CONFLICT")
        if doc["challenge_sha256"] in consumed_challenges:
            raise ValueError("REPLAYED_SUCCESSION_FINALITY_CHALLENGE")
        if not isinstance(claim["public_key_pem"],str):
            raise ValueError("INVALID_SUCCESSION_FINALITY_PUBLIC_KEY")
        _verify(canonical(doc),claim["signature_b64"],
                claim["public_key_pem"].encode("ascii"),key_pin)
        seen_ids.add(wid);seen_keys.add(key_pin)
        pin=digest(doc)
        branches.setdefault(pin,{"statement":doc,"statement_sha256":pin,
                  "witnesses":[]})["witnesses"].append(wid)
    signed=[{**branch,"witnesses":sorted(branch["witnesses"])}
            for _,branch in sorted(branches.items())]
    if len(signed)>1:
        status="HOLD_COMPETING_SUCCESSION_FINALITY_BRANCHES"
    else:
        doc=signed[0]["statement"]
        if digest(doc)!=fixed_finality_pin:
            status="HOLD_OUTSIDE_SUCCESSION_FINALITY_PIN_CONFLICT"
        elif (doc["epoch_head_sha256"]!=fixed_epoch_head or
              doc["epoch_history_sha256"]!=digest(epochs) or
              doc["dispute_inventory_sha256"]!=digest(replay["contested"]) or
              doc["acquisition_head_sha256"]!=fixed_acquisition_head or
              doc["inheritance_statement_sha256"]!=inheritance_statement_pin or
              doc["epoch_count"]!=len(epochs)):
            status="HOLD_SUCCESSION_FINALITY_HISTORY_MISMATCH"
        elif replay["contested"]:
            status="HOLD_CONTESTED_INHERITANCE_SUCCESSION_FINALITY"
        else:
            status="HOLD_SUCCESSION_FINALITY_INDEPENDENCE_UNPROVEN"
    return {"status":status,"signed_branches":signed,
            "historical_contested_branches":replay["contested"],
            "historical_signatures_reverified":True,
            "witness_signatures_verified":len(seen_ids),
            "independent_custody_verified":False,
            "active_successors":[],"replacement_authorized":False,
            "recovery_authorized":False}
