#!/usr/bin/env python3
"""RUST-215: externally pinned multi-epoch succession finality claims, HOLD.

Replays all RUST-214 dual-signed succession claims; witnesses sign the exact
historical epoch-head, source-session head, transcript hash, fixed checkpoint,
and previous finality anchor. Competing signed finality branches are reported
without majority promotion. Independent ownership of witness keys and the
custody of caller-provided pins cannot be established by local signatures.
"""
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash,_verify
from publication_sessions_rust205 import digest
from succession_epochs_rust214 import replay_epochs

FIELDS={"schema","namespace","epoch_head_sha256","epoch_history_sha256",
        "session_head_sha256","checkpoint_sha256","prior_finality_sha256","epoch"}
CLAIM_FIELDS={"witness_id","statement","public_key_pem","signature_b64"}

def finality_statement(namespace,epoch_head_sha256,epoch_history_sha256,
                       session_head_sha256,checkpoint_sha256,
                       prior_finality_sha256,epoch):
    if not isinstance(namespace,str) or not namespace.strip():
        raise ValueError("INVALID_FINALITY_NAMESPACE")
    if type(epoch) is not int or epoch<1:
        raise ValueError("INVALID_FINALITY_EPOCH")
    for label,v in (("EPOCH",epoch_head_sha256),("EPOCH_HISTORY",epoch_history_sha256),
                    ("SESSION",session_head_sha256),("CHECKPOINT",checkpoint_sha256),
                    ("PRIOR_FINALITY",prior_finality_sha256)):
        _hash(v,label)
    return {"schema":"rust215-succession-finality-v1",
            "namespace":namespace,"epoch_head_sha256":epoch_head_sha256,
            "epoch_history_sha256":epoch_history_sha256,
            "session_head_sha256":session_head_sha256,
            "checkpoint_sha256":checkpoint_sha256,
            "prior_finality_sha256":prior_finality_sha256,"epoch":epoch}

def qualify_finality(sessions,session_head,checkpoint_pin,epochs,epoch_head,
                     claims,trust_roots,finality_pin,prior_finality_pin,required=3):
    history=replay_epochs(sessions,session_head,checkpoint_pin,epochs,epoch_head,required)
    _hash(finality_pin,"OUTSIDE_FINALITY_PIN")
    _hash(prior_finality_pin,"PRIOR_OUTSIDE_FINALITY_PIN")
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    if not isinstance(claims,list) or len(claims)<required or not isinstance(trust_roots,dict):
        raise ValueError("INSUFFICIENT_FINALITY_WITNESSES")
    seen=set();signers=set();branches={}
    for claim in claims:
        if not isinstance(claim,dict) or set(claim)!=CLAIM_FIELDS:
            raise ValueError("INVALID_FINALITY_WITNESS_CLAIM")
        wid=claim["witness_id"]
        if not isinstance(wid,str) or wid in seen or wid not in trust_roots:
            raise ValueError("DUPLICATE_OR_UNKNOWN_FINALITY_WITNESS")
        root=trust_roots[wid]
        _hash(root,"FINALITY_WITNESS_KEY")
        if root in signers:
            raise ValueError("REUSED_FINALITY_SIGNER")
        d=claim["statement"]
        if not isinstance(d,dict) or set(d)!=FIELDS:
            raise ValueError("INVALID_FINALITY_STATEMENT")
        expected=finality_statement(**{key:d[key] for key in
                   ("namespace","epoch_head_sha256","epoch_history_sha256",
                    "session_head_sha256","checkpoint_sha256","prior_finality_sha256","epoch")})
        if expected!=d:raise ValueError("NONCANONICAL_FINALITY_STATEMENT")
        if d["prior_finality_sha256"]!=prior_finality_pin:
            raise ValueError("FINALITY_ANCESTOR_CONFLICT")
        if not isinstance(claim["public_key_pem"],str):
            raise ValueError("INVALID_FINALITY_PUBLIC_KEY")
        _verify(canonical(d),claim["signature_b64"],
                claim["public_key_pem"].encode("ascii"),root)
        seen.add(wid);signers.add(root)
        b_hash=digest(d)
        branches.setdefault(b_hash,{"statement":d,
                 "statement_sha256":b_hash,"witnesses":[]})["witnesses"].append(wid)
    observed=[{**v,"witnesses":sorted(v["witnesses"])}
              for _,v in sorted(branches.items())]
    if len(observed)>1:
        status="HOLD_COMPETING_SIGNED_FINALITY_BRANCHES"
    else:
        doc=observed[0]["statement"]
        if digest(doc)!=finality_pin:
            status="HOLD_OUTSIDE_FINALITY_PIN_CONFLICT"
        elif (doc["epoch_head_sha256"]!=epoch_head or
              doc["epoch_history_sha256"]!=digest(epochs) or
              doc["session_head_sha256"]!=session_head or
              doc["checkpoint_sha256"]!=checkpoint_pin or
              doc["epoch"]!=len(epochs)):
            status="HOLD_FINALITY_HISTORY_COMMITMENT_MISMATCH"
        elif history["contested"]:
            status="HOLD_CONTESTED_SUCCESSION_HISTORY"
        else:
            status="HOLD_SIGNED_FINALITY_INDEPENDENCE_UNPROVEN"
    return {"status":status,"signed_branches":observed,
            "historical_contested_branches":history["contested"],
            "historical_signatures_reverified":history["historical_signatures_reverified"],
            "witness_signatures_verified":len(seen),
            "separately_pinned_finality_checked":True,
            "external_control_independence_verified":False,
            "active_successors":[],"replacement_authorized":False,
            "recovery_authorized":False}
