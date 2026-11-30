#!/usr/bin/env python3
"""RUST-179: historical identity conservation for fork quorum claims.

Alias registry is caller supplied. It is never treated as independent custody.
Unknown identities cannot gain counted votes; identical evidence receipts cannot
be multiplied under different labels. All competing branches remain preserved.
"""
import argparse
import json
from pathlib import Path
from fork_quorum_rust178 import arbitrate
from reconcile_provenance_rust176 import require_hash

def conserve(ancestor, branches, witnesses, trusted_pins, registry, quorum=3):
    if not isinstance(registry,dict) or not registry:
        raise ValueError("MISSING_HISTORICAL_IDENTITY_REGISTRY")
    if set(registry)!={"aliases","identities"}:
        raise ValueError("INVALID_IDENTITY_REGISTRY_SCHEMA")
    aliases, identities=registry["aliases"],registry["identities"]
    if not isinstance(aliases,dict) or not isinstance(identities,dict) or not identities:
        raise ValueError("INVALID_IDENTITY_REGISTRY")
    for key,info in identities.items():
        if not isinstance(key,str) or not key.strip() or not isinstance(info,dict) or set(info)!={"controller","anchor_sha256"}:
            raise ValueError("INVALID_STABLE_IDENTITY")
        if not isinstance(info["controller"],str) or not info["controller"].strip():
            raise ValueError("INVALID_IDENTITY_CONTROLLER")
        require_hash(info["anchor_sha256"],"INVALID_IDENTITY_ANCHOR")
    for alias,identity in aliases.items():
        if not isinstance(alias,str) or not alias.strip() or identity not in identities:
            raise ValueError("UNKNOWN_HISTORICAL_ALIAS")
    if not isinstance(witnesses,list):
        raise ValueError("INVALID_WITNESS_LIST")
    seen_stable=set()
    seen_evidence=set()
    stable_controllers=set()
    normalized=[]
    for w in witnesses:
        if not isinstance(w,dict) or set(w)!={"witness_id","controller_id","branch_sha256","evidence_sha256"}:
            raise ValueError("INVALID_WITNESS_SCHEMA")
        wid,alias=w["witness_id"],w["controller_id"]
        require_hash(w["evidence_sha256"],"INVALID_TESTIMONY_DIGEST")
        stable=aliases.get(alias)
        if stable is None:
            raise ValueError("UNREGISTERED_CONTROLLER_CANNOT_VOTE")
        info=identities[stable]
        if not isinstance(wid,str) or not wid.strip():
            raise ValueError("INVALID_WITNESS_ID")
        if wid in trusted_pins:
            if stable in seen_stable:
                raise ValueError("RENAMED_IDENTITY_DOUBLE_COUNT")
            if info["controller"] in stable_controllers:
                raise ValueError("SAME_CUSTODIAN_DIFFERENT_IDENTITY")
            if w["evidence_sha256"] in seen_evidence:
                raise ValueError("REPEATED_TESTIMONY_DIFFERENT_LABEL")
            seen_stable.add(stable)
            stable_controllers.add(info["controller"])
            seen_evidence.add(w["evidence_sha256"])
        normalized.append({"witness_id":wid,
                           "controller_id":info["controller"],
                           "branch_sha256":w["branch_sha256"]})
    result=arbitrate(ancestor,branches,normalized,trusted_pins,quorum)
    result["identity_registry_scope"]="caller_supplied_unverified"
    result["identity_anchors_checked"]=len(seen_stable)
    result["independent_custody_verified"]=False
    result["fork_finality_verified"]=False
    return result

def main():
    p=argparse.ArgumentParser()
    for name in ("ancestor","branches","witnesses","trusted_pins","registry"):
        p.add_argument("--"+name.replace("_","-"),required=True,type=Path)
    a=p.parse_args()
    read=lambda path:json.loads(path.read_text(encoding="utf-8"))
    print(json.dumps(conserve(read(a.ancestor),read(a.branches),read(a.witnesses),
                              read(a.trusted_pins),read(a.registry)),sort_keys=True))
    print("HOLD: identity registry provenance and custody independence remain unverified")
if __name__=="__main__":
    main()
