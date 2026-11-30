#!/usr/bin/env python3
"""RUST-178: non-destructive historical fork arbitration with claimed witness quorum.

Inputs are snapshots, not live external custody. Distinct controller IDs and
matching hashes do not prove independently controlled observers. Never pick a
winning branch from unverified local assertions.
"""
import argparse
import json
from pathlib import Path
from reconcile_provenance_rust176 import digest, make_checkpoint, require_hash

def arbitrate(ancestor, branches, witnesses, trusted_pins, quorum=3):
    if type(quorum) is not int or quorum < 3:
        raise ValueError("QUORUM_BELOW_THREE")
    if not isinstance(ancestor,dict):
        raise ValueError("INVALID_ANCESTOR")
    canonical=make_checkpoint(ancestor["run_id"],ancestor["controller_id"],
                              ancestor["source_commit"],ancestor["trace_sha256"],
                              ancestor["parent_sha256"])
    if canonical != ancestor:
        raise ValueError("NONCANONICAL_ANCESTOR")
    if not isinstance(branches,list) or len(branches)<2:
        raise ValueError("MISSING_COMPETING_BRANCHES")
    if not isinstance(witnesses,list) or not isinstance(trusted_pins,dict):
        raise ValueError("INVALID_WITNESS_EVIDENCE")
    parent_hash=digest(ancestor)
    ids=set()
    branch_hashes={}
    for branch in branches:
        if not isinstance(branch,dict):
            raise ValueError("INVALID_BRANCH")
        obj=make_checkpoint(branch["run_id"],branch["controller_id"],
                            branch["source_commit"],branch["trace_sha256"],
                            branch["parent_sha256"])
        if obj!=branch or branch["parent_sha256"]!=parent_hash:
            raise ValueError("BRANCH_PARENT_CONFLICT")
        run=branch["run_id"]
        if int(run)<=int(ancestor["run_id"]) or run in ids:
            raise ValueError("DUPLICATE_OR_BACKWARD_BRANCH")
        ids.add(run)
        branch_hashes[digest(branch)]=run
    if len(branch_hashes)!=len(branches):
        raise ValueError("DUPLICATE_BRANCH")
    votes={h:{} for h in branch_hashes}
    seen_ids=set()
    pinned_controllers=set()
    for witness in witnesses:
        if not isinstance(witness,dict) or set(witness)!={"witness_id","controller_id","branch_sha256"}:
            raise ValueError("INVALID_WITNESS_SCHEMA")
        wid=witness["witness_id"]
        ctl=witness["controller_id"]
        claim=witness["branch_sha256"]
        if not isinstance(wid,str) or not wid.strip() or wid in seen_ids:
            raise ValueError("DUPLICATE_OR_INVALID_WITNESS_ID")
        seen_ids.add(wid)
        if not isinstance(ctl,str) or not ctl.strip():
            raise ValueError("INVALID_WITNESS_CONTROLLER")
        require_hash(claim,"INVALID_BRANCH_DIGEST")
        if claim not in votes:
            raise ValueError("UNKNOWN_WITNESS_BRANCH")
        if wid in trusted_pins:
            require_hash(trusted_pins[wid],"INVALID_TRUSTED_PIN")
            if trusted_pins[wid]!=claim:
                raise ValueError("REPLACED_OR_CONFLICTING_WITNESS_PIN")
            if ctl in pinned_controllers:
                raise ValueError("SAME_CONTROLLER_DOUBLE_COUNT")
            pinned_controllers.add(ctl)
            votes[claim][ctl]=wid
    unknown=set(trusted_pins)-seen_ids
    if unknown:
        raise ValueError("UNOBSERVED_TRUSTED_WITNESS")
    counts={h:len(controllers) for h,controllers in votes.items()}
    reached=[h for h,n in counts.items() if n>=quorum]
    if len(reached)>1:
        state="HOLD_CONFLICTING_QUORUM_CLAIMS"
    elif len(reached)==1:
        state="HOLD_CLAIMED_QUORUM_PROVENANCE_UNVERIFIED"
    else:
        state="HOLD_NO_QUALIFIED_QUORUM"
    return {
        "status":state,"parent_sha256":parent_hash,
        "branches":[{"run_id":b["run_id"],"checkpoint_sha256":digest(b),
                     "pinned_witness_count":counts[digest(b)]} for b in branches],
        "claimed_quorum_branch_sha256":reached[0] if len(reached)==1 else None,
        "quorum_required":quorum,
        "independent_custody_verified":False,
        "fork_finality_verified":False,
    }

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--ancestor",type=Path,required=True)
    p.add_argument("--branches",type=Path,required=True)
    p.add_argument("--witnesses",type=Path,required=True)
    p.add_argument("--trusted-pins",type=Path,required=True)
    args=p.parse_args()
    load=lambda path:json.loads(path.read_text(encoding="utf-8"))
    print(json.dumps(arbitrate(load(args.ancestor),load(args.branches),
                               load(args.witnesses),load(args.trusted_pins)),sort_keys=True))
    print("HOLD: no local quorum constitutes independent fork finality")
if __name__=="__main__":
    main()
