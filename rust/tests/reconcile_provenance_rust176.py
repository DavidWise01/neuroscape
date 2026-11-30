#!/usr/bin/env python3
"""RUST-176: cross-run witness provenance, fail-closed and observation-only.

This validates declared ancestry against a caller-supplied previously pinned
checkpoint. Neither timestamps nor a separate local file establish external
custody or operator independence. No signing keys are created here.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path
from reconcile_external_trace_rust175 import canonical

HEX64=re.compile(r"^[a-f0-9]{64}$")
RUN=re.compile(r"^[1-9][0-9]*$")
COMMIT=re.compile(r"^[a-f0-9]{40}$|^[a-f0-9]{64}$")
def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()
def require_hash(x,reason):
    if not isinstance(x,str) or not HEX64.fullmatch(x):
        raise ValueError(reason)
def make_checkpoint(run_id,controller_id,source_commit,trace_sha256,parent_sha256=None):
    if not isinstance(run_id,str) or not RUN.fullmatch(run_id):
        raise ValueError("INVALID_RUN_ID")
    if not isinstance(controller_id,str) or not controller_id.strip():
        raise ValueError("INVALID_CONTROLLER")
    if not isinstance(source_commit,str) or not COMMIT.fullmatch(source_commit):
        raise ValueError("INVALID_SOURCE_COMMIT")
    require_hash(trace_sha256,"INVALID_TRACE_SHA256")
    if parent_sha256 is not None:
        require_hash(parent_sha256,"INVALID_PARENT")
    return {"schema":"rust176-checkpoint-v1","run_id":run_id,
            "controller_id":controller_id,"source_commit":source_commit,
            "trace_sha256":trace_sha256,"parent_sha256":parent_sha256}
def reconcile_prior(prior,current,expected_prior_pin=None):
    if set(prior)!=set(make_checkpoint("1","x","a"*64,"b"*64)):
        raise ValueError("INVALID_PRIOR_SCHEMA")
    if set(current)!=set(prior):
        raise ValueError("INVALID_CURRENT_SCHEMA")
    for name,obj in (("PRIOR",prior),("CURRENT",current)):
        make_checkpoint(obj["run_id"],obj["controller_id"],obj["source_commit"],
                        obj["trace_sha256"],obj["parent_sha256"])
    if prior["parent_sha256"] == digest(prior):
        raise ValueError("SELF_PARENTING_PRIOR")
    if prior["run_id"] == current["run_id"]:
        raise ValueError("REUSED_RUN_ID")
    # GitHub run IDs increase, but an increased number is not independent proof.
    if int(prior["run_id"]) >= int(current["run_id"]):
        raise ValueError("BACKWARD_RUN_ANCESTRY")
    prior_digest=digest(prior)
    if current["parent_sha256"] != prior_digest:
        raise ValueError("REPLACED_OR_FORKED_PRIOR_CHECKPOINT")
    if prior["controller_id"] == current["controller_id"]:
        raise ValueError("SAME_CONTROLLER_NO_INDEPENDENCE")
    if expected_prior_pin is None:
        return {"status":"HOLD_NO_PREEXISTING_PIN","prior_sha256":prior_digest,
                "independent_custody_verified":False}
    require_hash(expected_prior_pin,"INVALID_PREEXISTING_PIN")
    if prior_digest != expected_prior_pin:
        raise ValueError("PRIOR_PIN_CONFLICT")
    return {"status":"PRIOR_PIN_MATCH_PROVENANCE_UNVERIFIED",
            "prior_sha256":prior_digest,"independent_custody_verified":False}
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--prior",required=True,type=Path)
    p.add_argument("--current",required=True,type=Path)
    p.add_argument("--preexisting-pin")
    a=p.parse_args()
    x=reconcile_prior(json.loads(a.prior.read_text()),json.loads(a.current.read_text()),
                      a.preexisting_pin)
    print(json.dumps(x,sort_keys=True))
    print("HOLD: declaring different controllers does not prove separate custody")
if __name__=="__main__":
    main()
