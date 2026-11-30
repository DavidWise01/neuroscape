#!/usr/bin/env python3
"""RUST-180 — deterministic challenge transcript and identity rotation continuity.

Challenge digests are NOT signatures. A caller-controlled response can be
recomputed, so this proves only transcript consistency until external key
possession and custody have been independently authenticated.
"""
import hashlib
import json
import re
from reconcile_external_trace_rust175 import canonical

H64=re.compile(r"^[0-9a-f]{64}$")
C40=re.compile(r"^[0-9a-f]{40}$")
def check_hash(value, name):
    if not isinstance(value,str) or not H64.fullmatch(value):
        raise ValueError("INVALID_"+name)
def challenge(run_id, source_commit, ancestor_sha256, trace_sha256, nonce_sha256):
    if not isinstance(run_id,str) or not re.fullmatch(r"[1-9][0-9]*",run_id):
        raise ValueError("INVALID_RUN_ID")
    if not isinstance(source_commit,str) or not C40.fullmatch(source_commit):
        raise ValueError("INVALID_SOURCE_COMMIT")
    for name,val in (("ANCESTOR",ancestor_sha256),("TRACE",trace_sha256),("NONCE",nonce_sha256)):
        check_hash(val,name)
    return {"schema":"rust180-challenge-v1", "run_id":run_id,
            "source_commit":source_commit, "ancestor_sha256":ancestor_sha256,
            "trace_sha256":trace_sha256, "nonce_sha256":nonce_sha256}

def bind_transcript(identity, challenge_doc, response_sha256):
    if not isinstance(identity,str) or not identity.strip():
        raise ValueError("INVALID_IDENTITY")
    if not isinstance(challenge_doc,dict) or set(challenge_doc)!=set(challenge("1","a"*40,"b"*64,"c"*64,"d"*64)):
        raise ValueError("INVALID_CHALLENGE_SCHEMA")
    if challenge(**{k:challenge_doc[k] for k in ("run_id","source_commit","ancestor_sha256","trace_sha256","nonce_sha256")})!=challenge_doc:
        raise ValueError("NONCANONICAL_CHALLENGE")
    check_hash(response_sha256,"RESPONSE")
    claim={"identity":identity,"challenge_sha256":hashlib.sha256(canonical(challenge_doc)).hexdigest(),
           "response_sha256":response_sha256}
    return {"schema":"rust180-response-v1",**claim}

def qualify_rotation(previous, current, challenge_doc, used_challenges):
    if not isinstance(previous,dict) or not isinstance(current,dict):
        raise ValueError("INVALID_ROTATION")
    required={"schema","identity","controller","anchor_sha256","run_id","parent_rotation_sha256"}
    if set(previous)!=required or set(current)!=required or previous["schema"]!="rust180-identity-v1" or current["schema"]!="rust180-identity-v1":
        raise ValueError("INVALID_ROTATION_SCHEMA")
    for name,obj in (("PREVIOUS",previous),("CURRENT",current)):
        if not all(isinstance(obj[key],str) and obj[key].strip() for key in ("identity","controller")):
            raise ValueError("INVALID_"+name+"_IDENTITY")
        check_hash(obj["anchor_sha256"],name+"_ANCHOR")
        if not isinstance(obj["run_id"],str) or not re.fullmatch(r"[1-9][0-9]*",obj["run_id"]):
            raise ValueError("INVALID_ROTATION_RUN")
    if previous["parent_rotation_sha256"] is not None:
        check_hash(previous["parent_rotation_sha256"],"PREVIOUS_PARENT")
    if current["parent_rotation_sha256"]!=hashlib.sha256(canonical(previous)).hexdigest():
        raise ValueError("ROTATION_ANCESTRY_REWRITTEN")
    if int(current["run_id"])<=int(previous["run_id"]):
        raise ValueError("REPLAYED_OR_BACKWARD_ROTATION_RUN")
    if current["run_id"]!=challenge_doc.get("run_id"):
        raise ValueError("ROTATION_CHALLENGE_RUN_MISMATCH")
    if previous["identity"]==current["identity"]:
        raise ValueError("ROTATION_IDENTITY_NOT_CHANGED")
    if previous["controller"]==current["controller"]:
        raise ValueError("SAME_CONTROLLER_ROTATION_NOT_INDEPENDENT")
    h=hashlib.sha256(canonical(challenge_doc)).hexdigest()
    if not isinstance(used_challenges,(list,set,tuple)) or any(not isinstance(x,str) for x in used_challenges):
        raise ValueError("INVALID_REPLAY_HISTORY")
    if h in used_challenges:
        raise ValueError("REPLAYED_CHALLENGE")
    if challenge_doc.get("ancestor_sha256")!=previous["anchor_sha256"]:
        raise ValueError("ROTATION_ANCESTOR_CONFLICT")
    return {"status":"HOLD_CHALLENGE_CRYPTOGRAPHIC_IDENTITY_UNVERIFIED",
            "challenge_sha256":h,
            "prior_rotation_sha256":hashlib.sha256(canonical(previous)).hexdigest(),
            "history_count_before":len(used_challenges),
            "independent_custody_verified":False,
            "witness_rotation_finality_verified":False}

def identity(identity,controller,anchor_sha256,run_id,parent_rotation_sha256=None):
    check_hash(anchor_sha256,"ANCHOR")
    if not isinstance(run_id,str) or not re.fullmatch(r"[1-9][0-9]*",run_id):
        raise ValueError("INVALID_RUN_ID")
    return {"schema":"rust180-identity-v1","identity":identity,"controller":controller,
            "anchor_sha256":anchor_sha256,"run_id":run_id,
            "parent_rotation_sha256":parent_rotation_sha256}
