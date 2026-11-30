#!/usr/bin/env python3
"""RUST-203 — independently pinned publication history reconciliation.

Publication transcripts are observations supplied by the caller, not evidence
that separate infrastructure was actually queried. Pinned receipt hashes,
immutable sequence ancestry, distinct publication identities, and signed
checkpoint equality are checked before replay of the complete RUST-201 archive.
One controller can forge multiple simulated publication records if it owns
their keys/pins. No recovery authority or independent custody is asserted.
"""
from consumption_checkpoint_rust202 import verify_checkpoint_claims,observe_checkpoint,digest
from key_rotation_rust182 import _hash

PUBLICATION_KEYS={"schema","publisher_id","checkpoint_sha256","previous_sha256","sequence","publication_sha256"}
def publication(publisher_id,checkpoint_sha256,previous_sha256,sequence):
    if not isinstance(publisher_id,str) or not publisher_id.strip():
        raise ValueError("INVALID_PUBLICATION_ID")
    if type(sequence) is not int or sequence<1:
        raise ValueError("INVALID_PUBLICATION_SEQUENCE")
    _hash(checkpoint_sha256,"PUBLISHED_CHECKPOINT")
    _hash(previous_sha256,"PUBLISHED_PARENT")
    body={"schema":"rust203-publication-v1","publisher_id":publisher_id,
          "checkpoint_sha256":checkpoint_sha256,"previous_sha256":previous_sha256,
          "sequence":sequence}
    return {**body,"publication_sha256":digest(body)}

def verify_publications(transcripts,pinned_heads,checkpoint_claims,trusted_signers,
                        external_checkpoint_pin,prior_checkpoint_pin,required=3):
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    if not isinstance(transcripts,dict) or not isinstance(pinned_heads,dict):
        raise ValueError("INVALID_PUBLICATION_INPUT")
    if set(transcripts)!=set(pinned_heads) or len(transcripts)<required:
        raise ValueError("MISSING_PINNED_PUBLICATION_SOURCES")
    signed=verify_checkpoint_claims(checkpoint_claims,trusted_signers,
                   external_checkpoint_pin,prior_checkpoint_pin,required)
    branches={};observed=[]
    for publisher,entries in sorted(transcripts.items()):
        fixed=pinned_heads[publisher]
        _hash(fixed,"FIXED_PUBLICATION_HEAD")
        if not isinstance(entries,list) or not entries:
            raise ValueError("MISSING_PUBLICATION_HISTORY")
        prev="0"*64
        for i,entry in enumerate(entries):
            if not isinstance(entry,dict) or set(entry)!=PUBLICATION_KEYS:
                raise ValueError("INVALID_PUBLICATION_ENTRY")
            expected=publication(publisher,entry["checkpoint_sha256"],
                                  entry["previous_sha256"],entry["sequence"])
            if expected!=entry or entry["sequence"]!=i+1 or entry["previous_sha256"]!=prev:
                raise ValueError("PUBLICATION_HISTORY_REWRITE")
            prev=entry["publication_sha256"]
        if prev!=fixed:
            raise ValueError("FIXED_PUBLICATION_HEAD_CONFLICT")
        final=entries[-1]["checkpoint_sha256"]
        observed.append({"publisher_id":publisher,"head_sha256":prev,
                         "checkpoint_sha256":final})
        branches.setdefault(final,[]).append(publisher)
    groups=[{"checkpoint_sha256":key,"publishers":sorted(value)}
            for key,value in sorted(branches.items())]
    split=len(groups)>1
    candidate=signed["candidate"]
    matched=(not split and candidate is not None and
             groups[0]["checkpoint_sha256"]==candidate["checkpoint_sha256"] and
             len(groups[0]["publishers"])>=required)
    if split:status="HOLD_PUBLICATION_SPLIT_BRAIN"
    elif candidate is None:status="HOLD_SIGNED_CHECKPOINT_UNQUALIFIED"
    elif not matched:status="HOLD_PUBLICATION_CHECKPOINT_CONFLICT"
    else:status="HOLD_PUBLICATION_PARITY_CONTROL_UNVERIFIED"
    return {"status":status,"publications":observed,"branches":groups,
            "candidate":candidate if matched else None,
            "historical_pins_matched":True,
            "independently_fetched_publications":False,
            "independent_custody_verified":False,"recovery_authorized":False}

def observe_publications(path,transcripts,pinned_heads,claims,trusted,
                         external_pin,prior_pin,required=3):
    result=verify_publications(transcripts,pinned_heads,claims,trusted,
                               external_pin,prior_pin,required)
    result["archive_verified"]=False
    if result["candidate"] is None:return result
    observed=observe_checkpoint(path,claims,trusted,external_pin,prior_pin,required)
    result["archive_verified"]=observed["archive_verified"]
    result["historical_signatures_reverified"]=observed["historical_signatures_reverified"]
    return result
