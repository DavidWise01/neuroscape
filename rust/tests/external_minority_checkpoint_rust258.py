#!/usr/bin/env python3
"""RUST-258: independently pinned (but not independently proven) consumption checkpoints.

Compare a complete RUST-257 local append-only rejoin ledger to signed frozen
outside checkpoint statements. A coherent local rewrite is detected only
against an actually fixed outside commitment. Conflicting signed witness
views are preserved. A controller able to replace all outside pins can evade
this model: cryptographic signatures alone never prove independent custody.
"""
from collections import defaultdict
from pathlib import Path
from persistent_minority_rejoin_rust257 import inspect
from historical_fork_rejoin_rust256 import qualify as qualify256
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from key_rotation_rust182 import _verify

GENESIS="0"*64
FIELDS={"schema","witness_id","generation","ledger_head_sha256","last_challenge_sha256",
        "minority_branches_sha256","original_epoch_history_sha256",
        "previous_external_checkpoint_sha256","checkpoint_challenge_sha256"}
SIGNED={"statement","public_key_pem","signature_b64"}

def _hex(v,label):
    if not isinstance(v,str) or len(v)!=64 or any(c not in "0123456789abcdef" for c in v):
        raise ValueError("RUST258_INVALID_"+label)

def checkpoint(witness_id,generation,ledger_head_sha256,last_challenge_sha256,
               minority_branches_sha256,original_epoch_history_sha256,
               previous_external_checkpoint_sha256,checkpoint_challenge_sha256):
    if not isinstance(witness_id,str) or not witness_id or type(generation) is not int or generation<1:
        raise ValueError("RUST258_INVALID_CHECKPOINT_ID")
    for label,value in (
        ("LEDGER_HEAD",ledger_head_sha256),("LAST_CHALLENGE",last_challenge_sha256),
        ("BRANCHES",minority_branches_sha256),("ORIGINAL_HISTORY",original_epoch_history_sha256),
        ("EXTERNAL_PARENT",previous_external_checkpoint_sha256),
        ("CHECKPOINT_CHALLENGE",checkpoint_challenge_sha256)):
        _hex(value,label)
    return {"schema":"rust258-external-consumption-checkpoint-v1",
            "witness_id":witness_id,"generation":generation,
            "ledger_head_sha256":ledger_head_sha256,
            "last_challenge_sha256":last_challenge_sha256,
            "minority_branches_sha256":minority_branches_sha256,
            "original_epoch_history_sha256":original_epoch_history_sha256,
            "previous_external_checkpoint_sha256":previous_external_checkpoint_sha256,
            "checkpoint_challenge_sha256":checkpoint_challenge_sha256}

def qualify(ledger_path,rust256_args,signed_checkpoints,
            witness_key_roots,frozen_checkpoint_pins,
            expected_ledger_head_sha256,expected_generation,
            previous_external_checkpoint_sha256=GENESIS,
            consumed_checkpoint_challenges=(),minimum_witnesses=2):
    for name,value in (("EXPECTED_HEAD",expected_ledger_head_sha256),
                       ("EXTERNAL_PARENT",previous_external_checkpoint_sha256)):
        _hex(value,name)
    if (type(expected_generation) is not int or expected_generation<1 or
        not isinstance(rust256_args,dict) or not isinstance(signed_checkpoints,list) or
        not isinstance(witness_key_roots,dict) or not isinstance(frozen_checkpoint_pins,dict) or
        not isinstance(consumed_checkpoint_challenges,(tuple,list,set)) or
        type(minimum_witnesses) is not int or minimum_witnesses<2):
        raise ValueError("RUST258_INVALID_INPUT")
    consumed=set(consumed_checkpoint_challenges)
    for value in consumed:_hex(value,"CONSUMED_CHECKPOINT_CHALLENGE")
    original=qualify256(**rust256_args)
    history=original["original_epoch_history"]
    branches=original["competing_epoch_branches"]
    history_pin=sha(canonical(history));branches_pin=sha(canonical(branches))
    local_error=None
    try:local=inspect(Path(ledger_path))
    except (OSError,ValueError) as e:
        local=None;local_error=str(e)
    seen=set();roots=set();claims=[];comparisons=defaultdict(list)
    for envelope in signed_checkpoints:
        if not isinstance(envelope,dict) or set(envelope)!=SIGNED:
            raise ValueError("RUST258_INVALID_SIGNED_CHECKPOINT")
        d=envelope["statement"]
        if not isinstance(d,dict) or set(d)!=FIELDS:
            raise ValueError("RUST258_INVALID_CHECKPOINT")
        exact=checkpoint(d["witness_id"],d["generation"],d["ledger_head_sha256"],
                         d["last_challenge_sha256"],d["minority_branches_sha256"],
                         d["original_epoch_history_sha256"],
                         d["previous_external_checkpoint_sha256"],
                         d["checkpoint_challenge_sha256"])
        if exact!=d:raise ValueError("RUST258_NONCANONICAL_CHECKPOINT")
        witness=d["witness_id"]
        if witness in seen or witness not in witness_key_roots:
            raise ValueError("RUST258_DUPLICATE_OR_UNKNOWN_WITNESS")
        seen.add(witness)
        root=witness_key_roots[witness];_hex(root,"WITNESS_ROOT")
        if root in roots:raise ValueError("RUST258_SHARED_SIGNING_ROOT")
        roots.add(root)
        challenge=d["checkpoint_challenge_sha256"]
        if challenge in consumed:raise ValueError("RUST258_CHECKPOINT_CHALLENGE_REPLAY")
        consumed.add(challenge)
        if not isinstance(envelope["public_key_pem"],str):
            raise ValueError("RUST258_INVALID_KEY")
        _verify(canonical(d),envelope["signature_b64"],
                envelope["public_key_pem"].encode("ascii"),root)
        pin=sha(canonical(d))
        item={"witness_id":witness,"generation":d["generation"],
              "ledger_head_sha256":d["ledger_head_sha256"],
              "last_challenge_sha256":d["last_challenge_sha256"],
              "minority_branches_sha256":d["minority_branches_sha256"],
              "original_epoch_history_sha256":d["original_epoch_history_sha256"],
              "previous_external_checkpoint_sha256":d["previous_external_checkpoint_sha256"],
              "checkpoint_sha256":pin,"original_frozen_pin_matches":
                  frozen_checkpoint_pins.get(witness)==pin}
        claims.append(item)
        comparisons[(d["generation"],d["ledger_head_sha256"])].append(witness)
    forks=[{"generation":g,"head_sha256":h,"witnesses":sorted(ids)}
           for (g,h),ids in sorted(comparisons.items())]
    last_challenge=None if local is None or not local["entries"] else local["entries"][-1]["challenge_sha256"]
    if original["status"] not in (
        "HOLD_RUST256_INDEPENDENT_REJOIN_FINALITY_UNPROVEN",
        "HOLD_RUST256_DISPUTED_REJOIN_FORK_RETAINED"):
        status="HOLD_RUST258_UPSTREAM_HISTORY_UNQUALIFIED"
    elif local_error is not None or local is None:
        status="HOLD_RUST258_LOCAL_LEDGER_MISSING_OR_CORRUPT"
    elif local["generation"]!=expected_generation or local["head_sha256"]!=expected_ledger_head_sha256:
        status="HOLD_RUST258_LOCAL_ROLLBACK_CONFLICT"
    elif len(forks)>1:
        status="HOLD_RUST258_SIGNED_CHECKPOINT_FORK"
    elif any(c["generation"]!=expected_generation or c["ledger_head_sha256"]!=expected_ledger_head_sha256
             or c["last_challenge_sha256"]!=last_challenge for c in claims):
        status="HOLD_RUST258_CHECKPOINT_LEDGER_MISMATCH"
    elif any(c["minority_branches_sha256"]!=branches_pin or
             c["original_epoch_history_sha256"]!=history_pin for c in claims):
        status="HOLD_RUST258_MINORITY_HISTORY_REWRITE"
    elif any(c["previous_external_checkpoint_sha256"]!=previous_external_checkpoint_sha256
             for c in claims):
        status="HOLD_RUST258_EXTERNAL_CHECKPOINT_ANCESTRY_CONFLICT"
    elif len(claims)<minimum_witnesses:
        status="HOLD_RUST258_INSUFFICIENT_EXTERNAL_WITNESSES"
    elif set(frozen_checkpoint_pins)!=seen:
        status="HOLD_RUST258_MISSING_FROZEN_OUTSIDE_PINS"
    elif any(not c["original_frozen_pin_matches"] for c in claims):
        status="HOLD_RUST258_COORDINATED_REPIN_DETECTED"
    else:
        status="HOLD_RUST258_INDEPENDENT_CHECKPOINT_CUSTODY_UNPROVEN"
    return {"status":status,"local_generation":None if local is None else local["generation"],
            "local_head_sha256":None if local is None else local["head_sha256"],
            "original_epoch_history_sha256":history_pin,
            "minority_branches_sha256":branches_pin,
            "competing_historical_branches":branches,
            "signed_external_checkpoints":claims,"competing_checkpoint_heads":forks,
            "independent_custody_verified":False,"external_atomicity_verified":False,
            "recovery_authorized":False,"rejoin_authorized":False,
            "successor_authorized":False,"active_successors":[]}
