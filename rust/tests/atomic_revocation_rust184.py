#!/usr/bin/env python3
"""RUST-184 — atomic local storage for a fully verified Ed25519 revocation ledger.

Linux/POSIX: an advisory flock serializes cooperating writers; write+fsync,
os.replace and parent-directory fsync commit each JSON snapshot. Expected
head is a compare-and-swap guard. This does NOT prevent a privileged actor
from replacing both ledger and local pins, nor does it provide external custody.
"""
import fcntl
import json
import os
import tempfile
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from revocation_ledger_rust183 import GENESIS, entry_digest, verify_ledger

def load_ledger(path):
    path=Path(path)
    if not path.exists():
        return []
    try:
        data=json.loads(path.read_bytes())
    except (ValueError,UnicodeDecodeError) as exc:
        raise ValueError("CORRUPT_LEDGER_STORAGE") from exc
    if not isinstance(data,list):
        raise ValueError("INVALID_LEDGER_STORAGE_SCHEMA")
    return data

def current_head(entries):
    return entry_digest(entries[-1]) if entries else GENESIS

def _validate_existing(entries, genesis_key_sha256, pinned_count, pinned_head_sha256):
    if entries:
        return verify_ledger(entries,genesis_key_sha256,pinned_count,pinned_head_sha256)
    if pinned_count != 0 or pinned_head_sha256 != GENESIS:
        raise ValueError("MISSING_PINNED_HISTORY")
    return None

def atomic_append(path, new_entry, genesis_key_sha256, pinned_count,
                  pinned_head_sha256, expected_head_sha256, stage_hook=None):
    path=Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    lock_path=path.with_name(path.name+".lock")
    with open(lock_path,"a+b") as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX)
        existing=load_ledger(path)
        _validate_existing(existing,genesis_key_sha256,pinned_count,pinned_head_sha256)
        if current_head(existing)!=expected_head_sha256:
            raise ValueError("CONCURRENT_HEAD_CONFLICT")
        if not isinstance(new_entry,dict) or new_entry.get("sequence")!=len(existing):
            raise ValueError("INVALID_NEXT_SEQUENCE")
        if new_entry.get("previous_sha256")!=current_head(existing):
            raise ValueError("INVALID_NEXT_PARENT")
        candidate=[*existing,new_entry]
        result=verify_ledger(candidate,genesis_key_sha256,pinned_count,pinned_head_sha256)
        data=canonical(candidate)+b"\n"
        temporary=None
        try:
            with tempfile.NamedTemporaryFile(dir=path.parent,prefix="."+path.name+".",
                                              suffix=".tmp",delete=False) as target:
                temporary=Path(target.name)
                target.write(data)
                target.flush()
                os.fsync(target.fileno())
            if stage_hook is not None:
                stage_hook("before_replace")
            os.replace(temporary,path)
            temporary=None
            folder=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        return {"status":"LOCAL_ATOMIC_APPEND_CUSTODY_UNVERIFIED",
                "records":len(candidate),
                "head_sha256":result["head_sha256"],
                "independent_custody_verified":False,
                "external_rollback_protection_verified":False}

def recover(path, genesis_key_sha256, pinned_count, pinned_head_sha256):
    """Fail closed on corruption, rollback or mismatched previous highwater."""
    entries=load_ledger(path)
    _validate_existing(entries,genesis_key_sha256,pinned_count,pinned_head_sha256)
    result=verify_ledger(entries,genesis_key_sha256,pinned_count,pinned_head_sha256) if entries else None
    return {"status":"LOCAL_RECOVERY_CUSTODY_UNVERIFIED",
            "records":len(entries),"head_sha256":current_head(entries),
            "current_key_sha256":result["current_key_sha256"] if result else genesis_key_sha256,
            "independent_custody_verified":False}
