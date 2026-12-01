#!/usr/bin/env python3
"""RUST-238: bounded HTTPS external receipt acquisition and quarantine.

Cryptographic byte pins are caller-held before acquisition; fetching a URL does
not prove independent beneficial custody. This module only admits strict HTTPS,
rejects redirects, limits bytes, verifies exact external SHA-256, then preserves
canonical signed receipts in a local fsynced archive. No recovery authorization.
"""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import tempfile
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, Request

MAX_BYTES=262144

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,request,fp,code,msg,headers,newurl):
        raise ValueError("RUST238_REDIRECT_REJECTED")

def validate_url(url):
    if not isinstance(url,str):
        raise ValueError("RUST238_INVALID_HTTPS_URL")
    try:
        p=urlsplit(url)
        port=p.port
    except ValueError:
        raise ValueError("RUST238_INVALID_HTTPS_URL") from None
    if (p.scheme!="https" or not p.hostname or p.username is not None or
        p.password is not None or p.fragment or port not in (None,443) or
        p.hostname in ("localhost","127.0.0.1","::1")):
        raise ValueError("RUST238_INVALID_HTTPS_URL")
    return url

def sha(data):
    return hashlib.sha256(data).hexdigest()

def _hash(value):
    if not isinstance(value,str) or len(value)!=64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("RUST238_INVALID_FROZEN_PIN")

def _fetch_https(url,limit):
    req=Request(url,headers={"Accept":"application/json","User-Agent":"neuroscape-rust238/1"})
    with build_opener(HTTPSHandler(),NoRedirect()).open(req,timeout=8) as response:
        content=response.read(limit+1)
    if len(content)>limit:
        raise ValueError("RUST238_RECEIPT_TOO_LARGE")
    return content

@contextlib.contextmanager
def _lock(folder):
    folder.mkdir(parents=True,exist_ok=True)
    with (folder/".acquisition.lock").open("a+b") as handle:
        fcntl.flock(handle.fileno(),fcntl.LOCK_EX)
        try:yield
        finally:fcntl.flock(handle.fileno(),fcntl.LOCK_UN)

def _atomic_write(path,payload,fail_at=None):
    temp=None
    try:
        fd,temp=tempfile.mkstemp(prefix=".rust238-",suffix=".tmp",dir=path.parent)
        with os.fdopen(fd,"wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if fail_at=="before_replace":
            raise RuntimeError("RUST238_INJECTED_PRE_REPLACE")
        os.replace(temp,path)
        temp=None
        directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(directory)
        finally:os.close(directory)
        if fail_at=="after_replace":
            raise RuntimeError("RUST238_INJECTED_POST_REPLACE")
    finally:
        if temp is not None:
            try:os.unlink(temp)
            except FileNotFoundError:pass

def acquire(url,expected_sha256,archive,fetcher=None,max_bytes=MAX_BYTES,fail_at=None):
    """Persist a signed-receipt envelope only when its pre-pinned byte digest matches.

    fetcher(url, max_bytes) is an injectable offline transport for testing.
    A second acquisition of the same digest is idempotent; a corrupted existing
    archive is quarantined rather than overwritten.
    """
    validate_url(url)
    _hash(expected_sha256)
    if type(max_bytes) is not int or not (1<=max_bytes<=MAX_BYTES):
        raise ValueError("RUST238_INVALID_BYTE_LIMIT")
    if fail_at not in (None,"before_replace","after_replace"):
        raise ValueError("RUST238_INVALID_FAILURE_POINT")
    folder=Path(archive)
    data=(_fetch_https(url,max_bytes) if fetcher is None else fetcher(url,max_bytes))
    if not isinstance(data,bytes):
        raise ValueError("RUST238_INVALID_TRANSPORT_RESPONSE")
    if len(data)>max_bytes:
        raise ValueError("RUST238_RECEIPT_TOO_LARGE")
    if sha(data)!=expected_sha256:
        raise ValueError("RUST238_OUTSIDE_BYTE_PIN_CONFLICT")
    try:
        record=json.loads(data)
    except (ValueError,UnicodeDecodeError):
        raise ValueError("RUST238_INVALID_RECEIPT_JSON") from None
    if (not isinstance(record,dict) or set(record)!={"statement","public_key_pem","signature_b64"}
        or not isinstance(record["statement"],dict) or
        not isinstance(record["public_key_pem"],str) or
        not isinstance(record["signature_b64"],str)):
        raise ValueError("RUST238_INVALID_SIGNED_ENVELOPE")
    canonical=json.dumps(record,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
    if data!=canonical:
        raise ValueError("RUST238_NONCANONICAL_RECEIPT_BYTES")
    path=folder/(expected_sha256+".json")
    with _lock(folder):
        if path.exists():
            if sha(path.read_bytes())!=expected_sha256:
                raise ValueError("RUST238_ARCHIVE_MUTATION_QUARANTINED")
            return {"status":"HOLD_RUST238_ARCHIVED_RECEIPT_REPLAYED",
                    "sha256":expected_sha256,"path":str(path),
                    "independent_custody_verified":False}
        _atomic_write(path,data,fail_at)
    return {"status":"HOLD_RUST238_EXTERNAL_CUSTODY_UNPROVEN",
            "sha256":expected_sha256,"path":str(path),
            "independent_custody_verified":False}

def reconcile_archive(local_path,expected_local_head,archive,receipts,
                      roots,prior_external_head):
    """Bridge acquired immutable byte pins into RUST-237 signature validation.

    receipts = list of (custodian_id, SHA-256 of pre-pinned HTTPS response).
    Any split brain remains quarantined by RUST-237; no repair is attempted.
    """
    from external_transaction_finality_rust237 import reconcile
    folder=Path(archive);signed=[];pins={}
    for custodian_id,pin in receipts:
        _hash(pin)
        if custodian_id in pins:
            raise ValueError("RUST238_DUPLICATE_CUSTODIAN")
        path=folder/(pin+".json")
        if not path.is_file():
            return {"status":"HOLD_RUST238_MISSING_HISTORICAL_RECEIPT",
                    "recovery_authorized":False,"independent_custody_verified":False}
        data=path.read_bytes()
        if len(data)>MAX_BYTES or sha(data)!=pin:
            return {"status":"HOLD_RUST238_ARCHIVE_MUTATION_QUARANTINED",
                    "recovery_authorized":False,"independent_custody_verified":False}
        doc=json.loads(data)
        if doc["statement"].get("custodian_id")!=custodian_id:
            raise ValueError("RUST238_CUSTODIAN_BINDING_CONFLICT")
        signed.append(doc)
        pins[custodian_id]=__import__("atomic_consumption_store_rust236").digest(doc["statement"])
    result=reconcile(local_path,expected_local_head,signed,roots,pins,prior_external_head)
    result["acquired_byte_pins"]={k:v for k,v in receipts}
    result["independent_custody_verified"]=False
    result["recovery_authorized"]=False
    return result
