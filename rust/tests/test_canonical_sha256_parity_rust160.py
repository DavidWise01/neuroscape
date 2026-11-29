"""RUST-160 fixed-schema canonical SHA-256 Rust/Python parity qualification.

This is a narrow canonical JSON contract; does not yet claim full cryptographic
parity with older RUST-149 through RUST-157 serialized ledgers.
"""
import hashlib
import json
from pathlib import Path
import unittest

FIXTURE=(Path(__file__).resolve().parents[1]/"neuroscape-core"/"tests"/
         "canonical_sha256_parity_rust160.txt")
ZERO="0"*64

def canonical(epoch,alias,head,response,hold):
    if type(epoch) is not int or epoch<=0:
        raise ValueError("invalid canonical epoch")
    for value in (alias,head,response):
        if (not isinstance(value,str) or not 0<len(value)<=128
                or not all(ch.isascii() and
                    (ch.isalnum() or ch in "-_") for ch in value)):
            raise ValueError("unsafe canonical identifier")
    if type(hold) is not bool:raise ValueError("hold must be boolean")
    return json.dumps({"epoch":epoch,"alias":alias,"head":head,
                       "response":response,"hold":hold},
                      sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()

def digest(value):
    return hashlib.sha256(value).hexdigest()

def chain(previous,record):
    if (not isinstance(previous,str) or len(previous)!=64
            or any(c not in "0123456789abcdef" for c in previous)):
        raise ValueError("invalid predecessor digest")
    return digest(previous.encode()+b"\n"+record)

def rows():
    records=[]
    for line in FIXTURE.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):continue
        columns=line.split("|")
        if len(columns)!=7:raise ValueError("fixture width mismatch")
        epoch,alias,head,response,hold,sha,linked=columns
        records.append((int(epoch),alias,head,response,hold=="true",sha,linked))
    return records

class CanonicalSHA256ParityRUST160(unittest.TestCase):
    def test_file_exists(self):self.assertTrue(FIXTURE.is_file())
    def test_vector_count(self):self.assertEqual(len(rows()),6)
    def test_cross_language_canonical_sha256(self):
        for epoch,alias,head,response,hold,expected,_ in rows():
            with self.subTest(epoch=epoch,alias=alias,response=response):
                self.assertEqual(digest(canonical(epoch,alias,head,response,hold)),expected)
    def test_cross_language_chain_sha256(self):
        for epoch,alias,head,response,hold,_,expected in rows():
            with self.subTest(epoch=epoch,alias=alias,response=response):
                self.assertEqual(chain(ZERO,canonical(epoch,alias,head,response,hold)),expected)
    def test_known_empty_sha256(self):
        self.assertEqual(digest(b""),"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    def test_known_abc_sha256(self):
        self.assertEqual(digest(b"abc"),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    def test_sorted_canonical_key_order(self):
        self.assertEqual(canonical(1,"w0","head1","r1",True),
          b'{"alias":"w0","epoch":1,"head":"head1","hold":true,"response":"r1"}')
    def test_hold_difference_changes_digest(self):
        self.assertNotEqual(digest(canonical(1,"w0","head1","r1",True)),
                            digest(canonical(1,"w0","head1","r1",False)))
    def test_response_difference_changes_digest(self):
        self.assertNotEqual(digest(canonical(1,"w0","head1","r1",True)),
                            digest(canonical(1,"w0","head1","r2",True)))
    def test_predecessor_difference_changes_commitment(self):
        row=canonical(1,"w0","head1","r1",True)
        self.assertNotEqual(chain(ZERO,row),chain("f"*64,row))
    def test_unsafe_alias_rejected(self):
        with self.assertRaises(ValueError):canonical(1,'w"0',"head1","r1",True)
    def test_zero_epoch_rejected(self):
        with self.assertRaises(ValueError):canonical(0,"w0","head1","r1",True)
    def test_negative_epoch_rejected(self):
        with self.assertRaises(ValueError):canonical(-1,"w0","head1","r1",True)
    def test_unsafe_unicode_rejected(self):
        with self.assertRaises(ValueError):canonical(1,"é","head1","r1",True)
    def test_bad_predecessor_rejected(self):
        with self.assertRaises(ValueError):chain("bad",b"payload")
    def test_uppercase_predecessor_rejected(self):
        with self.assertRaises(ValueError):chain("A"*64,b"payload")
    def test_non_bool_hold_rejected(self):
        with self.assertRaises(ValueError):canonical(1,"w0","head1","r1",1)
    def test_invalid_empty_response_rejected(self):
        with self.assertRaises(ValueError):canonical(1,"w0","head1","",True)

if __name__=="__main__":unittest.main()
