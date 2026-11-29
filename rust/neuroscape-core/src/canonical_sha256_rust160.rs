//! RUST-160 — dependency-free SHA-256 and canonical witness bytes.
//!
//! Narrow, explicitly versioned canonical record: this does not assert
//! byte-for-byte parity with every historical Python ledger schema.
//! No crypto signature verification or external-custodian authentication.

const K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
];

/// SHA-256 over raw bytes. No external crate or nondeterministic state.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut padded = bytes.to_vec();
    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    padded.push(0x80);
    while padded.len() % 64 != 56 { padded.push(0); }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    let mut h: [u32; 8] = [
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    ];
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let p = i * 4;
            *slot = u32::from_be_bytes([chunk[p],chunk[p+1],chunk[p+2],chunk[p+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7)^w[i-15].rotate_right(18)^(w[i-15]>>3);
            let s1 = w[i-2].rotate_right(17)^w[i-2].rotate_right(19)^(w[i-2]>>10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh] = h;
        for (&round_constant, &schedule_word) in K.iter().zip(w.iter()) {
            let s1=e.rotate_right(6)^e.rotate_right(11)^e.rotate_right(25);
            let ch=(e&f)^(!e&g);
            let t1=hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(round_constant).wrapping_add(schedule_word);
            let s0=a.rotate_right(2)^a.rotate_right(13)^a.rotate_right(22);
            let maj=(a&b)^(a&c)^(b&c);
            let t2=s0.wrapping_add(maj);
            hh=g;g=f;f=e;e=d.wrapping_add(t1);d=c;c=b;b=a;a=t1.wrapping_add(t2);
        }
        let parts=[a,b,c,d,e,f,g,hh];
        for (slot,part) in h.iter_mut().zip(parts) {*slot=slot.wrapping_add(part);}
    }
    let mut out=[0u8;32];
    for (chunk,value) in out.chunks_exact_mut(4).zip(h) {
        chunk.copy_from_slice(&value.to_be_bytes());
    }
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX:&[u8;16]=b"0123456789abcdef";
    let digest=sha256(bytes);
    let mut result=String::with_capacity(64);
    for b in digest {
        result.push(HEX[(b>>4) as usize] as char);
        result.push(HEX[(b&15) as usize] as char);
    }
    result
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct CanonicalWitness<'a> {
    pub epoch:u32,
    pub alias:&'a str,
    pub head:&'a str,
    pub response:&'a str,
    pub hold:bool,
}
fn valid(value:&str)->bool {
    !value.is_empty() && value.len()<=128 &&
    value.bytes().all(|b| b.is_ascii_alphanumeric() || b==b'-' || b==b'_')
}

/// Strict JSON subset with sorted keys, no whitespace and no escape ambiguity.
/// Fields are [alias,epoch,head,hold,response] in lexicographic order.
pub fn canonical_witness(item:CanonicalWitness<'_>)->Result<String,&'static str> {
    if item.epoch==0 || ![item.alias,item.head,item.response].iter().all(|x|valid(x)){
        return Err("REJECT_UNSAFE_CANONICAL_RECORD");
    }
    Ok(format!(
        "{{\"alias\":\"{}\",\"epoch\":{},\"head\":\"{}\",\"hold\":{},\"response\":\"{}\"}}",
        item.alias,item.epoch,item.head,item.hold,item.response
    ))
}
pub fn witness_digest(item:CanonicalWitness<'_>)->Result<String,&'static str> {
    Ok(sha256_hex(canonical_witness(item)?.as_bytes()))
}

/// Each successor seals the predecessor digest and canonical record bytes.
/// The predecessor must be a 64-character lowercase hex SHA-256.
pub fn chained_digest(previous:&str,item:CanonicalWitness<'_>)->Result<String,&'static str>{
    if previous.len()!=64 || !previous.bytes().all(|c|c.is_ascii_hexdigit() && !c.is_ascii_uppercase()){
        return Err("REJECT_INVALID_CHAIN_PARENT");
    }
    let canonical=canonical_witness(item)?;
    let mut bytes=Vec::with_capacity(previous.len()+1+canonical.len());
    bytes.extend_from_slice(previous.as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(canonical.as_bytes());
    Ok(sha256_hex(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample()->CanonicalWitness<'static>{
        CanonicalWitness{epoch:1,alias:"w0",head:"head1",response:"r1",hold:true}
    }
    #[test] fn sha256_empty_nist() {
        assert_eq!(sha256_hex(b""),"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
    #[test] fn sha256_abc_nist() {
        assert_eq!(sha256_hex(b"abc"),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
    #[test] fn sha256_448bit_nist() {
        assert_eq!(sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }
    #[test] fn sorted_canonical_bytes() {
        assert_eq!(canonical_witness(sample()).unwrap(),
            "{\"alias\":\"w0\",\"epoch\":1,\"head\":\"head1\",\"hold\":true,\"response\":\"r1\"}");
    }
    #[test] fn reject_unsafe_field() {
        let mut item=sample();item.alias="w\\\"0";
        assert_eq!(canonical_witness(item),Err("REJECT_UNSAFE_CANONICAL_RECORD"));
    }
    #[test] fn reject_zero_epoch() {
        let mut item=sample();item.epoch=0;
        assert!(canonical_witness(item).is_err());
    }
    #[test] fn digest_deterministic() {
        assert_eq!(witness_digest(sample()),witness_digest(sample()));
    }
    #[test] fn change_response_changes_digest() {
        let mut item=sample();item.response="r2";
        assert_ne!(witness_digest(item),witness_digest(sample()));
    }
    #[test] fn change_hold_changes_digest() {
        let mut item=sample();item.hold=false;
        assert_ne!(witness_digest(item),witness_digest(sample()));
    }
    #[test] fn changed_predecessor_changes_chain() {
        let a="0".repeat(64);let b="f".repeat(64);
        assert_ne!(chained_digest(&a,sample()),chained_digest(&b,sample()));
    }
    #[test] fn malformed_predecessor_rejected() {
        assert!(chained_digest("bad",sample()).is_err());
    }
    #[test] fn shared_python_fixture_parity() {
        for line in include_str!("../tests/canonical_sha256_parity_rust160.txt").lines(){
            if line.is_empty()||line.starts_with('#'){continue;}
            let columns:Vec<_>=line.split('|').collect();
            assert_eq!(columns.len(),7,"fixture schema");
            let item=CanonicalWitness{
                epoch:columns[0].parse().expect("epoch"),
                alias:columns[1],head:columns[2],response:columns[3],
                hold:columns[4]=="true"
            };
            let observed=witness_digest(item).expect("valid witness");
            assert_eq!(observed,columns[5],"{}",line);
            assert_eq!(chained_digest(&"0".repeat(64),item).unwrap(),columns[6],"{}",line);
        }
    }
}
