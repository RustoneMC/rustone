//! Deterministic, domain-separated hashing.
//!
//! Every fingerprint family hashes under its own domain tag and the schema version, with every
//! field length-prefixed or fixed-width, so a byte string that is a valid input for one family can
//! never collide *by construction* with an input of another. The digest is SHA-256 truncated to
//! 128 bits: collisions are not a practical concern, and equality is evidence, never proof.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct FingerprintHash(pub [u8; 16]);

impl FingerprintHash {
    pub const ZERO: FingerprintHash = FingerprintHash([0; 16]);
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl std::fmt::Debug for FingerprintHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl Serialize for FingerprintHash {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for FingerprintHash {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let v = hex::decode(&s).map_err(serde::de::Error::custom)?;
        let a: [u8; 16] = v
            .try_into()
            .map_err(|_| serde::de::Error::custom("fingerprint must be 16 bytes"))?;
        Ok(FingerprintHash(a))
    }
}

/// Incremental hasher bound to a domain.
pub struct DomainHasher(Sha256);

impl DomainHasher {
    pub fn new(domain: &str, schema: u32) -> Self {
        let mut h = Sha256::new();
        h.update((domain.len() as u32).to_le_bytes());
        h.update(domain.as_bytes());
        h.update(schema.to_le_bytes());
        DomainHasher(h)
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.update([v]);
        self
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.0.update(v.to_le_bytes());
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.update(v.to_le_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.update(v.to_le_bytes());
        self
    }
    pub fn i64(&mut self, v: i64) -> &mut Self {
        self.0.update(v.to_le_bytes());
        self
    }
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.0.update((v.len() as u64).to_le_bytes());
        self.0.update(v);
        self
    }
    pub fn finish(self) -> FingerprintHash {
        let d = self.0.finalize();
        let mut a = [0u8; 16];
        a.copy_from_slice(&d[..16]);
        FingerprintHash(a)
    }
}

/// A 64-bit digest of a string, for interning names and string contents.
pub fn hash64(domain: &str, bytes: &[u8]) -> u64 {
    let mut h = DomainHasher::new(domain, 1);
    h.bytes(bytes);
    let d = h.finish();
    u64::from_le_bytes([
        d.0[0], d.0[1], d.0[2], d.0[3], d.0[4], d.0[5], d.0[6], d.0[7],
    ])
}
