use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, Result};

/// Lower-case hex SHA-256, validated on construction.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Hex(String);

impl Sha256Hex {
    pub fn parse(s: &str) -> Result<Self> {
        if s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            Ok(Sha256Hex(s.to_string()))
        } else {
            Err(Error::Invalid(format!(
                "not a lower-case hex SHA-256: {s:?}"
            )))
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// First 12 hex digits, for human output.
    pub fn short(&self) -> &str {
        &self.0[..12]
    }
}

impl TryFrom<String> for Sha256Hex {
    type Error = Error;
    fn try_from(s: String) -> Result<Self> {
        Sha256Hex::parse(&s)
    }
}
impl From<Sha256Hex> for String {
    fn from(h: Sha256Hex) -> String {
        h.0
    }
}
impl fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl fmt::Debug for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256({})", self.short())
    }
}

pub fn sha256_hex(data: &[u8]) -> Sha256Hex {
    Sha256Hex(hex::encode(Sha256::digest(data)))
}

/// Identity of one concrete executable. The SHA-256 is authoritative; the Build ID is descriptive.
/// A commercial version number is deliberately *not* part of it: two builds with the same version
/// can differ, and nothing recorded for one may be applied to the other.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BinaryId {
    pub sha256: Sha256Hex,
    pub size: u64,
    pub build_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha_validation_and_vector() {
        assert!(Sha256Hex::parse(&"a".repeat(64)).is_ok());
        for bad in ["", "abc", &"A".repeat(64), &"g".repeat(64), &"a".repeat(65)] {
            assert!(Sha256Hex::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(
            sha256_hex(b"abc").as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let j = serde_json::to_string(&sha256_hex(b"abc")).unwrap();
        assert!(serde_json::from_str::<Sha256Hex>(&j).is_ok());
        assert!(serde_json::from_str::<Sha256Hex>("\"zz\"").is_err());
    }
}
