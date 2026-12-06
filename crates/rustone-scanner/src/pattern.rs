use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Minimum number of literal bytes; below this a pattern matches by chance in any real binary.
pub const MIN_LITERAL_BYTES: usize = 4;
const MAX_PATTERN_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("empty pattern")]
    Empty,
    #[error("invalid token `{0}` (expected a hex byte, `?` or `??`)")]
    Token(String),
    #[error("pattern is longer than {MAX_PATTERN_BYTES} bytes")]
    TooLong,
    #[error("pattern has {0} literal byte(s); at least {MIN_LITERAL_BYTES} are required")]
    TooFewLiterals(usize),
    #[error("pattern must not start or end with a wildcard (the match offset would be arbitrary)")]
    EdgeWildcard,
    #[error("invalid resolution step `{0}`: {1}")]
    Step(String, String),
}

/// How to turn a match address into the address the signature is *about*.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Step {
    /// `target = match + insn_end + sign_extend(i32 at match + disp_offset)`.
    /// Covers `call rel32` (`disp_offset 1, insn_end 5`) and RIP-relative operands.
    Rel32 { disp_offset: u32, insn_end: u32 },
    /// `target = target + n` (checked).
    Add(i64),
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Step::Rel32 {
                disp_offset,
                insn_end,
            } => write!(f, "rel32:{disp_offset}:{insn_end}"),
            Step::Add(n) => write!(f, "add:{n}"),
        }
    }
}

impl FromStr for Step {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        let bad = |m: &str| ParseError::Step(s.to_string(), m.to_string());
        let mut it = s.split(':');
        match it.next() {
            Some("rel32") => {
                let d = it
                    .next()
                    .ok_or_else(|| bad("missing disp_offset"))?
                    .parse()
                    .map_err(|_| bad("disp_offset is not a number"))?;
                let e = it
                    .next()
                    .ok_or_else(|| bad("missing insn_end"))?
                    .parse()
                    .map_err(|_| bad("insn_end is not a number"))?;
                if it.next().is_some() {
                    return Err(bad("too many fields"));
                }
                if e < d + 4 {
                    return Err(bad("insn_end must be at least disp_offset + 4"));
                }
                Ok(Step::Rel32 {
                    disp_offset: d,
                    insn_end: e,
                })
            }
            Some("add") => {
                let n = it
                    .next()
                    .ok_or_else(|| bad("missing amount"))?
                    .parse()
                    .map_err(|_| bad("amount is not a number"))?;
                Ok(Step::Add(n))
            }
            _ => Err(bad(
                "expected `rel32:<disp_offset>:<insn_end>` or `add:<n>`",
            )),
        }
    }
}

/// A byte pattern with wildcards plus an optional resolution chain.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Pattern {
    bytes: Vec<u8>,
    /// `0xFF` = literal, `0x00` = wildcard.
    mask: Vec<u8>,
    pub steps: Vec<Step>,
}

impl Pattern {
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let mut bytes = Vec::new();
        let mut mask = Vec::new();
        for tok in text.split_whitespace() {
            match tok {
                "?" | "??" => {
                    bytes.push(0);
                    mask.push(0);
                }
                t if t.len() == 2 && t.bytes().all(|c| c.is_ascii_hexdigit()) => {
                    bytes.push(u8::from_str_radix(t, 16).map_err(|_| ParseError::Token(t.into()))?);
                    mask.push(0xFF);
                }
                t => return Err(ParseError::Token(t.into())),
            }
            if bytes.len() > MAX_PATTERN_BYTES {
                return Err(ParseError::TooLong);
            }
        }
        if bytes.is_empty() {
            return Err(ParseError::Empty);
        }
        if mask[0] == 0 || mask[mask.len() - 1] == 0 {
            return Err(ParseError::EdgeWildcard);
        }
        let lit = mask.iter().filter(|&&m| m != 0).count();
        if lit < MIN_LITERAL_BYTES {
            return Err(ParseError::TooFewLiterals(lit));
        }
        Ok(Pattern {
            bytes,
            mask,
            steps: vec![],
        })
    }

    /// Parse with a resolution chain: `steps` are `rel32:1:5`, `add:-16`, …
    pub fn parse_with(text: &str, steps: &[&str]) -> Result<Self, ParseError> {
        let mut p = Self::parse(text)?;
        for s in steps {
            let step: Step = s.parse()?;
            if let Step::Rel32 { insn_end, .. } = step
                && insn_end as usize > p.len()
            {
                return Err(ParseError::Step(
                    (*s).into(),
                    format!(
                        "instruction end {insn_end} lies beyond the {}-byte pattern",
                        p.len()
                    ),
                ));
            }
            p.steps.push(step);
        }
        Ok(p)
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    pub fn literal_count(&self) -> usize {
        self.mask.iter().filter(|&&m| m != 0).count()
    }

    pub fn matches_at(&self, hay: &[u8]) -> bool {
        hay.len() >= self.bytes.len()
            && self
                .bytes
                .iter()
                .zip(&self.mask)
                .zip(hay)
                .all(|((b, m), h)| h & m == *b)
    }

    /// The longest run of literal bytes (offset, bytes): the search anchor.
    pub fn anchor(&self) -> (usize, &[u8]) {
        let (mut best, mut start) = ((0, 0), None);
        for (i, &m) in self.mask.iter().chain(std::iter::once(&0)).enumerate() {
            match (m != 0, start) {
                (true, None) => start = Some(i),
                (false, Some(s)) => {
                    if i - s > best.1 - best.0 {
                        best = (s, i);
                    }
                    start = None;
                }
                _ => {}
            }
        }
        (best.0, &self.bytes[best.0..best.1])
    }

    /// Canonical text form (`48 8B ?? 05`) plus steps; used as cache key and in reports.
    pub fn canonical(&self) -> String {
        let mut s = self
            .bytes
            .iter()
            .zip(&self.mask)
            .map(|(b, m)| {
                if *m == 0 {
                    "??".to_string()
                } else {
                    format!("{b:02X}")
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        for st in &self.steps {
            s.push_str(&format!(" |{st}"));
        }
        s
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}
