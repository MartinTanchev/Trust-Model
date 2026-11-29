//! Capabilities: dotted action names with an optional trailing wildcard.
//!
//! `orders.create` is a concrete action. `orders.*` covers every action under
//! `orders.` (but not `orders` itself). `*` covers everything.
//! A capability set A *covers* set B when every member of B is covered by
//! some member of A; delegation requires the child set to be covered by the
//! parent's.

use crate::enc::{Reader, Writer};
use crate::error::{Error, Result};
use std::fmt;

pub const MAX_CAPS: usize = 64;

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Capability(String);

impl Capability {
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if s == "*" {
            return Ok(Self(s.into()));
        }
        if s.is_empty() || s.len() > 128 {
            return Err(Error::decode(format!("capability '{s}': must be 1-128 characters")));
        }
        let segs: Vec<&str> = s.split('.').collect();
        for (i, seg) in segs.iter().enumerate() {
            let last = i + 1 == segs.len();
            let ok_word = !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
            if !(ok_word || (last && i > 0 && *seg == "*")) {
                return Err(Error::decode(format!(
                    "capability '{s}': segments are [a-z0-9_-]+ separated by '.', optional trailing '.*'"
                )));
            }
        }
        Ok(Self(s.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_pattern(&self) -> bool {
        self.0.ends_with('*')
    }

    /// Does this capability cover `other` (a concrete action or a pattern)?
    pub fn covers(&self, other: &Capability) -> bool {
        if self.0 == "*" || self.0 == other.0 {
            return true;
        }
        match self.0.strip_suffix('*') {
            Some(prefix) => other.0.starts_with(prefix) && other.0 != prefix.trim_end_matches('.'),
            None => false,
        }
    }

    /// How specific a rule is (for choosing the most specific policy rule).
    pub fn specificity(&self) -> usize {
        if self.is_pattern() {
            self.0.len() - 1
        } else {
            self.0.len() + 1000
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

/// A canonical (sorted, deduplicated) set of capabilities.
#[derive(Clone, PartialEq, Eq, Default, Debug)]
pub struct CapSet(Vec<Capability>);

impl CapSet {
    pub fn new(mut caps: Vec<Capability>) -> Result<Self> {
        caps.sort();
        caps.dedup();
        if caps.len() > MAX_CAPS {
            return Err(Error::decode(format!("at most {MAX_CAPS} capabilities")));
        }
        Ok(Self(caps))
    }

    /// Parse a comma-separated list; empty string gives an empty set.
    pub fn parse_list(s: &str) -> Result<Self> {
        let caps = s
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(Capability::parse)
            .collect::<Result<Vec<_>>>()?;
        Self::new(caps)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Capability> {
        self.0.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn covers(&self, cap: &Capability) -> bool {
        self.0.iter().any(|c| c.covers(cap))
    }

    pub fn covers_all(&self, other: &CapSet) -> bool {
        other.0.iter().all(|c| self.covers(c))
    }

    /// Is the concrete action allowed?
    pub fn permits(&self, action: &str) -> bool {
        match Capability::parse(action) {
            Ok(a) if !a.is_pattern() => self.covers(&a),
            _ => false,
        }
    }

    pub fn encode(&self, w: &mut Writer) {
        w.list(&self.0, |w, c| {
            w.str(&c.0);
        });
    }

    pub fn decode(r: &mut Reader) -> Result<Self> {
        let caps = r.list(MAX_CAPS, |r| Capability::parse(&r.str()?))?;
        let set = Self::new(caps.clone())?;
        if set.0 != caps {
            return Err(Error::decode("capabilities not in canonical order"));
        }
        Ok(set)
    }
}

impl fmt::Display for CapSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str("(none)");
        }
        let v: Vec<&str> = self.0.iter().map(|c| c.as_str()).collect();
        f.write_str(&v.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> Capability {
        Capability::parse(s).unwrap()
    }

    #[test]
    fn parsing() {
        for ok in ["*", "orders", "orders.create", "orders.*", "a-b.c_d.9"] {
            assert!(Capability::parse(ok).is_ok(), "{ok}");
        }
        for bad in ["", "Orders", "orders.", ".x", "orders*", "*.x", "a..b", "a.*.b", "a b"] {
            assert!(Capability::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn coverage() {
        assert!(c("*").covers(&c("x.y")));
        assert!(c("orders.*").covers(&c("orders.create")));
        assert!(c("orders.*").covers(&c("orders.eu.*")));
        assert!(!c("orders.*").covers(&c("orders")));
        assert!(!c("orders.*").covers(&c("ordersx.create")));
        assert!(!c("orders.create").covers(&c("orders.*")));
        assert!(!c("orders.eu.*").covers(&c("orders.*")));
    }

    #[test]
    fn sets() {
        let parent = CapSet::parse_list("orders.*,inventory.read").unwrap();
        assert!(parent.covers_all(&CapSet::parse_list("orders.create,inventory.read").unwrap()));
        assert!(!parent.covers_all(&CapSet::parse_list("inventory.write").unwrap()));
        assert!(parent.permits("orders.cancel"));
        assert!(!parent.permits("orders.*"));
        assert!(!parent.permits("payments.spend"));
    }
}
