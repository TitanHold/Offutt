use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use crate::error::OffuttError;

/// Represents a TitaniumOS (`YYYY.MM.DD.RR`) or upstream ChromiumOS (`MAJOR.MINOR.PATCH`)
/// dotted numeric release version.
///
/// Canonical grammar shared with TitaniumOS `update_engine` (`ParseOffuttVersion` in
/// `patches/chromiumos/0002-update-engine-offutt-pinning.patch`):
/// - Trimmed of leading/trailing ASCII whitespace before splitting on `.`
/// - 1 to 8 dot-separated segments
/// - Each segment is non-empty, ASCII digits (`0-9`) only, and fits in unsigned 64-bit integer
/// - Equality/ordering strips trailing zero segments (e.g. `2026.12.05` == `2026.12.05.0`)
#[derive(Debug, Clone)]
pub struct ReleaseVersion {
    raw: String,
    segments: Vec<u64>,
}

impl ReleaseVersion {
    pub fn parse(input: &str) -> Result<Self, OffuttError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(OffuttError::InvalidVersion("empty version string".into()));
        }
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() > 8 {
            return Err(OffuttError::InvalidVersion(format!(
                "too many version segments in '{trimmed}'"
            )));
        }
        let mut segments = Vec::with_capacity(parts.len());
        for part in parts {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(OffuttError::InvalidVersion(format!(
                    "non-numeric segment in '{trimmed}'"
                )));
            }
            let num = part
                .parse::<u64>()
                .map_err(|_| OffuttError::InvalidVersion(format!("segment overflow in '{trimmed}'")))?;
            segments.push(num);
        }
        Ok(Self {
            raw: trimmed.to_string(),
            segments,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn segments(&self) -> &[u64] {
        &self.segments
    }

    /// Returns the canonical normalized segment vector with trailing zeroes stripped.
    pub fn canonical_key(&self) -> Vec<u64> {
        self.normalized_segments().to_vec()
    }

    fn normalized_segments(&self) -> &[u64] {
        strip_trailing_zeroes(&self.segments)
    }
}

fn strip_trailing_zeroes(segments: &[u64]) -> &[u64] {
    let mut end = segments.len();
    while end > 0 && segments[end - 1] == 0 {
        end -= 1;
    }
    &segments[..end]
}

fn compare_version_segments(lhs: &[u64], rhs: &[u64]) -> Ordering {
    let a = strip_trailing_zeroes(lhs);
    let b = strip_trailing_zeroes(rhs);
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            Ordering::Equal => continue,
            ord => return ord,
        }
    }
    Ordering::Equal
}

impl fmt::Display for ReleaseVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl FromStr for ReleaseVersion {
    type Err = OffuttError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl PartialEq for ReleaseVersion {
    fn eq(&self, other: &Self) -> bool {
        self.normalized_segments() == other.normalized_segments()
    }
}

impl Eq for ReleaseVersion {}

impl Hash for ReleaseVersion {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.normalized_segments().hash(state);
    }
}

impl Ord for ReleaseVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_version_segments(&self.segments, &other.segments)
    }
}

impl PartialOrd for ReleaseVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Serialize for ReleaseVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for ReleaseVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_four_and_three_part_versions() {
        let v4 = ReleaseVersion::parse("2026.12.05.0").unwrap();
        let v4_next = ReleaseVersion::parse("2026.12.05.1").unwrap();
        let v4_later = ReleaseVersion::parse("2026.12.10.0").unwrap();
        let v3 = ReleaseVersion::parse("16093.44.0").unwrap();
        let v3_next = ReleaseVersion::parse("16093.45.0").unwrap();

        assert!(v4 < v4_next);
        assert!(v4_next < v4_later);
        assert!(v3 < v3_next);
        assert_eq!(v4.to_string(), "2026.12.05.0");
    }

    #[test]
    fn rejects_invalid_versions() {
        assert!(ReleaseVersion::parse("").is_err());
        assert!(ReleaseVersion::parse("2026..05").is_err());
        assert!(ReleaseVersion::parse("2026.12.05-beta").is_err());
        assert!(ReleaseVersion::parse(".1.2").is_err());
    }

    /// Shared golden vectors mirrored in TitaniumOS `tests/fuzz/fuzz_offutt_pqc.cc`
    /// to keep `offutt-core::ReleaseVersion` and `update_engine::ParseOffuttVersion` locked.
    #[test]
    fn shared_cross_repo_version_vectors() {
        let valid = [
            "1",
            "16093.44.0",
            "2026.12.05",
            "2026.12.05.0",
            " 2026.12.05.1 ",
            "2026.12.05.0.1",
            "1.2.3.4.5.6.7.8",
            "18446744073709551615.0.0.0",
            "0.0.0.0",
        ];
        for v in valid {
            assert!(ReleaseVersion::parse(v).is_ok(), "expected valid version '{v}'");
        }

        let invalid = [
            "",
            "   ",
            ".1.2",
            "1.2.",
            "2026..05",
            "2026.12.-1.0",
            "2026.12.+1.0",
            "2026.12.05-beta",
            "1.2.3.4.5.6.7.8.9",
            "18446744073709551616.0.0.0",
            "2026.12. 5.0",
        ];
        for v in invalid {
            assert!(ReleaseVersion::parse(v).is_err(), "expected invalid version '{v}'");
        }

        assert_eq!(
            ReleaseVersion::parse("2026.12.05").unwrap(),
            ReleaseVersion::parse("2026.12.05.0").unwrap()
        );
        assert_eq!(
            ReleaseVersion::parse("2026.12.05.0").unwrap().canonical_key(),
            vec![2026, 12, 5]
        );
        assert_eq!(
            ReleaseVersion::parse("0.0.0.0").unwrap().canonical_key(),
            Vec::<u64>::new()
        );
        assert!(ReleaseVersion::parse("2026.12.9.9").unwrap() < ReleaseVersion::parse("2026.12.10.0").unwrap());
        assert!(ReleaseVersion::parse("2026.12.05.0").unwrap() < ReleaseVersion::parse("16913.0.0").unwrap());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(10)]
    fn proof_downgrade_policy_total_order() {
        let a: [u64; 4] = kani::any();
        let b: [u64; 4] = kani::any();
        let c: [u64; 4] = kani::any();

        // Reflexivity
        assert_eq!(compare_version_segments(&a, &a), Ordering::Equal);

        // Antisymmetry
        let ab = compare_version_segments(&a, &b);
        let ba = compare_version_segments(&b, &a);
        assert_eq!(ab, ba.reverse());
        if ab != Ordering::Greater && ba != Ordering::Greater {
            assert_eq!(ab, Ordering::Equal);
            let sa = strip_trailing_zeroes(&a);
            let sb = strip_trailing_zeroes(&b);
            assert_eq!(sa.len(), sb.len());
            for i in 0..sa.len() {
                assert_eq!(sa[i], sb[i]);
            }
        }

        // Transitivity
        let bc = compare_version_segments(&b, &c);
        let ac = compare_version_segments(&a, &c);
        if ab != Ordering::Greater && bc != Ordering::Greater {
            assert_ne!(ac, Ordering::Greater);
        }

        // Trailing-zero equality invariant
        let a_padded = [a[0], a[1], a[2], a[3], 0, 0];
        assert_eq!(compare_version_segments(&a, &a_padded), Ordering::Equal);
        let sa = strip_trailing_zeroes(&a);
        let sp = strip_trailing_zeroes(&a_padded);
        assert_eq!(sa.len(), sp.len());
        for i in 0..sa.len() {
            assert_eq!(sa[i], sp[i]);
        }
    }
}
