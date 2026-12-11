use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use crate::error::OffuttError;

/// Represents a TitaniumOS (`YYYY.MM.DD.RR`) or upstream ChromiumOS (`MAJOR.MINOR.PATCH`)
/// dotted numeric release version.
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

    fn normalized_segments(&self) -> &[u64] {
        let mut end = self.segments.len();
        while end > 0 && self.segments[end - 1] == 0 {
            end -= 1;
        }
        &self.segments[..end]
    }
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
        let a = self.normalized_segments();
        let b = other.normalized_segments();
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
}
