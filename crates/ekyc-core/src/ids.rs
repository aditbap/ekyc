//! Typed prefixed ULID identifiers for domain entities.

use crate::error::IdError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;
use ulid::Ulid;

macro_rules! define_prefixed_id {
    ($name:ident, $prefix:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Ulid);

        impl $name {
            /// Prefix string (without trailing underscore).
            pub const PREFIX: &'static str = $prefix;

            /// Generate a new monotonic-friendly ULID-backed identifier.
            #[must_use]
            pub fn new() -> Self {
                Self(Ulid::new())
            }

            /// Construct from an existing [`Ulid`].
            #[must_use]
            pub const fn from_ulid(ulid: Ulid) -> Self {
                Self(ulid)
            }

            /// Return the underlying [`Ulid`].
            #[must_use]
            pub const fn as_ulid(&self) -> Ulid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}_{}", Self::PREFIX, self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({}_{})", stringify!($name), Self::PREFIX, self.0)
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                let expected_prefix = concat!($prefix, "_");
                let rest =
                    s.strip_prefix(expected_prefix)
                        .ok_or_else(|| IdError::InvalidPrefix {
                            expected: $prefix,
                            actual: s.to_owned(),
                        })?;
                let ulid =
                    Ulid::from_string(rest).map_err(|e| IdError::InvalidUlid(e.to_string()))?;
                Ok(Self(ulid))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Self::from_str(&raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_prefixed_id!(
    SessionId,
    "ses",
    "Unique verification session identifier (`ses_<ULID>`)."
);
define_prefixed_id!(TenantId, "ten", "Unique tenant identifier (`ten_<ULID>`).");
define_prefixed_id!(
    ArtifactId,
    "art",
    "Unique uploaded artifact identifier (`art_<ULID>`)."
);
define_prefixed_id!(
    CredentialId,
    "crd",
    "Unique API credential identifier (`crd_<ULID>`)."
);
define_prefixed_id!(
    DeliveryId,
    "whd",
    "Unique webhook delivery identifier (`whd_<ULID>`)."
);
define_prefixed_id!(
    ReviewId,
    "rev",
    "Unique manual review item identifier (`rev_<ULID>`)."
);
define_prefixed_id!(
    CheckResultId,
    "chk",
    "Unique pipeline check result identifier (`chk_<ULID>`)."
);

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn prefixed_ids_parse_and_reject_wrong_prefix() {
        let ses = SessionId::new();
        let s = ses.to_string();
        assert!(s.starts_with("ses_"));
        assert_eq!(SessionId::from_str(&s).unwrap(), ses);

        let err = TenantId::from_str(&s).unwrap_err();
        assert!(matches!(
            err,
            IdError::InvalidPrefix {
                expected: "ten",
                ..
            }
        ));

        let bad_ulid = SessionId::from_str("ses_not_a_ulid").unwrap_err();
        assert!(matches!(bad_ulid, IdError::InvalidUlid(_)));
    }

    #[test]
    fn json_roundtrip_uses_prefixed_string() {
        let art = ArtifactId::new();
        let json = serde_json::to_string(&art).unwrap();
        assert_eq!(json, format!("\"{art}\""));
        let parsed: ArtifactId = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, art);
    }

    proptest! {
        #[test]
        fn proptest_id_roundtrip(hi in any::<u64>(), lo in any::<u64>()) {
            let u = Ulid::from(((hi as u128) << 64) | (lo as u128));
            let ses = SessionId::from_ulid(u);
            let ten = TenantId::from_ulid(u);
            let art = ArtifactId::from_ulid(u);

            prop_assert_eq!(SessionId::from_str(&ses.to_string()).unwrap(), ses);
            prop_assert_eq!(TenantId::from_str(&ten.to_string()).unwrap(), ten);
            prop_assert_eq!(ArtifactId::from_str(&art.to_string()).unwrap(), art);
        }
    }
}
