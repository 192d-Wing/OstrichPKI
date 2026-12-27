//! Validity period requested by a certificate applicant.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: SI-10 (requested dates validated), SC-17 (PKI certificates)
//! - NIAP PP-CA: FDP_CER_EXT.1 (validity stays within the profile)
//! - RFC 5280 §4.1.2.5 (validity), RFC 8555 §7.4 (order notBefore / notAfter)

use ostrich_common::time::{Duration, UtcDateTime};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// How far a requested notBefore may be from the time of issuance, either way.
///
/// Limits backdating, and stops a certificate being obtained now for a period
/// long after the applicant's control of the name was checked.
pub const MAX_NOT_BEFORE_OFFSET_HOURS: i64 = 48;

/// Why a requested validity is refused. The text is safe to return to the
/// applicant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ValidityError {
    #[error("notBefore must be within {MAX_NOT_BEFORE_OFFSET_HOURS} hours of issuance")]
    NotBeforeOutOfRange,
    #[error("notAfter must be later than notBefore")]
    NotAfterBeforeNotBefore,
    #[error("notAfter is in the past")]
    AlreadyExpired,
    #[error("notAfter can be at most {0} under the certificate profile")]
    ExceedsProfile(UtcDateTime),
}

/// The notBefore / notAfter an applicant asked for; `None` leaves that bound
/// to the certificate profile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedValidity {
    pub not_before: Option<UtcDateTime>,
    pub not_after: Option<UtcDateTime>,
}

impl RequestedValidity {
    /// Whether neither bound was requested.
    pub fn is_empty(&self) -> bool {
        self.not_before.is_none() && self.not_after.is_none()
    }

    /// The validity period to issue at `now` under a profile of
    /// `profile_days`: `None` if nothing was requested (the profile decides),
    /// otherwise exactly the requested bounds, with a missing notBefore taken
    /// as `now` and a missing notAfter as the profile maximum. Fractions of a
    /// second are dropped: a certificate cannot carry them (RFC 5280
    /// §4.1.2.5).
    ///
    /// # Errors
    ///
    /// The request cannot be honoured as made. It is never adjusted to fit.
    pub fn resolve(
        &self,
        now: UtcDateTime,
        profile_days: u32,
    ) -> Result<Option<(UtcDateTime, UtcDateTime)>, ValidityError> {
        if self.is_empty() {
            return Ok(None);
        }
        let requested = self.whole_seconds();
        let max_offset = Duration::hours(MAX_NOT_BEFORE_OFFSET_HOURS);
        let not_before = match requested.not_before {
            Some(t) if t - now > max_offset || now - t > max_offset => {
                return Err(ValidityError::NotBeforeOutOfRange);
            }
            Some(t) => t,
            None => whole_seconds(now),
        };

        let latest = not_before
            .checked_add(Duration::days(i64::from(profile_days)))
            .ok_or(ValidityError::NotBeforeOutOfRange)?;
        let not_after = requested.not_after.unwrap_or(latest);
        if not_after <= not_before {
            return Err(ValidityError::NotAfterBeforeNotBefore);
        }
        if not_after <= now {
            return Err(ValidityError::AlreadyExpired);
        }
        if not_after > latest {
            return Err(ValidityError::ExceedsProfile(latest));
        }
        Ok(Some((not_before, not_after)))
    }

    /// The bounds without fractions of a second.
    pub fn whole_seconds(&self) -> Self {
        Self {
            not_before: self.not_before.map(whole_seconds),
            not_after: self.not_after.map(whole_seconds),
        }
    }

    /// When [`Self::resolve`] starts refusing these bounds because time has
    /// passed; `None` if nothing was requested.
    pub fn issuable_until(&self) -> Option<UtcDateTime> {
        let window_end = self
            .not_before
            .and_then(|t| t.checked_add(Duration::hours(MAX_NOT_BEFORE_OFFSET_HOURS)));
        [window_end, self.not_after].into_iter().flatten().min()
    }
}

/// `t` without its fraction of a second.
fn whole_seconds(t: UtcDateTime) -> UtcDateTime {
    UtcDateTime::from_timestamp(t.timestamp(), 0).unwrap_or(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-27T12:00:00.5Z";

    fn resolve(
        not_before: Option<&str>,
        not_after: Option<&str>,
    ) -> Result<Option<(String, String)>, ValidityError> {
        let at = |s: &str| s.parse::<UtcDateTime>().expect("test date");
        RequestedValidity {
            not_before: not_before.map(at),
            not_after: not_after.map(at),
        }
        .resolve(at(NOW), 90)
        .map(|v| v.map(|(b, a)| (b.to_rfc3339(), a.to_rfc3339())))
    }

    fn period(b: &str, a: &str) -> Result<Option<(String, String)>, ValidityError> {
        Ok(Some((format!("{b}+00:00"), format!("{a}+00:00"))))
    }

    #[test]
    fn nothing_requested_leaves_the_profile_in_charge() {
        assert_eq!(resolve(None, None), Ok(None));
    }

    #[test]
    fn requested_bounds_are_used_exactly() {
        assert_eq!(
            resolve(Some("2026-12-27T13:00:00Z"), Some("2026-12-28T13:00:00Z")),
            period("2026-12-27T13:00:00", "2026-12-28T13:00:00")
        );
        // Missing notBefore: now, as the certificate encodes it.
        assert_eq!(
            resolve(None, Some("2026-12-27T18:00:00Z")),
            period("2026-12-27T12:00:00", "2026-12-27T18:00:00")
        );
        // Missing notAfter: the profile's 90 days from notBefore.
        assert_eq!(
            resolve(Some("2026-12-27T00:00:00Z"), None),
            period("2026-12-27T00:00:00", "2027-03-27T00:00:00")
        );
    }

    #[test]
    fn profile_maximum_is_the_boundary() {
        assert_eq!(
            resolve(None, Some("2027-03-27T12:00:00Z")),
            period("2026-12-27T12:00:00", "2027-03-27T12:00:00")
        );
        for (b, a, latest) in [
            (None, "2027-03-27T12:00:01Z", "2027-03-27T12:00:00Z"),
            (
                Some("2026-12-26T00:00:00Z"),
                "2027-03-26T00:00:01Z",
                "2027-03-26T00:00:00Z",
            ),
            (None, "9999-12-31T23:59:59Z", "2027-03-27T12:00:00Z"),
        ] {
            let latest = latest.parse().expect("test date");
            assert_eq!(
                resolve(b, Some(a)),
                Err(ValidityError::ExceedsProfile(latest))
            );
        }
        assert_eq!(
            resolve(None, Some("2028-01-01T00:00:00Z"))
                .unwrap_err()
                .to_string(),
            "notAfter can be at most 2027-03-27 12:00:00 UTC under the certificate profile"
        );
    }

    #[test]
    fn not_before_window_is_48_hours_either_way() {
        for ok in ["2026-12-25T12:00:01Z", "2026-12-29T12:00:00Z"] {
            assert!(resolve(Some(ok), None).is_ok(), "{ok}");
        }
        for bad in [
            "2026-12-25T12:00:00Z",
            "2026-12-29T12:00:01Z",
            "0001-01-01T00:00:00Z",
            "9999-12-31T23:59:59Z",
        ] {
            assert_eq!(
                resolve(Some(bad), None),
                Err(ValidityError::NotBeforeOutOfRange),
                "{bad}"
            );
        }
    }

    #[test]
    fn unusable_periods_are_refused() {
        let nb = Some("2026-12-27T13:00:00Z");
        for na in ["2026-12-27T13:00:00Z", "2026-12-27T12:59:59Z"] {
            assert_eq!(
                resolve(nb, Some(na)),
                Err(ValidityError::NotAfterBeforeNotBefore)
            );
        }
        assert_eq!(
            resolve(Some("2026-12-27T10:00:00Z"), Some("2026-12-27T11:00:00Z")),
            Err(ValidityError::AlreadyExpired)
        );
    }

    #[test]
    fn fractions_of_a_second_are_dropped() {
        assert_eq!(
            resolve(
                Some("2026-12-27T13:00:00.9Z"),
                Some("2026-12-28T00:00:00.25Z")
            ),
            period("2026-12-27T13:00:00", "2026-12-28T00:00:00")
        );
    }

    #[test]
    fn issuable_until_is_when_resolve_starts_refusing() {
        let at = |s: &str| s.parse::<UtcDateTime>().expect("test date");
        assert_eq!(RequestedValidity::default().issuable_until(), None);
        for (nb, na, until) in [
            (Some("2026-12-27T00:00:00Z"), None, "2026-12-29T00:00:00Z"),
            (None, Some("2026-12-28T00:00:00Z"), "2026-12-28T00:00:00Z"),
            (
                Some("2026-12-27T00:00:00Z"),
                Some("2026-12-27T18:00:00Z"),
                "2026-12-27T18:00:00Z",
            ),
        ] {
            let requested = RequestedValidity {
                not_before: nb.map(at),
                not_after: na.map(at),
            };
            let until = at(until);
            assert_eq!(requested.issuable_until(), Some(until));
            assert!(requested.resolve(until - Duration::seconds(1), 90).is_ok());
            assert!(requested.resolve(until + Duration::seconds(1), 90).is_err());
        }
    }
}
