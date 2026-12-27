//! Postgres `TIMESTAMPTZ` and `TIME` codecs.
//!
//! Both delegate to sqlx's codecs for the `time` crate, whose range also ends
//! at 9999-12-31T23:59:59.999999999. (`jiff-sqlx` is not used: it is built on
//! `jiff::Timestamp`, which cannot hold 9999-12-31T23:59:59Z.)
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: AU-8, AU-9(3) - an audit timestamp reads back as the value
//!   that was hashed (whole microseconds)
//! - NIAP PP-CA: FPT_STM.1, FAU_STG.4

use super::{OutOfRange, TimeOfDay, UtcDateTime};
use jiff::civil;
use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::postgres::{PgArgumentBuffer, PgHasArrayType, PgTypeInfo, PgValueRef};
use sqlx::{Decode, Encode, Postgres, Type};
use time::OffsetDateTime;

impl Type<Postgres> for UtcDateTime {
    fn type_info() -> PgTypeInfo {
        <OffsetDateTime as Type<Postgres>>::type_info()
    }
}

impl PgHasArrayType for UtcDateTime {
    fn array_type_info() -> PgTypeInfo {
        <OffsetDateTime as PgHasArrayType>::array_type_info()
    }
}

/// Sub-microsecond digits truncate toward 2000-01-01, the Postgres epoch.
impl Encode<'_, Postgres> for UtcDateTime {
    fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        Encode::<Postgres>::encode(OffsetDateTime::try_from(*self)?, buf)
    }

    fn size_hint(&self) -> usize {
        size_of::<i64>()
    }
}

/// `infinity` and years after 9999 are decode errors.
impl<'r> Decode<'r, Postgres> for UtcDateTime {
    fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
        Ok(<OffsetDateTime as Decode<Postgres>>::decode(value)?.try_into()?)
    }
}

impl Type<Postgres> for TimeOfDay {
    fn type_info() -> PgTypeInfo {
        <time::Time as Type<Postgres>>::type_info()
    }
}

impl Encode<'_, Postgres> for TimeOfDay {
    fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        let time = time::Time::from_hms_nano(
            u8::try_from(self.0.hour())?,
            u8::try_from(self.0.minute())?,
            u8::try_from(self.0.second())?,
            u32::try_from(self.0.subsec_nanosecond())?,
        )?;
        Encode::<Postgres>::encode(time, buf)
    }

    fn size_hint(&self) -> usize {
        size_of::<i64>()
    }
}

/// `24:00:00` is a decode error.
impl<'r> Decode<'r, Postgres> for TimeOfDay {
    fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
        let (hour, minute, second, nanos) =
            <time::Time as Decode<Postgres>>::decode(value)?.as_hms_nano();
        civil::Time::new(
            i8::try_from(hour)?,
            i8::try_from(minute)?,
            i8::try_from(second)?,
            i32::try_from(nanos)?,
        )
        .map(Self)
        .map_err(|_| OutOfRange.into())
    }
}
