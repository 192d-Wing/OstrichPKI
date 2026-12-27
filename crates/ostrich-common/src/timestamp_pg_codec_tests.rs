//! `TIMESTAMPTZ` codec contract, checked over the real Postgres wire protocol
//! against an in-process stub server (no database needed).
//!
//! The stub echoes each bound parameter back as a one-column row, so both
//! directions of the sqlx codec run exactly as in production, and the bytes
//! that crossed the wire are compared with literals recorded before the
//! RUSTSEC-2026-0543 library change. Fix the code, never the literal.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: AU-8, AU-9(3) (a stored audit timestamp must read back as the
//!   value that was hashed), SA-11
//! - NIAP PP-CA: FPT_STM.1, FAU_STG.4
//! - RFC 5280 §4.1.2.5 (9999-12-31T23:59:59Z survives storage)

use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection, PgSslMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

type Timestamp = crate::time::UtcDateTime;

/// `pg_type.oid` of `timestamptz` and `timestamptz[]`.
const TIMESTAMPTZ: u32 = 1184;
const TIMESTAMPTZ_ARRAY: u32 = 1185;

type Param = Option<Vec<u8>>;

async fn send(stream: &mut TcpStream, tag: u8, body: &[u8]) {
    let mut msg = vec![tag];
    msg.extend_from_slice(&(body.len() as u32 + 4).to_be_bytes());
    msg.extend_from_slice(body);
    stream.write_all(&msg).await.unwrap();
}

/// Serve one connection. `Parse` declares the parameter type; the row
/// description uses the same type; `Bind`'s parameter comes back as the row
/// and is reported on `seen` with its type OID.
async fn serve(mut stream: TcpStream, seen: mpsc::UnboundedSender<(u32, Param)>) {
    // Startup packet: length-prefixed, no tag.
    let len = stream.read_u32().await.unwrap() as usize;
    let mut startup = vec![0; len - 4];
    stream.read_exact(&mut startup).await.unwrap();
    send(&mut stream, b'R', &0u32.to_be_bytes()).await; // AuthenticationOk
    send(&mut stream, b'Z', b"I").await;

    let mut oid = 0u32;
    let mut param: Param = None;
    while let Ok(tag) = stream.read_u8().await {
        let len = stream.read_u32().await.unwrap() as usize;
        let mut body = vec![0; len - 4];
        stream.read_exact(&mut body).await.unwrap();
        match tag {
            b'P' => {
                // name\0 query\0 int16 count, int32 oid
                oid = u32::from_be_bytes(body[body.len() - 4..].try_into().unwrap());
                send(&mut stream, b'1', &[]).await;
            }
            b'D' => {
                let mut desc = 1u16.to_be_bytes().to_vec();
                desc.extend_from_slice(&oid.to_be_bytes());
                send(&mut stream, b't', &desc).await;
                let mut row = 1u16.to_be_bytes().to_vec();
                row.extend_from_slice(b"ts\0");
                row.extend_from_slice(&[0; 6]); // no source table / column
                row.extend_from_slice(&oid.to_be_bytes());
                row.extend_from_slice(&(-1i16).to_be_bytes());
                row.extend_from_slice(&(-1i32).to_be_bytes());
                row.extend_from_slice(&1u16.to_be_bytes()); // binary
                send(&mut stream, b'T', &row).await;
            }
            b'B' => {
                // portal\0 statement\0, formats, one parameter, result formats
                let names = body.iter().enumerate().filter(|(_, b)| **b == 0);
                let at = names.map(|(i, _)| i).nth(1).unwrap() + 1;
                let i16_at = |i: usize| i16::from_be_bytes([body[i], body[i + 1]]);
                let formats = i16_at(at) as usize;
                assert_eq!(i16_at(at + 2), 1, "binary parameter");
                let at = at + 2 + formats * 2;
                assert_eq!(i16_at(at), 1, "one parameter");
                let len = i32::from_be_bytes(body[at + 2..at + 6].try_into().unwrap());
                param = usize::try_from(len)
                    .ok()
                    .map(|len| body[at + 6..at + 6 + len].to_vec());
                seen.send((oid, param.clone())).unwrap();
                send(&mut stream, b'2', &[]).await;
            }
            b'E' => {
                let mut row = 1u16.to_be_bytes().to_vec();
                match &param {
                    Some(p) => {
                        row.extend_from_slice(&(p.len() as i32).to_be_bytes());
                        row.extend_from_slice(p);
                    }
                    None => row.extend_from_slice(&(-1i32).to_be_bytes()),
                }
                send(&mut stream, b'D', &row).await;
                send(&mut stream, b'C', b"SELECT 1\0").await;
            }
            b'C' => send(&mut stream, b'3', &[]).await,
            b'S' => send(&mut stream, b'Z', b"I").await,
            b'X' => return,
            other => panic!("unexpected frontend message {:?}", other as char),
        }
    }
}

async fn connect() -> (PgConnection, mpsc::UnboundedReceiver<(u32, Param)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        serve(stream, tx).await;
    });
    let options = PgConnectOptions::new_without_pgpass()
        .host("127.0.0.1")
        .port(port)
        .username("stub")
        .ssl_mode(PgSslMode::Disable);
    (PgConnection::connect_with(&options).await.unwrap(), rx)
}

fn ts(s: &str) -> Timestamp {
    s.parse().expect(s)
}

/// (value bound, big-endian microseconds since 2000-01-01, value read back)
const VECTORS: &[(&str, &str, &str)] = &[
    (
        "2000-01-01T00:00:00Z",
        "0000000000000000",
        "2000-01-01T00:00:00+00:00",
    ),
    (
        "2026-12-27T01:02:03Z",
        "00030691dfafd8c0",
        "2026-12-27T01:02:03+00:00",
    ),
    (
        "2026-12-27T01:02:03.123456Z",
        "00030691dfb1bb00",
        "2026-12-27T01:02:03.123456+00:00",
    ),
    (
        "2026-12-27T01:02:03.120Z",
        "00030691dfb1ad80",
        "2026-12-27T01:02:03.120+00:00",
    ),
    // Sub-microsecond digits truncate toward 2000-01-01.
    (
        "2026-12-27T01:02:03.123456999Z",
        "00030691dfb1bb00",
        "2026-12-27T01:02:03.123456+00:00",
    ),
    (
        "1999-12-31T23:59:59.999999001Z",
        "0000000000000000",
        "2000-01-01T00:00:00+00:00",
    ),
    (
        "1999-12-31T23:59:59.999998999Z",
        "ffffffffffffffff",
        "1999-12-31T23:59:59.999999+00:00",
    ),
    (
        "1969-12-31T23:59:59Z",
        "fffca2fec4b8ddc0",
        "1969-12-31T23:59:59+00:00",
    ),
    (
        "0001-01-01T00:00:00Z",
        "ff1fe2ffc59c6000",
        "0001-01-01T00:00:00+00:00",
    ),
    (
        "9999-12-31T23:59:59Z",
        "0380e70b912c3dc0",
        "9999-12-31T23:59:59+00:00",
    ),
    (
        "9999-12-31T23:59:59.999999Z",
        "0380e70b913b7fff",
        "9999-12-31T23:59:59.999999+00:00",
    ),
];

#[tokio::test]
async fn timestamptz_wire_bytes_and_round_trip() {
    let (mut conn, mut seen) = connect().await;
    for (input, micros, read_back) in VECTORS {
        let got: Timestamp = sqlx::query_scalar("SELECT $1")
            .bind(ts(input))
            .fetch_one(&mut conn)
            .await
            .unwrap();
        let (oid, bytes) = seen.recv().await.unwrap();
        assert_eq!(oid, TIMESTAMPTZ);
        assert_eq!(hex::encode(bytes.unwrap()), *micros, "{input}");
        assert_eq!(got.to_rfc3339(), *read_back, "{input}");
    }
}

#[tokio::test]
async fn nullable_and_array_columns() {
    let (mut conn, mut seen) = connect().await;
    for value in [None, Some(ts("2026-12-27T01:02:03.500Z"))] {
        let got: Option<Timestamp> = sqlx::query_scalar("SELECT $1")
            .bind(value)
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(got, value);
        let (oid, bytes) = seen.recv().await.unwrap();
        assert_eq!(oid, TIMESTAMPTZ);
        assert_eq!(bytes.is_some(), value.is_some());
    }

    let values = vec![ts("1999-12-31T00:00:00Z"), ts("2026-12-27T01:02:03.500Z")];
    let got: Vec<Timestamp> = sqlx::query_scalar("SELECT $1::timestamptz[]")
        .bind(&values)
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(got, values);
    let (oid, _) = seen.recv().await.unwrap();
    assert_eq!(oid, TIMESTAMPTZ_ARRAY);
}

/// `infinity` is a decode error, not a panic and not a clamped date.
#[tokio::test]
async fn infinity_is_a_decode_error() {
    struct Raw(i64);
    impl sqlx::Type<sqlx::Postgres> for Raw {
        fn type_info() -> sqlx::postgres::PgTypeInfo {
            <Timestamp as sqlx::Type<sqlx::Postgres>>::type_info()
        }
    }
    impl sqlx::Encode<'_, sqlx::Postgres> for Raw {
        fn encode_by_ref(
            &self,
            buf: &mut sqlx::postgres::PgArgumentBuffer,
        ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
            <i64 as sqlx::Encode<sqlx::Postgres>>::encode_by_ref(&self.0, buf)
        }
    }
    let (mut conn, _seen) = connect().await;
    for micros in [i64::MAX, i64::MIN] {
        let got: Result<Timestamp, _> = sqlx::query_scalar("SELECT $1")
            .bind(Raw(micros))
            .fetch_one(&mut conn)
            .await;
        assert!(
            matches!(got, Err(sqlx::Error::ColumnDecode { .. })),
            "{got:?}"
        );
    }
}

/// `TIME` (notify-service `schedules.notification_time`): microseconds since
/// midnight (vectors computed independently).
#[tokio::test]
async fn time_wire_bytes_and_round_trip() {
    use crate::time::TimeOfDay;
    let (mut conn, mut seen) = connect().await;
    for (input, micros) in [
        ("00:00", "0000000000000000"),
        ("09:00:00", "000000078b30c400"),
        ("23:59:59", "000000141dc81dc0"),
    ] {
        let value: TimeOfDay = input.parse().unwrap();
        let got: TimeOfDay = sqlx::query_scalar("SELECT $1::time")
            .bind(value)
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(got, value);
        let (oid, bytes) = seen.recv().await.unwrap();
        assert_eq!(oid, 1083);
        assert_eq!(hex::encode(bytes.unwrap()), micros, "{input}");
    }
}
