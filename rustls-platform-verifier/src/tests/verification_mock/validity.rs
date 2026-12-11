use std::time::Duration;

use rustls::{
    pki_types,
    CertificateError::{Expired, NotValidYet},
    Error::{self as TlsError, InvalidCertificate},
};

use super::{verify_with_mock_root, Roots, EXAMPLE_COM};

const ROOT: pki_types::CertificateDer<'static> =
    pki_types::CertificateDer::from_slice(include_bytes!("root2.crt"));
const INTERMEDIATE: &[u8] = include_bytes!("root2-int1.crt");
const UNUSED_INTERMEDIATE: &[u8] = include_bytes!("root2-int2.crt");
const WIDE_LEAF: &[u8] = include_bytes!("root2-int1-ee_example.com-wide.crt");
const NARROW_LEAF: &[u8] = include_bytes!("root2-int1-ee_example.com-narrow.crt");

#[test]
fn expired_leaf() {
    verify(
        &[NARROW_LEAF, INTERMEDIATE],
        3,
        Err(InvalidCertificate(Expired)),
    );
}

#[test]
fn not_yet_valid_leaf() {
    verify(
        &[NARROW_LEAF, INTERMEDIATE],
        -3,
        Err(InvalidCertificate(NotValidYet)),
    );
}

#[test]
fn expired_intermediate() {
    verify(
        &[WIDE_LEAF, INTERMEDIATE],
        5,
        Err(InvalidCertificate(Expired)),
    );
}

#[test]
fn not_yet_valid_intermediate() {
    // The peer lists an expired intermediate before the one used in the path.
    verify(
        &[WIDE_LEAF, UNUSED_INTERMEDIATE, INTERMEDIATE],
        -5,
        Err(InvalidCertificate(NotValidYet)),
    );
}

#[test]
fn unused_expired_intermediate() {
    verify(&[WIDE_LEAF, UNUSED_INTERMEDIATE, INTERMEDIATE], 0, Ok(()));
}

fn verify(chain: &[&[u8]], days: i64, expected: Result<(), TlsError>) {
    // September 9, 2026, 12:00 UTC, the reference date in ca.go.
    let seconds = 1_788_955_200 + days * 86_400;
    let now =
        pki_types::UnixTime::since_unix_epoch(Duration::from_secs(seconds.try_into().unwrap()));
    for roots in [Roots::OnlyExtra, Roots::ExtraAndPlatform] {
        assert_eq!(
            verify_with_mock_root(roots, ROOT, chain, EXAMPLE_COM, &[], now),
            expected,
        );
    }
}
