use std::fs;
use std::process::Command;

use windows_bindgen::Bindgen;

#[test]
#[cfg_attr(
    target_arch = "x86",
    ignore = "spawning rustfmt from 32-bit processes fails on Ubuntu 26.04 runners"
)]
fn gen_bindings() {
    let output = "src/verification/windows/bindings.rs";
    let existing = fs::read_to_string(output).unwrap();

    Bindgen::new()
        .filter("AUTHTYPE_SERVER")
        .filter("CERT_CHAIN_CACHE_END_CERT")
        .filter("CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL")
        .filter("CERT_CHAIN_CONTEXT")
        .filter("CERT_CHAIN_ENABLE_CACHE_AUTO_UPDATE")
        .filter("CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS")
        .filter("CERT_CHAIN_POLICY_SSL")
        .filter("CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT")
        .filter("CERT_CHAIN_REVOCATION_CHECK_END_CERT")
        .filter("CERT_E_CN_NO_MATCH")
        .filter("CERT_E_EXPIRED")
        .filter("CERT_E_INVALID_NAME")
        .filter("CERT_E_UNTRUSTEDROOT")
        .filter("CERT_E_WRONG_USAGE")
        .filter("CERT_OCSP_RESPONSE_PROP_ID")
        .filter("CERT_SET_PROPERTY_IGNORE_PERSIST_ERROR_FLAG")
        .filter("CERT_STORE_ADD_ALWAYS")
        .filter("CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG")
        .filter("CERT_STORE_PROV_MEMORY")
        .filter("CERT_STRONG_SIGN_PARA")
        .filter("CERT_TRUST_IS_PARTIAL_CHAIN")
        .filter("CERT_TRUST_IS_UNTRUSTED_ROOT")
        .filter("CertAddEncodedCertificateToStore")
        .filter("CertCloseStore")
        .filter("CertCreateCertificateChainEngine")
        .filter("CertFreeCertificateChain")
        .filter("CertFreeCertificateChainEngine")
        .filter("CertFreeCertificateContext")
        .filter("CertGetCertificateChain")
        .filter("CertOpenStore")
        .filter("CertSetCertificateContextProperty")
        .filter("CertVerifyCertificateChainPolicy")
        .filter("CertVerifyTimeValidity")
        .filter("CRYPT_E_REVOKED")
        .filter("CRYPT_INTEGER_BLOB")
        .filter("HTTPSPolicyCallbackData")
        .filter("TRUE")
        .filter("USAGE_MATCH_TYPE_AND")
        .filter("X509_ASN_ENCODING")
        .filter("szOID_PKIX_KP_SERVER_AUTH")
        .output(output)
        .sys()
        .dead_code()
        .write();

    let out = Command::new("rustfmt")
        .arg("--edition=2021")
        .arg(output)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rustfmt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Check the output is the same as before.
    // Depending on the git configuration the file may have been checked out with `\r\n` newlines or
    // with `\n`. Compare line-by-line to ignore this difference.
    let mut new = fs::read_to_string(output).unwrap();
    if existing.contains("\r\n") && !new.contains("\r\n") {
        new = new.replace("\n", "\r\n");
    } else if !existing.contains("\r\n") && new.contains("\r\n") {
        new = new.replace("\r\n", "\n");
    }

    similar_asserts::assert_eq!(existing, new);
}
