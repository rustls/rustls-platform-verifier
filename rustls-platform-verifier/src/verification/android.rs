use jni::{
    jni_sig, jni_str,
    objects::{JByteArray, JObject, JObjectArray, JString, JValue},
    signature::MethodSignature,
    Env,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types;
use rustls::Error::InvalidCertificate;
use rustls::{
    CertificateError, DigitallySignedStruct, Error as TlsError, OtherError, SignatureScheme,
};
#[cfg(any(test, feature = "ffi-testing", feature = "dbg"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

use super::{log_server_cert, ALLOWED_EKUS};
use crate::android::{with_context, CachedClass};

/// A TLS certificate verifier that utilizes the Android platform verifier inside
/// native Android applications or system roots when running in other environments.
#[derive(Debug)]
pub struct Verifier {
    inner: InnerVerifier,
}

impl Verifier {
    /// Creates a new instance of a TLS certificate verifier that utilizes the Android certificate facilities.
    #[cfg_attr(docsrs, doc(cfg(all())))]
    pub fn new(crypto_provider: Arc<CryptoProvider>) -> Result<Self, TlsError> {
        // Check that we are actually running in a process hosted by a native Android app.
        // If we are the kernel and exec layer will have loaded the Android runtime library into our process but otherwise
        // we can't assume a JVM will be available, meaning we need to fallback to a UNIX-style certificate roots collection process.
        Ok(if *ANDROID_RUNTIME_LOADED {
            let inner = InnerVerifier::AndroidRuntime(AndroidRuntimeVerifier {
                #[cfg(any(test, feature = "ffi-testing", feature = "dbg"))]
                test_only_root_ca_override: None,
                #[cfg(any(test, feature = "ffi-testing", feature = "dbg"))]
                mock_root_registered: AtomicBool::new(false),
                crypto_provider,
            });
            Self { inner }
        } else {
            log::debug!("Android runtime not present, falling back to UNIX roots verifier");
            // Avoid the double-Arc overhead when the fallback `others` verifier is needed. Nothing else has a strong
            // reference at this point because it was just created.
            let inner =
                Arc::try_unwrap(super::others::Verifier::new(crypto_provider)?.inner).unwrap();
            Self {
                inner: InnerVerifier::Unix(inner),
            }
        })
    }

    /// Creates a test-only TLS certificate verifier which trusts our fake root CA cert.
    #[cfg(any(test, feature = "ffi-testing", feature = "dbg"))]
    pub(crate) fn new_with_fake_root(
        root: pki_types::CertificateDer<'static>,
        crypto_provider: Arc<CryptoProvider>,
    ) -> Self {
        Self {
            inner: InnerVerifier::AndroidRuntime(AndroidRuntimeVerifier {
                test_only_root_ca_override: Some(root),
                mock_root_registered: AtomicBool::new(false),
                crypto_provider,
            }),
        }
    }
}

#[cfg_attr(docsrs, doc(cfg(all())))]
impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &pki_types::CertificateDer<'_>,
        intermediates: &[pki_types::CertificateDer<'_>],
        server_name: &pki_types::ServerName,
        ocsp_response: &[u8],
        now: pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, TlsError> {
        match &self.inner {
            InnerVerifier::Unix(verifier) => verifier.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ),
            InnerVerifier::AndroidRuntime(verifier) => verifier.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        match &self.inner {
            InnerVerifier::Unix(verifier) => verifier.verify_tls12_signature(message, cert, dss),
            InnerVerifier::AndroidRuntime(verifier) => {
                verifier.verify_tls12_signature(message, cert, dss)
            }
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        match &self.inner {
            InnerVerifier::Unix(verifier) => verifier.verify_tls13_signature(message, cert, dss),
            InnerVerifier::AndroidRuntime(verifier) => {
                verifier.verify_tls13_signature(message, cert, dss)
            }
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        match &self.inner {
            InnerVerifier::Unix(verifier) => verifier.supported_verify_schemes(),
            InnerVerifier::AndroidRuntime(verifier) => verifier.supported_verify_schemes(),
        }
    }
}

// This is based off backtrace-rs' implementation: https://github.com/rust-lang/backtrace-rs/blob/0ddbaba89ef7de1a950fcc927e44cf2d8d687caf/src/symbolize/gimli/libs_dl_iterate_phdr.rs
//
// We can't do the simple thing of trying to `dlsym` a symbol from the Android runtime as a test because the
// platform disallows its dynamic use from user code: https://blog.quarkslab.com/android-runtime-restrictions-bypass.html
pub(crate) static ANDROID_RUNTIME_LOADED: LazyLock<bool> = LazyLock::new(|| {
    unsafe extern "C" fn callback(
        info: *mut libc::dl_phdr_info,
        _size: libc::size_t,
        data: *mut libc::c_void,
    ) -> libc::c_int {
        // SAFETY: This was a mutable `bool` reference originally passed in, so its safe to convert it back into one.
        let art_loaded = unsafe { &mut *(data as *mut bool) };
        // SAFETY: The library name is always provided and non-NULL.
        let lib_name = unsafe { core::ffi::CStr::from_ptr((*info).dlpi_name) };
        if lib_name.to_bytes().ends_with(b"libart.so") {
            *art_loaded = true;
            // End the iteration since we found what we were looking for, any non-zero value
            // stops the callbacks early.
            -1
        } else {
            0
        }
    }

    let mut art_loaded = false;

    // SAFETY: `callback` is of the correct type and `art_loaded` is always a valid, writable pointer.
    unsafe { libc::dl_iterate_phdr(Some(callback), core::ptr::addr_of_mut!(art_loaded).cast()) };

    // By the point `callback` stops being called, we have either iterated through every library or found the Android
    // runtime somewhere in the list.
    art_loaded
});

static CERT_VERIFIER_CLASS: CachedClass =
    CachedClass::new(jni_str!("org.rustls.platformverifier.CertificateVerifier"));

// Note: Keep these in sync with the Kotlin enum.
#[derive(Debug)]
enum VerifierStatus {
    Ok,
    Unavailable,
    Expired,
    UnknownCert,
    Revoked,
    InvalidEncoding,
    InvalidExtension,
}

// Android's certificate verifier ignores this outright and this is considered the
// official recommendation. See https://bugs.chromium.org/p/chromium/issues/detail?id=627154.
const AUTH_TYPE: &str = "RSA";

#[derive(Debug)]
enum InnerVerifier {
    AndroidRuntime(AndroidRuntimeVerifier),
    Unix(rustls::client::WebPkiServerVerifier),
}

/// A TLS certificate verifier that utilizes the Android platform verifier.
#[derive(Debug)]
struct AndroidRuntimeVerifier {
    /// Testing only: The root CA certificate to trust.
    #[cfg(any(test, feature = "ffi-testing", feature = "dbg"))]
    test_only_root_ca_override: Option<pki_types::CertificateDer<'static>>,
    /// Set once `addMockRoot` has succeeded, so `Drop` only clears roots we registered.
    #[cfg(any(test, feature = "ffi-testing", feature = "dbg"))]
    mock_root_registered: AtomicBool,
    crypto_provider: Arc<CryptoProvider>,
}

#[cfg(any(test, feature = "ffi-testing", feature = "dbg"))]
impl Drop for AndroidRuntimeVerifier {
    fn drop(&mut self) {
        // `clearMockRoots` is test-only and may be stripped by R8, and there may be no
        // JNI context, so only call it if `addMockRoot` succeeded for this verifier.
        // Relaxed is enough: `drop` has exclusive access, so all stores happen-before it.
        if !self.mock_root_registered.load(Ordering::Relaxed) {
            return;
        }
        with_context::<_, ()>(|cx| {
            let cert_verifier_class = CERT_VERIFIER_CLASS.get(cx)?;
            cx.env
                .call_static_method(
                    cert_verifier_class,
                    jni_str!("clearMockRoots"),
                    jni_sig!(() -> void),
                    &[],
                )?
                .v()?;
            Ok(())
        })
        .expect("failed to clear test roots")
    }
}

impl AndroidRuntimeVerifier {
    fn verify_certificate(
        &self,
        end_entity: &pki_types::CertificateDer<'_>,
        intermediates: &[pki_types::CertificateDer<'_>],
        server_name: &pki_types::ServerName,
        ocsp_response: Option<&[u8]>,
        now: pki_types::UnixTime,
    ) -> Result<(), TlsError> {
        let certificate_chain = std::iter::once(end_entity)
            .chain(intermediates)
            .map(|cert| cert.as_ref())
            .enumerate();

        // Convert the unix timestamp into milliseconds, expressed as
        // an i64 to later be converted into a Java Long used for a Date
        // constructor.
        let now: i64 = (now.as_secs() * 1000)
            .try_into()
            .map_err(|_| TlsError::FailedToGetCurrentTime)?;

        let verification_result = with_context(|cx| {
            let cert_verifier_class = CERT_VERIFIER_CLASS.get(cx)?;

            let cert_list = {
                let array = JObjectArray::<JByteArray>::new(
                    cx.env,
                    intermediates.len() + 1,
                    &JByteArray::null(),
                )?;

                for (idx, cert) in certificate_chain {
                    let cert_buffer = cx.env.byte_array_from_slice(cert)?;
                    array.set_element(cx.env, idx, cert_buffer)?;
                }

                array
            };

            let allowed_ekus = {
                let array =
                    JObjectArray::<JString>::new(cx.env, ALLOWED_EKUS.len(), &JString::null())?;

                for (idx, eku) in ALLOWED_EKUS.iter().enumerate() {
                    let eku = cx.env.new_string(eku.to_str().expect(
                        "ALLOWED_EKUS entries are ASCII constants -- always valid UTF-8",
                    ))?;
                    array.set_element(cx.env, idx, eku)?
                }

                array
            };

            let ocsp_response = match ocsp_response {
                Some(b) => cx.env.byte_array_from_slice(b)?,
                None => JByteArray::null(),
            };

            #[cfg(any(test, feature = "ffi-testing", feature = "dbg"))]
            {
                if let Some(mock_root) = &self.test_only_root_ca_override {
                    let mock_root = cx.env.byte_array_from_slice(mock_root)?;
                    cx.env
                        .call_static_method(
                            cert_verifier_class,
                            jni_str!("addMockRoot"),
                            jni_sig!((byte[]) -> void),
                            &[JValue::from(&mock_root)],
                        )?
                        .v()
                        .expect("failed to add test root");
                    self.mock_root_registered.store(true, Ordering::Relaxed);
                }
            }

            const VERIFIER_CALL: MethodSignature<'static, 'static> = jni_sig!(
                (
                    android.content.Context,
                    JString,
                    JString,
                    JString[],
                    byte[],
                    jlong,
                    byte[][]
                ) -> org.rustls.platformverifier.VerificationResult
            );

            let server_name = server_name.to_str();
            // Android's verifier doesn't require this but trim trailing `.` labels for consistency across platforms.
            let server_name = server_name.strip_suffix('.').unwrap_or(&server_name);

            let server_name = cx.env.new_string(server_name)?;
            let auth_type = cx.env.new_string(AUTH_TYPE)?;

            let result = cx
                .env
                .call_static_method(
                    cert_verifier_class,
                    jni_str!("verifyCertificateChain"),
                    VERIFIER_CALL,
                    &[
                        JValue::from(cx.global.context.as_ref()),
                        JValue::from(&server_name),
                        JValue::from(&auth_type),
                        JValue::from(&JObject::from(allowed_ekus)),
                        JValue::from(&ocsp_response),
                        JValue::Long(now),
                        JValue::from(&JObject::from(cert_list)),
                    ],
                )?
                .l()?;

            Ok(extract_result_info(cx.env, result))
        });

        match verification_result {
            Ok((status, maybe_msg)) => {
                // `maybe_msg` is safe to log as its exactly what the system told us.
                //
                // The branches which unwrap it will never fail since the Kotlin side always sets it
                // for the variants.
                match status {
                    VerifierStatus::Ok => {
                        // If everything else was OK, check the hostname.
                        rustls::client::verify_server_name(
                            &rustls::server::ParsedCertificate::try_from(end_entity)?,
                            server_name,
                        )
                    }
                    VerifierStatus::Unavailable => Err(TlsError::General(String::from(
                        "No system trust stores available",
                    ))),
                    VerifierStatus::Expired => Err(InvalidCertificate(CertificateError::Expired)),
                    VerifierStatus::UnknownCert => {
                        log::warn!("certificate was not trusted: {}", maybe_msg.unwrap());
                        Err(InvalidCertificate(CertificateError::UnknownIssuer))
                    }
                    VerifierStatus::Revoked => {
                        log::warn!("certificate was revoked: {}", maybe_msg.unwrap());
                        Err(InvalidCertificate(CertificateError::Revoked))
                    }
                    VerifierStatus::InvalidEncoding => {
                        Err(InvalidCertificate(CertificateError::BadEncoding))
                    }
                    VerifierStatus::InvalidExtension => Err(InvalidCertificate(
                        CertificateError::Other(OtherError(std::sync::Arc::new(super::EkuError))),
                    )),
                }
            }
            Err(e) => Err(TlsError::General(format!(
                "failed to call native verifier: {e:?}",
            ))),
        }
    }
}

fn extract_result_info(env: &mut Env<'_>, result: JObject<'_>) -> (VerifierStatus, Option<String>) {
    let status_code = env
        .get_field(&result, jni_str!("code"), jni_sig!(jint))
        .and_then(|code| code.i())
        .unwrap();

    let status = match status_code {
        0 => VerifierStatus::Ok,
        1 => VerifierStatus::Unavailable,
        2 => VerifierStatus::Expired,
        3 => VerifierStatus::UnknownCert,
        4 => VerifierStatus::Revoked,
        5 => VerifierStatus::InvalidEncoding,
        6 => VerifierStatus::InvalidExtension,
        i => unreachable!("unknown status code: {i}"),
    };

    // Extract the `String?`.
    let msg = env
        .get_field(result, jni_str!("message"), jni_sig!(java.lang.String))
        .and_then(|m| m.l())
        .map(|s| {
            if s.is_null() {
                None
            } else {
                env.cast_local::<JString>(s)
                    .and_then(|s| s.try_to_string(env))
                    .ok()
            }
        })
        .unwrap();
    (status, msg)
}

impl ServerCertVerifier for AndroidRuntimeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &pki_types::CertificateDer<'_>,
        intermediates: &[pki_types::CertificateDer<'_>],
        server_name: &pki_types::ServerName,
        ocsp_response: &[u8],
        now: pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, TlsError> {
        log_server_cert(end_entity);

        let ocsp_data = if !ocsp_response.is_empty() {
            Some(ocsp_response)
        } else {
            None
        };

        match self.verify_certificate(end_entity, intermediates, server_name, ocsp_data, now) {
            Ok(()) => Ok(rustls::client::danger::ServerCertVerified::assertion()),
            Err(e) => {
                // This error only tells us what the system errored with, so it doesn't leak anything
                // sensitive.
                log::error!("failed to verify TLS certificate: {}", e);
                Err(e)
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.crypto_provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
