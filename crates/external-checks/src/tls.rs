//! The certificate that a server shows, and whether browsers would trust it.

use std::sync::{Arc, Mutex};

use invoker_egress::Reach;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};
use rustls_platform_verifier::Verifier;
use time::OffsetDateTime;

pub struct Certificate {
    pub end: OffsetDateTime,
    /// Why it is not trusted.
    pub distrusted: Option<String>,
}

/// `judge`: also look at whether browsers trust it.
pub async fn certificate(
    reach: Reach,
    host: &str,
    port: u16,
    judge: bool,
) -> Result<Certificate, String> {
    let tcp = invoker_egress::connect(reach, host, port)
        .await
        .map_err(|e| crate::io_reason(&e))?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let seen = Arc::new(Seen {
        usual: Verifier::new(provider.clone()).map_err(|e| e.to_string())?,
        judge,
        found: Mutex::new(None),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(seen.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
    let shaken = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await;
    // Some servers refuse us only after they showed their certificate, for
    // example because we have none ourselves.
    let found = seen.found.lock().ok().and_then(|mut f| f.take());
    match (found, shaken) {
        (Some((der, distrusted)), _) => Ok(Certificate {
            end: invoker_pki::not_after_der(&der)
                .map_err(|_| "the certificate cannot be read".to_owned())?,
            distrusted,
        }),
        (None, Err(e)) => Err(format!("TLS failed: {e}")),
        (None, Ok(_)) => Err("the server shows no certificate".into()),
    }
}

/// For people.
pub fn reason(e: &rustls::Error) -> String {
    let rustls::Error::InvalidCertificate(c) = e else {
        return format!("TLS failed: {e}");
    };
    match c {
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
            "the certificate or one of its issuers has expired".into()
        }
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
            "the certificate is for another name, so browsers do not trust it".into()
        }
        CertificateError::UnknownIssuer => {
            "browsers do not trust the issuer, or the server leaves out an intermediate certificate"
                .into()
        }
        CertificateError::Revoked => "the certificate was revoked".into(),
        _ => format!("browsers do not trust the certificate: {e}"),
    }
}

/// Lets every certificate pass and keeps it with the usual verdict. Nothing
/// is sent over the connection.
#[derive(Debug)]
struct Seen {
    usual: Verifier,
    judge: bool,
    found: Mutex<Option<(Vec<u8>, Option<String>)>>,
}

impl ServerCertVerifier for Seen {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verdict = if self.judge {
            self.usual
                .verify_server_cert(cert, chain, name, ocsp, now)
                .err()
                .map(|e| reason(&e))
        } else {
            None
        };
        if let Ok(mut f) = self.found.lock() {
            *f = Some((cert.to_vec(), verdict));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.usual.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.usual.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.usual.supported_verify_schemes()
    }
}
