//! Internal PKI for the agent channel.
//!
//! - A dedicated agent CA (ECDSA P-256) signs short-lived agent client
//!   certificates from CSRs; the agent's private key never leaves the host.
//! - The same CA issues the server certificate for the mTLS agent listener,
//!   so agents trust only this CA on that channel.
//! - An Ed25519 key signs agent jobs (ADR-0004).
//!
//! Key material is stored in a directory readable only by the service user
//! (files are created with mode 0600). Back it up with the database:
//! losing the CA key forces every agent to re-enroll.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    #[error("I/O error on {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("certificate error: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("invalid certificate signing request")]
    BadCsr,
    #[error("invalid client certificate: {0}")]
    BadClientCert(&'static str),
    #[error("key error: {0}")]
    Key(String),
    #[error("system random number generator unavailable")]
    Rng,
}

type Result<T> = std::result::Result<T, PkiError>;

const CA_KEY: &str = "agent-ca.key";
const CA_CERT: &str = "agent-ca.crt";
const JOB_KEY: &str = "job-signing.key";
const AGENT_URN_PREFIX: &str = "urn:invoker:agent:";

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> PkiError + '_ {
    move |source| PkiError::Io {
        path: path.to_owned(),
        source,
    }
}

fn write_secret(path: &Path, contents: &[u8]) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(io_err(path))?;
    f.write_all(contents).map_err(io_err(path))?;
    f.sync_all().map_err(io_err(path))
}

fn random_serial() -> Result<SerialNumber> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| PkiError::Rng)?;
    b[0] &= 0x7f; // positive INTEGER
    b[0] |= 0x01; // no leading zero byte, fixed length
    Ok(SerialNumber::from_slice(&b))
}

pub fn sha256_hex(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

/// A certificate issued to an agent.
#[derive(Debug, Clone)]
pub struct IssuedCert {
    pub pem: String,
    pub serial_hex: String,
    pub fingerprint_sha256: String,
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
}

/// Identity extracted from a verified client certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    pub agent_id: Uuid,
    pub serial_hex: String,
}

pub struct AgentCa {
    issuer: Issuer<'static, KeyPair>,
    ca_pem: String,
    ca_der: Vec<u8>,
    job_key: SigningKey,
}

impl std::fmt::Debug for AgentCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentCa")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl AgentCa {
    /// Whether `dir` has every key, so that [`Self::load_or_create`] creates none.
    pub fn exists(dir: &Path) -> bool {
        [CA_KEY, CA_CERT, JOB_KEY]
            .iter()
            .all(|f| dir.join(f).exists())
    }

    /// Load the CA and job-signing key from `dir`, creating them on first use.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir).map_err(io_err(dir))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io_err(dir))?;
        }
        let key_path = dir.join(CA_KEY);
        let cert_path = dir.join(CA_CERT);
        if !key_path.exists() {
            let key = KeyPair::generate()?;
            let mut params = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, "Invoker Patch Agent CA");
            dn.push(DnType::OrganizationName, "Invoker Patch");
            params.distinguished_name = dn;
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            params.key_usages = vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::CrlSign,
                KeyUsagePurpose::DigitalSignature,
            ];
            let now = OffsetDateTime::now_utc();
            params.not_before = now - Duration::hours(1);
            params.not_after = now + Duration::days(3650);
            params.serial_number = Some(random_serial()?);
            let cert = params.self_signed(&key)?;
            write_secret(&key_path, key.serialize_pem().as_bytes())?;
            write_secret(&cert_path, cert.pem().as_bytes())?;
            tracing::info!(path = %dir.display(), "created new agent CA");
        }
        let job_path = dir.join(JOB_KEY);
        if !job_path.exists() {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).map_err(|_| PkiError::Rng)?;
            let sk = SigningKey::from_bytes(&seed);
            let pem = sk
                .to_pkcs8_pem(Default::default())
                .map_err(|e| PkiError::Key(e.to_string()))?;
            write_secret(&job_path, pem.as_bytes())?;
        }

        let key_pem = fs::read_to_string(&key_path).map_err(io_err(&key_path))?;
        let ca_pem = fs::read_to_string(&cert_path).map_err(io_err(&cert_path))?;
        let job_pem = fs::read_to_string(&job_path).map_err(io_err(&job_path))?;
        let key = KeyPair::from_pem(&key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(&ca_pem, key)?;
        let ca_der = x509_parser::pem::parse_x509_pem(ca_pem.as_bytes())
            .map_err(|_| PkiError::Key("CA certificate is not valid PEM".into()))?
            .1
            .contents;
        let job_key =
            SigningKey::from_pkcs8_pem(&job_pem).map_err(|e| PkiError::Key(e.to_string()))?;
        Ok(Self {
            issuer,
            ca_pem,
            ca_der,
            job_key,
        })
    }

    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn ca_der(&self) -> &[u8] {
        &self.ca_der
    }

    /// SHA-256 fingerprint of the CA certificate (hex). Shown to admins so
    /// install commands can pin the CA during enrollment.
    pub fn fingerprint(&self) -> String {
        sha256_hex(&self.ca_der)
    }

    /// Names the CA and the key that signs jobs: hosts trust both.
    pub fn identity(&self) -> String {
        format!("{}/{}", self.fingerprint(), self.job_verifying_key_b64())
    }

    pub fn job_signing_key(&self) -> &SigningKey {
        &self.job_key
    }

    /// Base64 Ed25519 public key for job verification.
    pub fn job_verifying_key_b64(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(self.job_key.verifying_key().to_bytes())
    }

    /// Issue a client certificate for `agent_id` from the agent's CSR.
    /// Only the CSR's public key is used; its subject and extensions are ignored.
    pub fn sign_agent_csr(
        &self,
        csr_pem: &str,
        agent_id: Uuid,
        validity: Duration,
    ) -> Result<IssuedCert> {
        let csr =
            CertificateSigningRequestParams::from_pem(csr_pem).map_err(|_| PkiError::BadCsr)?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, agent_id.to_string());
        dn.push(DnType::OrganizationName, "Invoker Patch Agents");
        params.distinguished_name = dn;
        params.subject_alt_names = vec![SanType::URI(
            format!("{AGENT_URN_PREFIX}{agent_id}").try_into()?,
        )];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.is_ca = IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        let serial = random_serial()?;
        let serial_hex = hex::encode(serial.to_bytes());
        params.serial_number = Some(serial);
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + validity;
        let cert = params.signed_by(&csr.public_key, &self.issuer)?;
        Ok(IssuedCert {
            pem: cert.pem(),
            serial_hex,
            fingerprint_sha256: sha256_hex(cert.der()),
            not_before: params.not_before,
            not_after: params.not_after,
        })
    }

    /// Issue the agent listener's server certificate. Returns (cert PEM chain, key PEM).
    pub fn issue_server_cert(
        &self,
        names: &[String],
        validity: Duration,
    ) -> Result<(String, String)> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(names.to_vec())?;
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            names
                .first()
                .cloned()
                .unwrap_or_else(|| "invoker-agent-endpoint".into()),
        );
        params.distinguished_name = dn;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(random_serial()?);
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + validity;
        let cert = params.signed_by(&key, &self.issuer)?;
        Ok((
            format!("{}{}", cert.pem(), self.ca_pem),
            key.serialize_pem(),
        ))
    }
}

/// Extract the agent identity from a client certificate that rustls has
/// already verified against the agent CA.
pub fn client_identity(der: &[u8]) -> Result<ClientIdentity> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| PkiError::BadClientCert("unparseable"))?;
    let serial_hex = hex::encode(cert.raw_serial());
    let san = cert
        .subject_alternative_name()
        .map_err(|_| PkiError::BadClientCert("bad SAN"))?
        .ok_or(PkiError::BadClientCert("missing SAN"))?;
    let agent_id = san
        .value
        .general_names
        .iter()
        .find_map(|n| match n {
            x509_parser::extensions::GeneralName::URI(u) => u.strip_prefix(AGENT_URN_PREFIX),
            _ => None,
        })
        .and_then(|id| Uuid::parse_str(id).ok())
        .ok_or(PkiError::BadClientCert("missing agent URN"))?;
    Ok(ClientIdentity {
        agent_id,
        serial_hex: serial_hex.trim_start_matches("00").to_owned(),
    })
}

/// Agent side: generate a P-256 key and CSR. Returns (key PEM, CSR PEM).
pub fn generate_agent_key_and_csr(hostname: &str) -> Result<(String, String)> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, hostname);
    params.distinguished_name = dn;
    let csr = params.serialize_request(&key)?;
    Ok((key.serialize_pem(), csr.pem()?))
}

/// Agent side: CSR for an existing key (certificate renewal keeps the key
/// unless the agent chooses to rotate it).
pub fn csr_for_key(key_pem: &str, hostname: &str) -> Result<String> {
    let key = KeyPair::from_pem(key_pem)?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, hostname);
    params.distinguished_name = dn;
    Ok(params.serialize_request(&key)?.pem()?)
}

/// Agent side: show that this machine holds `key_pem`. `binding` names what the
/// proof is for. It is a request signed with the key that nobody will sign.
pub fn prove_key(key_pem: &str, binding: &str) -> Result<String> {
    csr_for_key(key_pem, binding)
}

/// Check a proof of [`prove_key`] against the certificate of that key. Returns
/// the SHA-256 fingerprint of the certificate; the caller checks whose it is.
pub fn check_key_proof(cert_pem: &str, proof_pem: &str, binding: &str) -> Result<String> {
    use x509_parser::certification_request::X509CertificationRequest;
    use x509_parser::prelude::FromDer;
    let bad = || PkiError::BadClientCert("proof does not fit the certificate");
    let pem = |text: &str| x509_parser::pem::parse_x509_pem(text.as_bytes()).map(|(_, p)| p);
    let cert_der = pem(cert_pem).map_err(|_| bad())?.contents;
    let proof_der = pem(proof_pem).map_err(|_| bad())?.contents;
    let (_, cert) = x509_parser::parse_x509_certificate(&cert_der).map_err(|_| bad())?;
    let (_, proof) = X509CertificationRequest::from_der(&proof_der).map_err(|_| bad())?;
    proof.verify_signature().map_err(|_| bad())?;
    let info = &proof.certification_request_info;
    let mut names = info.subject.iter_common_name();
    let name = names.next().and_then(|n| n.as_str().ok());
    if info.subject_pki.raw != cert.public_key().raw || name != Some(binding) {
        return Err(bad());
    }
    Ok(sha256_hex(&cert_der))
}

/// SHA-256 fingerprint (hex) of a PEM certificate's DER encoding. Agents use
/// this to pin the agent CA returned at enrollment.
pub fn pem_fingerprint(cert_pem: &str) -> Result<String> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
        .map_err(|_| PkiError::BadClientCert("not PEM"))?;
    Ok(sha256_hex(&pem.contents))
}

/// Parse `notAfter` of a PEM certificate (agent uses this to schedule renewal).
pub fn not_after(cert_pem: &str) -> Result<OffsetDateTime> {
    Ok(validity(cert_pem)?.1)
}

/// `notAfter` of a DER certificate, as a server presents it.
pub fn not_after_der(der: &[u8]) -> Result<OffsetDateTime> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| PkiError::BadClientCert("unparseable"))?;
    Ok(cert.validity().not_after.to_datetime())
}

/// `(notBefore, notAfter)` of a PEM certificate.
pub fn validity(cert_pem: &str) -> Result<(OffsetDateTime, OffsetDateTime)> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
        .map_err(|_| PkiError::BadClientCert("not PEM"))?;
    let cert = pem
        .parse_x509()
        .map_err(|_| PkiError::BadClientCert("unparseable"))?;
    let v = cert.validity();
    Ok((v.not_before.to_datetime(), v.not_after.to_datetime()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_fingerprint_matches_ca_fingerprint() {
        let dir = tempfile::tempdir().expect("tmp");
        let ca = AgentCa::load_or_create(dir.path()).expect("create");
        assert_eq!(pem_fingerprint(ca.ca_pem()).expect("fp"), ca.fingerprint());
        assert!(pem_fingerprint("garbage").is_err());
    }

    #[test]
    fn ca_is_created_once_and_reloaded() {
        let dir = tempfile::tempdir().expect("tmp");
        let a = AgentCa::load_or_create(dir.path()).expect("create");
        let b = AgentCa::load_or_create(dir.path()).expect("reload");
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert_eq!(a.job_verifying_key_b64(), b.job_verifying_key_b64());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join(CA_KEY))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn only_the_holder_of_the_key_can_prove_it() {
        let dir = tempfile::tempdir().expect("tmp");
        let ca = AgentCa::load_or_create(dir.path()).expect("ca");
        let (key, csr) = generate_agent_key_and_csr("web01").expect("csr");
        let cert = ca
            .sign_agent_csr(&csr, Uuid::new_v4(), Duration::days(30))
            .expect("sign");
        let proof = prove_key(&key, "abc").expect("proof");
        assert_eq!(
            check_key_proof(&cert.pem, &proof, "abc").expect("valid"),
            cert.fingerprint_sha256
        );
        // For something else, with another key, or nonsense.
        assert!(check_key_proof(&cert.pem, &proof, "abd").is_err());
        let (other, _) = generate_agent_key_and_csr("web01").expect("csr");
        let stolen = prove_key(&other, "abc").expect("proof");
        assert!(check_key_proof(&cert.pem, &stolen, "abc").is_err());
        assert!(check_key_proof(&cert.pem, "garbage", "abc").is_err());
        assert!(check_key_proof("garbage", &proof, "abc").is_err());
    }

    #[test]
    fn signs_csr_and_identity_round_trips() {
        let dir = tempfile::tempdir().expect("tmp");
        let ca = AgentCa::load_or_create(dir.path()).expect("ca");
        let (key_pem, csr_pem) = generate_agent_key_and_csr("web01").expect("csr");
        assert!(key_pem.contains("PRIVATE KEY"));
        let id = Uuid::new_v4();
        let cert = ca
            .sign_agent_csr(&csr_pem, id, Duration::days(30))
            .expect("sign");
        let der = x509_parser::pem::parse_x509_pem(cert.pem.as_bytes())
            .expect("pem")
            .1
            .contents;
        let ident = client_identity(&der).expect("identity");
        assert_eq!(ident.agent_id, id);
        assert_eq!(ident.serial_hex, cert.serial_hex.trim_start_matches("00"));
        let na = not_after(&cert.pem).expect("not_after");
        assert!((na - cert.not_after).abs() < Duration::seconds(1));

        // Certificate chains to the CA.
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).expect("parse");
        let (_, ca_cert) = x509_parser::parse_x509_certificate(ca.ca_der()).expect("ca");
        assert!(parsed.verify_signature(Some(ca_cert.public_key())).is_ok());
        assert!(
            parsed
                .extended_key_usage()
                .expect("eku")
                .expect("eku")
                .value
                .client_auth
        );

        // Renewal CSR from the same key works.
        let csr2 = csr_for_key(&key_pem, "web01").expect("csr2");
        assert!(ca.sign_agent_csr(&csr2, id, Duration::days(30)).is_ok());
    }

    #[test]
    fn rejects_garbage_csr() {
        let dir = tempfile::tempdir().expect("tmp");
        let ca = AgentCa::load_or_create(dir.path()).expect("ca");
        assert!(matches!(
            ca.sign_agent_csr("nope", Uuid::new_v4(), Duration::days(1)),
            Err(PkiError::BadCsr)
        ));
    }

    #[test]
    fn server_cert_has_names() {
        let dir = tempfile::tempdir().expect("tmp");
        let ca = AgentCa::load_or_create(dir.path()).expect("ca");
        let (chain, key) = ca
            .issue_server_cert(
                &["patch.example.com".into(), "localhost".into()],
                Duration::days(365),
            )
            .expect("server");
        assert_eq!(chain.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(key.contains("PRIVATE KEY"));
    }
}
