//! TLS for the listener: rustls with the ring provider, TLS 1.2 and 1.3, HTTP/1.1 only.
//! The certificate and key are read again on SIGHUP, so a renewed certificate needs no restart.
//! Build with `--features post-quantum` for the X25519MLKEM768 key exchange (aws-lc, about 2 MB more).

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tokio_rustls::TlsAcceptor;

#[derive(Debug, Clone)]
pub struct Files {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Debug)]
struct Reloadable {
    current: RwLock<Arc<CertifiedKey>>,
}

impl ResolvesServerCert for Reloadable {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().unwrap_or_else(|e| e.into_inner()).clone())
    }
}

pub struct Tls {
    files: Files,
    resolver: Arc<Reloadable>,
    pub acceptor: TlsAcceptor,
}

impl Tls {
    pub fn new(files: Files) -> Result<Tls, String> {
        let resolver = Arc::new(Reloadable { current: RwLock::new(Arc::new(load(&files)?)) });
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("tls: {e}"))?
            .with_no_client_auth()
            .with_cert_resolver(resolver.clone());
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Tls { files, resolver, acceptor: TlsAcceptor::from(Arc::new(config)) })
    }

    /// Reads the files again. A bad pair is reported and the current certificate stays in use.
    pub fn reload(&self) {
        match load(&self.files) {
            Ok(key) => {
                *self.resolver.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(key);
                eprintln!("info: reloaded the TLS certificate from {}", self.files.cert.display());
            }
            Err(e) => eprintln!("warning: kept the current TLS certificate: {e}"),
        }
    }
}

fn load(files: &Files) -> Result<CertifiedKey, String> {
    private_file(&files.key)?;
    let certs = CertificateDer::pem_file_iter(&files.cert)
        .and_then(|it| it.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("tls: can't read certificates from {}: {e}", files.cert.display()))?;
    if certs.is_empty() {
        return Err(format!("tls: {} holds no certificate", files.cert.display()));
    }
    let key = PrivateKeyDer::from_pem_file(&files.key).map_err(|e| format!("tls: can't read the private key from {}: {e}", files.key.display()))?;
    // from_der also checks that the key belongs to the first certificate.
    CertifiedKey::from_der(certs, key, &provider())
        .map_err(|e| format!("tls: {} and {} don't form a usable pair: {e}", files.cert.display(), files.key.display()))
}

/// ring by default; aws-lc with post-quantum key exchange preferred when built with `--features post-quantum`.
pub(crate) fn provider() -> rustls::crypto::CryptoProvider {
    #[cfg(feature = "post-quantum")]
    return rustls::crypto::aws_lc_rs::default_provider();
    // rustls marks ring deprecated only because it lacks post-quantum key exchange; X25519 and the rest are sound.
    #[cfg(not(feature = "post-quantum"))]
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
}

fn private_file(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| format!("tls: can't read {}: {e}", path.display()))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!("tls: other users can read the private key {}; run `chmod 600 {}`", path.display(), path.display()));
    }
    Ok(())
}
