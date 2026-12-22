//! Upstream TLS trust from a kubeconfig: `tls_ca = "kubeconfig:<absolute path>"`.
//!
//! Each cluster CA is trusted only for the host of its own cluster entry, so
//! that one route or many can share a kubeconfig. nono only reads the file, and
//! uses only `server` and `certificate-authority-data` of the cluster entries.
//! The file decides which server gets the credential of the route, so nono-cli
//! denies all sandboxes of the session to write it.

use crate::error::{ProxyError, Result};
use base64::Engine;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use serde::Deserialize;
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use tracing::warn;
use zeroize::Zeroizing;

const PREFIX: &str = "kubeconfig:";
const MAX_BYTES: u64 = 4 * 1024 * 1024;

/// The kubeconfig path of a `tls_ca` value, or `None` if it is a PEM path.
#[must_use]
pub fn kubeconfig_path(tls_ca: &str) -> Option<&Path> {
    tls_ca.strip_prefix(PREFIX).map(Path::new)
}

#[derive(Deserialize)]
struct Kubeconfig {
    #[serde(default)]
    clusters: Option<Vec<NamedCluster>>,
}

#[derive(Deserialize)]
struct NamedCluster {
    cluster: Cluster,
}

#[derive(Deserialize)]
struct Cluster {
    server: Option<String>,
    #[serde(rename = "certificate-authority-data")]
    ca_data: Option<String>,
}

impl Cluster {
    /// Host and CA certificates, or `None` if the entry has no inline CA.
    fn trust(&self) -> std::result::Result<Option<(String, Vec<CertificateDer<'static>>)>, String> {
        let (Some(server), Some(ca_data)) = (&self.server, &self.ca_data) else {
            return Ok(None);
        };
        let url = url::Url::parse(server).map_err(|e| format!("invalid server: {e}"))?;
        if url.scheme() != "https" {
            return Err("server is not an https URL".to_string());
        }
        let host = match url.host() {
            Some(url::Host::Domain(name)) => normalize_host(name),
            Some(url::Host::Ipv4(ip)) => ip.to_string(),
            Some(url::Host::Ipv6(ip)) => ip.to_string(),
            None => return Err("server has no host".to_string()),
        };
        let encoded: String = ca_data.split_ascii_whitespace().collect();
        let pem = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|e| format!("invalid certificate-authority-data: {e}"))?;
        let certs = CertificateDer::pem_slice_iter(&pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid certificate-authority-data: {e}"))?;
        if certs.is_empty() {
            return Err("certificate-authority-data has no PEM certificate".to_string());
        }
        Ok(Some((host, certs)))
    }
}

fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Verifies the host of a cluster entry against the CA of that entry only, as
/// `kubectl` does, and refuses every other host.
#[derive(Debug)]
pub(crate) struct KubeconfigCaVerifier {
    by_host: HashMap<String, Arc<WebPkiServerVerifier>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl KubeconfigCaVerifier {
    /// Read the kubeconfig at `path`. A later change of the file has no effect.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let fail = |reason: String| {
            ProxyError::Config(format!("tls_ca kubeconfig '{}': {reason}", path.display()))
        };
        let text = read(path).map_err(fail)?;
        // Only the position: the parser message can contain file content.
        let config: Kubeconfig = serde_yaml_ng::from_str(&text).map_err(|e| {
            fail(match e.location() {
                Some(at) => format!(
                    "not a valid kubeconfig (line {}, column {})",
                    at.line(),
                    at.column()
                ),
                None => "not a valid kubeconfig".to_string(),
            })
        })?;

        let mut roots_by_host: HashMap<String, rustls::RootCertStore> = HashMap::new();
        for (index, entry) in config.clusters.unwrap_or_default().iter().enumerate() {
            let added = entry.cluster.trust().and_then(|trust| {
                let Some((host, certs)) = trust else {
                    return Ok(());
                };
                let mut roots = roots_by_host
                    .get(&host)
                    .cloned()
                    .unwrap_or_else(rustls::RootCertStore::empty);
                for cert in certs {
                    roots
                        .add(cert)
                        .map_err(|e| format!("invalid cluster CA: {e}"))?;
                }
                roots_by_host.insert(host, roots);
                Ok(())
            });
            if let Err(reason) = added {
                warn!(
                    "tls_ca kubeconfig '{}': no trust for cluster entry {index}: {reason}",
                    path.display()
                );
            }
        }
        if roots_by_host.is_empty() {
            return Err(fail(
                "no cluster has an https server and a valid certificate-authority-data".to_string(),
            ));
        }

        let by_host = roots_by_host
            .into_iter()
            .map(|(host, roots)| Ok((host, webpki(roots).map_err(fail)?)))
            .collect::<Result<_>>()?;
        Ok(Self {
            by_host,
            algorithms: rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
        })
    }
}

fn read(path: &Path) -> std::result::Result<Zeroizing<String>, String> {
    if !path.is_absolute() {
        return Err("the path must be absolute".to_string());
    }
    // Before the open, because an open of a FIFO blocks.
    let metadata = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !metadata.is_file() {
        return Err("not a regular file".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err("other users can write it".to_string());
        }
    }
    let mut text = Zeroizing::new(String::new());
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(MAX_BYTES.saturating_add(1))
                .read_to_string(&mut text)
        })
        .map_err(|e| e.to_string())?;
    if u64::try_from(text.len()).map_or(true, |len| len > MAX_BYTES) {
        return Err(format!("larger than {MAX_BYTES} bytes"));
    }
    Ok(text)
}

fn webpki(roots: rustls::RootCertStore) -> std::result::Result<Arc<WebPkiServerVerifier>, String> {
    WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
    .map_err(|e| format!("certificate verifier: {e}"))
}

impl ServerCertVerifier for KubeconfigCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let host = normalize_host(&server_name.to_str());
        self.by_host
            .get(&host)
            .ok_or_else(|| {
                rustls::Error::General(format!(
                    "the kubeconfig has no cluster entry with a CA for {host}"
                ))
            })?
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    use super::*;
    use crate::tls_intercept::{ca::EphemeralCa, cert_cache::CertCache};

    const HOST_A: &str = "a.k8s.example.com";
    const HOST_B: &str = "b.k8s.example.com";

    pub(crate) fn encode(text: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(text)
    }

    /// Kubeconfig YAML with one cluster for each `(server, CA PEM)`.
    pub(crate) fn kubeconfig(clusters: &[(&str, &str)]) -> String {
        let mut yaml = "apiVersion: v1\nkind: Config\nclusters:\n".to_string();
        for (server, pem) in clusters {
            yaml.push_str(&format!(
                "- cluster:\n    certificate-authority-data: {}\n    server: {server}\n  name: test\n",
                encode(pem)
            ));
        }
        yaml + "users:\n- name: test\n  user:\n    token: user-secret\n"
    }

    fn new_ca() -> Arc<EphemeralCa> {
        Arc::new(EphemeralCa::generate().unwrap())
    }

    fn load(content: &str) -> Result<KubeconfigCaVerifier> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, content).unwrap();
        KubeconfigCaVerifier::load(&path)
    }

    /// Whether a certificate that `ca` signed for `host` is accepted for `host`.
    fn accepts(verifier: &KubeconfigCaVerifier, ca: &Arc<EphemeralCa>, host: &str) -> bool {
        let leaf = CertCache::new(Arc::clone(ca)).get_or_mint(host).unwrap();
        accepts_leaf(verifier, &leaf.cert, host)
    }

    fn accepts_leaf(
        verifier: &KubeconfigCaVerifier,
        chain: &[CertificateDer<'_>],
        host: &str,
    ) -> bool {
        verifier
            .verify_server_cert(
                &chain[0],
                &chain[1..],
                &ServerName::try_from(host.to_string()).unwrap(),
                &[],
                UnixTime::now(),
            )
            .is_ok()
    }

    #[test]
    fn cluster_ca_is_trusted_only_for_its_own_host() {
        let (ca_a, ca_b) = (new_ca(), new_ca());
        let content = kubeconfig(&[
            (&format!("https://{HOST_A}"), ca_a.cert_pem()),
            (&format!("https://{HOST_B}:6443/path"), ca_b.cert_pem()),
        ]);
        let verifier = load(&content).unwrap();

        assert!(accepts(&verifier, &ca_a, HOST_A));
        assert!(accepts(&verifier, &ca_b, HOST_B));
        assert!(!accepts(&verifier, &ca_a, HOST_B));
        assert!(!accepts(&verifier, &ca_b, HOST_A));
        assert!(!accepts(&verifier, &ca_a, "c.k8s.example.com"));
    }

    #[test]
    fn host_name_is_verified_and_compared_without_case_or_trailing_dot() {
        let ca = new_ca();
        let content = kubeconfig(&[("https://A.K8S.example.com.", ca.cert_pem())]);
        let verifier = load(&content).unwrap();
        assert!(accepts(&verifier, &ca, HOST_A));

        let leaf = CertCache::new(Arc::clone(&ca)).get_or_mint(HOST_A).unwrap();
        assert!(accepts_leaf(&verifier, &leaf.cert, "A.K8S.EXAMPLE.COM."));
        let other = CertCache::new(Arc::clone(&ca)).get_or_mint(HOST_B).unwrap();
        assert!(!accepts_leaf(&verifier, &other.cert, HOST_A));
    }

    #[test]
    fn two_entries_for_one_host_trust_both_cas() {
        let (old, new) = (new_ca(), new_ca());
        let server = format!("https://{HOST_A}");
        let content = kubeconfig(&[(&server, old.cert_pem()), (&server, new.cert_pem())]);
        let verifier = load(&content).unwrap();
        assert!(accepts(&verifier, &old, HOST_A));
        assert!(accepts(&verifier, &new, HOST_A));
    }

    #[test]
    fn json_kubeconfig_is_read() {
        let ca = new_ca();
        let content = serde_json::json!({"clusters": [{"name": "a", "cluster": {
            "server": format!("https://{HOST_A}"),
            "certificate-authority-data": encode(ca.cert_pem()),
        }}]});
        assert!(accepts(&load(&content.to_string()).unwrap(), &ca, HOST_A));
    }

    #[test]
    fn a_bad_entry_gets_no_trust_and_keeps_the_good_one() {
        let ca = new_ca();
        let good = format!("https://{HOST_A}");
        let bad = format!("https://{HOST_B}");
        for (server, pem) in [
            (bad.as_str(), "not a certificate"),
            ("http://b.k8s.example.com", ca.cert_pem()),
            ("not a url", ca.cert_pem()),
        ] {
            let content = kubeconfig(&[(server, pem), (&good, ca.cert_pem())]);
            let verifier = load(&content).unwrap();
            assert!(accepts(&verifier, &ca, HOST_A), "{server}");
            assert!(!accepts(&verifier, &ca, HOST_B), "{server}");
            assert!(load(&kubeconfig(&[(server, pem)])).is_err(), "{server}");
        }
    }

    #[test]
    fn a_kubeconfig_without_usable_cluster_is_refused() {
        for content in [
            "",
            "clusters:\n",
            "clusters: []\n",
            "clusters:\n- name: a\n  cluster:\n    server: https://a.k8s.example.com\n",
            "clusters:\n- name: a\n  cluster:\n    certificate-authority-data: '%%%'\n    server: https://a.k8s.example.com\n",
        ] {
            assert!(load(content).is_err(), "{content:?}");
        }
    }

    #[test]
    fn parse_error_does_not_show_file_content() {
        for content in ["clusters: file-secret\n", "clusters: [file-secret\n"] {
            let error = load(content).unwrap_err().to_string();
            assert!(error.contains("not a valid kubeconfig"), "{error}");
            assert!(!error.contains("file-secret"), "{error}");
        }
    }

    #[test]
    fn a_bad_path_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let too_large = dir.path().join("too-large");
        let size = usize::try_from(MAX_BYTES).unwrap();
        std::fs::write(&too_large, format!("#{}", "x".repeat(size))).unwrap();
        for (path, reason) in [
            (Path::new(""), "absolute"),
            (Path::new("kube/config"), "absolute"),
            (Path::new("~/.kube/config"), "absolute"),
            (Path::new("$KUBECONFIG"), "absolute"),
            (dir.path(), "not a regular file"),
            (&dir.path().join("missing"), "No such file"),
            (&too_large, "larger than"),
        ] {
            let error = KubeconfigCaVerifier::load(path).unwrap_err().to_string();
            assert!(error.contains(reason), "{path:?}: {error}");
        }
    }

    #[test]
    fn a_host_without_an_entry_does_not_fall_back_to_public_roots() {
        let content = kubeconfig(&[("https://a.k8s.example.com", new_ca().cert_pem())]);
        let verifier = load(&content).unwrap();
        let leaf = CertCache::new(new_ca()).get_or_mint(HOST_B).unwrap();
        let error = verifier
            .verify_server_cert(
                &leaf.cert[0],
                &[],
                &ServerName::try_from(HOST_B).unwrap(),
                &[],
                UnixTime::now(),
            )
            .unwrap_err();
        assert!(error.to_string().contains("no cluster entry"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_kubeconfig_that_other_users_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        let content = kubeconfig(&[("https://a.k8s.example.com", new_ca().cert_pem())]);
        std::fs::write(&path, content).unwrap();
        for (mode, accepted) in [(0o600, true), (0o644, true), (0o620, false), (0o602, false)] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                KubeconfigCaVerifier::load(&path).is_ok(),
                accepted,
                "{mode:o}"
            );
        }
    }
}
