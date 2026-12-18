use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _};
use signature::Signer as _;

async fn record_ssh_agent_event(
    operation: &'static str,
    success: bool,
    meta: Option<crate::actions::SshKeyAuditMeta>,
) {
    let Ok(config) = rbw::config::Config::load_async().await else {
        log::warn!("audit event could not read rbw configuration");
        return;
    };
    let config = config.audit;
    let mut event = rbw::audit::Event::new(
        "ssh-agent",
        operation,
        if success { "success" } else { "failure" },
    );
    if let Some(meta) = meta {
        event = event
            .with_account(&meta.account)
            .with_item_id(&meta.item_id)
            .with_field("ssh_private_key");
        if let Some(name) = meta.item_name.as_deref() {
            event = event.with_item_name(name);
        }
    }
    rbw::audit::record_async_best_effort(config, event).await;
}

fn rsa_private_key(
    p_bytes: &[u8],
    q_bytes: &[u8],
    e_bytes: &[u8],
) -> Result<rsa::PrivateKey, ssh_agent_lib::error::AgentError> {
    let bits = u32::try_from(
        p_bytes
            .len()
            .max(q_bytes.len())
            .max(e_bytes.len())
            .saturating_mul(8),
    )
    .map_err(ssh_agent_lib::error::AgentError::other)?;
    let parse = |bytes: &[u8]| {
        rsa::BoxedUint::from_be_slice(bytes, bits)
            .map_err(ssh_agent_lib::error::AgentError::other)
    };
    rsa::PrivateKey::from_p_q(
        parse(p_bytes)?,
        parse(q_bytes)?,
        parse(e_bytes)?,
    )
    .map_err(ssh_agent_lib::error::AgentError::other)
}

const SSH_AGENT_RSA_SHA2_256: u32 = 2;
const SSH_AGENT_RSA_SHA2_512: u32 = 4;

fn rsa_signature(
    rsa_key: rsa::PrivateKey,
    data: &[u8],
    flags: u32,
) -> Result<ssh_agent_lib::ssh_key::Signature, ssh_agent_lib::error::AgentError>
{
    let mut rng = rand::rng();

    let (algorithm, sig_bytes) = if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
        let signing_key =
            rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha512>::new(rsa_key);
        let signature = signing_key
            .try_sign_with_rng(&mut rng, data)
            .map_err(ssh_agent_lib::error::AgentError::other)?;

        ("rsa-sha2-512", signature.to_bytes())
    } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
        let signing_key =
            rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(rsa_key);
        let signature = signing_key
            .try_sign_with_rng(&mut rng, data)
            .map_err(ssh_agent_lib::error::AgentError::other)?;

        ("rsa-sha2-256", signature.to_bytes())
    } else {
        // ssh-rsa is EMSA-PKCS1-v1_5 over SHA-1 with its DigestInfo, like
        // the SHA-2 variants (RFC 4253 6.6, RFC 8332).
        let signing_key =
            rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new(rsa_key);
        let signature = signing_key
            .try_sign_with_rng(&mut rng, data)
            .map_err(ssh_agent_lib::error::AgentError::other)?;

        ("ssh-rsa", signature.to_bytes())
    };

    ssh_agent_lib::ssh_key::Signature::new(
        ssh_agent_lib::ssh_key::Algorithm::new(algorithm)
            .map_err(ssh_agent_lib::error::AgentError::other)?,
        sig_bytes,
    )
    .map_err(ssh_agent_lib::error::AgentError::other)
}

/// The identities the agent offers for these vault keys. A key this agent
/// cannot read (a key type it does not know, a damaged item) is left out,
/// so that it does not take the vault's other keys down with it.
fn ssh_identities(
    keys: Vec<crate::actions::SshPublicKey>,
) -> Vec<ssh_agent_lib::proto::Identity> {
    let mut identities = Vec::new();
    for key in keys {
        let pk = match key
            .public_key
            .trim()
            .parse::<ssh_agent_lib::ssh_key::PublicKey>()
        {
            Ok(pk) => pk,
            Err(e) => {
                log::warn!(
                    "ssh agent: skipping SSH key {:?}: its public \
                         key does not parse: {e}",
                    key.name
                );
                continue;
            }
        };
        // A key with a certificate is offered twice, the
        // certificate first, as ssh-add does; a certificate that
        // does not parse, or is for another key, is skipped.
        if let Some(certificate) = key
            .certificate
            .as_deref()
            .and_then(|c| {
                ssh_agent_lib::ssh_key::Certificate::from_openssh(c.trim())
                    .ok()
            })
            .filter(|c| c.public_key() == pk.key_data())
        {
            identities.push(ssh_agent_lib::proto::Identity {
                credential: certificate.into(),
                comment: key.name.clone(),
            });
        }
        identities.push(ssh_agent_lib::proto::Identity {
            credential: pk.key_data().clone().into(),
            comment: key.name,
        });
    }
    identities
}

/// Signs `data` with a vault key: RSA honors the client's choice of hash
/// (`flags`); every other type ssh-key supports signs as ssh-key does
/// (Ed25519, ECDSA, and the ML-DSA composites `ssh-mldsa44-ed25519` and
/// `ssh-mldsa87-p384`). A type it cannot sign with is an error.
fn sign_with(
    key_data: &ssh_agent_lib::ssh_key::private::KeypairData,
    data: &[u8],
    flags: u32,
) -> Result<ssh_agent_lib::ssh_key::Signature, ssh_agent_lib::error::AgentError>
{
    if let ssh_agent_lib::ssh_key::private::KeypairData::Rsa(key) = key_data {
        let rsa_key = rsa_private_key(
            key.private().p().as_bytes(),
            key.private().q().as_bytes(),
            key.public().e().as_bytes(),
        )?;
        return rsa_signature(rsa_key, data, flags);
    }
    key_data
        .try_sign(data)
        .map_err(ssh_agent_lib::error::AgentError::other)
}

#[derive(Clone)]
pub struct SshAgent {
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
}

impl SshAgent {
    pub fn new(
        state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    ) -> Self {
        Self { state }
    }

    pub async fn run(self) -> anyhow::Result<()> {
        let socket = rbw::dirs::ssh_agent_socket_file();

        let _ = std::fs::remove_file(&socket); // Ignore error if it doesn't exist

        let listener = tokio::net::UnixListener::bind(socket)?;
        ssh_agent_lib::agent::listen(listener, self).await?;

        Ok(())
    }
}

#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::Session for SshAgent {
    async fn request_identities(
        &mut self,
    ) -> Result<
        Vec<ssh_agent_lib::proto::Identity>,
        ssh_agent_lib::error::AgentError,
    > {
        let result = crate::actions::get_ssh_public_keys(self.state.clone())
            .await
            .map_err(|e| ssh_agent_lib::error::AgentError::Other(e.into()))
            .map(ssh_identities);
        record_ssh_agent_event("ssh_agent.identities", result.is_ok(), None)
            .await;
        result
    }

    async fn sign(
        &mut self,
        request: ssh_agent_lib::proto::SignRequest,
    ) -> Result<
        ssh_agent_lib::ssh_key::Signature,
        ssh_agent_lib::error::AgentError,
    > {
        let mut audit_meta = None;
        let result: Result<_, ssh_agent_lib::error::AgentError> = async {
            let pubkey = ssh_agent_lib::ssh_key::PublicKey::new(
                request.credential.key_data().clone(),
                "",
            );

            let (private_key, meta) = crate::actions::find_ssh_private_key(
                self.state.clone(),
                pubkey,
            )
            .await
            .map_err(|e| ssh_agent_lib::error::AgentError::Other(e.into()))?;
            audit_meta = Some(meta);

            sign_with(private_key.key_data(), &request.data, request.flags)
        }
        .await;
        record_ssh_agent_event("ssh_agent.sign", result.is_ok(), audit_meta)
            .await;
        result
    }
}

#[test]
fn rsa_components_preserve_the_ssh_public_key() {
    use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};
    use signature::Verifier as _;

    let original = rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap();
    let primes = original.primes();
    let restored = rsa_private_key(
        &primes[0].to_be_bytes(),
        &primes[1].to_be_bytes(),
        &original.e_bytes(),
    )
    .unwrap();
    assert_eq!(original.n_bytes(), restored.n_bytes());
    assert_eq!(original.e_bytes(), restored.e_bytes());

    let public = ssh_agent_lib::ssh_key::public::RsaPublicKey::try_from(
        original.to_public_key(),
    )
    .unwrap();
    let message = b"SSH signature compatibility";
    for flags in [SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512] {
        let signature =
            rsa_signature(restored.clone(), message, flags).unwrap();
        public.verify(message, &signature).unwrap();
        assert!(public.verify(b"different message", &signature).is_err());
    }

    // No flag asks for a legacy ssh-rsa (SHA-1) signature, which ssh-key
    // makes but does not verify: check it as PKCS#1 v1.5 with SHA-1.
    let signature = rsa_signature(restored, message, 0).unwrap();
    assert_eq!(signature.algorithm().as_str(), "ssh-rsa");
    let verifying_key = rsa::pkcs1v15::VerifyingKey::<sha1::Sha1>::new(
        original.to_public_key(),
    );
    let rsa_signature =
        rsa::pkcs1v15::Signature::try_from(signature.as_bytes()).unwrap();
    signature::Verifier::verify(&verifying_key, message, &rsa_signature)
        .unwrap();
    assert!(signature::Verifier::verify(
        &verifying_key,
        b"different message",
        &rsa_signature
    )
    .is_err());
}

#[test]
fn identities_skip_keys_that_do_not_parse() {
    let key = |name: &str, public_key: &str| crate::actions::SshPublicKey {
        public_key: public_key.to_string(),
        name: name.to_string(),
        certificate: None,
    };
    let identities = ssh_identities(vec![
        key("unknown type", "ssh-unknown-type AAAAE3NzaC11bmtub3du test"),
        key("damaged", "ssh-ed25519 not-base64"),
        key(
            "ed25519",
            "ssh-ed25519 \
             AAAAC3NzaC1lZDI1NTE5AAAAIA5tY8HH+kKss1XBJgs/FuSzC2AnfNzqB/evd+d8xdlV\n",
        ),
    ]);
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].comment, "ed25519");
}

#[cfg(test)]
fn mldsa44_ed25519_key(seed: u8) -> ssh_agent_lib::ssh_key::PrivateKey {
    ssh_agent_lib::ssh_key::PrivateKey::new(
        ssh_agent_lib::ssh_key::private::KeypairData::MlDsa44Ed25519(
            ssh_agent_lib::ssh_key::private::MlDsa44Ed25519Keypair::from_seed(
                &[seed; 64],
            )
            .unwrap(),
        ),
        "mldsa",
    )
    .unwrap()
}

#[test]
fn mldsa_keys_are_offered_and_sign() {
    use signature::Verifier as _;

    let private = mldsa44_ed25519_key(7);
    let public = private.public_key().to_openssh().unwrap();
    assert!(public.starts_with("ssh-mldsa44-ed25519 "));
    let identities = ssh_identities(vec![crate::actions::SshPublicKey {
        public_key: public,
        name: "mldsa".to_string(),
        certificate: None,
    }]);
    assert_eq!(identities.len(), 1);

    let data = b"SSH user authentication request";
    let signature = sign_with(private.key_data(), data, 0).unwrap();
    assert_eq!(signature.algorithm().as_str(), "ssh-mldsa44-ed25519");
    let public = private.public_key().key_data();
    public.verify(data, &signature).unwrap();
    assert!(public.verify(b"other data", &signature).is_err());
}

// The vault holds keys as OpenSSH writes them: read one that ssh-keygen
// made and have ssh-keygen check a signature made with it. Skipped where
// ssh-keygen cannot make that type (ML-DSA needs OpenSSH 10.6).
#[cfg(test)]
fn check_openssh_interop(key_type: &str) {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("id_test");
    let Ok(status) = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", key_type, "-N", "", "-C", "test", "-f"])
        .arg(&key_path)
        .stderr(std::process::Stdio::null())
        .status()
    else {
        eprintln!("skipped: no ssh-keygen");
        return;
    };
    if !status.success() {
        eprintln!("skipped: ssh-keygen makes no {key_type} keys");
        return;
    }
    let private = ssh_agent_lib::ssh_key::PrivateKey::from_openssh(
        std::fs::read_to_string(&key_path).unwrap(),
    )
    .unwrap();
    let public = ssh_agent_lib::ssh_key::PublicKey::from_openssh(
        std::fs::read_to_string(key_path.with_extension("pub"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    assert_eq!(private.public_key().key_data(), public.key_data());

    let message = b"signed by rbw-agent";
    let signature = private
        .sign("file", ssh_agent_lib::ssh_key::HashAlg::Sha512, message)
        .unwrap();
    let signature_path = dir.path().join("message.sig");
    std::fs::write(
        &signature_path,
        signature
            .to_pem(ssh_agent_lib::ssh_key::LineEnding::LF)
            .unwrap(),
    )
    .unwrap();
    let signers = dir.path().join("allowed_signers");
    std::fs::write(
        &signers,
        format!("test {}\n", public.to_openssh().unwrap()),
    )
    .unwrap();
    let mut verify = std::process::Command::new("ssh-keygen")
        .args(["-Y", "verify", "-I", "test", "-n", "file", "-f"])
        .arg(&signers)
        .arg("-s")
        .arg(&signature_path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(verify.stdin.as_mut().unwrap(), message)
        .unwrap();
    drop(verify.stdin.take());
    assert!(verify.wait().unwrap().success());

    let identities = ssh_identities(vec![crate::actions::SshPublicKey {
        public_key: public.to_openssh().unwrap(),
        name: key_type.to_string(),
        certificate: None,
    }]);
    assert_eq!(identities.len(), 1);
}

#[test]
fn mldsa_keys_interoperate_with_openssh() {
    check_openssh_interop("mldsa44-ed25519");
}

#[test]
fn ecdsa_and_ed25519_keys_interoperate_with_openssh() {
    check_openssh_interop("ecdsa");
    check_openssh_interop("ed25519");
}
