/// Installs rbw's TLS crypto provider (`aws-lc-rs`) for the whole process.
///
/// `aws-lc-rs` rather than `ring`, because only it has the hybrid
/// post-quantum key exchange `X25519MLKEM768`, which some servers require.
/// The classical groups are still offered, for servers without it.
///
/// Every TLS connection needs this first: reqwest is built without a provider
/// of its own and panics if none is installed. Calling it again does nothing.
pub fn install_default_crypto_provider() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        // An error only means that a provider is already installed.
        let _ =
            rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn offers_post_quantum_and_classical_key_exchange() {
        super::install_default_crypto_provider();
        let groups: Vec<_> = rustls::crypto::CryptoProvider::get_default()
            .unwrap()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(groups[0], rustls::NamedGroup::X25519MLKEM768);
        assert!(groups.contains(&rustls::NamedGroup::X25519));
        assert!(groups.contains(&rustls::NamedGroup::secp256r1));
    }
}
