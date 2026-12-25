# rbw downstream patch

This is the source of `webauthn-authenticator-rs` 0.6.3 from crates.io,
under MPL-2.0 (crate SHA-256
`5851f452b05ff00143879f4bd637277675163efe8fd7685b0743b62039f7b5b4`,
upstream commit `39b46e4a632bccd29b45b12e3aaa28cecbd85c01`). The
changes are listed here. In `Cargo.toml` the caBLE WebSocket uses
`rustls-tls-native-roots` instead of `native-tls`, and `tokio-tungstenite`
is updated to 0.30 to match rbw. This makes the experimental hybrid
authenticator follow rbw's TLS dependency policy.
The caBLE authenticator also advertises its discoverable-credential support
(`rk`) in `src/cable/mod.rs`, which the upstream function otherwise discards.
It reports a sent response through `UiCallback::cable_response_sent`
(`src/ui/mod.rs`), so rbw can tell a failure before it from one after it.
Input from the QR code or the other device that upstream panics on is an
error instead: a timestamp beyond the system clock's range
(`src/cable/handshake.rs`), encrypted messages shorter than their tag
(`src/cable/noise.rs`), empty frames and commands (`src/cable/framing.rs`) and
empty responses (`src/cable/tunnel.rs`). The tests of these files cover them.
Remove this copy when upstream supports both a selectable Rustls backend and
discoverable credentials in its hybrid authenticator and handles such input.
The included `rustfmt.toml` keeps `cargo fmt --all` on upstream's formatting
instead of applying rbw's narrower line width to the vendored sources.
