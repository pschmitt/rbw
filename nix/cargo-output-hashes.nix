# Hashes of the git dependencies in Cargo.lock, keyed by their Cargo.lock
# source. With them crane fetches the sources at build time; without them it
# calls builtins.fetchGit during evaluation, which restricted evaluation
# (Circus) refuses. Regenerate with tools/update-cargo-output-hashes.sh.
{
  "git+https://github.com/wiktor-k/ssh-agent-lib?rev=5553eaa37e4a801fddd5ad629a833326407066fd#5553eaa37e4a801fddd5ad629a833326407066fd" =
    "sha256-9PnR8+LJnvN3q/TkHF5xkjS1EXxeS2bU61VTmw2vcM0=";
}
