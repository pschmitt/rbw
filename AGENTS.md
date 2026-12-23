# Agent notes

## Private infrastructure details

Do not include private hostnames, device identifiers, network addresses or topology here. Use placeholders and consult the private `brkn-infra` skill for specific host or device details.


## Build/test

Don't run `cargo build`/`test`/`clippy` on the machine the agent runs on (it
may host live infra; see the `brkn-infra` skill). Do it on an ad-hoc `rworker` (see the `rworker` skill) or a build host instead: `rsync -az --delete
--exclude target --exclude .git ./ <host>:~/build/rbw/`, then `nix shell
nixpkgs#cargo nixpkgs#rustc nixpkgs#clippy nixpkgs#pkg-config
nixpkgs#openssl nixpkgs#gcc -c cargo <build|test|clippy>`. Run `cargo fmt
--all` before committing.

## Post-push CI follow-up

After every push, follow GitHub Actions for the exact pushed commit through to
completion. Inspect failing jobs, fix problems within the task's scope, push
the correction, and follow the new runs again. Do not stop at a successful
push or infer success from local checks, an older commit, or a few passing jobs.
If CI cannot finish because of an external blocker, report the specific blocker
and leave release and deployment actions pending.

## Browser extension and its other front ends

The browser extension (`browser/extension/`) is the source of truth for how
the vault looks and behaves. Its other front ends (today browser-daemon's
live-view bundle in `browser/browser-daemon/`, and any future one) must reuse
the extension's own files, never a copy or a reimplementation: load the same
CSS, scripts and images (add them to `SHARED` in `browser/build.py`), and when
code only lives in `background.js` or another extension-only file, move it
into a shared script that both load (as `toolbar-icon.js` does for the toolbar
crab's pictures: locked, sync, hop). Generated copies of assets (a recolored
icon saved as a PNG, a pasted algorithm) are drift waiting to happen. A new
front-end feature starts by asking what the extension already has for it. If
the host needs something the bundle protocol lacks, extend the protocol
rather than fork the logic. The bundle's files are listed twice: `SHARED` in
`browser/build.py` and the fileset of `browser-daemon-extension` in
`nix/browser.nix`; keep them in step, or the flake check fails on a missing file.

## Unattended jobs (`services.rbw`, rbw-auto image)

Scheduled backups and mirrors (documented in `docs/auto.md`) are rbw
itself: `rbw backup`, `rbw mirror --config` and `unlock.files` credentials.
The NixOS module is `nix/services-module.nix` (exported as
`nixosModules.auto`); the container image is `auto/Dockerfile`, which has no
wrapper scripts. Don't add scripts back: put job logic into rbw. The image
carries rbw's version; the `rbw-auto` job of the `docker` workflow builds it
after the rbw image, and a release tag also publishes it as
`rbw-auto:X.Y.Z`. Never rename the
module's default users or state directories (`rbw-backup`, `rbw-mirror`,
`/var/lib/rbw-*`): deployed hosts keep their state (device ids, caches)
there. They replaced rbw-auto's `bw-backup`/`bw-sync` on 2026-11-12.

## Agent protocol

A client (`rbw`, `rbw-browser`) works with an `rbw-agent` of the same
major and the same or a newer minor (`rbw::protocol::compatible`), so an
agent that outlived an upgrade keeps serving clients and browser hosts still
running the previous release. That only holds while the protocol
(`src/protocol.rs`: actions, responses, their fields) grows additively
within a major:

- A protocol change needs at least a minor version bump, never a patch.
- Within a major, only add: new actions, new responses (sent only in reply
  to new actions), new fields as `Option` or `#[serde(default)]`. Never
  remove, rename or change the meaning or type of an existing one; that
  needs a major bump.
- When a minor changes the protocol, add `tests/protocol/X.Y.json` with
  what it sends and receives (never edit a released one);
  `test_protocol_fixtures` keeps every earlier file working.

## Deploy

Never release a version with failing CI. Before publishing a version tag or
release, updating the consumer's flake pin, or deploying that version, verify
that every release CI workflow (`build`, `lint`, `test`, and `docker`) has completed
successfully for the exact commit being released. Pending, running, cancelled,
or missing checks do not count as green. A version-bump commit may be pushed
to trigger CI. Fix failures and wait for green checks before releasing it.

Before every release, try to land the open dependency PRs (Renovate,
Dependabot): `gh pr list`, merge those whose checks are green (Renovate
rebases the ones that conflict; wait for it), and let CI finish on the
resulting `main` before tagging. Leave out PRs with failing checks or major
bumps that need real work, and say which.

The browser extension shares rbw's version (from `Cargo.toml`). Release with
`just release-prepare X.Y.Z`, then `just release-tag` (they run
`nix run github:pschmitt/ci-workflows#release`); the tag must be GPG-signed, so unlock GPG first. The
tag's release workflow signs the extension (AMO, CRX), publishes it,
and commits the hashes of the signed packages (`browser/packages/metadata.json`;
the packages themselves are only release assets) to `main`. Signing, pinning
and the pin check come from the reusable workflows in `pschmitt/ci-workflows`,
shared with browser-daemon and bruvtab, and so does the release script, which
runs from there (never add a copy back). Any extension source change needs a new
version, because AMO signs each version only once.

This repo is consumed by `nixos-config` (flake input `rbw`, following
`main`). After a release's workflow has finished (the pin commit has landed on
`main`): bump the lock (`nix flake lock --update-input rbw` in
`nixos-config.git`; run it locally, there is no need for an `rworker`, since
a lock update puts no real load on the machine), then deploy to the hosts that run rbw (`just deploy <host>`; the
`brkn-infra` skill lists them and their roles). `rbw`/`rbw-agent` on
a deployed host's `$PATH` resolve to the last-deployed Nix store path, not a local
`target/debug`; the deploy's `home-manager-pschmitt.service` restart picks
up a new rbw build automatically, but re-run `rbw stop-agent` if a stale
agent process seems to survive it. Commit the `nixos-config` flake.lock
bump and push it, then deploy.

`browser-daemon` (`<private-checkout>`) has its
own `rbw` flake input (rbw's `main`, for its live view's vault extension).
After each release, bump it to the same pin commit: `nix flake lock
--override-input rbw github:pschmitt/rbw/<pin commit>`, then set
`.nodes.rbw.original` in its flake.lock back to
`{"owner":"pschmitt","repo":"rbw","type":"github"}` (`nix flake lock` must
then change nothing), commit and push. In `nixos-config`, browser-daemon
and rbw-auto follow its own `rbw` input (`rbw.follows = "rbw"`), so there
is only ever one rbw there.

`hrworks` (`pschmitt/homeassistant-hrworks`: a CLI and a Home Assistant
integration) uses rbw but pins no rbw version, so a release needs no bump
there: its Nix package takes `rbw` from `$PATH`, and `nixos-config` makes its
`browser-daemon` input (the only way it locks an rbw) follow ours. What a
release can break are these two interfaces, so check
`git diff vPREVIOUS..HEAD` for them before tagging:

- the CLI runs `rbw get -e ENTRY --raw` and reads `data.username`,
  `data.password`, `data.totp` (under `data`) and the custom `fields`
  (`name`, `value`);
- its integration imports `async_get_field(hass, entry_id, item_id, field)`
  (result `value`; fields `username`, `password`, `totp`) and
  `async_list_items(hass, entry_id)` (`id`, `name`) from
  `custom_components.rbw`, and offers an `integration` picker for the `rbw`
  domain.

If either changed, adapt `homeassistant-hrworks` in the same rollout: run its
tests (its `AGENTS.md`; they fake rbw, so also compare the signatures against
`homeassistant/tests/test_public_api.py` here), release it, bump it where
`nixos-config` consumes it and update it in Home Assistant.

The rbw release does not ship the Home Assistant integration. When
`homeassistant/custom_components/` changed, install it with
`tools/homeassistant-integration.sh` (`docs/home-assistant.md`) and restart
Home Assistant, before updating hrworks if both changed.

## Git dependencies and the Nix build

After any change of a git dependency in `Cargo.toml`/`Cargo.lock` (Renovate
bumps the rev without the hash), run `tools/update-cargo-output-hashes.sh`: it
rewrites `nix/cargo-output-hashes.nix`. Without a hash per git source crane
calls `builtins.fetchGit` during evaluation, which restricted evaluation (the
Circus jobsets of `nixos-config`) refuses; `flake.nix` fails the evaluation
naming the missing source.

## V2 encryption

Accounts are either V1 (AES-CBC, every field encrypted on its own) or V2
(COSE, `src/cose.rs`; items sealed as a whole, `src/blob.rs`). Inside rbw all
items look like V1 items: the agent expands blobs after a sync or an unlock,
and `rbw::actions::prepare_items` seals personal items right before they are
sent. New code that writes personal items must go through it; organization
items are never sealed. The `e2e` suite runs for both kinds (`E2E_V2=1`).
`BITWARDEN_CLIENT_VERSION` in `src/api.rs` tells servers that rbw supports V2,
so it must not go below Vaultwarden's minimum for it (2026.10.2).

## Ongoing TODOs

- Every config.json option (accounts, `unlock` policy, `exclude_from_list`,
  `tui_keybindings`, etc.) should stay configurable through the
  home-manager module — when adding a new config option, add the matching
  Nix option in the same change.
