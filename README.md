<p align="center">
  <img src="assets/icons/rbw-256.png" width="160" alt="rbw">
</p>

<h1 align="center">rbw</h1>

<p align="center">
  An unofficial <a href="https://bitwarden.com/">Bitwarden</a> client for the
  command line, the terminal and the browser.
</p>

<p align="center">
  <a href="https://build.brkn.lol/badge/rbw"><img src="https://build.brkn.lol/badge/rbw.svg" alt="circus"></a>
</p>

Bitwarden's own CLI is stateless: you unlock it and pass session keys around
in environment variables. `rbw` instead keeps your keys in a background agent,
like `ssh-agent` or `gpg-agent`, so commands just work and lock again on a
timeout.

## Features

- **CLI and TUI** for logins, cards, identities, notes and SSH keys, with
  search, TOTP, attachments, archive and trash.
- **Multiple accounts and profiles**, including self-hosted Vaultwarden.
- **Browser extension** for Firefox and Chromium that talks to the same agent:
  autofill, passkeys, save prompts. See [browser/README.md](browser/README.md).
- **Passkeys** synced, shown and usable from the CLI and the browser.
- **Built-in SSH agent** for keys stored in the vault.
- **Backup, import and mirroring** between accounts, in rbw and Bitwarden
  formats, plus scheduled, unattended backups and mirrors (`rbw backup`,
  `rbw mirror`; NixOS module and container image, see
  [docs/auto.md](docs/auto.md)).
- **`rbw inject` and `rbw run`** to render templates and environment files
  with secrets.
- **Organizations and collections** management.
- **Account security**: change the master password, KDF settings or account
  key (`rbw security`), and native unlock via the desktop keyring with
  fingerprint confirmation or the Termux Android Keystore.
- **MCP server** (`rbw mcp`) so AI agents can search and edit the vault with
  secrets masked. See [docs/mcp.md](docs/mcp.md).
- **Home Assistant client** for explicit, policy-checked field reads over
  mutual TLS. See [docs/home-assistant.md](docs/home-assistant.md).
- **Home Manager module**.

## Install

```sh
cargo install --locked --git https://github.com/pschmitt/rbw
```

You also need [`pinentry`](https://www.gnupg.org/related_software/pinentry/)
for password prompts. Signed, attested release archives are described in
[docs/install.md](docs/install.md); for Nix, Home Manager and the browser
extension on NixOS see [docs/nix.md](docs/nix.md).

## Quick start

```sh
rbw config set email you@example.com
rbw config set baseUrl https://vault.example.com   # self-hosted only
rbw login
rbw sync
rbw get github          # password
rbw get --full github   # everything
rbw code github         # TOTP
rbw tui
```

Commands log in and unlock on demand; `rbw lock` locks, `rbw help` lists the
rest. On bitwarden.com, run `rbw register` first
([details](docs/usage.md#using-the-official-bitwarden-server)).

## Documentation

| Topic | |
|---|---|
| [Installation](docs/install.md) | Cargo and release verification |
| [Nix](docs/nix.md) | Flake, overlay, Home Manager module, browser setup |
| [Configuration](docs/configuration.md) | `config.yaml`, accounts, aliases, profiles |
| [Audit log](docs/audit-log.md) | Secret-free operation events and retention |
| [Usage](docs/usage.md) | Everyday commands, search, attachments, 2FA, `rbw security` |
| [Passkeys](docs/passkeys.md) | Counters and browser injection |
| [Organizations](docs/organizations.md) | `rbw org` and `rbw collection` |
| [Backup and restore](docs/backup.md) | `export`, `import`, file-backed vaults |
| [Mirroring](docs/mirror.md) | Copying vaults between accounts |
| [Unattended backups and mirrors](docs/auto.md) | `services.rbw` NixOS module and the `rbw-auto` container image |
| [Injection](docs/inject.md) | `rbw inject` and `rbw run` |
| [MCP server](docs/mcp.md) | `rbw mcp` for AI agents |
| [Local REST API](docs/serve.md) | `rbw serve` for scripts |
| [SSH agent](docs/ssh-agent.md) | Using vault SSH keys |
| [Remote field API](docs/remote-api.md) | Authenticated, per-field access for remote clients |
| [Home Assistant](docs/home-assistant.md) | Install the custom integration and use its async client API |
| [Termux](docs/termux.md) | Android Keystore unlock |
| [Desktop unlock](docs/desktop-unlock.md) | Secret Service and fingerprint confirmation |
| [Browser extension](browser/README.md) | Firefox and Chromium |
| [Browser integration](docs/browser.md) | Native messaging, passkeys and autofill in the extension |
| [Remote browser mode](docs/remote-browser.md) | The extension over a direct HTTPS connection |
| [Changelog](CHANGELOG.md) | |
