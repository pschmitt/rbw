# Home Manager module exposing rbw's `config.yaml` as declarative Nix
# options. Kept in sync with `src/config.rs` — every field of `Config` and
# `Account` there should have a corresponding option here.
#
# Parameterized over the flake's `self` so `package` can default to this
# flake's own build, mirroring `overlays.default` in `flake.nix`.
#
# Replaces Home Manager's own `programs.rbw` module (a thin installer with
# a freeform `settings` for the old `config.json`), which declares the same
# `enable`, `package` and `settings` options: it is disabled below, and
# `programs.rbw.declarative.*`, this module's old path, still works with a
# deprecation warning.
{ self }:
{
  config,
  lib,
  options,
  pkgs,
  ...
}:
let
  inherit (lib)
    mkEnableOption
    mkOption
    mkIf
    types
    ;

  cfg = config.programs.rbw;

  # Recursively drop `null` values from attrsets (including those nested
  # inside lists), so unset `Option<T>` fields are omitted from the
  # generated YAML instead of being written out as explicit `null` --
  # matching the `#[serde(skip_serializing_if = "Option::is_none")]"`
  # behavior of the corresponding fields in `src/config.rs`.
  filterNulls =
    v:
    if builtins.isAttrs v then
      let
        filtered = lib.filterAttrs (_: x: x != null) (lib.mapAttrs (_: filterNulls) v);
      in
      if filtered == { } then null else filtered
    else if builtins.isList v then
      if v == [ ] then null else map filterNulls v
    else
      v;

  isDefaultPasswordGen =
    pg:
    pg.length == null
    && !pg.noSymbols
    && !pg.onlyNumbers
    && !pg.nonconfusables
    && !pg.diceware
    && pg.uppercase == null
    && pg.lowercase == null
    && pg.numbers == null
    && pg.special == null
    && pg.minNumbers == null
    && pg.minSpecial == null
    && !pg.avoidAmbiguous
    && pg.words == null
    && pg.separator == null
    && !pg.capitalize
    && !pg.includeNumber;

  mkNullOrBool =
    description:
    mkOption {
      type = types.nullOr types.bool;
      default = null;
      inherit description;
    };

  mkNullOrStr =
    description:
    mkOption {
      type = types.nullOr types.str;
      default = null;
      inherit description;
    };

  # A `{ file = "/path/to/file"; }` marker: written into config.yaml
  # verbatim (never resolved by Nix or by home-manager) and read natively by
  # rbw itself at runtime -- see the `SecretString` type in `src/config.rs`
  # -- e.g. pointed at a sops-nix secret's `config.sops.secrets.<name>.path`.
  # Since only the *path* ever touches the Nix store, not the secret's
  # content, this is safe to render declaratively (see `config` below).
  secretRef = types.submodule {
    options.file = mkOption {
      type = types.either types.str types.path;
      description = ''
        Path to a file whose contents become this value at runtime (e.g. a
        sops-nix secret's `.path`), instead of being embedded directly in
        config.yaml.
      '';
    };
  };

  # Like `mkNullOrStr`, but also accepts a `secretRef` so the value can be
  # sourced from a file (e.g. a sops-nix secret) instead of being written
  # literally into the Nix store copy of rbw's configuration.
  mkNullOrStrOrSecret =
    description:
    mkOption {
      type = types.nullOr (types.either types.str secretRef);
      default = null;
      inherit description;
    };

  mkNullOrPath =
    description:
    mkOption {
      type = types.nullOr types.path;
      default = null;
      inherit description;
    };

  mkNullOrInt =
    description:
    mkOption {
      type = types.nullOr types.ints.unsigned;
      default = null;
      inherit description;
    };

  # A single Bitwarden/Vaultwarden account. Mirrors `Account` in
  # `src/config.rs`. Keyed by attribute name in `settings.accounts`, which
  # doubles as the account's `name` field unless overridden.
  accountModule = types.submodule (
    { name, ... }:
    {
      options = {
        name = mkOption {
          type = types.str;
          default = name;
          description = ''
            Stable local identifier used by `--account` and the agent;
            unrelated to the email/server. Defaults to the attribute name.
          '';
        };
        email = mkNullOrStrOrSecret "The email address to log into this account with.";
        ssoId = mkNullOrStrOrSecret "The SSO organization ID for this account. Defaults to the regular login process if unset.";
        baseUrl = mkNullOrStrOrSecret "The URL of the Bitwarden/Vaultwarden server for this account. Defaults to the official Bitwarden server if unset.";
        identityUrl = mkNullOrStrOrSecret "The identity server URL for this account. Defaults to the `/identity` path on `baseUrl`, or the official server, if unset.";
        uiUrl = mkNullOrStrOrSecret "The vault UI URL for this account. Defaults to the official Bitwarden vault UI if unset.";
        notificationsUrl = mkNullOrStrOrSecret "The notifications server URL for this account. Defaults to the `/notifications` path on `baseUrl`, or the official server, if unset.";
        clientCertPath = mkNullOrPath "Path to a client certificate to present to the server for this account, if required.";
        # See `UnlockConfig` in `src/config.rs`.
        unlock = mkOption {
          type = types.submodule {
            options = {
              policy = mkOption {
                type = types.enum [
                  "always"
                  "never"
                  "on-demand"
                ];
                default = "on-demand";
                description = ''
                  Whether `list`/`search`/`get` should proactively unlock
                  this account (prompting as needed) when merging entries
                  across every configured account:

                  - `always`: always unlock this account for a merge, even
                    on a plain `rbw list` with no `--all`.
                  - `never`: never proactively unlock this account for a
                    merge, not even with `--all`; only included if already
                    unlocked.
                  - `on-demand` (default): included in a merge only if
                    already unlocked; `--all` unlocks it too.
                '';
              };
              # See `CredentialSource`.
              credentials = mkOption {
                type = types.nullOr (
                  types.submodule {
                    options = {
                      account = mkOption {
                        type = types.str;
                        description = ''
                          Name of the *other* configured account whose vault
                          holds this account's master password. Must not be
                          this account's own name, and must not form a cycle
                          with other accounts' `unlock.credentials`.
                        '';
                      };
                      item = mkOption {
                        type = types.nullOr types.str;
                        default = null;
                        description = ''
                          Optional name of the Login item in that account's
                          vault holding this account's master password
                          (matched the same way as an `rbw get NAME` lookup).
                          When unset, rbw tries to find a unique Login item
                          whose URI matches this account's server URL
                          instead.
                        '';
                      };
                    };
                  }
                );
                default = null;
                description = ''
                  Points at a Login item, in another configured account's
                  vault, that holds this account's master password. Used by
                  the agent's unlock flow to skip the pinentry prompt: the
                  source account is unlocked (recursively, if it itself has
                  `unlock.credentials` set), the named item is looked up in
                  its vault and its `password` field is used as this
                  account's master password. If `item` is unset, rbw tries
                  to find a unique URI match for this account's server URL
                  instead. Mirrors `Option<CredentialSource>` in
                  `src/config.rs`. Unset (`null`, the default) means this
                  account is unlocked normally via pinentry. See `rbw
                  account set
                  --credential-source-account/--credential-source-item`, or
                  the equivalent TUI accounts-panel action.
                '';
              };
              secretService = mkOption {
                type = types.nullOr (
                  types.submodule {
                    options = {
                      id = mkOption {
                        type = types.str;
                        description = "Opaque keyring item ID created by rbw security unlock enroll.";
                      };
                      fingerprint = mkOption {
                        type = types.bool;
                        default = false;
                        description = "Require fprintd confirmation before retrieving the credential. Only enforced with `broker`; otherwise any program running as the user can read the credential without a scan.";
                      };
                      store = mkOption {
                        type = types.nullOr (
                          types.enum [
                            "keyring"
                            "tpm2"
                            "file"
                          ]
                        );
                        default = null;
                        description = "Where the credential is saved: `keyring` (Secret Service; the default when `null`), `tpm2` (sealed with systemd-creds to the TPM) or `file` (unencrypted, owner-only).";
                      };
                      secureBoot = mkOption {
                        type = types.nullOr types.bool;
                        default = null;
                        description = "`tpm2` only: the credential is also bound to the Secure Boot state (PCR 7).";
                      };
                      broker = mkOption {
                        type = types.nullOr types.bool;
                        default = null;
                        description = "The rbw-unlockd system service (`services.rbw-unlockd` NixOS module) holds the credential and enforces the fingerprint.";
                      };
                    };
                  }
                );
                default = null;
                description = "Native desktop Secret Service unlock over D-Bus; requires a Secret Service provider and optionally the fprintd service.";
              };
              # See `FileUnlock` in `src/config.rs`.
              files = mkOption {
                type = types.nullOr (
                  types.submodule {
                    options = {
                      passwordFile = mkOption {
                        type = types.str;
                        example = "\${CREDENTIALS_DIRECTORY}/password";
                        description = "File holding the master password (trailing line breaks are dropped).";
                      };
                      totpSecretFile = mkOption {
                        type = types.nullOr types.str;
                        default = null;
                        description = "File holding the TOTP secret; a fresh code is generated for each login.";
                      };
                      clientIdFile = mkOption {
                        type = types.nullOr types.str;
                        default = null;
                        description = "File holding the personal API key's client id, for the first login to bitwarden.com (`rbw register`).";
                      };
                      clientSecretFile = mkOption {
                        type = types.nullOr types.str;
                        default = null;
                        description = "File holding the personal API key's client secret.";
                      };
                    };
                  }
                );
                default = null;
                description = ''
                  Unattended unlock from files, such as systemd credentials.
                  A leading `$CREDENTIALS_DIRECTORY` (or
                  `''${CREDENTIALS_DIRECTORY}`) in a path is replaced with
                  that environment variable. Paths are strings, so a secret
                  never enters the Nix store. Mirrors `FileUnlock` in
                  `src/config.rs`.
                '';
              };
              termux = mkOption {
                type = types.nullOr (
                  types.submodule {
                    options = {
                      file = mkOption {
                        type = types.path;
                        description = ''
                          Path to the encrypted master-password bundle
                          produced by `rbw security unlock enroll`.
                        '';
                      };
                      keyAlias = mkOption {
                        type = types.str;
                        description = ''
                          Android Keystore alias of the authentication-gated
                          signing key used to unlock this account.
                        '';
                      };
                      algorithm = mkOption {
                        type = types.str;
                        default = "SHA256withRSA";
                        description = ''
                          Termux Keystore signature algorithm, matching the
                          configured RSA or EC key.
                        '';
                      };
                    };
                  }
                );
                default = null;
                description = ''
                  Unlock this account using an authentication-gated Android
                  Keystore signing key through Termux. Mirrors
                  `TermuxKeystoreUnlock` in `src/config.rs`.
                '';
              };
            };
          };
          default = { };
          description = ''
            This account's unlock policy and (optionally) where its master
            password comes from. Mirrors `UnlockConfig` in `src/config.rs`.
          '';
        };
        # `color` in `src/config.rs`.
        color = mkOption {
          type = types.nullOr (types.strMatching "#[0-9a-fA-F]{6}");
          default = null;
          example = "#6d9cff";
          description = ''
            A `#rrggbb` color that tells this account's entries apart in the
            browser extension (badges in the list and item view). Unset means
            the extension picks a distinct default per account.
          '';
        };
        # See `ExcludeContext` in `src/config.rs`.
        excludeFrom = mkOption {
          type = types.listOf (
            types.enum [
              "list"
              "search"
              "get"
              "show"
              "code"
              "sync"
              "unlock"
              "tui"
              "all"
            ]
          );
          default = [ ];
          description = ''
            Hard opt-out: skip this account for the listed commands (even if
            unlocked, even with that command's own `--all`). `"all"` is a
            magic value equivalent to listing every other one. Still
            reachable via `--account <name>` directly (or, for `"tui"`, via
            `rbw tui --account <name>`) regardless of what it's excluded
            from.
          '';
        };
      };
    }
  );

  # Top-level `Config` fields from `src/config.rs`.
  settingsModule = types.submodule {
    options = {
      # ---- accounts --------------------------------------------------------
      accounts = mkOption {
        type = types.attrsOf accountModule;
        default = { };
        description = ''
          Configured Bitwarden/Vaultwarden accounts, keyed by account name
          (used as the account's `name` field unless overridden). Rendered
          to the YAML `accounts` array; note that array order in the
          rendered config follows attribute-name (alphabetical) order, so
          if `primaryAccount` is unset, the alphabetically-first account
          name becomes primary rather than any particular insertion order --
          set `primaryAccount` explicitly when configuring more than one
          account to avoid relying on this.
        '';
      };
      primaryAccount = mkNullOrStr ''
        Name of the primary account; defaults to the first account (see the
        `accounts` ordering caveat above) when unset.
      '';

      browser = {
        clients = mkOption {
          type = types.attrsOf (
            types.submodule {
              options = {
                browser = mkOption {
                  type = types.enum [
                    "firefox"
                    "chromium"
                  ];
                  description = "Native messaging identity format.";
                };
                extensions = mkOption {
                  type = types.listOf types.str;
                  default = [ ];
                  description = "Allowed extension IDs for this browser.";
                };
                executableRoots = mkOption {
                  type = types.listOf types.str;
                  default = [ ];
                  description = "Absolute executable paths or package directories allowed to launch the native bridge (Linux).";
                };
              };
            }
          );
          default = { };
          description = "Explicit native messaging allowlist. Empty denies all browser access; changes apply to every request.";
        };

        passkeyAaguid = mkOption {
          type = types.nullOr types.str;
          default = null;
          example = "00000000-0000-0000-0000-000000000000";
          description = ''
            AAGUID reported when the browser extension registers a passkey;
            sites use it to label the passkey. `null` uses Bitwarden's
            (`d548826e-79b4-db40-a3d8-11116f7e8349`), all zeros reports an
            anonymous authenticator.
          '';
        };

        fingerprintAutoStart = mkOption {
          type = types.nullOr types.bool;
          default = null;
          example = true;
          description = ''
            Start the fingerprint scan as soon as the browser extension popup
            opens on a locked account with fingerprint unlock enrolled
            (`rbw security unlock enroll --keyring --fingerprint`). `null`
            keeps rbw's default (off).
          '';
        };

        passkeyAssumeVerified = mkOption {
          type = types.nullOr types.bool;
          default = null;
          example = true;
          description = ''
            Treat an unlocked vault as WebAuthn user verification: passkey
            prompts of sites that require verification no longer ask for the
            master password. `null` keeps rbw's default (off).
          '';
        };

      };

      # ---- grouped global preferences ---------------------------------
      agent = mkOption {
        type = types.submodule {
          options = {
            syncInterval = mkOption {
              type = types.ints.unsigned;
              default = 3600;
              description = ''
                `rbw` automatically syncs the database at this many seconds
                while the agent is running. `0` disables this behavior.
              '';
            };
            lockTimeout = mkOption {
              type = types.ints.positive;
              default = 3600;
              description = ''
                Seconds to keep master keys in memory before requiring the
                password again.
              '';
            };
          };
        };
        default = { };
        description = "Agent synchronization and key-retention settings.";
      };
      api = mkOption {
        type = types.submodule {
          options = {
            enabled = mkOption {
              type = types.bool;
              default = false;
              description = ''
                Enable rbw's remote field API. This API uses TLS client
                certificates and listens only on the loopback interface by
                default. Set `listen` and `hostname` explicitly for remote
                clients.
              '';
            };
            listen = mkOption {
              type = types.either types.str (types.listOf types.str);
              default = "127.0.0.1:24871";
              description = ''
                TCP endpoints for the HTTPS field API. Each entry is an IP
                address and port or an interface in the form if:NAME:PORT.
              '';
            };
            hostname = mkOption {
              type = types.str;
              default = "localhost";
              description = "Primary DNS name or IP for the server certificate and advertised URL.";
            };
            browser = mkOption {
              type = types.nullOr (
                types.submodule {
                  options = {
                    port = mkOption {
                      type = types.port;
                      description = "Loopback port for the browser API behind an HTTPS reverse proxy.";
                    };
                    origin = mkOption {
                      type = types.str;
                      description = "Exact HTTPS origin served by the reverse proxy.";
                    };
                  };
                }
              );
              default = null;
              description = "Signed browser request listener.";
            };
            hostnameAliases = mkOption {
              type = types.listOf types.str;
              default = [ ];
              description = "Additional DNS names or IP addresses in the HTTPS server certificate.";
            };
            clientCertificateDays = mkOption {
              type = types.ints.between 1 3650;
              default = 365;
              description = ''
                Days a newly issued remote API client certificate stays valid.
                Existing certificates keep their validity; reissue one with
                `rbw api client reissue`.
              '';
            };
          };
        };
        default = { };
        description = "Authenticated remote field API settings.";
      };
      audit = mkOption {
        type = types.submodule {
          options = {
            enabled = mkOption {
              type = types.bool;
              default = true;
              description = "Record secret-free rbw operation metadata in a local audit log.";
            };
            retentionDays = mkOption {
              type = types.ints.between 1 3650;
              default = 15;
              description = "Number of calendar days to retain audit events (1–3650).";
            };
          };
        };
        default = { };
        description = "Local security audit log settings.";
      };
      upgrade = mkOption {
        type = types.submodule {
          options = {
            autoRestart = mkOption {
              type = types.bool;
              default = false;
              description = ''
                Replace a running rbw-agent that is older than rbw with the
                new rbw-agent, in place and keeping every account unlocked:
                on the next `rbw` command after an upgrade, and right away
                when Home Manager activates a new rbw.
              '';
            };
            lockOnChange = mkOption {
              type = types.bool;
              default = false;
              description = ''
                Paranoia: lock every account when rbw's binaries change under
                a running rbw-agent (an upgrade, or someone replacing them),
                or a client from another rbw build talks to it. A re-exec
                (`autoRestart`, `rbw agent restart`) then never keeps the
                keys either: unlock once after every upgrade.
              '';
            };
          };
        };
        default = { };
        description = "What happens to a running agent when rbw is upgraded.";
      };
      sshAgent = mkOption {
        type = types.submodule {
          options = {
            keys = mkOption {
              type = types.listOf types.str;
              default = [ ];
              example = [
                "github"
                "work-*"
              ];
              description = ''
                SSH key items the agent offers and signs with, by item name
                (`*` and `?` wildcards, case-insensitive) or item id. Empty,
                together with `folders` and `field`: every SSH key of the
                primary account is served.
              '';
            };
            folders = mkOption {
              type = types.listOf types.str;
              default = [ ];
              example = [ "SSH/active" ];
              description = ''
                Serve the SSH keys in these folders (names, `*` and `?`
                wildcards, case-insensitive).
              '';
            };
            field = mkNullOrStr ''
              Serve the SSH keys whose custom field of this name is exactly
              `true`. Any other value, or a field that fails to decrypt,
              leaves the key out. Deprecated: mark keys with the item field
              `dev.pschmitt.rbw.sshAgent.present` instead, which needs no
              config.
            '';
          };
        };
        default = { };
        description = ''
          Which SSH keys rbw-agent's ssh agent serves. A key is served when
          any of `keys`, `folders` or `field` selects it; with none of them
          set, every key is served. The item field
          `dev.pschmitt.rbw.sshAgent.present` decides before these.
        '';
      };
      gpgCard = mkOption {
        type = types.submodule {
          options = {
            enable = mkNullOrBool ''
              Offer each GPG key of the vault as a virtual OpenPGP card,
              which GnuPG's scdaemon uses through pcscd and vsmartcard's
              vpcd reader (see `docs/gpg.md`). Set by
              {option}`programs.rbw.gpgCard.enable`.
            '';
            port = mkNullOrInt ''
              The TCP port of vpcd's first slot (`CHANNELID` of its reader
              in pcscd's `reader.conf`; 35963 when unset). Card `i` is on
              `port + i`, on 127.0.0.1.
            '';
            cards = mkNullOrInt ''
              How many cards (vpcd slots, two per reader) to offer (2 when
              unset).
            '';
          };
        };
        default = { };
        description = "rbw-agent's virtual OpenPGP cards; see `docs/gpg.md`.";
      };
      unlockNoEcho = mkOption {
        type = types.bool;
        default = false;
        description = "Hide all password input feedback in integrated unlock dialogs.";
      };

      unlockFingerprint = mkOption {
        type = types.enum [
          "auto"
          "always"
          "never"
        ];
        default = "auto";
        description = ''
          Fingerprint scan policy of enrolled accounts. `auto` skips the scan
          in SSH sessions, where the reader is out of reach, and asks for the
          master password instead; `always` scans even over SSH; `never`
          never scans. `rbw unlock --no-fingerprint` and
          `RBW_NO_FINGERPRINT=1` skip it for one unlock.
        '';
      };

      unlockHideFingerprintNotice = mkOption {
        type = types.bool;
        default = false;
        description = "Hide the \"Fingerprint not configured.\" notice in integrated unlock dialogs.";
      };

      passkeyCounter = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Let `rbw passkey inject`/`assert` start tracking a signature counter
          on passkeys that have none (counter 0). Off keeps 0 as 0, as
          Bitwarden's own clients do; a tracking counter makes every client
          that does not increment it (Keyguard, Bitwarden mobile) look like a
          clone to the site. Passkeys that already carry a counter keep
          advancing it either way.
        '';
      };

      passkeyRemoteSkipPassword = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Do not ask for the master password before `rbw passkey remote`
          approves a sign-in on another device. Off: it asks every time,
          unless it had to unlock the vault for that run. Turn it on only when
          the vault staying unlocked is proof enough that you are the one
          starting the request.
        '';
      };

      hybridCamera = mkNullOrStr ''
        The camera `rbw passkey remote --camera` scans the QR code of another
        device with when no device is given (a V4L2 device such as
        `/dev/video0`; without this setting, `/dev/video0`).
      '';

      unlockUi = mkOption {
        type = types.enum [
          "auto"
          "terminal"
          "tui"
          "gtk"
          "pinentry"
        ];
        default = "auto";
        description = ''
          Unlock interface. GTK requires an rbw build with the gtk-ui
          feature. `tui` is the full-screen terminal interface: for
          `rbw passkey remote` the whole request in one screen, elsewhere the
          same as `terminal`.
        '';
      };

      pinentry = mkOption {
        type = types.submodule {
          options = {
            command = mkOption {
              type = types.str;
              default = "pinentry";
              description = "The pinentry executable to use.";
            };
            timeout = mkOption {
              type = types.ints.unsigned;
              default = 300;
              description = ''
                Seconds pinentry waits before giving up. `0` disables the
                timeout and makes pinentry wait forever.
              '';
            };
          };
        };
        default = { };
        description = "Pinentry command and timeout settings.";
      };
      fzf = mkOption {
        type = types.submodule {
          options = {
            enabled = mkOption {
              type = types.nullOr types.bool;
              default = null;
              description = ''
                Pick among several matching entries with fzf even without
                `--fzf`, when rbw runs on a terminal.
              '';
            };
            options = mkNullOrStr ''
              Extra fzf options for the `--fzf` picker, applied after rbw's
              defaults. `RBW_FZF_OPTS` overrides this value at runtime.
            '';
          };
        };
        default = { };
        description = "Settings for the `--fzf` entry picker.";
      };
      termux = mkOption {
        type = types.submodule {
          options.keyAlias = mkNullOrStr ''
            Default Android Keystore alias for `rbw security unlock enroll` and other
            native Termux unlock operations. `RBW_TERMUX_KEY_ALIAS` overrides
            this value at runtime.
          '';
        };
        default = { };
        description = "Global Termux Keystore settings.";
      };
      tui = mkOption {
        type = types.submodule {
          options = {
            keys = mkOption {
              type = types.attrsOf (types.listOf types.str);
              default = { };
              description = ''
                TUI keybinding overrides, keyed by camelCase action names
                such as `forceQuit` and `copyPassword`.
              '';
            };
            lockTimeout = mkOption {
              type = types.ints.unsigned;
              default = 0;
              description = ''
                Seconds of inactivity before the TUI locks. Zero disables
                the timeout; `rbw tui --screen-lock-timeout` overrides it.
              '';
            };
          };
        };
        default = { };
        description = "TUI keybindings and inactivity-lock settings.";
      };
      hide = mkOption {
        type = types.submodule {
          options = {
            archived = mkOption {
              type = types.bool;
              default = true;
              description = "Hide archived entries by default.";
            };
            trashed = mkOption {
              type = types.bool;
              default = true;
              description = "Hide trashed entries by default.";
            };
          };
        };
        default = { };
        description = "Default visibility settings for archived and trashed entries.";
      };
      features = mkOption {
        type = types.submodule {
          options =
            let
              feature =
                description:
                mkOption {
                  type = types.bool;
                  default = true;
                  inherit description;
                };
            in
            {
              passkeySkipPasswordField = feature ''
                Honour the item field `dev.pschmitt.rbw.passkey.skipPassword`:
                use (or create) that item's passkeys without the master
                password, also when the site requires user verification.
              '';
              sshAgentPresentField = feature ''
                Honour the item field `dev.pschmitt.rbw.sshAgent.present` on SSH
                keys: `true` always offers the key, `false` never; once any key
                says `true`, only those are offered.
              '';
              fieldRefs = feature ''
                Follow references: `<field>.ref` of one of rbw's item fields
                gives its value as `#field` (a custom field of the same item)
                or `ITEM#field` (of another item).
              '';
              follows = feature ''
                Honour `dev.pschmitt.rbw.follows` (and the old `rbw.follows`):
                copy a leader's new password to the entries that follow it,
                and allow `rbw follows set`.
              '';
              links = feature ''
                Honour and write item links: rbw's `dev.pschmitt.rbw.link.N`,
                and with `keyguardCompat` Keyguard's `keyguard.link.N`.
              '';
              tags = feature ''
                Tags: rbw's `dev.pschmitt.rbw.tag` fields (and Keyguard's `Tag`).
              '';
              icon = feature ''
                An item's icon: `dev.pschmitt.rbw.icon` (and Keyguard's
                `Custom Icon Name`).
              '';
              sshCertificate = feature ''
                An SSH key's certificate: `dev.pschmitt.rbw.ssh.certificate`
                (and Keyguard's `keyguard.ssh.certificate`).
              '';
              sshBookmarks = feature ''
                An SSH key's bookmarks: `dev.pschmitt.rbw.ssh.bookmark.<label>`
                (and Keyguard's text fields with an `ssh://` value).
              '';
              passkeyPrf = feature ''
                The PRF secrets of passkeys: `dev.pschmitt.rbw.passkey.prf` (and
                Keyguard's `keyguard.passkeys`).
              '';
              gpgKey = feature ''
                A GPG key in a secure note: `dev.pschmitt.rbw.gpg.*` (and
                Keyguard's `keyguard.gpg.*`).
              '';
              environment = feature ''
                An environment in a secure note: `dev.pschmitt.rbw.environment`
                (and Keyguard's `keyguard.environment`).
              '';
              keyguardCompat = mkOption {
                type = types.submodule {
                  options = {
                    enabled = feature "Honour and write Keyguard's custom fields at all.";
                    links = feature ''
                      Keyguard's item links, `keyguard.link.N` (also need
                      `features.links`).
                    '';
                    tags = feature "Keyguard's `Tag` fields (also needs `features.tags`).";
                    icon = feature "Keyguard's `Custom Icon Name` (also needs `features.icon`).";
                    sshCertificate = feature "Keyguard's `keyguard.ssh.certificate` (also needs `features.sshCertificate`).";
                    sshBookmarks = feature "Keyguard's SSH bookmarks (text fields with an `ssh://` value) (also needs `features.sshBookmarks`).";
                    passkeyPrf = feature "Keyguard's `keyguard.passkeys` (also needs `features.passkeyPrf`).";
                    gpgKey = feature "Keyguard's `keyguard.gpg.*` fields (also needs `features.gpgKey`).";
                    environment = feature "Keyguard's `keyguard.environment` (also needs `features.environment`).";
                  };
                };
                default = { };
                description = ''
                  Keyguard's custom fields: `enabled` switches all of them off,
                  each other option one field.
                '';
              };
            };
        };
        default = { };
        description = ''
          Features that can be switched off, such as each custom field rbw
          honours on items (see `docs/special-custom-fields.md`). All on by default.
        '';
      };
      clipboard = mkOption {
        type = types.enum [
          "auto"
          "system"
          "osc52"
        ];
        default = "auto";
        description = ''
          Which mechanism `-c`/`--clipboard` and the TUI's copy actions use
          to copy text: `system` copies via the system clipboard (X11/
          Wayland/macOS, through the `rbw-agent`); `osc52` writes an OSC 52
          terminal escape sequence to the controlling terminal instead,
          which works over SSH and in terminals without display-server
          access, provided the terminal (or multiplexer) supports it;
          `auto` tries both and succeeds if either one does.
        '';
      };
      clipboardClearAfter = mkOption {
        type = types.ints.unsigned;
        default = 30;
        description = ''
          Seconds after which `rbw-agent` clears a value it copied to the
          system clipboard (`-c`, the TUI's copy actions, the browser
          extension's native copies), provided the clipboard still holds
          that value. It also clears it when the agent locks. `0` never
          clears. A value copied with OSC 52 can't be cleared.
        '';
      };
      redact = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Never show secret material: passwords, TOTP seeds and codes, card
          numbers and security codes, SSH private keys, passkey keys, hidden
          custom fields, identity numbers and notes are masked in `get`,
          `show`, `list`, `search`, `history` and the TUI, and the commands
          whose job is to hand out a secret (`code`, `inject`, `run`,
          `copy`, `export`, `edit`, ...) refuse to run. The same as always
          passing `--redact` (or setting `RBW_REDACT=1`).
        '';
      };
      # Mirrors `UriMatchDefault` in `src/config.rs`.
      defaultUriMatch = mkOption {
        type = types.enum [
          "domain"
          "base_domain"
          "host"
          "starts_with"
          "exact"
          "regular_expression"
          "never"
        ];
        default = "domain";
        description = ''
          Match type for login URIs that have none of their own, like
          Bitwarden's "Default URI match detection". `domain` is rbw's
          matching: the stored host and its subdomains. `base_domain` is
          Bitwarden's "Base domain": any host sharing the registrable domain
          (eTLD+1), so a login for `login.example.com` also matches
          `www.example.com`. URIs with their own match type keep it. The
          browser extension uses this default unless overridden in its
          settings.
        '';
      };
      # Mirrors `Vec<ItemAlias>` in `src/config.rs`.
      aliases = mkOption {
        type = types.listOf (
          types.submodule {
            options = {
              alias = mkOption {
                type = types.either types.str (types.listOf types.str);
                description = ''
                  The shortcut name(s) that resolve to `item`. Either a
                  single name or a list of names sharing the same target
                  (e.g. `[ "gpg" "gnupg" ]`).
                '';
              };
              account = mkNullOrStr ''
                Which configured account the item lives in. Unset,
                `"primary"`, and `"default"` all mean the primary account;
                any other value must name a configured account.
              '';
              item = mkOption {
                type = types.str;
                description = ''
                  Item name or UUID, matched the same way as an `rbw get
                  NAME` lookup.
                '';
              };
              field = mkNullOrStr ''
                Field to fetch instead of the item's default/primary value.
                A `--field` given on the command line overrides this.
              '';
              collection = mkNullOrStr ''
                Only match `item` within this collection (name or ID), same
                as `rbw get --collection`.
              '';
              org = mkNullOrStr ''
                Only match `item` within this organization (name or ID),
                same as `rbw get --org`.
              '';
            };
          }
        );
        default = [ ];
        description = ''
          Shortcut names for `rbw get`. E.g. `aliases = [{ alias = [ "gpg"
          "gnupg" ]; item = "GPG key"; field = "passphrase"; }];` makes both
          `rbw get gpg` and `rbw get gnupg` behave like `rbw get --field
          passphrase "GPG key"`. Only applies to a bare `rbw get NAME` with
          none of --user/--folder/--collection/--org set; pass `--no-alias`
          to disable resolution for a single invocation. Mirrors
          `ItemAlias` in `src/config.rs`.
        '';
      };
      # Mirrors `PasswordGenPolicy` in `src/config.rs`.
      passwordGen = mkOption {
        type = types.submodule {
          options = {
            length = mkNullOrInt ''
              Default password length for `rbw gen`/`rbw create --generate`
              when not overridden on the command line. Unset (`null`)
              leaves the built-in default length in place.
            '';
            noSymbols = mkOption {
              type = types.bool;
              default = false;
              description = ''
                Default `--no-symbols` behavior for `rbw gen`/`rbw create
                --generate` when not overridden on the command line.
              '';
            };
            onlyNumbers = mkOption {
              type = types.bool;
              default = false;
              description = ''
                Default `--only-numbers` behavior for `rbw gen`/`rbw create
                --generate` when not overridden on the command line.
              '';
            };
            nonconfusables = mkOption {
              type = types.bool;
              default = false;
              description = ''
                Default `--nonconfusables` behavior for `rbw gen`/`rbw
                create --generate` when not overridden on the command line.
              '';
            };
            diceware = mkOption {
              type = types.bool;
              default = false;
              description = ''
                Default `--diceware` behavior for `rbw
                gen`/`rbw create --generate` when not overridden on the
                command line. With it set, `length` is the number of words
                unless `words` is set.
              '';
            };
            uppercase = mkNullOrBool ''
              Include uppercase letters in generated passwords. Unset
              (`null`) means yes.
            '';
            lowercase = mkNullOrBool ''
              Include lowercase letters in generated passwords. Unset
              (`null`) means yes.
            '';
            numbers = mkNullOrBool ''
              Include digits in generated passwords. Unset (`null`) means
              yes.
            '';
            special = mkNullOrBool ''
              Include special characters in generated passwords. Unset
              (`null`) means yes.
            '';
            minNumbers = mkNullOrInt ''
              Minimum number of digits in a generated password. Unset
              (`null`) means 0.
            '';
            minSpecial = mkNullOrInt ''
              Minimum number of special characters in a generated
              password. Unset (`null`) means 0.
            '';
            avoidAmbiguous = mkOption {
              type = types.bool;
              default = false;
              description = ''
                Leave out ambiguous characters (`I`, `l`, `1`, `O`, `0`)
                from generated passwords.
              '';
            };
            words = mkNullOrInt ''
              Number of words in a generated passphrase. Unset (`null`)
              means `length` when `diceware` is set, else 6.
            '';
            separator = mkNullOrStr ''
              What goes between the words of a generated passphrase. Unset
              (`null`) means a space.
            '';
            capitalize = mkOption {
              type = types.bool;
              default = false;
              description = "Capitalize each word of a generated passphrase.";
            };
            includeNumber = mkOption {
              type = types.bool;
              default = false;
              description = "Add a digit to one word of a generated passphrase.";
            };
          };
        };
        default = { };
        description = ''
          Default password-generation policy (Bitwarden's generator
          options) for `rbw gen`, `rbw create --generate`, the TUI and the
          browser extension, used whenever a given flag isn't passed
          explicitly on the command line. Mirrors `PasswordGenPolicy` in
          `src/config.rs`. Also editable from the TUI's settings view.
        '';
      };
    };
  };
in
{
  disabledModules = [ "programs/rbw.nix" ];

  imports =
    map
      (
        path:
        lib.mkRenamedOptionModule
          (
            [
              "programs"
              "rbw"
              "declarative"
            ]
            ++ path
          )
          (
            [
              "programs"
              "rbw"
            ]
            ++ path
          )
      )
      [
        [ "enable" ]
        [ "package" ]
        [ "settings" ]
        [
          "mcp"
          "enable"
        ]
        [
          "mcp"
          "allowSecrets"
        ]
        [
          "mcp"
          "readOnly"
        ]
        [
          "mcp"
          "timeout"
        ]
      ];

  options.programs.rbw = {
    enable = mkEnableOption "rbw, the unofficial Bitwarden CLI, with a fully declarative config.yaml";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      description = "The rbw package to install.";
    };

    settings = mkOption {
      type = settingsModule;
      default = { };
      description = ''
        Contents of rbw's `config.yaml`, mirroring `Config` in
        `src/config.rs`. Written to
        `$XDG_CONFIG_HOME/rbw/config.yaml` (typically
        `~/.config/rbw/config.yaml`); unset (`null`) options are omitted
        from the generated file rather than written as explicit `null`.
      '';
    };

    mcp = {
      enable = mkEnableOption ''
        the `rbw mcp` Model Context Protocol server, registered as
        `programs.mcp.servers.rbw` so AI agents that use Home Manager's
        shared MCP configuration (Claude Code, Codex, ...) get vault tools.
        Secrets stay masked unless {option}`allowSecrets` is set
      '';

      allowSecrets = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Pass `--allow-secrets`: let the `get`, `history` and `code` tools
          return plain-text secrets when a call asks for them, and
          `generate` return passwords. Without it agents only ever see
          masked values and use secrets through `secret_to_file`.
        '';
      };

      readOnly = mkOption {
        type = types.bool;
        default = false;
        description = "Pass `--read-only`: only offer tools that don't change the vault.";
      };

      timeout = mkOption {
        type = types.ints.positive;
        default = 120;
        description = "Time limit in seconds for each rbw command a tool runs (`--timeout`).";
      };
    };

    sshAgent.enable = mkEnableOption ''
      rbw-agent's SSH agent for the session: sets `SSH_AUTH_SOCK` to its
      socket (`$XDG_RUNTIME_DIR/rbw/ssh-agent-socket`). Which keys it
      offers is {option}`programs.rbw.settings.sshAgent`. Your own
      `SSH_AUTH_SOCK` (gpg-agent's SSH support, say) still wins
    '';

    gpgCard.enable = mkEnableOption ''
      the vault's GPG keys for GnuPG, as virtual OpenPGP cards: sets
      {option}`programs.rbw.settings.gpgCard.enable`, and `disable-ccid` in
      {option}`programs.gpg.scdaemonSettings` so that scdaemon reads cards
      (the virtual ones and a YubiKey alike) through pcscd. gpg-agent and
      {option}`services.gpg-agent` stay as they are. pcscd with the vpcd
      reader is system configuration: see the NixOS module
      `nixosModules.gpg-card`
    '';

    renderedConfigFile = mkOption {
      type = types.path;
      internal = true;
      readOnly = true;
      description = ''
        Internal: the rendered config.yaml, as a Nix store path. Set by
        this module's own `config`; exposed only so the flake's smoke test
        can check the rendered content directly.
      '';
    };
  };

  config = mkIf cfg.enable (
    lib.mkMerge [
      (mkIf cfg.sshAgent.enable {
        # A default, so a gpg-agent with SSH support (or any other setting
        # of yours) wins instead of conflicting.
        home.sessionVariables.SSH_AUTH_SOCK = lib.mkDefault "$XDG_RUNTIME_DIR/rbw/ssh-agent-socket";
      })
      (mkIf cfg.gpgCard.enable {
        programs.rbw.settings.gpgCard.enable = lib.mkDefault true;
        programs.gpg.scdaemonSettings.disable-ccid = lib.mkDefault true;
      })
      (mkIf cfg.mcp.enable {
        assertions = [
          {
            assertion = options ? programs.mcp.servers;
            message = "programs.rbw.mcp needs a Home Manager with programs.mcp.";
          }
        ];
      })
      # Only set where Home Manager has `programs.mcp`; the assertion above
      # reports the rest.
      (lib.optionalAttrs (options ? programs.mcp.servers) {
        # Through the profile's bin/rbw, which an upgrade updates: an MCP
        # server lives as long as the agent session that started it, and a
        # store path would keep it on the rbw it started with.
        programs.mcp.servers.rbw = mkIf cfg.mcp.enable {
          command = "${config.home.profileDirectory}/bin/rbw";
          args = [
            "mcp"
            "--timeout"
            (toString cfg.mcp.timeout)
            "--cli"
            "${config.home.profileDirectory}/bin/rbw"
          ]
          ++ lib.optional cfg.mcp.allowSecrets "--allow-secrets"
          ++ lib.optional cfg.mcp.readOnly "--read-only";
        };
      })
      (
        let
          filtered = filterNulls (
            cfg.settings
            // {
              accounts = lib.attrValues cfg.settings.accounts;
              passwordGen =
                if isDefaultPasswordGen cfg.settings.passwordGen then null else cfg.settings.passwordGen;
            }
          );
          # An empty list of keys means something here: it unbinds the action.
          rendered =
            filtered
            // lib.optionalAttrs (cfg.settings.tui.keys != { }) {
              tui = (filtered.tui or { }) // {
                inherit (cfg.settings.tui) keys;
              };
            };
          configFile = "${config.xdg.configHome}/rbw/config.yaml";
          # Plain JSON text -- valid YAML too, and rbw's `parse_config` accepts
          # either based on the file's extension -- so no yq/jq step is needed
          # to produce it. Any `secretRef` (`{ file = ...; }`) values in
          # `rendered` end up in this text completely unresolved: only the
          # *path* to a secret ever touches the Nix store, never the secret's
          # own content, so this is safe to build like any other derivation.
          renderedConfigFile = pkgs.writeText "rbw-config.json" (builtins.toJSON rendered);
        in
        {
          home.packages = [ cfg.package ];

          # Exposed (read-only) purely so the flake's smoke test can check the
          # rendered content without re-implementing the `rendered` expression.
          programs.rbw.renderedConfigFile = renderedConfigFile;

          # Copies the rendered file out of the read-only Nix store into a real,
          # writable one -- `rbw config set`/`config edit`/`account add` (and
          # the TUI's "add account" flow) all rewrite config.yaml in place at
          # runtime, which a `xdg.configFile` symlink into the store wouldn't
          # allow. Since nothing above ever needs a secret to actually be
          # decrypted -- `renderedConfigFile` only ever holds `{ file = ...; }`
          # path references, resolved by rbw itself at the point it's actually
          # run -- this can run at any point in activation, including at boot
          # before the user's own sops-nix service exists, with no race to
          # guard against (contrast the old `_secret`-marker approach this
          # replaced, which had to bake the *resolved* secret value into
          # config.yaml during activation itself).
          home.activation = {
            rbw-config = lib.hm.dag.entryAfter [ "writeBoundary" ] ''
              $DRY_RUN_CMD mkdir -p "$(dirname '${configFile}')"
              $DRY_RUN_CMD install -m 0600 '${renderedConfigFile}' '${configFile}'
            '';

            # Hands a running older agent over to this rbw-agent, unlocked
            # (never stops, locks or starts one). Best effort: activation
            # carries on whatever happens.
            rbw-agent-upgrade = mkIf cfg.settings.upgrade.autoRestart (
              # The agent only takes an rbw-agent that a profile has: install
              # it there first.
              lib.hm.dag.entryAfter [ "rbw-config" "linkGeneration" "installPackages" ] ''
                XDG_RUNTIME_DIR="''${XDG_RUNTIME_DIR:-/run/user/$(id -u)}" \
                  $DRY_RUN_CMD ${pkgs.coreutils}/bin/timeout 30 \
                  ${cfg.package}/bin/rbw agent restart --if-outdated || true
              ''
            );
          };
        }
      )
    ]
  );
}
