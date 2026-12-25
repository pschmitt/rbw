{
  description = "Unofficial Bitwarden CLI";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    home-manager = {
      url = "github:nix-community/home-manager";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # Builds dependencies in their own derivation, so CI caches and hosts
    # reuse them instead of recompiling every crate on each rbw change.
    crane.url = "github:ipetkov/crane";
    # Prebuilt Rust with the aarch64-linux-android standard library for
    # rbw-termux; nixpkgs' Android cross set builds rustc from source.
    fenix = {
      url = "github:nix-community/fenix/monthly";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      home-manager,
      crane,
      fenix,
    }:
    let
      systems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-darwin"
        "x86_64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
      # Signing or changing a browser package must not rebuild the shared agent.
      rbwSource = nixpkgs.lib.fileset.toSource {
        root = ./.;
        fileset = nixpkgs.lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./src
          ./vendor
          ./bin
          # Agent protocol fixtures, read by test_protocol_fixtures.
          ./tests/protocol
          ./tests/fixtures
          ./assets/rbw.png
          ./LICENSE
          ./README.md
          ./CHANGELOG.md
        ];
      };
    in
    {
      circus.consumerBuilds.nixos-config = {
        repository = "pschmitt/nixos-config";
        ref = "main";
        input = "rbw";
        follows = [
          "nixpkgs"
          "home-manager"
        ];
        packages.aarch64-linux = [ "rbw" ];
      };

      # Expose both Linux architectures to Circus.
      hydraJobs = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system: {
        # The Android NDK used by rbw-termux only runs on x86_64 Linux.
        packages = builtins.removeAttrs self.packages.${system} (
          nixpkgs.lib.optional (system != "x86_64-linux") "rbw-termux"
        );
        checks = self.checks.${system} or { };
      });

      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          craneLib = crane.mkLib pkgs;
          # rbw's own version, normalized out of everything the dependency build
          # sees, so a release bump keeps that derivation (and its caches).
          inherit (cargoToml.package) version;
          depsLock = builtins.toFile "Cargo.lock" (
            builtins.replaceStrings
              [ "name = \"rbw\"\nversion = \"${version}\"" ]
              [ "name = \"rbw\"\nversion = \"0.0.0\"" ]
              (builtins.readFile ./Cargo.lock)
          );
          # Hashes of the git dependencies (tools/update-cargo-output-hashes.sh).
          # A git source without one makes crane call builtins.fetchGit during
          # evaluation, which restricted evaluation (Circus) refuses, so fail
          # here, naming it.
          outputHashes = import ./nix/cargo-output-hashes.nix;
          cargoLockToml = builtins.fromTOML (builtins.readFile ./Cargo.lock);
          gitSources = nixpkgs.lib.unique (
            nixpkgs.lib.filter (nixpkgs.lib.hasPrefix "git+") (map (p: p.source or "") cargoLockToml.package)
          );
          missingHashes = nixpkgs.lib.filter (source: !(outputHashes ? ${source})) gitSources;
          craneArgs = {
            pname = "rbw";
            inherit version;
            src = rbwSource;
            strictDeps = true;
            # Shared by both builds: vendored crates don't depend on rbw's version.
            cargoVendorDir =
              assert nixpkgs.lib.assertMsg (missingHashes == [ ]) ''
                nix/cargo-output-hashes.nix has no hash for these Cargo.lock sources:
                  ${nixpkgs.lib.concatStringsSep "\n  " missingHashes}
                Run tools/update-cargo-output-hashes.sh.
              '';
              craneLib.vendorCargoDeps {
                cargoLock = depsLock;
                inherit outputHashes;
              };
            # WebAuthn/FIDO2 2FA login; links libudev on Linux.
            cargoExtraArgs = "--locked --features fido2";
            nativeBuildInputs = pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.pkg-config ];
            buildInputs = pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
              pkgs.udev
              # Bluetooth LE for the hybrid passkey transport (bluer).
              pkgs.dbus
            ];
          };
          depsToml = builtins.toFile "Cargo.toml" (
            builtins.replaceStrings
              [ "name = \"rbw\"\nversion = \"${version}\"" ]
              [ "name = \"rbw\"\nversion = \"0.0.0\"" ]
              (builtins.readFile ./Cargo.toml)
          );
          # Built only from the normalized manifests (eval-time files) and stub
          # targets, unlike crane's mkDummySrc, which also copies the raw ones.
          depsSrc = pkgs.runCommand "rbw-deps-src" { } ''
            mkdir -p $out/src/bin/rbw $out/src/bin/rbw-agent $out/src/bin/rbw-browser $out/src/bin/rbw-unlockd
            cp ${depsToml} $out/Cargo.toml
            cp ${depsLock} $out/Cargo.lock
            cp -r ${./vendor} $out/vendor
            for bin in rbw rbw-agent rbw-browser rbw-unlockd; do
              echo 'fn main() {}' > $out/src/bin/$bin/main.rs
            done
            touch $out/src/lib.rs
          '';
          rbwDeps = craneLib.buildDepsOnly (
            # dummySrc replaces src; passing both makes crane warn.
            builtins.removeAttrs craneArgs [ "src" ]
            // {
              pname = "rbw-deps";
              version = "0";
              dummySrc = depsSrc;
            }
          );
          rbw = craneLib.buildPackage (
            craneArgs
            // {
              cargoArtifacts = rbwDeps;
              # The test suite still runs here, reusing the cached dependencies.
              doCheck = true;
              nativeCheckInputs = [ pkgs.python3 ];

              # lib.getExe needs it; without it nixpkgs warns on every eval.
              meta.mainProgram = "rbw";

              postInstall = ''
                install -Dm755 bin/git-credential-rbw -t "$out/bin"
                mkdir -p \
                  "$out/share/bash-completion/completions" \
                  "$out/share/fish/vendor_completions.d" \
                  "$out/share/zsh/site-functions"
                "$out/bin/rbw" completions bash \
                  > "$out/share/bash-completion/completions/rbw"
                "$out/bin/rbw" completions fish \
                  > "$out/share/fish/vendor_completions.d/rbw.fish"
                "$out/bin/rbw" completions zsh \
                  > "$out/share/zsh/site-functions/_rbw"
                # The hybrid passkey transport (rbw passkey hybrid) vendors an
                # MPL-2.0 library.
                install -Dm644 vendor/webauthn-authenticator-rs/LICENSE.md \
                  "$out/share/licenses/rbw/webauthn-authenticator-rs-MPL-2.0.txt"
                # The icon of desktop notifications and the GTK windows.
                install -Dm644 assets/rbw.png \
                  "$out/share/icons/hicolor/128x128/apps/rbw.png"
              '';
            }
          );

          rbwTermux =
            let
              # Same toolchain as TermuxPP's rbw-android: fenix's prebuilt Rust
              # and the NDK r27 clang as linker. nixpkgs' aarch64-android cross
              # set builds rustc from source, and with NDK 30 that fails
              # ("Unversioned target triples are not supported!").
              fenixPkgs = fenix.packages.${system};
              rustToolchain = fenixPkgs.combine [
                fenixPkgs.minimal.cargo
                fenixPkgs.minimal.rustc
                fenixPkgs.targets.aarch64-linux-android.latest.rust-std
              ];
              rustPlatform = pkgs.makeRustPlatform {
                cargo = rustToolchain;
                rustc = rustToolchain;
              };
              android =
                (import nixpkgs {
                  inherit system;
                  config = {
                    allowUnfree = true;
                    android_sdk.accept_license = true;
                  };
                }).androidenv.composeAndroidPackages
                  {
                    includeNDK = true;
                    ndkVersions = [ "27.2.12479018" ];
                    platformVersions = [ ];
                    buildToolsVersions = [ ];
                    includeEmulator = false;
                  };
              ndkToolchain = "${android.ndk-bundle}/libexec/android-sdk/ndk-bundle/toolchains/llvm/prebuilt/linux-x86_64";
              androidCc = "${ndkToolchain}/bin/aarch64-linux-android24-clang";
              androidRbw = rustPlatform.buildRustPackage {
                pname = "rbw";
                inherit (cargoToml.package) version;

                src = rbwSource;
                cargoLock = {
                  lockFile = ./Cargo.lock;
                  # buildRustPackage keys the hashes by "name-version".
                  outputHashes = builtins.listToAttrs (
                    map (p: {
                      name = "${p.name}-${p.version}";
                      value = outputHashes.${p.source};
                    }) (nixpkgs.lib.filter (p: nixpkgs.lib.hasPrefix "git+" (p.source or "")) cargoLockToml.package)
                  );
                };
                env = {
                  CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = androidCc;
                  # The build platform's strip cannot handle the Android target.
                  CARGO_PROFILE_RELEASE_STRIP = "symbols";
                  # Build scripts that compile C (aws-lc-sys) need the target compiler.
                  CC_aarch64_linux_android = androidCc;
                  AR_aarch64_linux_android = "${ndkToolchain}/bin/llvm-ar";
                  RUSTFLAGS = nixpkgs.lib.concatStringsSep " " [
                    "-C link-arg=-Wl,-z,max-page-size=16384"
                    "-C link-arg=-Wl,-z,common-page-size=16384"
                  ];
                };
                # buildRustPackage's hooks build and install for the host target.
                buildPhase = ''
                  runHook preBuild
                  # nixpkgs' cargo setup hook asks for a system AWS-LC, which
                  # the NDK doesn't have: build the bundled one.
                  export AWS_LC_SYS_USE_SYSTEM=0
                  # No clipboard feature: arboard has no Android backend.
                  cargo build --locked --offline --release --target aarch64-linux-android \
                    --no-default-features --bin rbw --bin rbw-agent
                  runHook postBuild
                '';
                doCheck = false;
                dontStrip = true;
                installPhase = ''
                  runHook preInstall
                  install -Dm755 target/aarch64-linux-android/release/rbw "$out/bin/rbw"
                  install -Dm755 target/aarch64-linux-android/release/rbw-agent "$out/bin/rbw-agent"
                  runHook postInstall
                '';
              };
            in
            pkgs.runCommand "rbw-termux-${cargoToml.package.version}"
              {
                passthru.termuxNative = {
                  abi = "android-bionic";
                  files = [
                    "bin/rbw"
                    "bin/rbw-agent"
                    "bin/git-credential-rbw"
                    "share/bash-completion/completions/rbw"
                    "share/fish/vendor_completions.d/rbw.fish"
                    "share/zsh/site-functions/_rbw"
                    "share/licenses/rbw/LICENSE"
                  ];
                  binaries = [
                    "bin/rbw"
                    "bin/rbw-agent"
                  ];
                  scripts = [ "bin/git-credential-rbw" ];
                  trees = [ ];
                };
                meta = {
                  description = "Termux-native Android/Bionic build of the pschmitt rbw fork";
                  mainProgram = "rbw";
                  # The derivation executes on the Linux builder; its declared
                  # payload is Android/Bionic and is described by termuxNative.
                  platforms = pkgs.lib.platforms.linux;
                };
              }
              ''
                mkdir -p \
                  "$out/bin" \
                  "$out/share/bash-completion/completions" \
                  "$out/share/fish/vendor_completions.d" \
                  "$out/share/zsh/site-functions" \
                  "$out/share/licenses/rbw"
                install -m755 ${androidRbw}/bin/rbw "$out/bin/rbw"
                install -m755 ${androidRbw}/bin/rbw-agent "$out/bin/rbw-agent"
                sed '1c#!/data/data/com.termux/files/usr/bin/sh' \
                  ${rbw}/bin/git-credential-rbw > "$out/bin/git-credential-rbw"
                chmod 755 "$out/bin/git-credential-rbw"
                install -m644 ${rbw}/share/bash-completion/completions/rbw \
                  "$out/share/bash-completion/completions/rbw"
                install -m644 ${rbw}/share/fish/vendor_completions.d/rbw.fish \
                  "$out/share/fish/vendor_completions.d/rbw.fish"
                install -m644 ${rbw}/share/zsh/site-functions/_rbw \
                  "$out/share/zsh/site-functions/_rbw"
                install -m644 ${self}/LICENSE \
                  "$out/share/licenses/rbw/LICENSE"
              '';
        in
        {
          inherit rbw;

          # This output is built on Linux by Nix's Android cross set. Its
          # metadata describes files for the Termux bundle exporter, which
          # strips store paths and installs the files under the Termux prefix.
          default = rbw;
        }
        // (import ./nix/browser.nix { inherit pkgs rbw; })
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          rbw-gtk = craneLib.buildPackage (
            craneArgs
            // {
              pname = "rbw-gtk";
              cargoExtraArgs = "--locked --features fido2,gtk-ui";
              nativeBuildInputs = craneArgs.nativeBuildInputs ++ [ pkgs.wrapGAppsHook4 ];
              buildInputs = craneArgs.buildInputs ++ [ pkgs.gtk4 ];
              doCheck = true;
              nativeCheckInputs = [ pkgs.python3 ];
              postInstall = rbw.postInstall + ''
                install -Dm644 ${
                  pkgs.makeDesktopItem {
                    name = "org.rbw.Unlock";
                    desktopName = "Unlock rbw";
                    exec = "rbw unlock --ui gtk";
                    icon = "rbw";
                    categories = [
                      "Utility"
                      "Security"
                    ];
                    terminal = false;
                  }
                }/share/applications/org.rbw.Unlock.desktop "$out/share/applications/org.rbw.Unlock.desktop"
                install -Dm644 ${
                  pkgs.makeDesktopItem {
                    name = "org.rbw.PasskeyRemote";
                    desktopName = "Passkey via QR code";
                    comment = "Sign in or create a passkey on another device: hold its QR code up to the camera and approve with rbw";
                    exec = "rbw passkey remote --camera --ui gtk";
                    icon = "rbw";
                    categories = [
                      "Utility"
                      "Security"
                    ];
                    keywords = [
                      "passkey"
                      "webauthn"
                      "qr"
                      "hybrid"
                      "sign in"
                      "create"
                    ];
                    terminal = false;
                  }
                }/share/applications/org.rbw.PasskeyRemote.desktop "$out/share/applications/org.rbw.PasskeyRemote.desktop"
              '';
            }
          );
          rbw-termux = rbwTermux;
        }
      );

      overlays.default = final: _prev: {
        rbw = self.packages.${final.stdenv.hostPlatform.system}.default;
      };

      homeManagerModules.default = import ./nix/hm-module.nix { inherit self; };

      nixosModules = {
        default = import ./nix/nixos-module.nix { inherit self; };
        # Unattended backups and mirrors (`services.rbw.*`); was rbw-auto.
        auto = import ./nix/services-module.nix { inherit self; };
        # pcscd with vpcd for rbw-agent's virtual OpenPGP cards.
        gpg-card = import ./nix/gpg-card-module.nix { inherit self; };
      };

      # Smoke test: build a minimal home-manager configuration exercising
      # `programs.rbw`, and assert the rendered `config.yaml`
      # matches what we expect (field naming, kebab-case `unlock` enum,
      # `accounts` attrsOf->list conversion, null-stripping, and a `file`
      # secretRef staying an unresolved `{file: ...}` reference rather than
      # being read). The module renders this purely from `cfg.settings` at
      # eval time (`renderedConfigFile`, exposed as an internal option for
      # exactly this reason) -- unlike the old `_secret`-marker convention
      # this replaced, nothing here needs a `home.activation` script or a
      # secret to actually exist on disk, so the check just reads the
      # rendered store path directly.
      checks = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          mkHm =
            rbw: extra:
            home-manager.lib.homeManagerConfiguration {
              inherit pkgs;
              modules = [
                self.homeManagerModules.default
                {
                  home = {
                    username = "rbw-test";
                    homeDirectory = "/build/rbw-test";
                    stateVersion = "24.05";
                  };
                  programs.rbw = rbw;
                }
                extra
              ];
            };
          rbwConfig = {
            enable = true;
            sshAgent.enable = true;
            gpgCard.enable = true;
            mcp = {
              enable = true;
              readOnly = true;
            };
            settings = {
              pinentry.command = "pinentry-gtk2";
              agent.lockTimeout = 120;
              sshAgent.keys = [ "github" ];
              unlockUi = "auto";
              unlockNoEcho = false;
              tui.keys.copyPassword = [ ];
              primaryAccount = "personal";
              accounts.personal = {
                email = "me@example.com";
                baseUrl.file = "/run/secrets/rbw-base-url";
                unlock.files.passwordFile = "\${CREDENTIALS_DIRECTORY}/password";
              };
            };
          };
          hm = mkHm rbwConfig { };
          # rbw's cards next to the user's own GnuPG setup: scdaemon goes
          # through pcscd, and their gpg-agent stays configured as it is.
          hmGpg = mkHm rbwConfig {
            programs.gpg = {
              enable = true;
              homedir = "/build/rbw-test/.config/gnupg";
            };
            services.gpg-agent = {
              enable = true;
              enableSshSupport = true;
              defaultCacheTtl = 600;
            };
          };
          renderedConfigFile = hm.config.programs.rbw.renderedConfigFile;
          mcpArgs = hm.config.programs.mcp.servers.rbw.args;
          profileRbw = "${hm.config.home.profileDirectory}/bin/rbw";
          expected =
            builtins.toJSON {
              agent = {
                syncInterval = 3600;
                lockTimeout = 120;
              };
              api = {
                enabled = false;
                hostname = "localhost";
                listen = "127.0.0.1:24871";
                clientCertificateDays = 365;
              };
              audit = {
                enabled = true;
                retentionDays = 15;
              };
              upgrade.autoRestart = false;
              upgrade.lockOnChange = false;
              sshAgent.keys = [ "github" ];
              gpgCard.enable = true;
              pinentry = {
                command = "pinentry-gtk2";
                timeout = 300;
              };
              unlockUi = "auto";
              unlockNoEcho = false;
              unlockFingerprint = "auto";
              unlockHideFingerprintNotice = false;
              primaryAccount = "personal";
              accounts = [
                {
                  name = "personal";
                  email = "me@example.com";
                  baseUrl.file = "/run/secrets/rbw-base-url";
                  unlock = {
                    policy = "on-demand";
                    files.passwordFile = "\${CREDENTIALS_DIRECTORY}/password";
                  };
                }
              ];
              tui = {
                keys.copyPassword = [ ];
                lockTimeout = 0;
              };
              hide = {
                archived = true;
                trashed = true;
              };
              features = {
                passkeySkipPasswordField = true;
                sshAgentPresentField = true;
                fieldRefs = true;
                follows = true;
                links = true;
                tags = true;
                icon = true;
                sshCertificate = true;
                sshBookmarks = true;
                passkeyPrf = true;
                gpgKey = true;
                environment = true;
                keyguardCompat = {
                  enabled = true;
                  links = true;
                  tags = true;
                  icon = true;
                  sshCertificate = true;
                  sshBookmarks = true;
                  passkeyPrf = true;
                  gpgKey = true;
                  environment = true;
                };
              };
              passkeyCounter = false;
              passkeyRemoteSkipPassword = false;
              clipboard = "auto";
              clipboardClearAfter = 30;
              redact = false;
              defaultUriMatch = "domain";
            }
            + "\n";
        in
        {
          hm-module-config-yaml =
            pkgs.runCommand "rbw-hm-module-check"
              {
                nativeBuildInputs = [ pkgs.jq ];
              }
              ''
                jq . '${renderedConfigFile}' > actual.json
                jq . > expected.json <<'EXPECTED_EOF'
                ${expected}
                EXPECTED_EOF
                diff -u expected.json actual.json
                touch "$out"
              '';
          hm-module-mcp =
            assert
              mcpArgs == [
                "mcp"
                "--timeout"
                "120"
                "--cli"
                profileRbw
                "--read-only"
              ]
              && hm.config.programs.mcp.servers.rbw.command == profileRbw;
            pkgs.runCommand "rbw-hm-module-mcp-check" { } "touch $out";
          hm-module-agents =
            assert
              hm.config.home.sessionVariables.SSH_AUTH_SOCK == "$XDG_RUNTIME_DIR/rbw/ssh-agent-socket"
              && hmGpg.config.programs.rbw.settings.gpgCard.enable
              && hmGpg.config.programs.gpg.scdaemonSettings.disable-ccid
              && hmGpg.config.services.gpg-agent.enable
              && hmGpg.config.services.gpg-agent.defaultCacheTtl == 600;
            pkgs.runCommand "rbw-hm-module-agents-check" { } "touch $out";
        }
        // {
          inherit (self.packages.${system}) browser-daemon-extension;
        }
        // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          # Evaluates a NixOS system with a backup and a mirror and checks the
          # units it renders: rbw runs directly, credentials come in through
          # LoadCredential and never through the store.
          nixos-module-auto =
            let
              nixos = nixpkgs.lib.nixosSystem {
                inherit system;
                modules = [
                  self.nixosModules.auto
                  {
                    services.rbw = {
                      accounts = {
                        smoke-source = {
                          email = "source@example.invalid";
                          passwordFile = "/run/secrets/source-password";
                          totpSecretFile = "/run/secrets/source-totp";
                        };
                        smoke-dest = {
                          email = "dest@example.invalid";
                          baseUrl = "https://vault.example.invalid";
                          passwordFile = "/run/secrets/dest-password";
                        };
                      };
                      backups.smoke = {
                        account = "smoke-source";
                        passphraseFile = "/run/secrets/passphrase";
                      };
                      backups.other.account = "smoke-source";
                      mirror = {
                        enable = true;
                        from = "smoke-source";
                        to = "smoke-dest";
                        collections = {
                          org = "Smoke";
                          names = [ "Personal vault" ];
                        };
                      };
                    };
                    boot.loader.grub.enable = false;
                    fileSystems."/" = {
                      device = "none";
                      fsType = "tmpfs";
                    };
                    system.stateVersion = "24.05";
                  }
                ];
              };
              rbwBin = builtins.unsafeDiscardStringContext "${self.packages.${system}.default}/bin/rbw";
              backup = nixos.config.systemd.services.rbw-backup-smoke.serviceConfig;
              mirror = nixos.config.systemd.services.rbw-mirror.serviceConfig;
              strip = builtins.unsafeDiscardStringContext;
              hasInfix = nixpkgs.lib.hasInfix;
            in
            assert hasInfix "${rbwBin} --account smoke-source backup" (strip backup.ExecStart);
            assert hasInfix "--passphrase-file %d/rbw-backup-passphrase" (strip backup.ExecStart);
            assert builtins.elem "rbw-smoke-source-password:/run/secrets/source-password" backup.LoadCredential;
            assert builtins.elem "rbw-smoke-source-totp:/run/secrets/source-totp" mirror.LoadCredential;
            assert builtins.elem "rbw-smoke-dest-password:/run/secrets/dest-password" mirror.LoadCredential;
            # Each backup job is cut off from the other's directory.
            assert backup.InaccessiblePaths == [ "-/var/lib/rbw-backup/other" ];
            assert backup.PrivateUsers && mirror.PrivateUsers;
            assert hasInfix "${rbwBin} mirror --config" (strip mirror.ExecStart);
            pkgs.runCommand "rbw-auto-nixos-module-check" { } "touch $out";

          # Evaluates (without building rbw) a NixOS system enabling
          # `services.rbw-unlockd` and checks the units it renders.
          nixos-module-unlockd =
            let
              nixos = nixpkgs.lib.nixosSystem {
                inherit system;
                modules = [
                  self.nixosModules.default
                  {
                    services.rbw-unlockd.enable = true;
                    boot.loader.grub.enable = false;
                    fileSystems."/" = {
                      device = "none";
                      fsType = "tmpfs";
                    };
                    system.stateVersion = "24.05";
                  }
                ];
              };
              inherit (nixos.config.systemd) services sockets;
              execStart = builtins.unsafeDiscardStringContext services.rbw-unlockd.serviceConfig.ExecStart;
              listen = builtins.concatStringsSep " " sockets.rbw-unlockd.listenStreams;
            in
            pkgs.runCommand "rbw-nixos-module-check" { } ''
              [[ ${nixpkgs.lib.escapeShellArg execStart} == */bin/rbw-unlockd ]]
              [[ ${nixpkgs.lib.escapeShellArg listen} == /run/rbw-unlockd.sock ]]
              [[ ${nixpkgs.lib.boolToString nixos.config.services.fprintd.enable} == true ]]
              touch "$out"
            '';

          # Evaluates a NixOS system with three cards: pcscd gets two vpcd
          # readers, connecting to rbw-agent on 127.0.0.1 from port 35963.
          nixos-module-gpg-card =
            let
              nixos = nixpkgs.lib.nixosSystem {
                inherit system;
                modules = [
                  self.nixosModules.gpg-card
                  {
                    programs.rbw.gpgCard = {
                      enable = true;
                      cards = 3;
                    };
                    boot.loader.grub.enable = false;
                    fileSystems."/" = {
                      device = "none";
                      fsType = "tmpfs";
                    };
                    system.stateVersion = "24.05";
                  }
                ];
              };
              readers = map builtins.unsafeDiscardStringContext nixos.config.services.pcscd.readerConfigs;
              hasInfix = nixpkgs.lib.hasInfix;
            in
            assert nixos.config.services.pcscd.enable;
            assert builtins.length readers == 2;
            assert hasInfix "DEVICENAME 127.0.0.1:35963" (builtins.elemAt readers 0);
            assert hasInfix "CHANNELID 35965" (builtins.elemAt readers 1);
            assert hasInfix "libifdvpcd.so" (builtins.elemAt readers 0);
            pkgs.runCommand "rbw-gpg-card-nixos-module-check" { } "touch $out";
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          # Everything `cargo build --all-features` and `cargo test` need (the
          # GTK unlock UI, FIDO2, Python for the strict TLS test), plus the
          # repo's lint tools and Node.js for the browser extension's lint
          # and tests (`npm ci && npm run lint` in `browser/`).
          default = pkgs.mkShell {
            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
              pkgs.gtk4
              pkgs.dbus
              pkgs.openssl
              pkgs.udev
            ];
            packages = [
              pkgs.just
              pkgs.python3
              pkgs.cargo
              pkgs.rustc
              pkgs.clippy
              pkgs.rustfmt
              pkgs.cargo-deny
              pkgs.nixfmt
              pkgs.statix
              pkgs.deadnix
              pkgs.nodejs
            ];
          };
          gtk = pkgs.mkShell {
            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = [
              pkgs.gtk4
              pkgs.openssl
              pkgs.udev
            ];
            packages = [
              pkgs.cargo
              pkgs.rustc
              pkgs.clippy
              pkgs.rustfmt
              pkgs.binutils
            ];
          };
        }
      );
    };
}
