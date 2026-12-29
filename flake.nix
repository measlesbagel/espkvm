{
  description = "ESP-KVM pure-Blood firmware (ESP32-P4 rev3) and Blood WASM console";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    blood-esp = {
      url = "git+file:///home/measles/Projects/blood-esp-lab/blood-esp?ref=esp-v0.0.25&shallow=1";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    esp-idf = {
      url = "git+https://github.com/espressif/esp-idf.git?ref=refs/tags/v6.1&submodules=1&shallow=1";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, blood-esp, esp-idf }:
    let
      systems = [ "x86_64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      fwVersion = nixpkgs.lib.trim (builtins.readFile ./VERSION);
      fwRev = self.shortRev or self.dirtyShortRev or "dev";
    in
    {
      nixosModules = {
        espkvm-ota-server = import ./nix/ota-server.nix;
        default = self.nixosModules.espkvm-ota-server;
      };

      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          lib = pkgs.lib;

          bloodEsp = blood-esp.packages.${system}.blood-esp;
          stdEsp = blood-esp.packages.${system}.std-esp;
          hostToolchain = blood-esp.packages.${system}.hostToolchain;

          idf = import ./nix/esp-idf.nix {
            inherit pkgs;
            espIdfSrc = esp-idf;
          };

          # Pinned DaveGamble/cJSON matching tools/fetch-cjson.sh (regular files only).
          cjsonDir = pkgs.runCommand "espkvm-cjson" { } ''
            mkdir -p "$out"
            cp "${
              pkgs.fetchurl {
                url = "https://raw.githubusercontent.com/DaveGamble/cJSON/b2890c8d76bbb64e710585ebc0a917196b9c67e7/cJSON.c";
                sha256 = "607e756460fa0de37d20a7a9181f2de29c97bfb7ce5a0e6c2f548243836cd852";
              }
            }" "$out/cJSON.c"
            cp "${
              pkgs.fetchurl {
                url = "https://raw.githubusercontent.com/DaveGamble/cJSON/b2890c8d76bbb64e710585ebc0a917196b9c67e7/cJSON.h";
                sha256 = "25b0145150d500498e4d209cec69c18c42cf818bffcc54690be3b895a2a16dee";
              }
            }" "$out/cJSON.h"
          '';

          # Offline Blood package cache seeded verbatim from blood-esp's pkg/{vt,ui/tokens}
          # matching blood/package.lock (anomalyco/blood v0.0.25).
          bloodPkgCache = pkgs.runCommand "espkvm-blood-pkg-cache" { } ''
            mkdir -p "$out"
            cp -r "${blood-esp}/pkg/vt" "$out/f3c0e16f75f96653b6a421ce145252570cd48ab735dbdc2043a8fa19fb6660ec"
            cp -r "${blood-esp}/pkg/ui/tokens" "$out/11e3b5231103b3a22b7a79e06893b488c899e4028f193fd193d4a3942bc6c4a6"
            printf '%s' '8560b8d624f78462d279b37e038d27abf81b3d73e37ce29ce210676f7b0abd3c' \
              > "$out/.git-8560b8d624f78462d279b37e038d27abf81b3d73e37ce29ce210676f7b0abd3c"
            printf '%s' 'dcf8f867d023892997ed5d4eb1f78d71e37c4e8abe971575df44b57e7b883e39' \
              > "$out/.git-dcf8f867d023892997ed5d4eb1f78d71e37c4e8abe971575df44b57e7b883e39"
            printf '%s' 'd08081635eaa9e800df76e4e123f2554cd7fba869c90592e55aeb1e3b10fa555' \
              > "$out/.tag-d08081635eaa9e800df76e4e123f2554cd7fba869c90592e55aeb1e3b10fa555"
            printf '99d2cb93252484b2b1acdd19848df411ddd1edebe8322cf28095ca99850c3af5\npkg/vt\n' \
              > "$out/.ws-99d2cb93252484b2b1acdd19848df411ddd1edebe8322cf28095ca99850c3af5"
            printf '9d33e78a755227726ac6ae1db2af1f757a0a66ddde912a5ad3c41a0ff6be7858\npkg/ui/tokens\n' \
              > "$out/.ws-9d33e78a755227726ac6ae1db2af1f757a0a66ddde912a5ad3c41a0ff6be7858"
          '';

          # Pure Blood WASM console (/next) built with wasm32-unknown-unknown + Node ABI & web tests.
          kvm-console-wasm = pkgs.stdenvNoCC.mkDerivation {
            pname = "kvm-console-wasm";
            version = "${fwVersion}-${fwRev}";

            src = lib.fileset.toSource {
              root = ./.;
              fileset = ./blood;
            };

            nativeBuildInputs = [
              bloodEsp
              hostToolchain
              pkgs.gzip
              pkgs.nodejs
              pkgs.coreutils
            ];

            dontConfigure = true;
            dontFixup = true;

            buildPhase = ''
              runHook preBuild
              export HOME="$TMPDIR/home"
              export XDG_CACHE_HOME="$TMPDIR/cache"
              mkdir -p "$HOME" "$XDG_CACHE_HOME"
              cp -r --no-preserve=mode "${bloodPkgCache}" "$TMPDIR/pkg-cache"
              export BLOOD_PKG_CACHE="$TMPDIR/pkg-cache"
              export BLOOD_STD_STORE="${stdEsp}"
              export BLOOD_WASM_LD="${hostToolchain}/bin/wasm-ld"
              unset BLOOD_CC

              (
                cd blood
                blood-esp build kvm_console \
                  --emit=cdylib \
                  --target=wasm32-unknown-unknown \
                  --release --opt=z \
                  -o "$TMPDIR/next.wasm"
              )

              node blood/kvm_console/web/assemble.mjs "$TMPDIR/next.html"
              gzip -9 -n -c "$TMPDIR/next.wasm" > "$TMPDIR/next.wasm.gz"
              gzip -9 -n -c "$TMPDIR/next.html" > "$TMPDIR/next.html.gz"
              node blood/kvm_console/test_wasm.mjs "$TMPDIR/next.wasm.gz"
              node blood/kvm_console/web/test_web.mjs "$TMPDIR/next.wasm.gz"
              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall
              install -Dm644 "$TMPDIR/next.wasm" "$out/next.wasm"
              install -Dm644 "$TMPDIR/next.wasm.gz" "$out/next.wasm.gz"
              install -Dm644 "$TMPDIR/next.html" "$out/next.html"
              install -Dm644 "$TMPDIR/next.html.gz" "$out/next.html.gz"
              runHook postInstall
            '';
          };

          mkFirmware = { board, defaults, buildDir }:
            pkgs.stdenvNoCC.mkDerivation {
              pname = "espkvm-${board}";
              version = "${fwVersion}-${fwRev}";

              src = self;

              nativeBuildInputs = [
                bloodEsp
                idf.idfPy
                idf.idfPython
                idf.esp-clang
                idf.riscv32-esp-elf
                pkgs.cmake
                pkgs.ninja
                pkgs.git
                pkgs.coreutils
              ];

              dontConfigure = true;
              dontFixup = true;

              buildPhase = ''
                runHook preBuild
                export HOME="$TMPDIR/home"
                export XDG_CACHE_HOME="$TMPDIR/cache"
                export IDF_TOOLS_PATH="$TMPDIR/idf-tools"
                mkdir -p "$HOME" "$XDG_CACHE_HOME" "$IDF_TOOLS_PATH"
                : > "$IDF_TOOLS_PATH/espidf.constraints.v6.1.txt"

                cp -r --no-preserve=mode "${bloodPkgCache}" "$TMPDIR/pkg-cache"
                export BLOOD="${bloodEsp}/bin/blood-esp"
                export BLOOD_STD_STORE="${stdEsp}"
                export BLOOD_CC="${idf.esp-clang}/bin/clang"
                export BLOOD_PKG_CACHE="$TMPDIR/pkg-cache"

                export IDF_PATH="${idf.idfPath}"
                export ESP_IDF_VERSION="6.1"
                export IDF_PYTHON_ENV_PATH="${idf.idfPython}"
                export ESP_ROM_ELF_DIR="${idf.esp-rom-elfs}"
                export IDF_SKIP_CHECK_SUBMODULES=1
                export IDF_COMPONENT_CHECK_NEW_VERSION=0
                export IDF_COMPONENT_OVERWRITE_MANAGED_COMPONENTS=0

                # Populate offline managed_components and Nix-built WASM console assets.
                rm -rf managed_components
                cp -r --no-preserve=mode "${idf.managedComponents}" managed_components
                chmod -R u+w components/kvm_web/assets
                cp -f "${kvm-console-wasm}/next.wasm.gz" components/kvm_web/assets/next.wasm.gz
                cp -f "${kvm-console-wasm}/next.html.gz" components/kvm_web/assets/next.html.gz

                idf.py \
                  -B "${buildDir}" \
                  -D "SDKCONFIG=${buildDir}/sdkconfig" \
                  -D "SDKCONFIG_DEFAULTS=${defaults}" \
                  -D "PROJECT_VER=${fwVersion}" \
                  build
                runHook postBuild
              '';

              installPhase = ''
                runHook preInstall
                mkdir -p "$out/bootloader" "$out/partition_table"
                install -Dm644 "${buildDir}/espkvm.bin" "$out/espkvm.bin"
                install -Dm644 "${buildDir}/espkvm.elf" "$out/espkvm.elf"
                install -Dm644 "${buildDir}/bootloader/bootloader.bin" "$out/bootloader/bootloader.bin"
                install -Dm644 "${buildDir}/partition_table/partition-table.bin" "$out/partition_table/partition-table.bin"
                install -Dm644 "${buildDir}/ota_data_initial.bin" "$out/ota_data_initial.bin"
                install -Dm644 "${buildDir}/flash_args" "$out/flash_args"
                install -Dm644 "${buildDir}/sdkconfig" "$out/sdkconfig"
                install -Dm644 "${buildDir}/project_description.json" "$out/project_description.json"
                runHook postInstall
              '';
            };

          # Offline ESP32-P4 rev3 Ethernet firmware image (espkvm.bin + bootloader + partition table).
          espkvm-p4-eth-rev3 = mkFirmware {
            board = "p4-eth-rev3";
            defaults = "sdkconfig.defaults;boards/p4eth_rev3.defaults";
            buildDir = "build.eth_rev3";
          };

          # Self-hosted OTA release tree (`firmware/<board>/{manifest.json,espkvm.bin}`)
          # with build-time size (< 512 B manifest, <= 4 MiB app slot) and SHA-256 checks.
          espkvm-ota-release = pkgs.runCommand "espkvm-ota-release-${fwVersion}" {
            nativeBuildInputs = [ pkgs.coreutils pkgs.python3 ];
          } ''
            board="p4-eth-rev3"
            dir="$out/firmware/$board"
            mkdir -p "$dir"
            cp "${espkvm-p4-eth-rev3}/espkvm.bin" "$dir/espkvm.bin"

            size=$(stat -c %s "$dir/espkvm.bin")
            sha=$(sha256sum "$dir/espkvm.bin" | awk '{print $1}')

            if [ "$size" -le 0 ] || [ "$size" -gt 4194304 ]; then
              echo "error: espkvm.bin size $size exceeds 4 MiB OTA slot limit" >&2
              exit 1
            fi

            python3 - "$dir/manifest.json" "${fwVersion}" "$board" "$size" "$sha" "${fwRev}" <<'PY'
import json, re, sys
out_path, version, board, size_s, sha, rev = sys.argv[1:]
if not re.fullmatch(r"v\.[0-9]+\.[0-9]+\.[0-9]+", version):
    raise SystemExit(f"error: VERSION {version!r} must match v.<maj>.<min>.<patch>")
manifest = {
    "version": version,
    "board": board,
    "file": "espkvm.bin",
    "size": int(size_s),
    "sha256": sha,
    "rev": rev,
}
payload = (json.dumps(manifest, separators=(",", ":")) + "\n").encode("ascii")
if len(payload) >= 512:
    raise SystemExit(f"error: manifest.json is {len(payload)} bytes (must be < 512 for device reader)")
with open(out_path, "wb") as fh:
    fh.write(payload)
PY
          '';

          # Declarative ESP-KVM fleet CLI (status, diff-settings, apply-settings, sync-oidc, ota).
          espkvm-fleet = pkgs.stdenvNoCC.mkDerivation {
            pname = "espkvm-fleet";
            version = "${fwVersion}-${fwRev}";
            src = lib.fileset.toSource {
              root = ./.;
              fileset = ./tools/espkvm-fleet.py;
            };
            nativeBuildInputs = [ pkgs.makeWrapper ];
            dontConfigure = true;
            dontBuild = true;
            installPhase = ''
              runHook preInstall
              install -Dm755 tools/espkvm-fleet.py "$out/libexec/espkvm-fleet.py"
              mkdir -p "$out/bin"
              makeWrapper "${pkgs.python3}/bin/python3" "$out/bin/espkvm-fleet" \
                --add-flags "$out/libexec/espkvm-fleet.py"
              runHook postInstall
            '';
            meta.mainProgram = "espkvm-fleet";
          };
        in
        {
          inherit
            kvm-console-wasm
            espkvm-p4-eth-rev3
            espkvm-ota-release
            espkvm-fleet
            cjsonDir
            bloodPkgCache
            ;
          default = espkvm-p4-eth-rev3;
        }
      );

      checks = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          selfPkgs = self.packages.${system};
          bloodEsp = blood-esp.packages.${system}.blood-esp;
          stdEsp = blood-esp.packages.${system}.std-esp;
        in
        {
          # Full Blood check + lint + unit/property tests + all 6 C host integration suites.
          default = pkgs.stdenv.mkDerivation {
            pname = "espkvm-host-checks";
            version = "${fwVersion}-${fwRev}";
            src = self;

            nativeBuildInputs = [
              bloodEsp
              pkgs.pkg-config
              pkgs.coreutils
            ];
            buildInputs = [ pkgs.openssl ];

            dontConfigure = true;
            dontInstall = true;

            buildPhase = ''
              runHook preBuild
              export HOME="$TMPDIR/home"
              export XDG_CACHE_HOME="$TMPDIR/cache"
              mkdir -p "$HOME" "$XDG_CACHE_HOME"
              cp -r --no-preserve=mode "${selfPkgs.bloodPkgCache}" "$TMPDIR/pkg-cache"
              export BLOOD="${bloodEsp}/bin/blood-esp"
              export BLOOD_STD_STORE="${stdEsp}"
              export BLOOD_PKG_CACHE="$TMPDIR/pkg-cache"
              export CJSON_DIR="${selfPkgs.cjsonDir}"
              unset BLOOD_CC

              sh ./components/kvm_config/test/run.sh
              touch "$out"
              runHook postBuild
            '';
          };

          kvm-console-wasm = selfPkgs.kvm-console-wasm;

          espkvm-fleet-tests = pkgs.runCommand "espkvm-fleet-tests" {
            nativeBuildInputs = [ pkgs.python3 ];
          } ''
            python3 -m unittest discover -s "${./tools}" -p 'test_*.py' -v
            touch "$out"
          '';
        }
      );

      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          selfPkgs = self.packages.${system};
          bloodEsp = blood-esp.packages.${system}.blood-esp;
          stdEsp = blood-esp.packages.${system}.std-esp;
          hostToolchain = blood-esp.packages.${system}.hostToolchain;
          idf = import ./nix/esp-idf.nix {
            inherit pkgs;
            espIdfSrc = esp-idf;
          };
        in
        {
          default = pkgs.mkShell {
            packages = [
              bloodEsp
              idf.idfPy
              idf.idfPython
              idf.esp-clang
              idf.riscv32-esp-elf
              selfPkgs.espkvm-fleet
              pkgs.python3
              pkgs.cmake
              pkgs.ninja
              pkgs.nodejs
              pkgs.gzip
              pkgs.openssl
              pkgs.pkg-config
              pkgs.git
              pkgs.ripgrep
            ];

            shellHook = ''
              export BLOOD="${bloodEsp}/bin/blood-esp"
              export BLOOD_STD_STORE="${stdEsp}"
              export BLOOD_WASM_LD="${hostToolchain}/bin/wasm-ld"
              export ESP_CLANG="${idf.esp-clang}/bin/clang"
              export BLOOD_CC="$ESP_CLANG"
              export IDF_PATH="${idf.idfPath}"
              export ESP_IDF_VERSION="6.1"
              export IDF_PYTHON_ENV_PATH="${idf.idfPython}"
              export IDF_TOOLS_PATH="${idf.idfToolsDir}"
              export ESP_ROM_ELF_DIR="${idf.esp-rom-elfs}"
              export IDF_SKIP_CHECK_SUBMODULES=1
              export IDF_COMPONENT_CHECK_NEW_VERSION=0
              export CJSON_DIR="${selfPkgs.cjsonDir}"
            '';
          };
        }
      );
    };
}
