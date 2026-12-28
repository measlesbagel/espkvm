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
    in
    {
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

          # Pure Blood WASM console (/next) built with wasm32-unknown-unknown + Node ABI smoke test.
          kvm-console-wasm = pkgs.stdenvNoCC.mkDerivation {
            pname = "kvm-console-wasm";
            version = self.shortRev or self.dirtyShortRev or "dev";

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

              gzip -9 -n -c "$TMPDIR/next.wasm" > "$TMPDIR/next.wasm.gz"
              gzip -9 -n -c blood/kvm_console/web/next.html > "$TMPDIR/next.html.gz"
              node blood/kvm_console/test_wasm.mjs "$TMPDIR/next.wasm.gz"
              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall
              install -Dm644 "$TMPDIR/next.wasm" "$out/next.wasm"
              install -Dm644 "$TMPDIR/next.wasm.gz" "$out/next.wasm.gz"
              install -Dm644 "$TMPDIR/next.html.gz" "$out/next.html.gz"
              runHook postInstall
            '';
          };

          # Offline ESP32-P4 rev3 Ethernet firmware image (espkvm.bin + bootloader + partition table).
          espkvm-p4-eth-rev3 = pkgs.stdenvNoCC.mkDerivation {
            pname = "espkvm-p4-eth-rev3";
            version = self.shortRev or self.dirtyShortRev or "dev";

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
                -B build.eth_rev3 \
                -D SDKCONFIG=build.eth_rev3/sdkconfig \
                -D "SDKCONFIG_DEFAULTS=sdkconfig.defaults;boards/p4eth_rev3.defaults" \
                -D "PROJECT_VER=nix-${self.shortRev or self.dirtyShortRev or "dev"}" \
                build
              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall
              mkdir -p "$out/bootloader" "$out/partition_table"
              install -Dm644 build.eth_rev3/espkvm.bin "$out/espkvm.bin"
              install -Dm644 build.eth_rev3/espkvm.elf "$out/espkvm.elf"
              install -Dm644 build.eth_rev3/bootloader/bootloader.bin "$out/bootloader/bootloader.bin"
              install -Dm644 build.eth_rev3/partition_table/partition-table.bin "$out/partition_table/partition-table.bin"
              install -Dm644 build.eth_rev3/ota_data_initial.bin "$out/ota_data_initial.bin"
              install -Dm644 build.eth_rev3/flash_args "$out/flash_args"
              install -Dm644 build.eth_rev3/sdkconfig "$out/sdkconfig"
              install -Dm644 build.eth_rev3/project_description.json "$out/project_description.json"
              runHook postInstall
            '';
          };
        in
        {
          inherit kvm-console-wasm espkvm-p4-eth-rev3 cjsonDir bloodPkgCache;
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
          # Full Blood check + lint + 82 unit/property tests + all 6 C host integration suites.
          default = pkgs.stdenv.mkDerivation {
            pname = "espkvm-host-checks";
            version = self.shortRev or self.dirtyShortRev or "dev";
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
