{ pkgs, espIdfSrc }:
let
  lib = pkgs.lib;
  pyPkgs = pkgs.python3Packages;

  mkWheel =
    {
      pname,
      version,
      url,
      sha256,
      dependencies ? [ ],
    }:
    pyPkgs.buildPythonPackage {
      inherit pname version dependencies;
      format = "wheel";
      src = pkgs.fetchurl { inherit url sha256; };
      doCheck = false;
      dontCheckRuntimeDeps = true;
    };

  esp-pylib = mkWheel {
    pname = "esp-pylib";
    version = "1.2.1";
    url = "https://files.pythonhosted.org/packages/73/9b/7ecb4bf9b563431aa9c0b5f3579b57d1f6d2a9903f5c1f2d951d977561bf/esp_pylib-1.2.1-py3-none-any.whl";
    sha256 = "fb05017676200e38dc182013c994e62d9088d377081c88562e14a2f5aaae6456";
  };

  reedsolo = mkWheel {
    pname = "reedsolo";
    version = "1.7.0";
    url = "https://files.pythonhosted.org/packages/09/19/1bb346c0e581557c88946d2bb979b2bee8992e72314cfb418b5440e383db/reedsolo-1.7.0-py3-none-any.whl";
    sha256 = "2b6a3e402a1ee3e1eea3f932f81e6c0b7bbc615588074dca1dbbcdeb055002bd";
  };

  esptool = pyPkgs.buildPythonPackage {
    pname = "esptool";
    version = "5.7.0";
    pyproject = true;
    src = pkgs.fetchurl {
      url = "https://files.pythonhosted.org/packages/5d/73/0b88aaf4e40cd8a18294ac79fe7cbc8730c027f2567dd324d954a814df38/esptool-5.7.0.tar.gz";
      sha256 = "cc5e66bfa7e0e01ac814c12618abf56e2d793d92827820f65755c6c128034da5";
    };
    build-system = [ pyPkgs.setuptools ];
    dependencies = [
      pyPkgs.bitstring
      pyPkgs.cryptography
      pyPkgs.pyserial
      reedsolo
      pyPkgs.intelhex
      pyPkgs.pyyaml
      pyPkgs.rich-click
      pyPkgs.argcomplete
    ];
    doCheck = false;
    dontCheckRuntimeDeps = true;
  };

  esp-idf-kconfig = mkWheel {
    pname = "esp-idf-kconfig";
    version = "3.15.0";
    url = "https://files.pythonhosted.org/packages/7b/75/40cf816637e58e681384e373767bb9386db0a0a38efc009af8559b51fd1f/esp_idf_kconfig-3.15.0-py3-none-any.whl";
    sha256 = "3637b6f55861cfa6664696caf17945edbfdc5da1d8aa8839d49fd3aa26fa6c0d";
  };

  esp-idf-size = mkWheel {
    pname = "esp-idf-size";
    version = "2.4.0";
    url = "https://files.pythonhosted.org/packages/4d/93/4b55a2515ab5c04c17b3af081208116742642391757f9ab69ab75349633a/esp_idf_size-2.4.0-py3-none-any.whl";
    sha256 = "d087b068912bd3656793501c98dbfca876465c970d77825509b79afee3e9d3c3";
    dependencies = [
      pyPkgs.pyelftools
      pyPkgs.pyyaml
      pyPkgs.rich
    ];
  };

  esp-idf-nvs-partition-gen = mkWheel {
    pname = "esp-idf-nvs-partition-gen";
    version = "0.4.0";
    url = "https://files.pythonhosted.org/packages/cb/cb/2c510b8f3ebe78167e0f370764a24054f0710845bba18882af77a1df52c1/esp_idf_nvs_partition_gen-0.4.0-py3-none-any.whl";
    sha256 = "44d7c82031384c94cd2597797c066387f5c558ba7b69d8f65913c65de682f92a";
    dependencies = [ pyPkgs.cryptography ];
  };

  esp-idf-panic-decoder = mkWheel {
    pname = "esp-idf-panic-decoder";
    version = "1.5.0";
    url = "https://files.pythonhosted.org/packages/df/0a/0d9117c0f1cd521e4e5f1c7e1b12fd2009ad7878ae593650e87cd67a896e/esp_idf_panic_decoder-1.5.0-py3-none-any.whl";
    sha256 = "c711abafb99efdc343e19c45b6416b14a863fbe29115fafa8264cefaab85b8ea";
    dependencies = [ pyPkgs.pygdbmi ];
  };

  esp-coredump = mkWheel {
    pname = "esp-coredump";
    version = "1.18.1";
    url = "https://files.pythonhosted.org/packages/c0/ef/590d2ded1c9028e9c39d84ec031188133a0d1536945273890f3117a218fd/esp_coredump-1.18.1-py3-none-any.whl";
    sha256 = "a8a0a2a0feacc89f495e5ee0a95b9178008719bdff86d9db27c818ed0c86dd33";
    dependencies = [
      pyPkgs.construct
      pyPkgs.pygdbmi
      esptool
    ];
  };

  esp-idf-monitor = mkWheel {
    pname = "esp-idf-monitor";
    version = "1.11.0";
    url = "https://files.pythonhosted.org/packages/ff/a5/055da275ecee96f1902a56e53e676278723b2d459fb200874a8f291c7770/esp_idf_monitor-1.11.0-py3-none-any.whl";
    sha256 = "119840d5c515c1de8c4b13c40595aef0ee87967da441b15c65a7a224c70a9a3d";
    dependencies = [
      pyPkgs.pyserial
      esp-coredump
      esp-idf-panic-decoder
    ];
  };

  esp-idf-diag = mkWheel {
    pname = "esp-idf-diag";
    version = "0.2.0";
    url = "https://files.pythonhosted.org/packages/57/c1/646665675d568796978b967700ddab69c6d444a852cfb6ce1aab5be64af2/esp_idf_diag-0.2.0-py3-none-any.whl";
    sha256 = "0a23b8ebf263231e9323fc6098c01ec4a51d6dd4ce8af7a1f766e78a91284642";
    dependencies = [
      esp-pylib
      pyPkgs.rich
    ];
  };

  esp-idf-sbom = mkWheel {
    pname = "esp-idf-sbom";
    version = "1.5.0";
    url = "https://files.pythonhosted.org/packages/6b/8f/1822e35639306892503c51335ac14b742f5d54f5a8f614fdafb52272d615/esp_idf_sbom-1.5.0-py3-none-any.whl";
    sha256 = "1b0ab72d610cfd649e89ca60139b1e59464688c454bff9d29a03f77ac086c6ff";
    dependencies = [
      pyPkgs.pyyaml
      pyPkgs.schema
      pyPkgs.license-expression
      pyPkgs.boolean-py
    ];
  };

  idf-component-manager = mkWheel {
    pname = "idf-component-manager";
    version = "3.1.3";
    url = "https://files.pythonhosted.org/packages/15/d9/5040648c201a45b441df72ca76059f925d5416f614a84c693e446513fcf9/idf_component_manager-3.1.3-py3-none-any.whl";
    sha256 = "999b10e518895ef87b959ad64f3abdce4131a3cfec2e820c7ec6ebf6ea3bbf4f";
    dependencies = [
      pyPkgs.click
      pyPkgs.packaging
      pyPkgs.pydantic
      pyPkgs.pydantic-settings
      pyPkgs.pyyaml
      pyPkgs.requests
      pyPkgs.requests-file
      pyPkgs.requests-toolbelt
      pyPkgs.ruamel-yaml
      pyPkgs.truststore
      pyPkgs.jsonref
      pyPkgs.pathvalidate
      pyPkgs.colorama
    ];
  };

  pyclang = mkWheel {
    pname = "pyclang";
    version = "0.7.0";
    url = "https://files.pythonhosted.org/packages/70/8b/d511486697773a3b2789f248576bee892882ee87b6c2408ffc10a1588bcc/pyclang-0.7.0-py3-none-any.whl";
    sha256 = "a19d333ab02ab0df486e29fabf961b8e3748d8b5343d8170764e49f114bb8393";
  };

  freertos-gdb = mkWheel {
    pname = "freertos-gdb";
    version = "1.0.4";
    url = "https://files.pythonhosted.org/packages/84/56/caad4b087a8942a3c59a0f56e9ffb055860a172dcf895236f167ad4a17a7/freertos_gdb-1.0.4-py3-none-any.whl";
    sha256 = "f924aa5c51318d9978afffca57bb07b979569a2c0adddacfcd931ac8d58ee53b";
  };

  idf-drivers-gdb = mkWheel {
    pname = "idf-drivers-gdb";
    version = "0.1.1";
    url = "https://files.pythonhosted.org/packages/ec/c2/90ef0c58f637d7b274bcbd38328edbb5bde88b355b2fab6eeff501eab338/idf_drivers_gdb-0.1.1-py3-none-any.whl";
    sha256 = "aab3fbc57bfcef44332b9510c4bc16efe40d4b5db1f69f736ae397690f53f273";
  };

  tree-sitter-c = pyPkgs.buildPythonPackage {
    pname = "tree-sitter-c";
    version = "0.24.2";
    pyproject = true;
    src = pkgs.fetchurl {
      url = "https://files.pythonhosted.org/packages/a6/c9/3834f3d9278251aea7312274971bc4c45b17aec2490fd4b884d93bd7019a/tree_sitter_c-0.24.2.tar.gz";
      sha256 = "1628584df0299b5a340aa63f8e67b6c97c91517f52fa7e7a4c557e40adb330a9";
    };
    build-system = [ pyPkgs.setuptools ];
    doCheck = false;
    dontCheckRuntimeDeps = true;
  };

  idfPython = pkgs.python3.withPackages (
    ps:
    with ps;
    [
      setuptools
      packaging
      click
      rich-click
      pyserial
      cryptography
      pyparsing
      pyelftools
      construct
      rich
      psutil
      pyyaml
      intelhex
      bitstring
      argcomplete
      ruamel-yaml
      pydantic
      pydantic-settings
      requests
      requests-file
      requests-toolbelt
      truststore
      jsonref
      schema
      pathvalidate
      boolean-py
      license-expression
      pygdbmi
      websockets
      python-dotenv
      tree-sitter
      cffi
      colorama
      textual
      esp-pylib
      reedsolo
      esptool
      esp-idf-kconfig
      esp-idf-size
      esp-idf-nvs-partition-gen
      esp-idf-panic-decoder
      esp-coredump
      esp-idf-monitor
      esp-idf-diag
      esp-idf-sbom
      idf-component-manager
      pyclang
      freertos-gdb
      idf-drivers-gdb
      tree-sitter-c
    ]
  );

  # Prebuilt Espressif Clang (esp-21.1.3_20260408) from ESP-IDF v6.1 tools.json.
  esp-clang = pkgs.stdenvNoCC.mkDerivation {
    pname = "esp-clang";
    version = "esp-21.1.3_20260408";
    src = pkgs.fetchurl {
      url = "https://github.com/espressif/llvm-project/releases/download/esp-21.1.3_20260408/clang-esp-21.1.3_20260408-x86_64-linux-gnu.tar.xz";
      sha256 = "6e62bf1973b57b5388aad281ce1463e953e70b3d8df74ef4668c70f31fbeda63";
    };
    nativeBuildInputs = [ pkgs.autoPatchelfHook ];
    buildInputs = [
      pkgs.stdenv.cc.cc.lib
      pkgs.zlib
      pkgs.libxml2
      pkgs.ncurses
      pkgs.libedit
    ];
    autoPatchelfIgnoreMissingDeps = [ "libpython*" ];
    dontConfigure = true;
    dontBuild = true;
    dontStrip = true;
    installPhase = ''
      runHook preInstall
      mkdir -p "$out"
      cp -a ./* "$out/"
      runHook postInstall
    '';
  };

  # Prebuilt Espressif RISC-V GCC toolchain (esp-15.2.0_20251204) from ESP-IDF v6.1 tools.json.
  riscv32-esp-elf = pkgs.stdenvNoCC.mkDerivation {
    pname = "riscv32-esp-elf";
    version = "esp-15.2.0_20251204";
    src = pkgs.fetchurl {
      url = "https://github.com/espressif/crosstool-NG/releases/download/esp-15.2.0_20251204/riscv32-esp-elf-15.2.0_20251204-x86_64-linux-gnu.tar.xz";
      sha256 = "ace5aae6afe98f754947be043d40173e2e22ace57754b11a394b7238eefa01cf";
    };
    nativeBuildInputs = [ pkgs.autoPatchelfHook ];
    buildInputs = [
      pkgs.stdenv.cc.cc.lib
      pkgs.zlib
      pkgs.expat
      pkgs.xz
    ];
    autoPatchelfIgnoreMissingDeps = [ "libpython*" ];
    dontConfigure = true;
    dontBuild = true;
    dontStrip = true;
    installPhase = ''
      runHook preInstall
      mkdir -p "$out"
      cp -a ./* "$out/"
      runHook postInstall
    '';
  };

  # Prebuilt Espressif ROM ELFs (20241011) from ESP-IDF v6.1 tools.json.
  esp-rom-elfs = pkgs.stdenvNoCC.mkDerivation {
    pname = "esp-rom-elfs";
    version = "20241011";
    src = pkgs.fetchurl {
      url = "https://github.com/espressif/esp-rom-elfs/releases/download/20241011/esp-rom-elfs-20241011.tar.gz";
      sha256 = "1ag9z459pgr7rmjxqfl8a6mayjiqffqmbvmzixicf8d4ch0h07wj";
    };
    sourceRoot = ".";
    dontConfigure = true;
    dontBuild = true;
    installPhase = ''
      runHook preInstall
      mkdir -p "$out"
      cp -a ./* "$out/"
      runHook postInstall
    '';
  };

  # Pre-fetched managed components matching dependencies.lock for 100% offline Nix builds.
  managedComponentSpecs = [
    {
      dir = "espressif__esp_h264";
      url = "https://components-file.espressif.com/components/espressif/esp_h264/1.5.0/espressif__esp_h264-v1.5.0.zip";
      sha256 = "a1682a36a85cd72ca15a569da7069d7cbfa5a96bec4965e91a12ef202b41c1a7";
      componentHash = "c32e94b137aef712b5a347bf0c29d59eecfbcdbf62a0b6848810c8ecbe363261";
    }
    {
      dir = "espressif__mdns";
      url = "https://components-file.espressif.com/components/espressif/mdns/1.12.0/espressif__mdns-v1.12.0.zip";
      sha256 = "d25efe6e354c8da3214c023f0cd86e624c1f92d7a31b38e0814f85073f1ef521";
      componentHash = "3ba256ac95e07c274be53cbd73f06cb846c403b61e8fbdf1be57bdb79db7a63e";
    }
    {
      dir = "espressif__mqtt";
      url = "https://components-file.espressif.com/components/espressif/mqtt/1.1.0/espressif__mqtt-v1.1.0.zip";
      sha256 = "ba6fa10c31c6caa54dd999d6574a16111847cc6637068ec53e9d8f3195b398c1";
      componentHash = "fb18bc3b65aa8c94693a9811ffc322cca8a65d92d5ec84983d3e385080e3969c";
    }
    {
      dir = "espressif__qrcode";
      url = "https://components-file.espressif.com/components/espressif/qrcode/0.2.0/espressif__qrcode-v0.2.0.zip";
      sha256 = "186b68083834458b3e368f75bb31585366b1abc4d1f554b193f244528004b8e1";
      componentHash = "31e70991ce22f28d73a4386417fc9c0993f61e1aab1832474fd9e3db8da9dcbd";
    }
    {
      dir = "espressif__tinyusb";
      url = "https://components-file.espressif.com/components/espressif/tinyusb/0.21.0~6/espressif__tinyusb-v0.21.0_6.zip";
      sha256 = "9a7ab03518fb4ef389e4ad9715242a8ec063a201020624ea488015e27e63c51b";
      componentHash = "95e10bf67a64897daadb95681c032cfbbdc77240931fc23f47709a254a3db290";
    }
  ];

  managedComponents = pkgs.runCommand "espkvm-managed-components" { nativeBuildInputs = [ pkgs.unzip ]; } (
    lib.concatMapStringsSep "\n" (
      spec:
      let
        zip = pkgs.fetchurl {
          inherit (spec) url sha256;
        };
      in
      ''
        mkdir -p "$out/${spec.dir}"
        unzip -q "${zip}" -d "$out/${spec.dir}"
        printf '%s' "${spec.componentHash}" > "$out/${spec.dir}/.component_hash"
      ''
    ) managedComponentSpecs
  );

  idfPathBin = lib.makeBinPath [
    idfPython
    riscv32-esp-elf
    esp-clang
    pkgs.cmake
    pkgs.ninja
    pkgs.git
    pkgs.coreutils
  ];

  idfToolsDir = pkgs.runCommand "esp-idf-tools-dir" { } ''
    mkdir -p "$out"
    : > "$out/espidf.constraints.v6.1.txt"
  '';

  # Convenience `idf.py` wrapper wired to ESP-IDF v6.1, Nix Python env, and toolchains.
  idfPy = pkgs.writeShellScriptBin "idf.py" ''
    export IDF_PATH="${espIdfSrc}"
    export ESP_IDF_VERSION="6.1"
    export IDF_PYTHON_ENV_PATH="${idfPython}"
    export ESP_ROM_ELF_DIR="${esp-rom-elfs}"
    export IDF_TOOLS_PATH="''${IDF_TOOLS_PATH:-${idfToolsDir}}"
    export IDF_SKIP_CHECK_SUBMODULES=1
    export IDF_COMPONENT_CHECK_NEW_VERSION=0
    export PATH="${idfPathBin}:$PATH"
    exec "${idfPython}/bin/python3" "${espIdfSrc}/tools/idf.py" "$@"
  '';
in
{
  inherit
    esp-clang
    riscv32-esp-elf
    esp-rom-elfs
    idfPython
    idfToolsDir
    managedComponents
    idfPy
    esptool
    ;
  idfPath = espIdfSrc;
}
