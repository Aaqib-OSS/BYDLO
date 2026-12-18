# Offline component bundle for the helper: the same upstream archives, URLs and SHA-256
# as components/components.lock.json (ADR-0003). The helper extracts and verifies them
# itself and never downloads anything.
{
  lib,
  stdenv,
  fetchurl,
  linkFarm,
  runCommand,
  go,
  python3,
  cacert,
}:
let
  lock = lib.importJSON ../components/components.lock.json;
  platform =
    {
      x86_64-linux = "linux-x86_64";
      aarch64-linux = "linux-aarch64";
    }
    .${stdenv.hostPlatform.system}
      or (throw "BYDLO components: unsupported platform ${stdenv.hostPlatform.system}");
  # ADR-0011: the AmneziaWG URL only supplies the filename. There is no
  # release asset. Use the same pinned build as offline.yml in a fixed-output
  # derivation so Nix also verifies the selected archive before bundling it.
  awg = lock.amneziawg.assets.${platform};
  awgName = lib.last (lib.splitString "/" awg.url);
  pins = lib.importJSON ../components/amneziawg-go/pins.json;
  fetchInput = pin: fetchurl { inherit (pin) url sha256; };
  awgArchive =
    runCommand awgName
      {
        nativeBuildInputs = [
          go
          python3
        ];
        outputHashMode = "flat";
        outputHashAlgo = "sha256";
        outputHash = awg.sha256;
      }
      ''
        export HOME="$TMPDIR"
        # Go needs plain PEM certificates for the toolchain and module downloads.
        export SSL_CERT_FILE="${cacert}/etc/ssl/certs/ca-no-trust-rules-bundle.crt"
        mkdir -p components/amneziawg-go archives
        # Seed build.py's verified download cache with Nix fixed-output inputs.
        cp ${fetchInput pins.source} archives/source.tar.gz
        cp ${fetchInput pins.wintun} archives/wintun.zip
        cp ${../components/amneziawg-go/build.py} components/amneziawg-go/build.py
        cp ${../components/amneziawg-go/pins.json} components/amneziawg-go/pins.json
        cp ${../components/components.lock.json} components/components.lock.json
        python3 components/amneziawg-go/build.py archives --check
        cp "archives/${awgName}" "$out"
      '';
  # OpenVPN comes from nixpkgs, see package.nix.
  engines = [
    "sing-box"
    "xray"
    "zapret2"
  ];
  assets = map (id: lock.${id}.assets.${platform}) engines;
in
linkFarm "bydlo-components-${platform}" (
  [
    {
      name = awgName;
      path = awgArchive;
    }
  ]
  ++ map (
    asset:
    let
      name = lib.last (lib.splitString "/" asset.url);
    in
    {
      inherit name;
      path = fetchurl {
        inherit (asset) url sha256;
        inherit name;
      };
    }
  ) assets
)
