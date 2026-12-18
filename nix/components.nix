# Offline component bundle for the helper: the same upstream archives, URLs and SHA-256
# as components/components.lock.json (ADR-0003). The helper extracts and verifies them
# itself and never downloads anything.
{
  lib,
  stdenv,
  fetchurl,
  linkFarm,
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
  # OpenVPN comes from nixpkgs, see package.nix.
  engines = [
    "amneziawg"
    "sing-box"
    "xray"
    "zapret2"
  ];
  assets = map (id: lock.${id}.assets.${platform}) engines;
in
linkFarm "bydlo-components-${platform}" (
  map (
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
