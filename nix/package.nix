# BYDLO desktop application and privileged helper for Linux.
{
  lib,
  pkgs,
  stdenv,
  rustPlatform,
  callPackage,
  pkg-config,
  patchelf,
  copyDesktopItems,
  makeDesktopItem,
  fontconfig,
  libxkbcommon,
  wayland,
  # Bundle the engine archives next to the helper. Without them device mode (TUN) is
  # unavailable; proxy mode still installs components on an explicit user action.
  withComponents ? true,
}:
let
  manifest = lib.importTOML ../Cargo.toml;
  # nixpkgs moved the X11 libraries out of `xorg`; accept both layouts.
  x11 = name: old: pkgs.${name} or pkgs.xorg.${old};
  # winit and softbuffer load these with dlopen at run time.
  runtimeLibraries = [
    fontconfig
    libxkbcommon
    wayland
    (x11 "libx11" "libX11")
    (x11 "libxcursor" "libXcursor")
    (x11 "libxi" "libXi")
    (x11 "libxrandr" "libXrandr")
    (x11 "libxcb" "libxcb")
  ];
  components = callPackage ./components.nix { };
in
rustPlatform.buildRustPackage {
  pname = "bydlo";
  version = manifest.workspace.package.version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../clippy.toml
      ../LICENSE
      ../THIRD_PARTY_NOTICES.md
      ../apps
      ../crates
      ../ui
      ../components/components.lock.json
    ];
  };

  env.BYDLO_OPENVPN_PATH = "${pkgs.openvpn}/bin/openvpn";
  cargoLock.lockFile = ../Cargo.lock;
  cargoBuildFlags = [
    "--package"
    "bydlo"
    "--package"
    "bydlo-helper"
  ];
  # The test suite runs in rust.yml with the safety lock; the package only builds.
  doCheck = false;

  nativeBuildInputs = [
    pkg-config
    patchelf
    copyDesktopItems
  ];
  buildInputs = [
    fontconfig
    libxkbcommon
  ];

  desktopItems = [
    (makeDesktopItem {
      name = "bydlo";
      desktopName = "BYDLO";
      genericName = "VPN client";
      comment = "Bypass Your Digital Limitations Online";
      exec = "bydlo";
      icon = "bydlo";
      categories = [ "Network" ];
      keywords = [
        "VPN"
        "proxy"
        "sing-box"
        "Xray"
      ];
      startupWMClass = "bydlo";
      extraConfig = {
        "GenericName[ru]" = "VPN-клиент";
        "Comment[ru]" = "Одно приложение. Все протоколы.";
      };
    })
  ];

  # The helper lives in libexec with its offline bundle next to it (`components/`), as in
  # the release archives. Every directory up to it is root-controlled in the Nix store.
  postInstall = ''
    install -Dm755 "$out/bin/bydlo-helper" "$out/libexec/bydlo/bydlo-helper"
    rm "$out/bin/bydlo-helper"
    ${lib.optionalString withComponents ''
      mkdir -p "$out/libexec/bydlo/components"
      cp -L ${components}/* "$out/libexec/bydlo/components/"
    ''}
    install -Dm644 ui/assets/bydlo.svg "$out/share/icons/hicolor/scalable/apps/bydlo.svg"
    install -Dm644 ui/assets/bydlo-256.png "$out/share/icons/hicolor/256x256/apps/bydlo.png"
    install -Dm644 THIRD_PARTY_NOTICES.md "$out/share/doc/bydlo/THIRD_PARTY_NOTICES.md"
  '';

  # A run path instead of a wrapper script: autostart records the real binary.
  postFixup = ''
    patchelf --add-rpath "${lib.makeLibraryPath runtimeLibraries}" "$out/bin/bydlo"
  '';

  passthru = { inherit components; };

  meta = {
    description = "One app. Every protocol: VPN and proxy client with a privileged helper";
    homepage = "https://github.com/endercodezz/BYDLO";
    license = lib.licenses.gpl3Plus;
    mainProgram = "bydlo";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
  };
}
