{
  description = "BYDLO — Bypass Your Digital Limitations Online. One app. Every protocol.";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # The compiler version pinned in rust-toolchain.toml, not the one nixpkgs happens to ship.
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
    }:
    let
      lib = nixpkgs.lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forSystems =
        f:
        lib.genAttrs systems (
          system:
          f system (
            import nixpkgs {
              inherit system;
              overlays = [ rust-overlay.overlays.default ];
            }
          )
        );
    in
    {
      packages = forSystems (
        system: pkgs:
        let
          toolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
          rustPlatform = pkgs.makeRustPlatform {
            cargo = toolchain;
            rustc = toolchain;
          };
        in
        rec {
          bydlo = pkgs.callPackage ./nix/package.nix { inherit rustPlatform; };
          default = bydlo;
        }
      );

      overlays.default = final: _prev: {
        bydlo = self.packages.${final.stdenv.hostPlatform.system}.bydlo;
      };

      devShells = forSystems (
        system: pkgs:
        let
          package = self.packages.${system}.bydlo;
        in
        {
          default = pkgs.mkShell {
            inputsFrom = [ package ];
            packages = [ (pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml) ];
            LD_LIBRARY_PATH = lib.makeLibraryPath package.runtimeLibraries;
            BYDLO_SAFE_DEV = "1";
            BYDLO_MOCK = "1";
          };
        }
      );

      nixosModules = rec {
        bydlo = import ./nix/module.nix self;
        default = bydlo;
      };

      # Build-only checks: nothing here starts the helper or an engine.
      checks = forSystems (
        system: pkgs: {
          package = (pkgs.extend self.overlays.default).bydlo;
          helper-unit =
            (lib.nixosSystem {
              inherit system;
              modules = [
                self.nixosModules.default
                {
                  programs.bydlo = {
                    enable = true;
                    helper.enable = true;
                    helper.owner = "alice";
                  };
                  users.users.alice.isNormalUser = true;
                  boot.loader.grub.enable = false;
                  fileSystems."/" = {
                    device = "none";
                    fsType = "tmpfs";
                  };
                  system.stateVersion = "26.05";
                }
              ];
            }).config.systemd.units."bydlo-helper.service".unit;
        }
      );

      formatter = forSystems (_: pkgs: pkgs.nixfmt);
    };
}
