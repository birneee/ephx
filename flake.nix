{
  description = "ephx: ephemeral exec, experiments with temporary system changes that are rolled back";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs, ... }:
    let
      inherit (nixpkgs) lib;
      forAllSystems = lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
      pkgsFor = system: nixpkgs.legacyPackages.${system};
    in
    {
      # static, so it runs setuid on hosts without Nix
      packages = forAllSystems (system: {
        default = (pkgsFor system).pkgsStatic.rustPlatform.buildRustPackage {
          pname = "ephx";
          version = (lib.importTOML ./Cargo.toml).package.version;
          src = ./.;
          cargoLock.lockFile = ./Cargo.lock;
          # for hosts without NixOS, see docs/install.md
          postInstall = ''
            install -Dt $out/share/ephx install.sh uninstall.sh
          '';
          meta.mainProgram = "ephx";
        };
      });

      # for cargo test, clippy and fmt, see CONTRIBUTING.md
      devShells = forAllSystems (system: {
        default = (pkgsFor system).mkShell {
          packages = with pkgsFor system; [
            cargo
            rustc
            clippy
            rustfmt
          ];
        };
      });

      nixosModules.default = import ./nixos.nix self;

      # a NixOS VM, which needs KVM to run in reasonable time
      checks.x86_64-linux.vm = import ./test.nix {
        pkgs = pkgsFor "x86_64-linux";
        module = self.nixosModules.default;
      };
    };
}
