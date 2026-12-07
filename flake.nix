{
  description = "ephx: ephemeral exec, experiments with temporary system changes that are rolled back";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  # for the VM test only: a session started through nix-run-remote
  inputs.nix-run-remote.url = "github:birneee/nix-run-remote";

  outputs =
    {
      self,
      nixpkgs,
      nix-run-remote,
      ...
    }:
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
          # for the BPF programs; the wrapper's flags are for the host's targets
          nativeBuildInputs = [ (pkgsFor system).llvmPackages.clang-unwrapped ];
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
            llvmPackages.clang-unwrapped
          ];
        };
      });

      nixosModules.default = import ./nixos.nix self;

      # NixOS VMs, which need KVM to run in reasonable time: on the default kernel, an LTS one
      # from before BPF tokens, and the newest
      checks.x86_64-linux =
        let
          pkgs = pkgsFor "x86_64-linux";
          vm =
            kernelPackages:
            import ./test.nix {
              inherit pkgs kernelPackages;
              module = self.nixosModules.default;
              nrr = nix-run-remote.packages.x86_64-linux.default;
            };
        in
        {
          vm = vm pkgs.linuxPackages;
          vm-lts-6_6 = vm pkgs.linuxPackages_6_6;
          vm-latest = vm pkgs.linuxPackages_latest;
        };
    };
}
