{
  # Dev shell for this specification set: the Rust toolchain that builds the document gates.
  # The Lean companion in formal/ is not built here: its toolchain is formal/lean-toolchain's, which
  # elan installs, and the workflow's `formal` job builds and checks it.
  description = "paid-tcp-relay specification gates";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/aff8a0b28396750446e5537a96461bc4facdb287";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in {
      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = [ pkgs.cargo pkgs.rustc pkgs.clippy pkgs.rustfmt pkgs.git ];
        };
      });

      # `nix flake check` runs the same gates and tests CI does.
      checks = forAll (pkgs: {
        gates = pkgs.rustPlatform.buildRustPackage {
          pname = "spec-gates";
          version = "0.0.0";
          src = self;
          cargoLock.lockFile = ./Cargo.lock;
          postCheck = "cargo run --offline --locked -p spec-gates -- all";
        };
      });
    };
}
