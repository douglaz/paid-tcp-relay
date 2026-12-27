{
  # The relay program, and a dev shell with the Rust toolchain that builds it and the document gates.
  # The Lean companion in formal/ is not built here: its toolchain is formal/lean-toolchain's, which
  # elan installs, and the workflow's `formal` job builds and checks it.
  description = "paid-tcp-relay: the specification, its gates and the relay";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/aff8a0b28396750446e5537a96461bc4facdb287";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # Only what the program is made of, so that an edit of a document does not build it again.
      relay = pkgs: extra: pkgs.rustPlatform.buildRustPackage ({
        pname = "paid-tcp-relay";
        version = (nixpkgs.lib.importTOML ./crates/relay/Cargo.toml).package.version;
        src = nixpkgs.lib.fileset.toSource {
          root = ./.;
          fileset = nixpkgs.lib.fileset.unions [
            ./Cargo.toml ./Cargo.lock ./crates ./bundle ./fixtures ./packaging/paid.toml.example
          ];
        };
        cargoLock.lockFile = ./Cargo.lock;
        cargoBuildFlags = [ "--package" "paid-tcp-relay" ];
        cargoTestFlags = [ "--package" "paid-tcp-relay" ];
        meta = {
          description = "Authenticated WebSocket-to-TCP relay whose access is bought";
          license = with nixpkgs.lib.licenses; [ mit asl20 ];
          mainProgram = "paid-tcp-relay";
        };
      } // extra);
    in {
      packages = nixpkgs.lib.recursiveUpdate
        (forAll (pkgs: rec {
          # `cargo test` in the dev shell tests this build's configuration already.
          paid-tcp-relay = relay pkgs { doCheck = false; };
          default = paid-tcp-relay;
        }))
        # One file with no shared libraries. It runs its tests here, against the C library it links.
        {
          x86_64-linux.paid-tcp-relay-static =
            relay nixpkgs.legacyPackages.x86_64-linux.pkgsStatic { };
        };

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
