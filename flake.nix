{
  # The relay program, and a dev shell with the Rust toolchain that builds it and the document gates.
  # The Lean companion uses the verified release archive selected by formal/lean-toolchain.
  description = "paid-tcp-relay: the specification, its gates and the relay";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/aff8a0b28396750446e5537a96461bc4facdb287";

  outputs = { self, nixpkgs }:
    let
      # What is offered is what CI builds and tests. The dev shell only brings the toolchain, so it is there for more.
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      forAll = f: nixpkgs.lib.genAttrs [ system "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ]
        (system: f nixpkgs.legacyPackages.${system});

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
      packages = forAll (pkgs: {
        lean = pkgs.callPackage ./formal/lean.nix { };
      } // nixpkgs.lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == system) (rec {
        # `cargo test` in the dev shell tests this build's configuration already.
        paid-tcp-relay = relay pkgs { doCheck = false; };
        default = paid-tcp-relay;

        # One file with no shared libraries. It runs its tests here, against the C library it links.
        paid-tcp-relay-static = relay pkgs.pkgsStatic { };

        # The static program, its licences, and the certificate authorities that its own certificate is checked
        # against at each start. No shell and no other program.
        image = pkgs.dockerTools.buildImage {
          name = "paid-tcp-relay";
          tag = paid-tcp-relay-static.version;
          copyToRoot = pkgs.runCommand "root" { } ''
            install -Dm555 ${paid-tcp-relay-static}/bin/paid-tcp-relay $out/bin/paid-tcp-relay
            install -Dm444 ${./LICENSE-APACHE} $out/licenses/LICENSE-APACHE
            install -Dm444 ${./LICENSE-MIT} $out/licenses/LICENSE-MIT
            install -Dm444 ${./crates/relay/THIRD-PARTY-NOTICES.txt} $out/licenses/THIRD-PARTY-NOTICES.txt
            install -Dm444 ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt $out/etc/ssl/certs/ca-certificates.crt
          '';
          config = {
            User = "65532:65532";
            WorkingDir = "/etc/paid-tcp-relay";
            Entrypoint = [ "/bin/paid-tcp-relay" ];
            Cmd = [ "serve" "--config" "paid.toml" ];
            StopSignal = "SIGTERM";
          };
        };
      }));

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = [ pkgs.cargo pkgs.rustc pkgs.clippy pkgs.rustfmt pkgs.git ];
        };
      });

      # `nix flake check` runs the same gates and tests CI does.
      checks.${system}.gates = pkgs.rustPlatform.buildRustPackage {
        pname = "spec-gates";
        version = "0.0.0";
        src = self;
        cargoLock.lockFile = ./Cargo.lock;
        postCheck = "cargo run --offline --locked -p spec-gates -- all";
      };
    };
}
