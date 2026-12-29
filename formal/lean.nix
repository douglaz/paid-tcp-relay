{ lib, stdenv, stdenvNoCC, fetchurl, patchelf, zstd }:
let
  tag = lib.removePrefix "leanprover/lean4:" (lib.trim (builtins.readFile ./lean-toolchain));
  version = lib.removePrefix "v" tag;
  suffix = {
    x86_64-linux = "linux";
    aarch64-linux = "linux_aarch64";
    x86_64-darwin = "darwin";
    aarch64-darwin = "darwin_aarch64";
  }.${stdenv.hostPlatform.system};
  hashes = {
    linux = "sha256-3TVNjxJBTePKnFMpDHDDj0JyvW1sm2Wdok/TQ4hzvqE=";
    linux_aarch64 = "sha256-WKki35Hz/7CEY58MrMLPNwcWxSCkHSbCpNp+IvwxB48=";
    darwin = "sha256-7F3njB7ldJto3iMOcYEhHZmreVF7Z01j8F3e7pRoKyc=";
    darwin_aarch64 = "sha256-DfYSOvf8dWvZ9WiK/r9wDxv2QS2ZflgbJ+NBr7RcinU=";
  };
  archive = fetchurl {
    url = "https://github.com/leanprover/lean4/releases/download/${tag}/lean-${version}-${suffix}.tar.zst";
    hash = hashes.${suffix};
  };
in stdenvNoCC.mkDerivation {
  pname = "relay-lean";
  inherit version;
  src = archive;
  nativeBuildInputs = [ zstd ] ++ lib.optional stdenv.hostPlatform.isLinux patchelf;
  dontFixup = true;
  installPhase = ''
    mkdir -p "$out"
    mv ./* "$out/"
  '' + lib.optionalString stdenv.hostPlatform.isLinux ''
    interpreter="$(cat ${stdenv.cc}/nix-support/dynamic-linker)"
    for tool in "$out"/bin/*; do
      if patchelf --print-interpreter "$tool" >/dev/null 2>&1; then
        patchelf --set-interpreter "$interpreter" "$tool"
      fi
    done
  '';
  passthru = { inherit archive; };
}
