{
  lib,
  rustPlatform,
}:

let
  cargo = lib.importTOML ./Cargo.toml;
in

rustPlatform.buildRustPackage {
  pname = cargo.package.name;
  inherit (cargo.package) version;
  src = builtins.path {
    path = ./.;
    name = "amfi-source";
  };
  cargoLock.lockFile = ./Cargo.lock;
  meta = {
    inherit (cargo.package) description;
    mainProgram = "amfi";
    platforms = [ "aarch64-darwin" ];
    license = lib.licenses.unlicense;
  };
}
