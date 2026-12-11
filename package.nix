{
  lib,
  rustPlatform,
  installShellFiles,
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
  nativeBuildInputs = [ installShellFiles ];
  postInstall = ''
    installShellCompletion --cmd amfi \
      --zsh  <("$out/bin/amfi" completions zsh) \
      --bash <("$out/bin/amfi" completions bash) \
      --fish <("$out/bin/amfi" completions fish)
  '';
  meta = {
    inherit (cargo.package) description;
    mainProgram = "amfi";
    platforms = [ "aarch64-darwin" ];
    license = lib.licenses.unlicense;
  };
}
