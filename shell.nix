{
  pkgs ? import <nixpkgs> { },
}:

pkgs.mkShellNoCC {
  packages = with pkgs; [
    cargo
    rustc
    rust-analyzer
    clippy
    rustfmt
  ];
}
