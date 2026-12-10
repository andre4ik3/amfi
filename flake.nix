{
  inputs.nixpkgs.url = "https://nixpkgs.flake.andre4ik3.dev/darwin/rolling";

  outputs =
    { self, nixpkgs }:
    let
      pkgs = nixpkgs.legacyPackages.aarch64-darwin;
    in
    {
      packages.aarch64-darwin = rec {
        default = amfi;
        amfi = pkgs.callPackage ./package.nix { };
      };

      overlays = rec {
        default = amfi;
        amfi = final: prev: {
          amfi = final.callPackage ./package.nix { };
        };
      };

      darwinModules = rec {
        default = amfi;
        amfi = {
          imports = [ ./module.nix ];
          services.amfi.package = self.packages.aarch64-darwin.amfi;
        };
      };

      devShells.aarch64-darwin.default = import ./shell.nix { inherit pkgs; };
    };
}
