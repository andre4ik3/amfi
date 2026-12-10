{ config, pkgs, lib, ... }:

let
  cfg = config.services.amfi;

  path = "/Library/AMFI/Exceptions/org.nixos.nix-darwin.plist";

  exceptions = pkgs.runCommandLocal "amfi-exceptions.plist" {
    nativeBuildInputs = [
      pkgs.re-plistbuddy
      cfg.package
    ];
  } ''
    plutil -create xml1 "$out"
    plutil -insert Requirements -array "$out"

    ${lib.concatMapStringsSep "\n" (requirement: ''
      plutil -insert Requirements -string ${lib.escapeShellArg requirement} -append "$out"
    '') cfg.requirements}

    ${lib.concatMapStringsSep "\n" (path: ''
      for line in $(amfi hashes ${lib.escapeShellArg path}); do
        plutil -insert Requirements -string "cdhash H\"$line\"" -append "$out"
      done
    '') cfg.paths}
  '';
in

{
  options.services.amfi = {
    enable = lib.mkEnableOption "local AMFI overrides";
    package = lib.mkPackageOption pkgs "amfi" { };

    requirements = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      description = ''
        Raw list of requirements to exempt from AMFI. Each requirement is
        OR'ed (so meeting one requirement is enough).
      '';
      default = [ ];
      example = [
        "anchor apple generic"
        ''cdhash H"07326075c24502196f893a09628c740b3e769a8f"''
      ];
    };

    paths = lib.mkOption {
      type = lib.types.listOf lib.types.path;
      description = ''
        List of paths to exempt from AMFI. Their hashes are computed at
        build-time and added to the requirements (hence, the paths must be
        accessible from the build sandbox).
      '';
      default = [ ];
      example = [
        "/nix/store/abcdef-hello-1.0.0/bin/hello"
      ];
    };
  };

  config = lib.mkIf cfg.enable {
    # for the CLI
    environment.systemPackages = [ cfg.package ];

    launchd.daemons.amfi = {
      serviceConfig = {
        Label = "dev.andre4ik3.amfi";
        KeepAlive = true;
        RunAtLoad = true;
        ProcessType = "Interactive";
        ProgramArguments = [
          (lib.getExe cfg.package)
          "daemon"
        ];
      };
    };

    system.activationScripts.preActivation.text = ''
      mkdir -p "/Library/AMFI/Exceptions"
      cp "${exceptions}" "${path}"
      chown root:wheel "${path}"
      chmod 644 "${path}"
    '';
  };
}
