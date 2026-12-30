{
  config,
  lib,
  pkgs,
  utils,
  ...
}:

let
  vms = lib.filterAttrs (name: cfg: cfg.enable) config.sodabox;

  validUser = cfg:
    let
      user = config.users.users.${cfg.user} or { };
    in
    (user.isNormalUser or false) && !(user.isSystemUser or false);

  vmOptions = {
    enable = lib.mkEnableOption "Run a sodabox VM as a systemd user service";

    user = lib.mkOption {
      type = lib.types.nonEmptyStr;
      example = "alice";
      description = ''
        Name of the normal NixOS user running the VM. Declare the account with
        `users.users.<name>.isNormalUser = true`; the module enables lingering
        and adds the `kvm` group without replacing the rest of the account.
      '';
    };

    cpus = lib.mkOption {
      type = lib.types.ints.u32;
      default = 2;
      example = 4;
      description = "Number of virtual CPUs used when the VM is first created.";
    };

    mem = lib.mkOption {
      type = lib.types.nonEmptyStr;
      default = "2048M";
      example = "4096M";
      description = "Memory size used when the VM is first created.";
    };

    disk = lib.mkOption {
      type = lib.types.nonEmptyStr;
      default = "8G";
      example = "16G";
      description = "Data disk size used when the VM is first created.";
    };

    persist = lib.mkOption {
      type = lib.types.enum [
        "full"
        "home"
        "none"
      ];
      default = "full";
      description = "Persistence mode used when the VM is first created.";
    };

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./package.nix { }";
      description = "Package providing the `soda` executable.";
    };
  };

  vmAssertions = name: cfg:
    let
      valid = validUser cfg;
    in
    [
      {
        assertion = builtins.match "[a-zA-Z0-9][a-zA-Z0-9._-]*" name != null;
        message = "sodabox.${name} must be a valid VM name.";
      }
      {
        assertion = valid;
        message = ''
          sodabox.${name}.user must name a declared normal user; set
          users.users.${cfg.user}.isNormalUser = true.
        '';
      }
      {
        assertion = cfg.cpus > 0;
        message = "sodabox.${name}.cpus must be greater than zero.";
      }
    ];

  vmUnit = name: cfg:
    let
      soda = lib.getExe' cfg.package "soda";
    in
    {
      description = "sodabox VM ${name}";
      wantedBy = [ "default.target" ];
      unitConfig.ConditionUser = cfg.user;

      # The wrapper deliberately leaves the legacy Nix commands to the host.
      # Including the selected Nix package makes both commands available.
      path = [
        cfg.package
        config.nix.package
      ];

      # systemd expands these specifiers in Environment= values. These are the
      # same fallback directories used by interactive soda commands for the
      # service user's account.
      environment = {
        HOME = "%h";
        XDG_DATA_HOME = "%h/.local/share";
        XDG_CONFIG_HOME = "%h/.config";
        XDG_RUNTIME_DIR = "%t";
      };

      # Create only on the initial invocation. Existing metadata and
      # capabilities are retained; required disks are still ensured.
      preStart = ''
        set -euo pipefail
        ${lib.escapeShellArgs [
          soda
          "create"
          name
          "--cpus"
          (toString cfg.cpus)
          "--mem"
          cfg.mem
          "--disk"
          cfg.disk
          "--persist"
          cfg.persist
        ]}
      '';

      serviceConfig = {
        ExecStart = utils.escapeSystemdExecArgs [
          soda
          "start"
          name
          "--foreground"
        ];
        Restart = "on-failure";
        RestartSec = 5;
        TimeoutStopSec = 30;
      };
    };

  vmUser = cfg:
    let
      valid = validUser cfg;
    in
    {
      ${cfg.user} = {
        linger = lib.mkIf valid true;
        extraGroups = lib.mkIf valid [ "kvm" ];
      };
    };
in
{
  options.sodabox = lib.mkOption {
    type = lib.types.attrsOf (lib.types.submodule { options = vmOptions; });
    default = { };
    example = lib.literalExpression ''
      {
        examplevm = {
          enable = true;
          user = "alice";
        };
      }
    '';
    description = ''
      Per-VM systemd user services. Each attribute name is the VM name passed
      to `soda create` and `soda start`; set `enable = true` to create its unit.
    '';
  };

  config = {
    assertions = lib.flatten (lib.mapAttrsToList vmAssertions vms);

    environment.systemPackages = lib.unique (
      lib.flatten (lib.mapAttrsToList (name: cfg: [ cfg.package ]) vms)
    );

    systemd.user.services = lib.mapAttrs' (
      name: cfg: lib.nameValuePair "sodabox-${name}" (vmUnit name cfg)
    ) vms;

    users.users = lib.foldl' (
      users: name:
        users // vmUser config.sodabox.${name}
    ) { } (lib.attrNames vms);
  };
}
