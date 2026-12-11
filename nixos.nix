self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.ephx;
  format = pkgs.formats.toml { };
  settings = lib.recursiveUpdate {
    paths.tools = {
      sysctl = lib.getExe' pkgs.procps "sysctl";
      ethtool = lib.getExe pkgs.ethtool;
      ip = lib.getExe' pkgs.iproute2 "ip";
      tc = lib.getExe' pkgs.iproute2 "tc";
      modprobe = lib.getExe' pkgs.kmod "modprobe";
      insmod = lib.getExe' pkgs.kmod "insmod";
      rmmod = lib.getExe' pkgs.kmod "rmmod";
      modinfo = lib.getExe' pkgs.kmod "modinfo";
    };
  } cfg.settings;
in
{
  options.programs.ephx = {
    enable = lib.mkEnableOption "ephx, temporary system changes for experiments of the ephx group";
    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
    };
    group = lib.mkOption {
      type = lib.types.str;
      default = "ephx";
      description = "The group whose members the policy's [groups.<name>] gives rules, created by the module";
    };
    settings = lib.mkOption {
      inherit (format) type;
      default = { };
      description = "The policy in /etc/ephx.toml, see ephx's docs/policy.md";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.elem "bpf" config.security.lsm;
        message = "ephx needs the BPF LSM, which security.lsm lacks";
      }
      {
        assertion = (cfg.settings.version or null) == 2;
        message = "programs.ephx.settings.version must be 2, the policy format this ephx reads, see its docs/policy.md";
      }
    ];
    users.groups.${cfg.group} = { };
    security.wrappers.ephx = {
      setuid = true;
      owner = "root";
      group = "root";
      permissions = "u+rx,g+x,o+x";
      source = lib.getExe cfg.package;
    };
    environment.etc."ephx.toml".source = format.generate "ephx.toml" settings;
    systemd.tmpfiles.rules = [ "d /var/log/ephx 0755 root root -" ];
  };
}
