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
  ruleSets =
    lib.attrValues (cfg.settings.groups or { }) ++ lib.attrValues (cfg.settings.users or { });
  capsCommands = lib.concatMap (rules: lib.attrNames (rules.caps or { })) ruleSets;
  shimNames = lib.unique (
    lib.splitString "\n" (lib.fileContents ./src/shim/tools)
    ++ lib.filter (command: !lib.hasInfix "/" command) capsCommands
  );
  shims = pkgs.runCommand "ephx-shims" { } ''
    mkdir -p $out
    for name in ${lib.escapeShellArgs shimNames}; do
      printf '#!${pkgs.runtimeShell}\nexec ${config.security.wrapperDir}/ephx --shim %s -- "$@"\n' \
        "$name" > $out/$name
      chmod +x $out/$name
    done
  '';
  settings = lib.recursiveUpdate {
    shim_dir = "${shims}";
    tools = {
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
      description = "Only members of this group may run ephx";
    };
    settings = lib.mkOption {
      inherit (format) type;
      default = { };
      description = "The policy in /etc/ephx.toml, see ephx's docs/policy.md";
    };
  };

  config = lib.mkIf cfg.enable {
    users.groups.${cfg.group} = { };
    security.wrappers.ephx = {
      setuid = true;
      owner = "root";
      group = cfg.group;
      permissions = "u+rx,g+x";
      source = lib.getExe cfg.package;
    };
    environment.etc."ephx.toml".source = format.generate "ephx.toml" settings;
    systemd.tmpfiles.rules = [ "d /var/log/ephx 0755 root root -" ];
  };
}
