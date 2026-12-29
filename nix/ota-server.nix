# SPDX-FileCopyrightText: 2026 ESP-KVM contributors
# SPDX-License-Identifier: Apache-2.0
#
# Reusable NixOS module serving an `espkvm-ota-release` tree over Caddy for
# self-hosted ESP-KVM pull-OTA (`upd_url` -> `https://<host>/<board>/manifest.json`).
{
  config,
  lib,
  ...
}:
let
  cfg = config.services.espkvm-ota-server;

  serveBlock = ''
    root * ${cfg.releasePackage}/firmware
    @manifest path */manifest.json
    header @manifest Cache-Control "no-cache"
    header @manifest Content-Type "application/json; charset=utf-8"
    @fwbin path *.bin
    header @fwbin Cache-Control "public, max-age=3600"
    header @fwbin Content-Type "application/octet-stream"
    file_server
  '';

  vhostConfig =
    if cfg.allowedSources == [ ] then
      serveBlock
    else
      ''
        @allowed remote_ip ${lib.concatStringsSep " " cfg.allowedSources}
        handle @allowed {
          ${serveBlock}
        }
        respond 403
      '';
in
{
  options.services.espkvm-ota-server = {
    enable = lib.mkEnableOption "ESP-KVM self-hosted OTA firmware release server";

    hostName = lib.mkOption {
      type = lib.types.str;
      description = "Caddy virtual host name serving `<board>/manifest.json` and `<board>/espkvm.bin`.";
    };

    releasePackage = lib.mkOption {
      type = lib.types.package;
      description = "Derivation containing `firmware/<board>/{manifest.json,espkvm.bin}` (e.g. `espkvm-ota-release`).";
    };

    allowedSources = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "CIDR/IP allowlist enforced by Caddy `remote_ip`; empty list allows all sources.";
    };
  };

  config = lib.mkIf cfg.enable {
    services.caddy.enable = true;
    services.caddy.virtualHosts.${cfg.hostName}.extraConfig = vhostConfig;
  };
}
