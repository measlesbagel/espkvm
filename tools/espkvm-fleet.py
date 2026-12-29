#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ESP-KVM contributors
# SPDX-License-Identifier: Apache-2.0
"""Declarative fleet management CLI for ESP-KVM devices (stdlib-only)."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import http.cookiejar
import json
import os
import shlex
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

MAX_FW_SIZE = 0x400000  # 4 MiB app slot cap
TRIAL_MIN_S = 60
TRIAL_MAX_S = 3600
SECRET_KEY_PATTERNS = ("*_pass*", "*_token*", "*_secret*", "*_key*")
SECRET_EXACT_NAMES = {"password", "pass", "token", "secret", "key", "current"}


class FleetError(RuntimeError):
    """Expected operational error reported cleanly without a traceback."""


def is_secret_key(key: str) -> bool:
    low = key.lower()
    if low in SECRET_EXACT_NAMES:
        return True
    return any(fnmatch.fnmatch(low, pat) for pat in SECRET_KEY_PATTERNS)


def redact_value(key: str, value: Any) -> Any:
    if is_secret_key(key):
        return "<redacted>" if value not in (None, "") else value
    if isinstance(value, dict):
        return {k: redact_value(k, v) for k, v in value.items()}
    return value


def resolve_password(args: argparse.Namespace) -> str | None:
    if args.password_cmd:
        try:
            out = subprocess.check_output(
                shlex.split(args.password_cmd),
                text=True,
                stderr=subprocess.PIPE,
            )
        except (OSError, subprocess.CalledProcessError) as exc:
            raise FleetError(f"--password-cmd failed: {exc}") from exc
        return out.rstrip("\r\n")
    if args.password_file:
        try:
            with open(args.password_file, "r", encoding="utf-8") as fh:
                return fh.read().rstrip("\r\n")
        except OSError as exc:
            raise FleetError(f"--password-file unreadable: {exc}") from exc
    env_var = args.password_env or "ESPKVM_PASSWORD"
    val = os.environ.get(env_var)
    if val is not None and val != "":
        return val
    return None


def load_inventory(path: str | None) -> list[dict[str, Any]]:
    inv_path = path or os.environ.get("ESPKVM_FLEET_INVENTORY")
    if not inv_path:
        raise FleetError("inventory path required (--inventory or ESPKVM_FLEET_INVENTORY)")
    try:
        with open(inv_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise FleetError(f"failed to load inventory {inv_path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("devices"), list):
        raise FleetError(f"inventory {inv_path} must contain a JSON object with a 'devices' list")
    devices: list[dict[str, Any]] = []
    for entry in data["devices"]:
        if not isinstance(entry, dict) or not entry.get("name"):
            raise FleetError("each inventory device must be an object with a non-empty 'name'")
        devices.append(entry)
    return devices


def select_devices(devices: list[dict[str, Any]], hosts: list[str] | None) -> list[dict[str, Any]]:
    if not hosts:
        return list(devices)
    wanted = set(hosts)
    by_name = {d["name"]: d for d in devices}
    missing = [h for h in hosts if h not in by_name]
    if missing:
        raise FleetError(f"unknown host(s) in inventory: {', '.join(missing)}")
    return [d for d in devices if d["name"] in wanted]


def device_base_url(device: dict[str, Any]) -> str:
    proxy = device.get("proxyUrl")
    if isinstance(proxy, str) and proxy.strip():
        return proxy.strip().rstrip("/")
    direct = device.get("directIp")
    if isinstance(direct, str) and direct.strip():
        return f"https://{direct.strip().rstrip('/')}"
    raise FleetError(f"{device.get('name', '?')}: missing proxyUrl and directIp")


def make_ssl_context(insecure: bool) -> ssl.SSLContext:
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context()


class DeviceClient:
    """Per-host HTTP(S) client with its own CookieJar and X-ESP-KVM header."""

    def __init__(
        self,
        device: dict[str, Any],
        password: str | None,
        insecure: bool,
        timeout: float,
    ) -> None:
        self.device = device
        self.name = str(device["name"])
        self.base_url = device_base_url(device)
        self.password = password
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.ssl_ctx = make_ssl_context(insecure)
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar),
            urllib.request.HTTPSHandler(context=self.ssl_ctx),
        )
        self._authed = False

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        content_type: str | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> tuple[int, bytes, dict[str, str]]:
        url = f"{self.base_url}{path}"
        hdrs: dict[str, str] = {"Accept": "application/json"}
        if method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
            hdrs["X-ESP-KVM"] = "1"
        if content_type:
            hdrs["Content-Type"] = content_type
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method.upper())
        try:
            with self.opener.open(req, timeout=timeout or self.timeout) as resp:
                data = resp.read()
                resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, data, resp_hdrs
        except urllib.error.HTTPError as exc:
            err_body = exc.read()
            resp_hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            return exc.code, err_body, resp_hdrs

    def request_json(
        self,
        method: str,
        path: str,
        payload: Any = None,
        timeout: float | None = None,
    ) -> tuple[int, Any]:
        body: bytes | None = None
        ctype: str | None = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            ctype = "application/json"
        status, raw, _ = self.request(method, path, body=body, content_type=ctype, timeout=timeout)
        if not raw:
            return status, None
        try:
            return status, json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return status, raw.decode("utf-8", errors="replace")

    def login(self, force: bool = False) -> None:
        if self._authed and not force:
            return
        if self.password is None:
            self._authed = True
            return
        status, data = self.request_json(
            "POST",
            "/api/v1/auth/login",
            payload={"password": self.password},
        )
        if status == 404:
            # Auth endpoint absent -> device does not require auth.
            self._authed = True
            return
        if 200 <= status < 300:
            self._authed = True
            return
        msg = data.get("error", data) if isinstance(data, dict) else data
        # Proceed cleanly if device explicitly reports auth not required / already unlocked.
        if isinstance(msg, str):
            low = msg.lower()
            if "not required" in low or "already unlocked" in low or "no password" in low:
                self._authed = True
                return
        raise FleetError(f"{self.name}: login failed (HTTP {status}): {msg}")

    def get_json(self, path: str, timeout: float | None = None) -> Any:
        self.login()
        status, data = self.request_json("GET", path, timeout=timeout)
        if status == 401 and self.password is not None:
            self.login(force=True)
            status, data = self.request_json("GET", path, timeout=timeout)
        if not (200 <= status < 300):
            raise FleetError(f"{self.name}: GET {path} failed (HTTP {status}): {data}")
        return data

    def put_json(self, path: str, payload: Any) -> Any:
        self.login()
        status, data = self.request_json("PUT", path, payload=payload)
        if status == 401 and self.password is not None:
            self.login(force=True)
            status, data = self.request_json("PUT", path, payload=payload)
        if not (200 <= status < 300):
            raise FleetError(f"{self.name}: PUT {path} failed (HTTP {status}): {data}")
        return data

    def post_json(self, path: str, payload: Any = None) -> Any:
        self.login()
        status, data = self.request_json("POST", path, payload=payload)
        if status == 401 and self.password is not None:
            self.login(force=True)
            status, data = self.request_json("POST", path, payload=payload)
        if not (200 <= status < 300):
            raise FleetError(f"{self.name}: POST {path} failed (HTTP {status}): {data}")
        return data

    def post_bytes(self, path: str, body: bytes, content_type: str, timeout: float | None = None) -> tuple[int, Any]:
        self.login()
        status, raw, _ = self.request(
            "POST",
            path,
            body=body,
            content_type=content_type,
            timeout=timeout,
        )
        if status == 401 and self.password is not None:
            self.login(force=True)
            status, raw, _ = self.request(
                "POST",
                path,
                body=body,
                content_type=content_type,
                timeout=timeout,
            )
        parsed: Any = None
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = raw.decode("utf-8", errors="replace")
        return status, parsed


def format_uptime(seconds: Any) -> str:
    if not isinstance(seconds, (int, float)) or seconds < 0:
        return "-"
    s = int(seconds)
    days, rem = divmod(s, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d{hours}h"
    if hours > 0:
        return f"{hours}h{mins}m"
    if mins > 0:
        return f"{mins}m{secs}s"
    return f"{secs}s"


def format_video(vstat: Any) -> str:
    if not isinstance(vstat, dict):
        return "-"
    if not vstat.get("signal"):
        return "no-signal"
    w = vstat.get("width", "?")
    h = vstat.get("height", "?")
    hz = vstat.get("inputHz")
    if hz is not None:
        return f"{w}x{h}@{hz}"
    return f"{w}x{h}"


def format_net(info: dict[str, Any]) -> str:
    net = info.get("net")
    if not isinstance(net, dict):
        return "-"
    if not net.get("up"):
        return "down"
    mbps = net.get("mbps")
    if isinstance(mbps, (int, float)) and mbps > 0:
        return f"up/{int(mbps)}M"
    return "up"


def print_table(headers: list[str], rows: list[list[str]]) -> None:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    print(fmt.format(*headers))
    print(fmt.format(*["-" * w for w in widths]))
    for row in rows:
        print(fmt.format(*row))


def cmd_status(clients: list[DeviceClient], args: argparse.Namespace) -> int:
    records: list[dict[str, Any]] = []
    for client in clients:
        info = client.get_json("/api/v1/system/info")
        if not isinstance(info, dict):
            raise FleetError(f"{client.name}: unexpected /api/v1/system/info response")
        vstat = client.get_json("/api/v1/video/status")
        trial_s = info.get("trialSeconds", 0) or 0
        temp = info.get("tempC")
        temp_str = f"{temp:.1f}" if isinstance(temp, (int, float)) else "-"
        rec = {
            "host": client.name,
            "board": str(info.get("boardId", "-")),
            "version": str(info.get("version", "-")),
            "slot": str(info.get("partition") or info.get("slot") or "-"),
            "trial": f"{int(trial_s)}s" if trial_s else "0",
            "uptime": format_uptime(info.get("uptimeSeconds")),
            "tempC": temp_str,
            "video": format_video(vstat),
            "net": format_net(info),
        }
        records.append(rec)
    if args.json:
        print(json.dumps(records, indent=2))
        return 0
    cols = ["host", "board", "version", "slot", "trial", "uptime", "tempC", "video", "net"]
    rows = [[str(r[c]) for c in cols] for r in records]
    print_table(cols, rows)
    return 0


def compute_diff(current: dict[str, Any], desired: dict[str, Any]) -> dict[str, Any]:
    changed: dict[str, Any] = {}
    for key, want in desired.items():
        if key not in current or current[key] != want:
            changed[key] = want
    return changed


def format_diff_lines(current: dict[str, Any], changed: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    for key, want in changed.items():
        cur_val = redact_value(key, current.get(key))
        want_val = redact_value(key, want)
        lines.append(f"  {key}: {json.dumps(cur_val)} -> {json.dumps(want_val)}")
    return lines


def cmd_settings(clients: list[DeviceClient], apply: bool, dry_run: bool) -> int:
    for client in clients:
        desired = client.device.get("settings")
        if not isinstance(desired, dict) or not desired:
            print(f"[{client.name}] no declarative settings configured")
            continue
        current = client.get_json("/api/v1/settings")
        if not isinstance(current, dict):
            raise FleetError(f"{client.name}: unexpected /api/v1/settings response")
        changed = compute_diff(current, desired)
        if not changed:
            print(f"[{client.name}] settings in sync")
            continue
        action = "would apply" if (apply and dry_run) else ("applying" if apply else "drift")
        print(f"[{client.name}] {action} {len(changed)} setting(s):")
        for line in format_diff_lines(current, changed):
            print(line)
        if apply and not dry_run:
            client.put_json("/api/v1/settings", changed)
            print(f"[{client.name}] applied")
    return 0


def cmd_sync_oidc(clients: list[DeviceClient], dry_run: bool) -> int:
    for client in clients:
        desired = client.device.get("oidc")
        if desired is None:
            continue
        if not isinstance(desired, dict):
            raise FleetError(f"{client.name}: inventory 'oidc' must be an object or null")
        current = client.get_json("/api/v1/auth/oidc")
        if not isinstance(current, dict):
            raise FleetError(f"{client.name}: unexpected /api/v1/auth/oidc response")

        # Handle both real ESP-KVM envelope {"config": {...}|null, "clockReady": bool}
        # and flat OIDC dicts cleanly.
        if "config" in current and "config" not in desired:
            cur_cfg = current.get("config")
            cur_map = cur_cfg if isinstance(cur_cfg, dict) else {}
            changed = compute_diff(cur_map, desired)
            payload: dict[str, Any] = {"config": desired}
            if client.password is not None:
                payload["current"] = client.password
        elif "config" in current and "config" in desired:
            cur_cfg = current.get("config")
            want_cfg = desired.get("config")
            if cur_cfg == want_cfg:
                changed = {}
            else:
                changed = {"config": want_cfg}
            payload = dict(desired)
            if "current" not in payload and client.password is not None:
                payload["current"] = client.password
        else:
            cur_map = current
            changed = compute_diff(cur_map, desired)
            payload = dict(changed)

        if not changed:
            print(f"[{client.name}] oidc in sync")
            continue
        label = "would update" if dry_run else "updating"
        print(f"[{client.name}] {label} oidc:")
        for line in format_diff_lines(cur_map if "config" not in changed else current, changed):
            print(line)
        if not dry_run:
            client.put_json("/api/v1/auth/oidc", payload)
            print(f"[{client.name}] oidc updated")
    return 0


def _fetch_remote_bytes(url: str, insecure: bool, timeout: float) -> bytes:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise FleetError(f"refusing non-HTTPS remote URL: {url}")
    ctx = make_ssl_context(insecure)
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            return resp.read()
    except (urllib.error.URLError, OSError) as exc:
        raise FleetError(f"failed to fetch {url}: {exc}") from exc


def _resolve_remote_bin_url(manifest_url: str, file_or_url: str) -> str:
    if file_or_url.startswith("https://"):
        return file_or_url
    if not file_or_url or "/" in file_or_url or "\\" in file_or_url or ".." in file_or_url:
        raise FleetError(f"unsafe firmware reference in manifest: {file_or_url!r}")
    base = manifest_url.rsplit("/", 1)[0]
    return f"{base}/{file_or_url}"


def load_and_verify_firmware(
    manifest_ref: str,
    bin_path: str | None,
    insecure: bool,
    timeout: float,
) -> tuple[dict[str, Any], bytes]:
    is_remote = manifest_ref.startswith("https://") or manifest_ref.startswith("http://")
    if is_remote:
        raw_manifest = _fetch_remote_bytes(manifest_ref, insecure=insecure, timeout=timeout)
    else:
        try:
            with open(manifest_ref, "rb") as fh:
                raw_manifest = fh.read()
        except OSError as exc:
            raise FleetError(f"failed to read manifest {manifest_ref}: {exc}") from exc

    try:
        manifest = json.loads(raw_manifest.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FleetError(f"invalid manifest JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise FleetError("manifest must be a JSON object")

    for req_key in ("version", "board", "sha256"):
        if not isinstance(manifest.get(req_key), str) or not manifest[req_key].strip():
            raise FleetError(f"manifest missing required string field '{req_key}'")
    want_sha = manifest["sha256"].strip().lower()
    if len(want_sha) != 64 or any(c not in "0123456789abcdef" for c in want_sha):
        raise FleetError("manifest 'sha256' must be 64 hexadecimal characters")

    ref = manifest.get("url") or manifest.get("file")
    if not bin_path and (not isinstance(ref, str) or not ref.strip()):
        raise FleetError("manifest must contain 'file' or 'url' (or pass --bin)")

    if bin_path:
        try:
            with open(bin_path, "rb") as fh:
                fw_bytes = fh.read()
        except OSError as exc:
            raise FleetError(f"failed to read firmware binary {bin_path}: {exc}") from exc
    elif is_remote:
        fw_url = _resolve_remote_bin_url(manifest_ref, ref.strip())
        fw_bytes = _fetch_remote_bytes(fw_url, insecure=insecure, timeout=timeout)
    else:
        local_ref = ref.strip()
        if os.path.isabs(local_ref) or "/" in local_ref or "\\" in local_ref or ".." in local_ref:
            raise FleetError(f"unsafe local firmware filename in manifest: {local_ref!r}")
        fw_path = os.path.join(os.path.dirname(os.path.abspath(manifest_ref)), local_ref)
        try:
            with open(fw_path, "rb") as fh:
                fw_bytes = fh.read()
        except OSError as exc:
            raise FleetError(f"failed to read firmware binary {fw_path}: {exc}") from exc

    if len(fw_bytes) == 0:
        raise FleetError("firmware binary is empty")
    if len(fw_bytes) > MAX_FW_SIZE:
        raise FleetError(f"firmware size {len(fw_bytes)} exceeds slot limit {MAX_FW_SIZE} (0x400000)")

    manifest_size = manifest.get("size")
    if manifest_size is not None:
        if not isinstance(manifest_size, int) or manifest_size <= 0:
            raise FleetError("manifest 'size' must be a positive integer")
        if manifest_size > MAX_FW_SIZE:
            raise FleetError(f"manifest size {manifest_size} exceeds slot limit {MAX_FW_SIZE} (0x400000)")
        if len(fw_bytes) != manifest_size:
            raise FleetError(f"firmware size mismatch: got {len(fw_bytes)}, manifest expects {manifest_size}")

    got_sha = hashlib.sha256(fw_bytes).hexdigest().lower()
    if got_sha != want_sha:
        raise FleetError(f"firmware SHA-256 mismatch: got {got_sha}, manifest expects {want_sha}")

    return manifest, fw_bytes


def wait_for_trial_boot(
    client: DeviceClient,
    want_version: str,
    reboot_timeout: float,
    poll_interval: float,
) -> dict[str, Any]:
    deadline = time.monotonic() + reboot_timeout
    last_err = ""
    while time.monotonic() < deadline:
        try:
            info = client.get_json("/api/v1/system/info", timeout=min(client.timeout, 10.0))
            if isinstance(info, dict):
                cur_ver = info.get("version")
                trial_s = info.get("trialSeconds", 0) or 0
                net = info.get("net")
                net_up = isinstance(net, dict) and net.get("up") is True
                if cur_ver == want_version and trial_s > 0 and net_up:
                    return info
                last_err = (
                    f"version={cur_ver!r} trialSeconds={trial_s!r} net.up={net_up!r}"
                )
        except (FleetError, urllib.error.URLError, OSError, TimeoutError) as exc:
            last_err = str(exc)
        time.sleep(poll_interval)
    raise FleetError(
        f"{client.name}: timed out waiting for trial boot of {want_version} ({last_err})"
    )


def cmd_ota(clients: list[DeviceClient], args: argparse.Namespace) -> int:
    trial = args.trial
    if trial < TRIAL_MIN_S or trial > TRIAL_MAX_S:
        raise FleetError(f"--trial must be between {TRIAL_MIN_S} and {TRIAL_MAX_S} seconds")

    manifest, fw_bytes = load_and_verify_firmware(
        args.manifest,
        bin_path=args.bin,
        insecure=args.insecure,
        timeout=args.timeout,
    )
    want_ver = manifest["version"]
    want_board = manifest["board"]
    sha_short = manifest["sha256"][:12]
    print(
        f"verified {want_ver} for {want_board} "
        f"({len(fw_bytes)} bytes, sha256={sha_short}...)"
    )

    ordered = sorted(
        clients,
        key=lambda c: (int(c.device.get("otaOrder", 100)), c.name),
    )

    for client in ordered:
        info = client.get_json("/api/v1/system/info")
        if not isinstance(info, dict):
            raise FleetError(f"{client.name}: unexpected /api/v1/system/info response")
        board_id = info.get("boardId")
        if board_id != want_board:
            raise FleetError(
                f"{client.name}: board mismatch (device={board_id!r}, manifest={want_board!r})"
            )
        cur_ver = info.get("version")
        if cur_ver == want_ver and not args.force:
            print(f"[{client.name}] already on {want_ver}; skipping (use --force to reflash)")
            continue
        trial_s = info.get("trialSeconds", 0) or 0
        if trial_s > 0:
            raise FleetError(
                f"{client.name}: refusing OTA while trialSeconds={trial_s} (> 0); keep or roll back first"
            )
        if args.dry_run:
            print(
                f"[{client.name}] dry-run: would upload {want_ver} "
                f"({len(fw_bytes)} bytes) with trial={trial}s (from {cur_ver})"
            )
            continue

        print(f"[{client.name}] uploading {want_ver} with trial={trial}s (from {cur_ver})")
        status, resp = client.post_bytes(
            f"/api/v1/system/update?trial={trial}",
            fw_bytes,
            content_type="application/octet-stream",
            timeout=max(args.timeout, 120.0),
        )
        if not (200 <= status < 300):
            raise FleetError(f"{client.name}: upload failed (HTTP {status}): {resp}")

        print(f"[{client.name}] waiting for reboot and trial verification...")
        boot_info = wait_for_trial_boot(
            client,
            want_version=want_ver,
            reboot_timeout=args.reboot_timeout,
            poll_interval=args.poll_interval,
        )
        print(
            f"[{client.name}] booted {boot_info.get('version')} "
            f"(trialSeconds={boot_info.get('trialSeconds')}, net.up=True)"
        )

        if args.no_keep:
            print(f"[{client.name}] --no-keep set; leaving trial armed")
            continue

        client.post_json("/api/v1/system/update/keep")
        after = client.get_json("/api/v1/system/info")
        if not isinstance(after, dict):
            raise FleetError(f"{client.name}: unexpected /api/v1/system/info after keep")
        after_trial = after.get("trialSeconds", 0) or 0
        if after_trial != 0:
            raise FleetError(
                f"{client.name}: expected trialSeconds=0 after keep, got {after_trial}"
            )
        print(f"[{client.name}] kept {want_ver} (trialSeconds=0)")

    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="espkvm-fleet",
        description="Declarative fleet management CLI for ESP-KVM devices.",
    )
    p.add_argument("--inventory", default=None, help="Path to fleet inventory JSON (or ESPKVM_FLEET_INVENTORY)")
    p.add_argument("--host", action="append", default=None, help="Target device name (repeatable; default all)")
    p.add_argument("--password-env", default="ESPKVM_PASSWORD", help="Env var holding admin password")
    p.add_argument("--password-cmd", default=None, help="Command outputting admin password (e.g. op read ...)")
    p.add_argument("--password-file", default=None, help="Path to file holding admin password")
    p.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    p.add_argument("--timeout", type=float, default=15.0, help="HTTP timeout in seconds (default: 15)")

    sub = p.add_subparsers(dest="command", required=True)

    sp_status = sub.add_parser("status", help="Query system and video status for fleet devices")
    sp_status.add_argument("--json", action="store_true", help="Emit JSON output")

    sub.add_parser("diff-settings", help="Diff live settings against inventory declarations")

    sp_apply = sub.add_parser("apply-settings", help="Apply changed settings from inventory")
    sp_apply.add_argument("--dry-run", action="store_true", help="Show changes without sending PUT")

    sp_oidc = sub.add_parser("sync-oidc", help="Sync OIDC config for devices with non-null oidc in inventory")
    sp_oidc.add_argument("--dry-run", action="store_true", help="Show changes without sending PUT")

    sp_ota = sub.add_parser("ota", help="Safe rolling Trial-OTA update")
    sp_ota.add_argument("--manifest", required=True, help="Local manifest.json path or https:// URL")
    sp_ota.add_argument("--bin", default=None, help="Explicit path to firmware .bin file")
    sp_ota.add_argument("--trial", type=int, default=180, help="Trial rollback timer seconds (60..3600)")
    sp_ota.add_argument("--force", action="store_true", help="Reflash even if already on target version")
    sp_ota.add_argument("--dry-run", action="store_true", help="Verify and plan without uploading")
    sp_ota.add_argument("--no-keep", action="store_true", help="Leave new firmware in trial state")
    sp_ota.add_argument("--reboot-timeout", type=float, default=120.0, help="Max seconds to wait for reboot")
    sp_ota.add_argument("--poll-interval", type=float, default=2.0, help="Seconds between reboot polls")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        devices = load_inventory(args.inventory)
        targets = select_devices(devices, args.host)
        password = resolve_password(args)
        clients = [
            DeviceClient(d, password=password, insecure=args.insecure, timeout=args.timeout)
            for d in targets
        ]
        if args.command == "status":
            return cmd_status(clients, args)
        if args.command == "diff-settings":
            return cmd_settings(clients, apply=False, dry_run=True)
        if args.command == "apply-settings":
            return cmd_settings(clients, apply=True, dry_run=args.dry_run)
        if args.command == "sync-oidc":
            return cmd_sync_oidc(clients, dry_run=args.dry_run)
        if args.command == "ota":
            return cmd_ota(clients, args)
        raise FleetError(f"unknown command: {args.command}")
    except FleetError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
