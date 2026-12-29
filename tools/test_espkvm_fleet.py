#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ESP-KVM contributors
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for espkvm-fleet.py using a local http.server mock KVM."""

from __future__ import annotations

import hashlib
import http.server
import importlib.util
import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from typing import Any

SCRIPT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "espkvm-fleet.py")


def _load_fleet_module():
    spec = importlib.util.spec_from_file_location("espkvm_fleet", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fleet = _load_fleet_module()


class MockKvmState:
    def __init__(self, board: str = "p4-eth-rev3", version: str = "v.0.99.4", password: str = "secretpw") -> None:
        self.lock = threading.Lock()
        self.board = board
        self.version = version
        self.password = password
        self.session_token = "tok12345"
        self.trial_seconds = 0
        self.pending_version: str | None = None
        self.info_polls_after_upload = 0
        self.net_up = True
        self.settings: dict[str, Any] = {
            "upd_url": "https://fw.espkvm.io/latest.json",
            "hostname": "albipes",
            "wifi_pass": "old-wifi-pw",
            "mqtt_token": "old-token",
        }
        self.oidc: dict[str, Any] = {
            "config": {"issuer": "https://old.idp.example", "client_id": "kvm-1", "client_secret": "old-sec"},
            "clockReady": True,
        }
        self.events: list[tuple[str, str, Any]] = []
        self.last_upload_bytes: bytes | None = None
        self.last_upload_trial: str | None = None
        self.require_auth = True


class MockKvmServer:
    def __init__(self, state: MockKvmState) -> None:
        self.state = state
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def _send_json(self, code: int, obj: Any, extra_headers: dict[str, str] | None = None) -> None:
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _has_session(self) -> bool:
                if not outer.state.require_auth:
                    return True
                cookie = self.headers.get("Cookie", "")
                return f"kvm_session={outer.state.session_token}" in cookie

            def _require_csrf(self) -> bool:
                return self.headers.get("X-ESP-KVM") == "1"

            def do_GET(self) -> None:  # noqa: N802
                if not self._has_session():
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if self.path == "/api/v1/system/info":
                    with outer.state.lock:
                        if outer.state.pending_version is not None:
                            outer.state.info_polls_after_upload += 1
                            if outer.state.info_polls_after_upload == 1:
                                # Simulate transient reboot disconnect by closing socket
                                self.send_response(503)
                                self.end_headers()
                                return
                            outer.state.version = outer.state.pending_version
                            outer.state.pending_version = None
                        info = {
                            "boardId": outer.state.board,
                            "version": outer.state.version,
                            "partition": "ota_1",
                            "trialSeconds": outer.state.trial_seconds,
                            "uptimeSeconds": 3665,
                            "tempC": 44.2,
                            "net": {"up": outer.state.net_up, "mbps": 100},
                        }
                    self._send_json(200, info)
                    return
                if self.path == "/api/v1/video/status":
                    self._send_json(200, {"signal": True, "width": 1920, "height": 1080, "inputHz": 60})
                    return
                if self.path == "/api/v1/settings":
                    with outer.state.lock:
                        snap = dict(outer.state.settings)
                    self._send_json(200, snap)
                    return
                if self.path == "/api/v1/auth/oidc":
                    with outer.state.lock:
                        snap = json.loads(json.dumps(outer.state.oidc))
                    self._send_json(200, snap)
                    return
                self._send_json(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                if not self._require_csrf():
                    self._send_json(403, {"error": "missing X-ESP-KVM"})
                    return
                clen = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(clen) if clen > 0 else b""
                if self.path == "/api/v1/auth/login":
                    data = json.loads(raw.decode("utf-8"))
                    if data.get("password") == outer.state.password:
                        self._send_json(
                            200,
                            {"ok": True},
                            extra_headers={"Set-Cookie": f"kvm_session={outer.state.session_token}; Path=/"},
                        )
                    else:
                        self._send_json(401, {"error": "wrong password"})
                    return
                if not self._has_session():
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if self.path.startswith("/api/v1/system/update?trial="):
                    trial_val = self.path.split("=", 1)[1]
                    with outer.state.lock:
                        outer.state.last_upload_bytes = raw
                        outer.state.last_upload_trial = trial_val
                        outer.state.trial_seconds = int(trial_val)
                        outer.state.pending_version = outer.state.target_ver_hint
                        outer.state.info_polls_after_upload = 0
                        outer.state.events.append(("POST", self.path, len(raw)))
                    self._send_json(200, {"ok": True})
                    return
                if self.path == "/api/v1/system/update/keep":
                    with outer.state.lock:
                        outer.state.trial_seconds = 0
                        outer.state.events.append(("POST", self.path, None))
                    self._send_json(200, {"ok": True})
                    return
                self._send_json(404, {"error": "not found"})

            def do_PUT(self) -> None:  # noqa: N802
                if not self._require_csrf():
                    self._send_json(403, {"error": "missing X-ESP-KVM"})
                    return
                if not self._has_session():
                    self._send_json(401, {"error": "unauthorized"})
                    return
                clen = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(clen) if clen > 0 else b""
                data = json.loads(raw.decode("utf-8"))
                if self.path == "/api/v1/settings":
                    with outer.state.lock:
                        outer.state.settings.update(data)
                        outer.state.events.append(("PUT", self.path, data))
                    self._send_json(200, outer.state.settings)
                    return
                if self.path == "/api/v1/auth/oidc":
                    with outer.state.lock:
                        outer.state.oidc["config"] = data.get("config")
                        outer.state.events.append(("PUT", self.path, data))
                    self._send_json(200, outer.state.oidc)
                    return
                self._send_json(404, {"error": "not found"})

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class EspkvmFleetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.state1 = MockKvmState(board="p4-eth-rev3", version="v.0.99.4")
        self.state1.target_ver_hint = "v.0.99.5"
        self.srv1 = MockKvmServer(self.state1)
        self.srv1.start()

        self.state2 = MockKvmState(board="p4-eth-rev3", version="v.0.99.4")
        self.state2.target_ver_hint = "v.0.99.5"
        self.srv2 = MockKvmServer(self.state2)
        self.srv2.start()

        self.pw_file = os.path.join(self.tmpdir.name, "pw.txt")
        with open(self.pw_file, "w", encoding="utf-8") as fh:
            fh.write("secretpw\n")

        self.inv_path = os.path.join(self.tmpdir.name, "inventory.json")
        self.inventory = {
            "devices": [
                {
                    "name": "seladonia",
                    "proxyUrl": self.srv2.url,
                    "board": "p4-eth-rev3",
                    "otaOrder": 90,
                    "settings": {"upd_url": "https://fw.kvm.example/p4-eth-rev3/manifest.json"},
                    "oidc": None,
                },
                {
                    "name": "albipes",
                    "proxyUrl": self.srv1.url,
                    "board": "p4-eth-rev3",
                    "otaOrder": 10,
                    "settings": {
                        "upd_url": "https://fw.kvm.example/p4-eth-rev3/manifest.json",
                        "hostname": "albipes",
                        "wifi_pass": "new-wifi-pw",
                        "mqtt_token": "new-token",
                    },
                    "oidc": {
                        "issuer": "https://idp.example",
                        "client_id": "kvm-1",
                        "client_secret": "new-sec",
                    },
                },
            ]
        }
        with open(self.inv_path, "w", encoding="utf-8") as fh:
            json.dump(self.inventory, fh)

    def tearDown(self) -> None:
        self.srv1.stop()
        self.srv2.stop()
        self.tmpdir.cleanup()

    def _run_cli(self, *args: str) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        argv = ["--inventory", self.inv_path, "--password-file", self.pw_file, *args]
        with redirect_stdout(out), redirect_stderr(err):
            rc = fleet.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_status_table_and_json(self) -> None:
        rc, out, err = self._run_cli("status")
        self.assertEqual(rc, 0, err)
        for col in ("host", "board", "version", "slot", "trial", "uptime", "tempC", "video", "net"):
            self.assertIn(col, out)
        self.assertIn("albipes", out)
        self.assertIn("1920x1080@60", out)
        self.assertIn("up/100M", out)

        rc, out_json, err = self._run_cli("--host", "albipes", "status", "--json")
        self.assertEqual(rc, 0, err)
        data = json.loads(out_json)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["host"], "albipes")
        self.assertEqual(data[0]["board"], "p4-eth-rev3")
        self.assertEqual(data[0]["slot"], "ota_1")

    def test_diff_and_apply_settings_redacts_secrets_and_sends_changed_only(self) -> None:
        rc, out, err = self._run_cli("--host", "albipes", "diff-settings")
        self.assertEqual(rc, 0, err)
        self.assertIn("upd_url", out)
        self.assertIn("wifi_pass", out)
        self.assertIn("mqtt_token", out)
        self.assertIn("<redacted>", out)
        self.assertNotIn("old-wifi-pw", out)
        self.assertNotIn("new-wifi-pw", out)
        self.assertNotIn("new-token", out)
        self.assertNotIn("hostname:", out)
        self.assertEqual(self.state1.events, [])

        # dry-run sends nothing
        rc, out, err = self._run_cli("--host", "albipes", "apply-settings", "--dry-run")
        self.assertEqual(rc, 0, err)
        self.assertIn("would apply", out)
        self.assertEqual(self.state1.events, [])

        # apply sends ONLY changed keys
        rc, out, err = self._run_cli("--host", "albipes", "apply-settings")
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(self.state1.events), 1)
        meth, path, body = self.state1.events[0]
        self.assertEqual((meth, path), ("PUT", "/api/v1/settings"))
        self.assertEqual(
            body,
            {
                "upd_url": "https://fw.kvm.example/p4-eth-rev3/manifest.json",
                "wifi_pass": "new-wifi-pw",
                "mqtt_token": "new-token",
            },
        )
        # Re-diff is now clean
        rc, out, err = self._run_cli("--host", "albipes", "diff-settings")
        self.assertEqual(rc, 0, err)
        self.assertIn("in sync", out)

    def test_sync_oidc(self) -> None:
        rc, out, err = self._run_cli("sync-oidc", "--dry-run")
        self.assertEqual(rc, 0, err)
        self.assertIn("[albipes] would update oidc", out)
        self.assertNotIn("[seladonia]", out)
        self.assertNotIn("new-sec", out)
        self.assertEqual(self.state1.events, [])

        rc, out, err = self._run_cli("sync-oidc")
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(self.state1.events), 1)
        meth, path, body = self.state1.events[0]
        self.assertEqual((meth, path), ("PUT", "/api/v1/auth/oidc"))
        self.assertEqual(body["config"]["issuer"], "https://idp.example")
        self.assertEqual(body["current"], "secretpw")

        # Second sync is a no-op
        rc, out, err = self._run_cli("sync-oidc")
        self.assertEqual(rc, 0, err)
        self.assertIn("oidc in sync", out)
        self.assertEqual(len(self.state1.events), 1)

    def _write_manifest(self, fw_bytes: bytes, board: str = "p4-eth-rev3", sha_override: str | None = None) -> str:
        bin_name = "espkvm-v.0.99.5-p4-eth-rev3.bin"
        bin_path = os.path.join(self.tmpdir.name, bin_name)
        with open(bin_path, "wb") as fh:
            fh.write(fw_bytes)
        manifest = {
            "version": "v.0.99.5",
            "board": board,
            "file": bin_name,
            "sha256": sha_override or hashlib.sha256(fw_bytes).hexdigest(),
            "size": len(fw_bytes),
        }
        mpath = os.path.join(self.tmpdir.name, "manifest.json")
        with open(mpath, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh)
        return mpath

    def test_ota_rolling_order_trial_reboot_keep(self) -> None:
        fw = b"ESP-KVM-TEST-FIRMWARE-" * 100
        mpath = self._write_manifest(fw)
        rc, out, err = self._run_cli(
            "ota",
            "--manifest",
            mpath,
            "--trial",
            "180",
            "--reboot-timeout",
            "5",
            "--poll-interval",
            "0.05",
        )
        self.assertEqual(rc, 0, err)
        # albipes (otaOrder=10) runs before seladonia (otaOrder=90)
        self.assertLess(out.index("[albipes] uploading"), out.index("[seladonia] uploading"))
        for st in (self.state1, self.state2):
            self.assertEqual(st.version, "v.0.99.5")
            self.assertEqual(st.trial_seconds, 0)
            self.assertEqual(st.last_upload_bytes, fw)
            self.assertEqual(st.last_upload_trial, "180")
            self.assertEqual(
                [e[1] for e in st.events],
                ["/api/v1/system/update?trial=180", "/api/v1/system/update/keep"],
            )

    def test_ota_rejects_sha256_mismatch_before_touching_device(self) -> None:
        fw = b"ESP-KVM-TEST-FIRMWARE"
        mpath = self._write_manifest(fw, sha_override="0" * 64)
        rc, _out, err = self._run_cli("ota", "--manifest", mpath)
        self.assertNotEqual(rc, 0)
        self.assertIn("SHA-256 mismatch", err)
        self.assertEqual(self.state1.events, [])
        self.assertEqual(self.state2.events, [])

    def test_ota_rejects_board_mismatch(self) -> None:
        fw = b"ESP-KVM-TEST-FIRMWARE"
        mpath = self._write_manifest(fw, board="other-board")
        rc, _out, err = self._run_cli("ota", "--manifest", mpath)
        self.assertNotEqual(rc, 0)
        self.assertIn("board mismatch", err)
        self.assertEqual(self.state1.events, [])
        self.assertEqual(self.state2.events, [])


if __name__ == "__main__":
    unittest.main()
