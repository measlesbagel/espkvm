# SPDX-FileCopyrightText: 2026 ESP-KVM contributors
# SPDX-License-Identifier: Apache-2.0
#
# Header-only web component: HTTP/HTTPS server, WebSockets, REST APIs, auth,
# OIDC, MCP, TLS certs, and virtual media all live in pure Blood (`blood/kvm_fw/`).

idf_component_register(
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "."
    REQUIRES
        esp_http_server
        esp_https_server
        kvm_blood
)
