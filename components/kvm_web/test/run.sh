#!/bin/sh
# Stateful C integration suites for `kvm_web` Blood modules (`url_media`,
# `net_snap`, `mcp_rpc`, and `oidc`). Pure-logic tests run via `blood test`.
set -e
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

blood_exe=${BLOOD:-blood}
mkdir -p "$out/blood"
(cd "$repo/blood" && env -u BLOOD_CC "$blood_exe" build kvm_fw --emit staticlib \
    -o "$out/blood/libkvm_blood.a" --emit-header "$out/blood/kvm_blood.h")
rt_dir="$repo/components/kvm_blood"
rt_srcs="$rt_dir/kvm_rt_core.c $rt_dir/kvm_rt_sys.c $rt_dir/kvm_rt_net.c $rt_dir/kvm_rt_tls_ws.c $rt_dir/kvm_rt_boot_http.c $rt_dir/kvm_rt_host_stubs.c"

cc -std=gnu11 -pthread -Wall -Wextra -O2 -I "$out/blood" -I "$rt_dir" -I "$here/url_stub" -I "$here/.." \
   -I "$here/../include" -I "$here/../../kvm_media/include" \
   "$here/test_url_media.c" "$here/url_stub/url_rt_bridge.c" $rt_srcs "$out/blood/libkvm_blood.a" -lm \
   -o "$out/test_url_media"
"$out/test_url_media"

cfg=$here/../../kvm_config
if [ -n "${CJSON_DIR+set}" ]; then
    cjson=$CJSON_DIR
    if [ -z "$cjson" ] || ! "$here/../../../tools/fetch-cjson.sh" --check "$cjson" >/dev/null; then
        echo "net_snap: CJSON_DIR='$cjson' is not the firmware's cJSON" >&2
        exit 1
    fi
else
    cjson=$here/../../../managed_components/espressif__cjson/cJSON
    if [ ! -f "$cjson/cJSON.c" ]; then
        cjson=$here/../../../.cjson
    fi
fi
if [ -f "$cjson/cJSON.c" ] && [ -f "$cjson/cJSON.h" ]; then
    cc -std=gnu11 -pthread -Wall -Wextra -O2 -I "$cfg/test/stub" -I "$here/.." -I "$cfg" \
       -I "$cfg/include" -I "$out/blood" -I "$rt_dir" -I "$here/../../kvm_board/include" -I "$cjson" \
       "$here/test_net_snap.c" "$cfg/test/fake_nvs.c" "$cfg/test/cfg_rt_bridge.c" \
       $rt_srcs "$cjson/cJSON.c" "$out/blood/libkvm_blood.a" -lm -o "$out/test_net_snap"
    "$out/test_net_snap"
    cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$rt_dir" -I "$here/.." -I "$cjson" \
       "$here/test_mcp_rpc.c" $rt_srcs "$cjson/cJSON.c" \
       "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_mcp_rpc"
    "$out/test_mcp_rpc"
    cc -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -O2 -I "$out/blood" -I "$rt_dir" -I "$here/.." -I "$cjson" \
       "$here/test_oidc.c" "$here/oidc_rt_bridge.c" $rt_srcs "$cjson/cJSON.c" \
       "$out/blood/libkvm_blood.a" -lcrypto -lpthread -lm -o "$out/test_oidc"
    "$out/test_oidc"
else
    echo "net_snap: skipped, no cJSON at $cjson (set CJSON_DIR or run tools/fetch-cjson.sh)"
fi
