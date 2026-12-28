#!/bin/sh
# One-time passwords against the RFC's own vectors, release tags compared, when the
# network guard counts the device as on a network, the URL media task's selections
# (url_media.c over a fake HTTP client and media layer), and the guard's USB network
# hold across a rollback (over the real settings store, as kvm_config's tests run
# it), on this machine.
set -e
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

blood_exe=${BLOOD:-blood}
mkdir -p "$out/blood"
(cd "$repo/blood" && env -u BLOOD_CC "$blood_exe" build kvm_fw --emit staticlib \
    -o "$out/blood/libkvm_blood.a" --emit-header "$out/blood/kvm_blood.h")
rt_c="$repo/components/kvm_blood/kvm_blood_rt.c"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/.." "$here/test_totp.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_totp"
"$out/test_totp"
cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/.." "$here/test_fw_version.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_fw_version"
"$out/test_fw_version"
cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/.." "$here/test_net_health.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_net_health"
"$out/test_net_health"
cc -std=gnu11 -pthread -Wall -Wextra -O2 -I "$out/blood" -I "$here/url_stub" -I "$here/.." \
   -I "$here/../include" -I "$here/../../kvm_media/include" \
   "$here/test_url_media.c" "$here/../url_media.c" "$rt_c" "$out/blood/libkvm_blood.a" -lm \
   -o "$out/test_url_media"
"$out/test_url_media"

cfg=$here/../../kvm_config
# Set means meant: a job that names a cJSON must not skip these quietly, nor
# compile any other cJSON than the one the firmware ships.
if [ -n "${CJSON_DIR+set}" ]; then
    cjson=$CJSON_DIR
    if [ -z "$cjson" ] || ! "$here/../../../tools/fetch-cjson.sh" --check "$cjson" >/dev/null; then
        echo "net_snap: CJSON_DIR='$cjson' is not the firmware's cJSON (tools/fetch-cjson.sh fetches it; unset CJSON_DIR to use a firmware build's)" >&2
        exit 1
    fi
else
    cjson=$here/../../../managed_components/espressif__cjson/cJSON
fi
if [ -f "$cjson/cJSON.c" ] && [ -f "$cjson/cJSON.h" ]; then
    cc -std=gnu11 -pthread -Wall -Wextra -O2 -I "$cfg/test/stub" -I "$here/.." -I "$cfg" \
       -I "$cfg/include" -I "$out/blood" -I "$here/../../kvm_board/include" -I "$cjson" \
       "$here/test_net_snap.c" "$here/../net_snap.c" "$cfg/test/fake_nvs.c" "$cfg/kvm_settings.c" \
       "$cfg/kvm_settings_table.c" "$cfg/kvm_profiles.c" \
       "$rt_c" "$cjson/cJSON.c" "$out/blood/libkvm_blood.a" -lm -o "$out/test_net_snap"
    "$out/test_net_snap"
    cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/.." -I "$cjson" \
       "$here/test_mcp_rpc.c" "$here/../mcp_rpc.c" "$rt_c" "$cjson/cJSON.c" \
       "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_mcp_rpc"
    "$out/test_mcp_rpc"
    cc -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -O2 -I "$out/blood" -I "$here/.." -I "$cjson" \
       "$here/test_oidc.c" "$here/../oidc.c" "$here/../oidc_client.c" "$rt_c" "$cjson/cJSON.c" \
       "$out/blood/libkvm_blood.a" -lcrypto -lpthread -lm -o "$out/test_oidc"
    "$out/test_oidc"
else
    echo "net_snap: skipped, no cJSON at $cjson (build the firmware once, or set CJSON_DIR)"
fi
