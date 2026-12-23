#!/bin/sh
unset PQC_FIXTURE_GROUP
# Compare identity handling on the same synthetic certificate over loopback only.
set -eu
unset PQC_FIXTURE_BAD_SIGNATURE
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server --bin tls-identity-client
tmp=$(mktemp -d)
pid=
cleanup() {
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT HUP INT TERM
rattle-mac build rattle-port/tls_identity_fixture.rt -o "$tmp/client"
server=rattle-port/rust-fixture/target/debug/tls-loopback-server
rustclient=rattle-port/rust-fixture/target/debug/tls-identity-client
run_case() {
    label=$1; mode=$2; ips=$3; host=$4; expected=$5; sni=$6
    dir="$tmp/$label"; mkdir "$dir"
    (
        unset PQC_FIXTURE_IDENTITY_MODE PQC_FIXTURE_IP_SAN PQC_FIXTURE_DN PQC_FIXTURE_NOT_AFTER PQC_FIXTURE_SEND_CHAIN PQC_FIXTURE_STALL_MS PQC_FIXTURE_TRICKLE_MS
        export PQC_FIXTURE_TWO_CLIENTS=1
        if [ "$mode" != default ]; then export PQC_FIXTURE_IDENTITY_MODE="$mode"; fi
        if [ "$ips" = yes ]; then export PQC_FIXTURE_IP_SAN=1; fi
        exec "$server" "$dir/ca.pem"
    ) > "$dir/port" 2> "$dir/server.log" &
    pid=$!
    i=0; while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
    [ -s "$dir/port" ] && [ -s "$dir/ca.pem" ] || { cat "$dir/server.log"; exit 1; }
    port=$(cat "$dir/port")
    if "$tmp/client" "$port" "$dir/ca.pem" "$host" >"$dir/rt.out" 2>"$dir/rt.err"; then
        rt=accept
    else
        rc=$?; rt=reject
        [ "$rc" -eq 6 ] || { echo "$label unexpected Rattle exit $rc"; cat "$dir/rt.err"; exit 1; }
    fi
    if "$rustclient" "$port" "$dir/ca.pem" "$host" >"$dir/rust.out" 2>"$dir/rust.err"; then
        rust=accept
    else
        rust=reject
        grep -q NotValidForName "$dir/rust.err" || { echo "$label unexpected Rust error"; cat "$dir/rust.err"; exit 1; }
    fi
    wait "$pid" || { cat "$dir/server.log"; exit 1; }; pid=
    [ "$rt" = "$expected" ] && [ "$rust" = "$expected" ] || { echo "$label: Rattle=$rt Rust=$rust expected=$expected"; cat "$dir/server.log" "$dir/rt.err" "$dir/rust.err"; exit 1; }
    count=$(grep -F -c "fixture sni: $sni" "$dir/server.log" || true)
    [ "$count" -eq 2 ] || { echo "$label SNI mismatch"; cat "$dir/server.log"; exit 1; }
    echo "$label: $rt, SNI $sni"
}
run_case dns default no localhost accept 'Some("localhost")'
run_case wrong-dns default no wrong.example reject 'Some("wrong.example")'
run_case ip4 default yes 127.0.0.1 accept None
run_case ip6 default yes ::1 accept None
run_case wrong-ip default yes 127.0.0.2 reject None
run_case no-ip default no 127.0.0.1 reject None
run_case cn-only cn-only no localhost reject 'Some("localhost")'
run_case partial partial no foo.example.test reject 'Some("foo.example.test")'
run_case wildcard wildcard no foo.example.test accept 'Some("foo.example.test")'
run_case deep-wildcard wildcard no deep.foo.example.test reject 'Some("deep.foo.example.test")'
echo "loopback Rustls identity differential passed"
