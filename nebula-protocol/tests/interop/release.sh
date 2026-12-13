#!/usr/bin/env bash
# Run from a Linux amd64 host. No Docker, TUN or elevated privileges required.
set -euo pipefail
cd "$(dirname "$0")/../../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
version=1.12.0
repo=https://github.com/slackhq/nebula
export NEBULA_BIN="$work/nebula" NEBULA_FIXTURES="$work" NEBULA_VECTORS="$work/vectors"
export NEBULA_WIRE="$work/wire-check"
# One test binary built inside the release package answers every oracle.
export NEBULA_FIREWALL_ORACLE="$work/oracle.test" NEBULA_PACKET_ORACLE="$work/oracle.test"
export NEBULA_REPLAY_ORACLE="$work/oracle.test" NEBULA_META_ORACLE="$work/oracle.test"
export NEBULA_CERT_ORACLE="$work/oracle.test"
root=$PWD
filter=go_release
case "${1:-}" in
  --properties-only) filter=go_release_ephyra_ ;;
  "") ;;
  *) echo "usage: $0 [--properties-only]" >&2; exit 2 ;;
esac
(
  cd "$work"
  if [[ $filter == go_release ]]; then
    curl -fsSL --retry 3 "$repo/releases/download/v$version/nebula-linux-amd64.tar.gz" -o bin.tgz
    echo '44bf6ae565cf7e5391ca49e8c5f9e3b825755c385eacf79a1f0d28a0b7d3fe51  bin.tgz' | sha256sum -c -
    tar xzf bin.tgz nebula nebula-cert
    ./nebula -version | grep -Fx "Version: $version"
    ./nebula-cert ca -name interop -version 2
    ./nebula-cert sign -name host-a -ip 10.100.0.1/16
    ./nebula-cert sign -name host-b -ip 10.100.0.2/16
    ./nebula-cert sign -name host-c -ip 10.100.0.3/16
  fi

  curl -fsSL --retry 3 "https://codeload.github.com/slackhq/nebula/tar.gz/refs/tags/v$version" -o src.tgz
  echo 'f4d33fbe0a57d2914b8cc94b463d3f170990f92f34251aaef1ca80fb5cd952b0  src.tgz' | sha256sum -c -
  tar xzf src.tgz
  cd "nebula-$version"
  # Use the release's own Go module and dependency versions for both helpers.
  go build -mod=readonly -o "$NEBULA_WIRE" "$root/nebula-protocol/tests/interop/wire/main.go"
  if [[ $filter == go_release ]]; then
    "$NEBULA_WIRE" -vectors > "$NEBULA_VECTORS"
  fi
  cp "$root/nebula-firewall/tests/interop/rust_firewall_oracle_test.go" \
    "$root/nebula-listener/tests/interop/rust_packet_oracle_test.go" \
    "$root/nebula-protocol/tests/interop/rust_replay_oracle_test.go" \
    "$root/nebula-protocol/tests/interop/rust_meta_oracle_test.go" \
    "$root/nebula-protocol/tests/interop/rust_cert_oracle_test.go" .
  go test -mod=readonly -c -o "$NEBULA_FIREWALL_ORACLE" .
)
cargo test --locked -p nebula-protocol -p nebula-firewall -p nebula-listener \
  --test interop_aes --test wire_smoke --test interop_firewall --test interop_packet \
  --test interop_replay --test interop_cert "$filter" -- --ignored --nocapture
