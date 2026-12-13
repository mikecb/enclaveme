#!/bin/bash
# The startup script of the hwcheck VM on Google Cloud (issue #39). It runs
# as root at every boot and talks to the runner (ci/hwtest/gcp-run.sh)
# through instance metadata, which the runner writes, and serial port 2,
# which the runner reads. The VM has no service account and no SSH: it
# holds no credentials, and nothing logs into it.
#
# Boot 1: build hwcheck from the commit named in metadata, run S1, S2, S8
#         and the first half of S5 and S7, send the results, then wait for
#         the verifier's ciphertext and open it (S8).
# Later boots (a reset, then a stop and start): S5, S6 and S7 again.
set -u

MD=http://metadata.google.internal/computeMetadata/v1/instance/attributes
SERIAL=/dev/ttyS1
BASE=/var/lib/hwcheck
STATE=$BASE/state
HWCHECK=/usr/local/bin/hwcheck

md() { curl -sf -H 'Metadata-Flavor: Google' "$MD/$1"; }
say() { echo "HWCHECK-MARK $*" >"$SERIAL"; }
send() { "$HWCHECK" serial-pack "$@" >"$SERIAL"; }
fail() {
    say "failed $*"
    exit 1
}

build() {
    export DEBIAN_FRONTEND=noninteractive HOME=/root
    local log=$BASE/build.log repo commit
    repo=$(md hwcheck-repo) || fail "no hwcheck-repo in metadata"
    commit=$(md hwcheck-commit) || fail "no hwcheck-commit in metadata"
    say "building $commit"
    {
        apt-get update -q &&
            apt-get install -yq build-essential git curl &&
            rm -rf "$BASE/src" && git init -q "$BASE/src" &&
            git -C "$BASE/src" fetch -q --depth 1 "$repo" "$commit" &&
            git -C "$BASE/src" checkout -q FETCH_HEAD &&
            curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
            sh -s -- -y --profile minimal --default-toolchain stable &&
            (cd "$BASE/src" && /root/.cargo/bin/cargo build --release --locked -p enclaveme-hwcheck) &&
            install -m 0755 "$BASE/src/target/release/hwcheck" "$HWCHECK"
    } >"$log" 2>&1 || {
        tail -n 40 "$log" >"$SERIAL"
        fail "build"
    }
    say "built"
}

mkdir -p "$BASE" && cd "$BASE" || exit 1
boot=$(($(cat boot 2>/dev/null || echo 0) + 1))
echo "$boot" >boot
say "boot $boot"
[ -x "$HWCHECK" ] || build

nonce=$(md hwcheck-nonce) || fail "no hwcheck-nonce in metadata"
if [ "$boot" = 1 ]; then
    out=$BASE/out-boot1
    "$HWCHECK" info --out "$out"
    # S1 as an ordinary user, then as root.
    user=/tmp/hwcheck-user
    rm -rf "$user" && mkdir -m 0777 "$user"
    (cd "$user" && runuser -u nobody -- "$HWCHECK" snp-detect --out "$user/out" --state "$user/state")
    cp "$user/out/results.txt" "$out/results-user.txt"
    "$HWCHECK" snp-detect --out "$out" --state "$STATE"
    "$HWCHECK" snp --nonce "$nonce" --out "$out" --state "$STATE"
    cp "$out/results.txt" "$out/results-boot1.txt"
    send "$out"/results-boot1.txt "$out"/results-user.txt "$out"/*.attestation \
        "$out"/s8.kem-key "$out"/s2.report.bin "$out"/s2.collateral-*.bin 2>/dev/null
    say "ready-for-ciphertext"

    # S8: the verifier encapsulates to the attested key, and the runner
    # puts the ciphertext in metadata, in base64.
    for _ in $(seq 360); do
        ciphertext=$(md hwcheck-ciphertext) && break
        sleep 5
    done
    [ -n "${ciphertext:-}" ] || fail "no ciphertext arrived"
    echo "$ciphertext" | base64 -d >"$out/s8.ciphertext"
    decap=$BASE/out-decap
    "$HWCHECK" snp-decap --ciphertext "$out/s8.ciphertext" --out "$decap" --state "$STATE"
    cp "$decap/results.txt" "$decap/results-decap.txt"
    send "$decap"/results-decap.txt "$decap"/s8.secret-sha256 2>/dev/null
    say "done boot1"
else
    tag=$(md hwcheck-tag) || tag=boot$boot
    out=$BASE/out-$tag
    "$HWCHECK" info --out "$out"
    "$HWCHECK" snp-restart --nonce "$nonce" --tag "$tag" --out "$out" --state "$STATE"
    cp "$out/results.txt" "$out/results-$tag.txt"
    send "$out/results-$tag.txt" "$out/$tag.attestation" 2>/dev/null
    say "done $tag"
fi
