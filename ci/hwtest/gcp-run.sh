#!/bin/bash
# Runs the SEV-SNP checks of issue #39 (S1 to S8, S10) on a Google Cloud
# Confidential VM, from the machine this runs on, which plays the verifier
# outside the VM. Used by .github/workflows/hwtest-gcp.yml, and works the
# same from a workstation with gcloud signed in.
#
# The VM is made with no service account and no SSH. It gets its orders
# from instance metadata and sends its results over serial port 2 (see
# gcp-startup.sh). It is deleted at the end, whatever happens.
#
# Needs: gcloud, curl, base64, and a hwcheck built for this machine.
#
# Environment:
#   GCP_PROJECT   the project to make the VM in (required)
#   GCP_ZONE      a zone with SEV-SNP N2D machines (default us-central1-a)
#   MACHINE_TYPE  default n2d-standard-4
#   CPU_PLATFORM  default "AMD Milan", the only one SEV-SNP takes on N2D
#   COMMIT        the commit the VM builds hwcheck from (default: HEAD)
#   REPO          default https://github.com/mikecb/enclaveme
#   HWCHECK       the verifier's hwcheck (default target/release/hwcheck)
#   OUT           where results and evidence go (default hwcheck-gcp)
#   KEEP_VM       set to 1 to leave the VM running for a look at it
set -euo pipefail

: "${GCP_PROJECT:?set GCP_PROJECT}"
ZONE=${GCP_ZONE:-us-central1-a}
MACHINE_TYPE=${MACHINE_TYPE:-n2d-standard-4}
CPU_PLATFORM=${CPU_PLATFORM:-AMD Milan}
COMMIT=${COMMIT:-$(git rev-parse HEAD)}
REPO=${REPO:-https://github.com/mikecb/enclaveme}
HWCHECK=${HWCHECK:-target/release/hwcheck}
OUT=${OUT:-hwcheck-gcp}
NAME=${VM_NAME:-hwcheck-$(date +%s)}
HERE=$(cd "$(dirname "$0")" && pwd)

gc() { gcloud --quiet --project "$GCP_PROJECT" "$@"; }
log() { echo "== $*" >&2; }

mkdir -p "$OUT/verifier"
VERIFIER=$OUT/verifier
note() { echo "$1" | tee -a "$VERIFIER/results.txt"; }

cleanup() {
    if [ "${KEEP_VM:-}" = 1 ]; then
        log "leaving $NAME running (KEEP_VM=1); delete it with: gcloud compute instances delete $NAME --zone $ZONE"
    else
        log "deleting $NAME"
        gc compute instances delete "$NAME" --zone "$ZONE" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

# Waits for "HWCHECK-MARK <mark>" on serial port 2, then unpacks every file
# sent so far into $OUT/<dir>.
wait_for() {
    local mark=$1 dir=$2 minutes=$3 log=$OUT/serial.log
    log "waiting up to $minutes minutes for: $mark"
    for _ in $(seq $((minutes * 4))); do
        gc compute instances get-serial-port-output "$NAME" --zone "$ZONE" --port 2 \
            >"$log" 2>/dev/null || true
        if grep -q "HWCHECK-MARK failed" "$log"; then
            grep -B 40 "HWCHECK-MARK failed" "$log" >&2 || true
            log "the VM gave up"
            return 1
        fi
        if grep -q "HWCHECK-MARK $mark" "$log"; then
            # A damaged block is reported and dropped; the rest still count.
            "$HWCHECK" serial-unpack --in "$log" --out "$OUT/$dir" >/dev/null || true
            return 0
        fi
        sleep 15
    done
    log "timed out"
    return 1
}

# The chip key's certificate from AMD, for when the VM supplies none.
vcek() {
    local attestation=$1 url file
    url=$("$HWCHECK" kds-url --attestation "$attestation" --product "${CPU_PLATFORM#AMD }") || return 1
    file=$OUT/vcek-$(echo "$url" | sha256sum | cut -c1-16).der
    [ -s "$file" ] || curl -sSf --retry 3 --retry-delay 10 -o "$file" "$url" || return 1
    echo "$file"
}

# A field that `hwcheck verify` reported, such as "machine".
field() { sed -n "s/^INFO $1 *$2 \([0-9a-f]*\)\$/\1/p" "$VERIFIER/results.txt" | tail -1; }

verify() { "$HWCHECK" verify --out "$VERIFIER" "$@" || true; }

# ---------------------------------------------------------------- boot 1
NONCE1=$("$HWCHECK" nonce)
log "creating $NAME in $ZONE"
gc compute instances create "$NAME" --zone "$ZONE" \
    --machine-type "$MACHINE_TYPE" --min-cpu-platform "$CPU_PLATFORM" \
    --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE \
    --image-project ubuntu-os-cloud --image-family ubuntu-2404-lts-amd64 \
    --boot-disk-size 30GB --no-service-account --no-scopes \
    --labels purpose=hwcheck \
    --metadata-from-file startup-script="$HERE/gcp-startup.sh" \
    --metadata "hwcheck-repo=$REPO,hwcheck-commit=$COMMIT,hwcheck-nonce=$NONCE1"

wait_for ready-for-ciphertext boot1 45
B1=$OUT/boot1
cat "$B1/results-user.txt" "$B1/results-boot1.txt" || true

# S4: does what the guest supplied suffice?
verify --id S4 --attestation "$B1/s2.attestation" --nonce "$NONCE1"
CERT=()
if ! grep -q "^PASS S4" "$VERIFIER/results.txt"; then
    if file=$(vcek "$B1/s2.attestation"); then
        note "INFO S4   fetched the VCEK from AMD; S2 onwards use it"
        CERT=(--cert "$file")
    else
        note "FAIL S4   could not fetch the VCEK from AMD"
    fi
fi

# S2 and S3.
verify --id S2 --attestation "$B1/s2.attestation" --nonce "$NONCE1" --tamper "${CERT[@]}"
MEASUREMENT=$(field S2 measurement)
MACHINE=$(field S2 machine)

# S8: encapsulate to the attested key, and send the VM the ciphertext.
verify --id S8 --what kem --attestation "$B1/s8.attestation" --key "$B1/s8.kem-key" \
    --nonce "$NONCE1" --ciphertext-out "$OUT/s8.ciphertext" "${CERT[@]}"
if [ -s "$OUT/s8.ciphertext" ]; then
    gc compute instances add-metadata "$NAME" --zone "$ZONE" \
        --metadata "hwcheck-ciphertext=$(base64 -w0 "$OUT/s8.ciphertext")"
    wait_for "done boot1" boot1 15
    cat "$B1/results-decap.txt" || true
    if [ "$(cat "$B1/s8.secret-sha256" 2>/dev/null)" = "$(cat "$OUT/s8.secret-sha256")" ]; then
        note "PASS S8   both sides hold the same shared secret"
    else
        note "FAIL S8   the two sides hold different shared secrets"
    fi
else
    note "FAIL S8   nothing to send the VM"
fi

# ------------------------------------------- a reboot, then a stop and start
restart() {
    local tag=$1 nonce
    nonce=$("$HWCHECK" nonce)
    gc compute instances add-metadata "$NAME" --zone "$ZONE" \
        --metadata "hwcheck-nonce=$nonce,hwcheck-tag=$tag"
    if [ "$tag" = reboot ]; then
        gc compute instances reset "$NAME" --zone "$ZONE"
    else
        gc compute instances stop "$NAME" --zone "$ZONE"
        gc compute instances start "$NAME" --zone "$ZONE"
    fi
    wait_for "done $tag" "$tag" 15 || return 0
    cat "$OUT/$tag/results-$tag.txt" || true
    local attestation=$OUT/$tag/$tag.attestation cert=()
    if [ ${#CERT[@]} -gt 0 ] && file=$(vcek "$attestation"); then
        cert=(--cert "$file")
    fi
    # S5: the same measurement, checked by the verifier.
    verify --id S5 --attestation "$attestation" --nonce "$nonce" \
        --measurement "$MEASUREMENT" "${cert[@]}"
    # S6: a policy naming the first machine.
    local now
    now=$(field S5 machine)
    if [ -z "$MACHINE" ]; then
        note "INFO S6   the chip id is hidden on this cloud, so a machine cannot be named"
    elif [ "$now" = "$MACHINE" ]; then
        verify --id S6 --attestation "$attestation" --nonce "$nonce" --machine "$MACHINE" "${cert[@]}"
        note "INFO S6   still on the first machine after the $tag"
    else
        verify --id S6 --attestation "$attestation" --nonce "$nonce" --machine "$MACHINE" \
            --expect machine "${cert[@]}"
        note "INFO S6   moved to another machine by the $tag"
    fi
}
restart reboot
restart stop-start

# ------------------------------------------------------------------ summary
cat "$OUT"/*/results-*.txt "$VERIFIER/results.txt" >"$OUT/summary.txt" 2>/dev/null || true
log "summary in $OUT/summary.txt"
if grep -q "^FAIL" "$OUT/summary.txt"; then
    grep "^FAIL" "$OUT/summary.txt" >&2
    exit 1
fi
