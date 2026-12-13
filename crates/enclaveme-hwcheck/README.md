# enclaveme-hwcheck

**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**

`hwcheck` runs the hardware test plan of [EnclaveMe](https://github.com/mikecb/enclaveme)
on real hardware: the TPM checks of issue #38 (T1 to T8) and the SEV-SNP
checks of issue #39 (S1 to S10). It uses the library the way an application
does, through `detect()`, and prints one line per check:

```text
PASS T1   the signature verifies with the ml-dsa crate directly
FAIL T3   the other machine's key is refused: not refused: it made a signature, which does not verify against the key
INFO S2   signed by the chip's own key (VCEK)
SKIP T7   a socket TPM (swtpm) serves one connection at a time, ...
```

The lines are also appended to `<out>/results.txt` (default `hwcheck-out`).
A command exits 1 if any check failed and 2 if it could not run. Whatever does
not pass is kept raw under `<out>/evidence/`, so that genuine evidence can
become a test fixture.

Not published to crates.io. Build it with
`cargo build --release -p enclaveme-hwcheck`. The TPM and SEV-SNP commands
need Linux; the verifier's commands run anywhere.

## On a machine with a TPM (issue #38)

```sh
hwcheck info                  # kernel, processor, TPM maker and firmware, owner password
hwcheck tpm                   # T1, T6, T8, and the first half of T2
sudo reboot
hwcheck tpm-restart           # T2: the same key signs, the sealed blob opens
hwcheck tpm-concurrent        # T7: two processes signing 100 times at once
```

For T3, copy the state directory (`hwcheck-state`) to a second machine and run
`hwcheck tpm-foreign` there. For T4 run the same on machine B, and for T5 on a
machine whose owner hierarchy has a password: `hwcheck info` says whether it
has one.

By default the TPM is whatever `detect()` finds. `--device /dev/tpmrm0` or
`--socket PATH` (for `swtpm`) names one, and `--state DIR` moves the key
store and the files the later commands need.

## In an SEV-SNP VM, and outside it (issue #39)

The VM side runs as root, except the second S1 run:

```sh
# On the verifier, outside the VM:
hwcheck nonce                               # hand this to the VM

# In the VM:
hwcheck info
sudo hwcheck snp-detect                     # S1 as root
runuser -u nobody -- hwcheck snp-detect --out /tmp/u --state /tmp/u   # S1 as an ordinary user
sudo hwcheck snp --nonce NONCE              # S2, S8; first half of S5 and S7
```

This writes `s2.attestation`, `s8.attestation` and `s8.kem-key` for the
verifier, and the raw report and certificate table beside them for comparison
with `snpguest`.

```sh
# On the verifier:
hwcheck verify --id S4 --attestation s2.attestation --nonce NONCE
hwcheck verify --id S2 --attestation s2.attestation --nonce NONCE --tamper        # S2 and S3
hwcheck verify --id S8 --what kem --attestation s8.attestation --key s8.kem-key \
    --nonce NONCE --ciphertext-out s8.ciphertext

# In the VM: open the ciphertext and compare the digest of the secret.
sudo hwcheck snp-decap --ciphertext s8.ciphertext

# Reboot the VM, then stop and start it, and after each:
sudo hwcheck snp-restart --nonce NEW_NONCE --tag reboot       # S5, S6, S7
hwcheck verify --id S6 --attestation reboot.attestation --nonce NEW_NONCE \
    --measurement M --machine CHIP_ID [--expect machine]
```

`verify` reports what the evidence shows: the measurement, the chip id, which
key signed it (VCEK or VLEK), the certificate table the guest supplied (S4),
the processor, and each TCB version decoded (S10). If the guest supplied no
certificates, `hwcheck kds-url --attestation FILE` says where AMD publishes the
chip key's certificate; pass the file to `verify` with `--cert`. `--expect
REASON` turns a refusal for that reason into a pass (`nonce`, `measurement`,
`machine`, `untrusted`, `mismatch`, ...).

## Running on Google Cloud

`ci/hwtest/gcp-run.sh` does all of the above on a Google Cloud Confidential
VM (N2D, AMD Milan, Ubuntu 24.04), with the machine it runs on as the
verifier: it makes the VM, sends it a nonce, verifies what comes back, sends
it the S8 ciphertext, resets it, stops and starts it, and deletes it. The VM
has no service account, no access scopes and no SSH: it gets its orders from
instance metadata and sends results over serial port 2. It builds `hwcheck`
from the commit under test, from the public repository. The workflow
**Hardware tests on Google Cloud** (`.github/workflows/hwtest-gcp.yml`) runs
the script by hand from GitHub Actions and keeps the results and raw evidence
as an artifact.

The workflow does nothing until three repository variables are set. To set
them up, once, with a Google Cloud account that can create projects:

```sh
PROJECT=enclaveme-hwtest            # any free project id
REPO=mikecb/enclaveme

# 1. A project of its own, so the runner can touch nothing else.
gcloud projects create $PROJECT
gcloud billing projects link $PROJECT --billing-account=YOUR_BILLING_ACCOUNT
gcloud services enable compute.googleapis.com iamcredentials.googleapis.com \
    sts.googleapis.com --project $PROJECT

# 2. The service account GitHub acts as. It can manage VMs and nothing else.
#    The VMs it makes have no service account, so it needs no
#    iam.serviceAccountUser.
gcloud iam service-accounts create hwtest-runner --project $PROJECT
SA=hwtest-runner@$PROJECT.iam.gserviceaccount.com
gcloud projects add-iam-policy-binding $PROJECT \
    --member serviceAccount:$SA --role roles/compute.instanceAdmin.v1

# 3. Workload Identity Federation: GitHub's own tokens for this repository's
#    main branch, and nothing else, may act as that account. No key exists.
gcloud iam workload-identity-pools create github --location global --project $PROJECT
gcloud iam workload-identity-pools providers create-oidc enclaveme \
    --location global --workload-identity-pool github --project $PROJECT \
    --issuer-uri https://token.actions.githubusercontent.com \
    --attribute-mapping google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.ref=assertion.ref \
    --attribute-condition "assertion.repository == '$REPO' && assertion.ref == 'refs/heads/main'"
NUMBER=$(gcloud projects describe $PROJECT --format 'value(projectNumber)')
gcloud iam service-accounts add-iam-policy-binding $SA --project $PROJECT \
    --role roles/iam.workloadIdentityUser \
    --member "principalSet://iam.googleapis.com/projects/$NUMBER/locations/global/workloadIdentityPools/github/attribute.repository/$REPO"

# 4. Tell the workflow where to go. These are not secrets.
gh variable set GCP_PROJECT --repo $REPO --body $PROJECT
gh variable set GCP_SA_EMAIL --repo $REPO --body $SA
gh variable set GCP_WIF_PROVIDER --repo $REPO \
    --body projects/$NUMBER/locations/global/workloadIdentityPools/github/providers/enclaveme
```

Then run the workflow from the Actions tab, on `main`; a run from another
branch is refused by the attribute condition. The project needs its default
network, which enabling Compute Engine normally creates; the VM needs
outbound internet access, which the default network gives, to fetch Rust and
the source. A run takes about half an hour, most of it building, and costs
a few cents. To run it from a workstation instead, sign in with `gcloud auth
login`, build `hwcheck`, and run `GCP_PROJECT=$PROJECT ci/hwtest/gcp-run.sh`.

What the run does not cover: S9 needs a second processor generation or another
cloud (Google Cloud offers SEV-SNP on Milan only); S5's comparison with a
measurement computed from Google's published firmware is not automated; S10
reports the firmware version for comparison with AMD's published minimum by
hand.

## Not covered

The YubiKey tests (issue #40) need no harness: they use `enclaveme-passkey`.
