#!/usr/bin/env bash
# AEGIS Remote Cloud Compute Runner (startup_compute.sh v2)
# Executes NV-001, NV-005, NV-007, NV-008-L, NV-013, NV-014, NV-017, NV-020 on
# pinned CPython 3.14.7 (via uv) and pinned Rust from rust-toolchain.toml (1.100.1).
set -euo pipefail

export HOME="/root"
export USER="root"

LOG_FILE="/var/log/aegis_m8_startup.log"
mkdir -p /var/log
exec > >(tee -a "${LOG_FILE}" /dev/console) 2>&1

echo "================================================================================"
echo "  AEGIS Cloud Research & Verification Runner v2"
echo "  Timestamp: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
echo "================================================================================"

get_metadata() {
    local key="$1"
    local default_val="${2:-}"
    curl -s -f -H "Metadata-Flavor: Google" \
        "http://metadata.google.internal/computeMetadata/v1/instance/attributes/${key}" \
        2>/dev/null || echo "${default_val}"
}

GCS_BUCKET=$(get_metadata "gcs_bucket" "aegis-research-artifacts-2026")
GCS_RUN_PREFIX=$(get_metadata "gcs_run_prefix" "")
TIER=$(get_metadata "tier" "h2")
TASK=$(get_metadata "task" "verification")
HEAD_SHA=$(get_metadata "head_sha" "HEAD")
RUN_ID=$(get_metadata "run_id" "manual-$(date +%s)")
ARTIFACT_REGISTRY=$(get_metadata "artifact_registry" "us-central1-docker.pkg.dev/aegis-verification-2026/aegis-research-images")
GOLDEN_IMAGE=$(get_metadata "golden_image" "")
PRIVATE_GOOGLE_ACCESS=$(get_metadata "private_google_access" "true")
FUZZ_MAX_TOTAL_TIME=$(get_metadata "fuzz_max_total_time" "300")
FUZZ_RUNS=$(get_metadata "fuzz_runs" "0")
SCCACHE_PREFIX=$(get_metadata "sccache_prefix" "")
SECRET_NAMES=$(get_metadata "secret_names" "")
MAX_RUNTIME_SEC=$(get_metadata "max_runtime_sec" "3600")
MAX_USD=$(get_metadata "max_usd" "15.00")
REPO_ARCHIVE_SHA256=$(get_metadata "repo_archive_sha256" "")
RUSTUP_INIT_SHA256=$(get_metadata "rustup_init_sha256" "")
UV_ARCHIVE_SHA256=$(get_metadata "uv_archive_sha256" "")
WASMTIME_ARCHIVE_SHA256=$(get_metadata "wasmtime_archive_sha256" "")

VM_NAME=$(curl -s -f -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/instance/name" 2>/dev/null || hostname)
ZONE=$(curl -s -f -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/instance/zone" 2>/dev/null | awk -F/ '{print $NF}' || echo "us-central1-a")
PROJECT_ID=$(curl -s -f -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/project/project-id" 2>/dev/null || get_metadata "project_id" "aegis-verification-2026")

validate_metadata_field() {
    local field_name="$1"
    local field_val="$2"
    local pattern="$3"
    if [[ ! "${field_val}" =~ ${pattern} ]]; then
        echo "[-] Fail-closed: invalid metadata value for '${field_name}'" >&2
        exit 1
    fi
}

validate_metadata_field "gcs_bucket" "${GCS_BUCKET}" '^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$'
validate_metadata_field "tier" "${TIER}" '^[A-Za-z0-9_-]{1,32}$'
validate_metadata_field "task" "${TASK}" '^[A-Za-z0-9_-]{1,64}$'
validate_metadata_field "head_sha" "${HEAD_SHA}" '^([0-9a-fA-F]{7,40}|HEAD|UNKNOWN_HEAD)$'
validate_metadata_field "run_id" "${RUN_ID}" '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
validate_metadata_field "zone" "${ZONE}" '^[a-z0-9-]{2,63}$'
validate_metadata_field "project_id" "${PROJECT_ID}" '^[a-z][a-z0-9-]{1,62}$'
validate_metadata_field "vm_name" "${VM_NAME}" '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'
validate_metadata_field "fuzz_max_total_time" "${FUZZ_MAX_TOTAL_TIME}" '^[0-9]{1,7}$'
validate_metadata_field "fuzz_runs" "${FUZZ_RUNS}" '^[0-9]{1,9}$'
validate_metadata_field "max_runtime_sec" "${MAX_RUNTIME_SEC}" '^[0-9]{1,7}$'
if [ -n "${GCS_RUN_PREFIX}" ]; then
    validate_metadata_field "gcs_run_prefix" "${GCS_RUN_PREFIX}" '^[A-Za-z0-9._/-]{1,256}$'
    if [[ "${GCS_RUN_PREFIX}" == *".."* ]]; then
        echo "[-] Fail-closed: path traversal rejected in gcs_run_prefix" >&2
        exit 1
    fi
fi
if [ -n "${ARTIFACT_REGISTRY}" ]; then
    validate_metadata_field "artifact_registry" "${ARTIFACT_REGISTRY}" '^[A-Za-z0-9._/-]{1,256}$'
fi
if [ -n "${GOLDEN_IMAGE}" ]; then
    validate_metadata_field "golden_image" "${GOLDEN_IMAGE}" '^[A-Za-z0-9._/-]{1,256}(:[A-Za-z0-9._-]{1,64}|@sha256:[0-9a-fA-F]{64})?$'
fi
validate_metadata_field "private_google_access" "${PRIVATE_GOOGLE_ACCESS}" '^(true|false)$'
validate_metadata_field "max_usd" "${MAX_USD}" '^[0-9]+(\.[0-9]{1,4})?$'
if [ "${MAX_RUNTIME_SEC}" -lt 60 ] || [ "${MAX_RUNTIME_SEC}" -gt 14400 ]; then
    echo "[-] Fail-closed: max_runtime_sec (${MAX_RUNTIME_SEC}) outside [60, 14400]" >&2
    exit 1
fi
if [ -n "${SCCACHE_PREFIX}" ]; then
    validate_metadata_field "sccache_prefix" "${SCCACHE_PREFIX}" '^gs://[a-z0-9][a-z0-9._/-]{1,256}$'
fi
if [ -n "${REPO_ARCHIVE_SHA256}" ]; then
    validate_metadata_field "repo_archive_sha256" "${REPO_ARCHIVE_SHA256}" '^[0-9a-fA-F]{64}$'
fi
if [ -n "${RUSTUP_INIT_SHA256}" ]; then
    validate_metadata_field "rustup_init_sha256" "${RUSTUP_INIT_SHA256}" '^[0-9a-fA-F]{64}$'
fi
if [ -n "${UV_ARCHIVE_SHA256}" ]; then
    validate_metadata_field "uv_archive_sha256" "${UV_ARCHIVE_SHA256}" '^[0-9a-fA-F]{64}$'
fi
if [ -n "${WASMTIME_ARCHIVE_SHA256}" ]; then
    validate_metadata_field "wasmtime_archive_sha256" "${WASMTIME_ARCHIVE_SHA256}" '^[0-9a-fA-F]{64}$'
fi

if [ -z "${GCS_RUN_PREFIX}" ]; then
    GCS_RUN_PREFIX="runs/${RUN_ID}"
fi
GCS_RUN_PREFIX="${GCS_RUN_PREFIX#/}"
GCS_RUN_PREFIX="${GCS_RUN_PREFIX%/}"
GCS_RUN_URI="gs://${GCS_BUCKET}/${GCS_RUN_PREFIX}"

echo "[+] Execution context:"
echo "    VM Name:           ${VM_NAME}"
echo "    Zone:              ${ZONE}"
echo "    Project:           ${PROJECT_ID}"
echo "    Tier:              ${TIER}"
echo "    GCS Run URI:       ${GCS_RUN_URI}"
echo "    Artifact Registry: ${ARTIFACT_REGISTRY}"
echo "    Golden Image:      ${GOLDEN_IMAGE:-<cold-install-fallback>}"
echo "    Private Google Acc:${PRIVATE_GOOGLE_ACCESS}"
echo "    Max Runtime (s):   ${MAX_RUNTIME_SEC} (Budget Cap: \$${MAX_USD})"
echo "    Run ID:            ${RUN_ID}"
echo "    Fuzz Budget (s):   ${FUZZ_MAX_TOTAL_TIME}"

WORKSPACE="/opt/aegis"
EVIDENCE_DIR="/tmp/evidence"
mkdir -p "${WORKSPACE}" "${EVIDENCE_DIR}"

# ------------------------------------------------------------------------------
# Emergency & Exit Teardown Trap
# Guarantees diagnostics upload to run-scoped GCS URI and immediate VM deletion.
# ------------------------------------------------------------------------------
TEARDOWN_DONE=0
WATCHDOG_PID=""
teardown_self() {
    local exit_code=$?
    if [ "${TEARDOWN_DONE}" -ne 0 ]; then
        return
    fi
    TEARDOWN_DONE=1
    trap - EXIT ERR SIGTERM SIGINT
    if [ -n "${WATCHDOG_PID}" ]; then
        kill "${WATCHDOG_PID}" 2>/dev/null || true
    fi

    echo "================================================================================"
    echo "  AEGIS Cloud VM Teardown Handler (Exit code: ${exit_code})"
    echo "  Timestamp: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    echo "================================================================================"

    if [ "${exit_code}" -ne 0 ] && [ -n "${GCS_BUCKET}" ]; then
        echo "[!] Execution terminated with error ${exit_code}. Uploading diagnostics..."
        echo "FAILED ${exit_code} $(date -u +"%Y-%m-%dT%H:%M:%SZ")" > /tmp/FAILURE
        gcloud storage cp /tmp/FAILURE "${GCS_RUN_URI}/FAILURE-${VM_NAME}" 2>/dev/null || true

        if [ -f "${LOG_FILE}" ]; then
            gcloud storage cp "${LOG_FILE}" "${GCS_RUN_URI}/startup-failure-${VM_NAME}.log" 2>/dev/null || true
        fi
    fi

    echo "[+] Deleting VM instance: ${VM_NAME} (Zone: ${ZONE}, Project: ${PROJECT_ID})..."
    local delete_args=("compute" "instances" "delete" "${VM_NAME}" "--zone=${ZONE}" "--quiet")
    if [ -n "${PROJECT_ID}" ]; then
        delete_args+=("--project=${PROJECT_ID}")
    fi

    sync
    sleep 3
    gcloud "${delete_args[@]}" || shutdown -h now || true
}

trap 'teardown_self' EXIT ERR SIGTERM SIGINT

if [[ "${MAX_RUNTIME_SEC}" =~ ^[0-9]+$ ]] && [ "${MAX_RUNTIME_SEC}" -ge 60 ]; then
    (
        sleep "${MAX_RUNTIME_SEC}"
        echo "[!] Hard max_runtime_sec (${MAX_RUNTIME_SEC}s) reached; forcing immediate diagnostics upload and VM deletion."
        if [ -n "${GCS_BUCKET}" ]; then
            echo "TIMEOUT_WATCHDOG ${MAX_RUNTIME_SEC}s $(date -u +"%Y-%m-%dT%H:%M:%SZ")" > /tmp/FAILURE
            gcloud storage cp /tmp/FAILURE "${GCS_RUN_URI}/FAILURE-${VM_NAME}" 2>/dev/null || true
            if [ -f "${LOG_FILE}" ]; then
                gcloud storage cp "${LOG_FILE}" "${GCS_RUN_URI}/startup-failure-${VM_NAME}.log" 2>/dev/null || true
            fi
        fi
        kill -TERM $$ 2>/dev/null || true
        sleep 15
        gcloud compute instances delete "${VM_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" --quiet 2>/dev/null || true
        shutdown -h now || true
    ) &
    WATCHDOG_PID=$!
fi

# 1. Minimal Docker / Artifact Registry Auth via Private Google Access
echo "[+] Step 1: Preparing container runtime and Artifact Registry auth (Private Google Access=${PRIVATE_GOOGLE_ACCESS})..."
export DEBIAN_FRONTEND=noninteractive
GOLDEN_HYDRATED=0
if [ -n "${GOLDEN_IMAGE}" ] && command -v docker &>/dev/null; then
    AR_HOST="${GOLDEN_IMAGE%%/*}"
    gcloud auth configure-docker "${AR_HOST}" --quiet || true
    echo "[+] Pulling pre-baked golden image ${GOLDEN_IMAGE} via Private Google Access..."
    if docker pull "${GOLDEN_IMAGE}"; then
        CID=$(docker create "${GOLDEN_IMAGE}")
        mkdir -p /opt/rustup /opt/cargo /opt/venv /opt/uv-python /opt/aegis-bench-suite /opt/aegis-portable-bundle /opt/sccache
        docker cp "${CID}:/opt/rustup/." /opt/rustup/ 2>/dev/null || true
        docker cp "${CID}:/opt/cargo/." /opt/cargo/ 2>/dev/null || true
        docker cp "${CID}:/opt/venv/." /opt/venv/ 2>/dev/null || true
        docker cp "${CID}:/opt/uv-python/." /opt/uv-python/ 2>/dev/null || true
        docker cp "${CID}:/usr/local/bin/uv" /usr/local/bin/uv 2>/dev/null || true
        docker cp "${CID}:/opt/aegis-bench-suite/." /opt/aegis-bench-suite/ 2>/dev/null || true
        docker cp "${CID}:/opt/aegis-portable-bundle/." /opt/aegis-portable-bundle/ 2>/dev/null || true
        docker rm -f "${CID}" >/dev/null 2>&1 || true
        if [ -x /opt/cargo/bin/rustc ] && [ -x /opt/venv/bin/python ]; then
            export RUSTUP_HOME="/opt/rustup"
            export CARGO_HOME="/opt/cargo"
            export UV_PYTHON_INSTALL_DIR="/opt/uv-python"
            export VIRTUAL_ENV="/opt/venv"
            export PATH="/opt/venv/bin:/opt/cargo/bin:/usr/local/bin:${PATH}"
            GOLDEN_HYDRATED=1
            echo "[+] Hydrated pre-baked golden image toolchains (skipped 15-min cold install)."
        fi
    else
        echo "[!] Golden image pull failed; falling back to checksum-verified cold install."
    fi
fi

if [ "${GOLDEN_HYDRATED}" -eq 0 ]; then
    echo "[+] Step 1b: Installing minimal base system dependencies (cold-install fallback)..."
    apt-get update -y -q
    apt-get install -y -q \
        build-essential \
        curl \
        git \
        pkg-config \
        libssl-dev \
        clang \
        llvm \
        ca-certificates \
        docker.io \
        jq
fi

if [ -n "${ARTIFACT_REGISTRY}" ]; then
    AR_HOST="${ARTIFACT_REGISTRY%%/*}"
    gcloud auth configure-docker "${AR_HOST}" --quiet || true
fi

# 2. Unpack Repository from unique run-scoped GCS URI (with SHA-256 integrity verification)
echo "[+] Step 2: Unpacking repository into ${WORKSPACE}..."
if [ -f "/tmp/repo.tar.gz" ]; then
    if [ -n "${REPO_ARCHIVE_SHA256}" ]; then
        printf '%s  %s\n' "${REPO_ARCHIVE_SHA256}" "/tmp/repo.tar.gz" | sha256sum -c -
    fi
    tar -xzf /tmp/repo.tar.gz -C "${WORKSPACE}"
elif [ -n "${GCS_BUCKET}" ]; then
    echo "[+] Downloading repository archive from ${GCS_RUN_URI}/repo.tar.gz..."
    gcloud storage cp "${GCS_RUN_URI}/repo.tar.gz" /tmp/repo.tar.gz
    if [ -z "${REPO_ARCHIVE_SHA256}" ]; then
        echo "[-] Fail-closed: repo_archive_sha256 metadata is required before unpacking GCS repo.tar.gz." >&2
        exit 1
    fi
    printf '%s  %s\n' "${REPO_ARCHIVE_SHA256}" "/tmp/repo.tar.gz" | sha256sum -c -
    tar -xzf /tmp/repo.tar.gz -C "${WORKSPACE}"
else
    echo "[-] No repository archive found at /tmp/repo.tar.gz or ${GCS_RUN_URI}/repo.tar.gz."
    exit 1
fi

cd "${WORKSPACE}"

# 3. Runtime Secret Manager Injection (strict allowlist; blocks LD_PRELOAD/PATH/PYTHONPATH/etc.)
if [ -n "${SECRET_NAMES}" ]; then
    echo "[+] Step 3: Loading allowlisted secret names from GCP Secret Manager into process env..."
    IFS='|:' read -ra SEC_LIST <<< "${SECRET_NAMES}"
    for sec_name in "${SEC_LIST[@]}"; do
        if [ -z "${sec_name}" ]; then
            continue
        fi
        if [[ ! "${sec_name}" =~ ^[A-Za-z][A-Za-z0-9_-]{0,127}$ ]]; then
            echo "    [BLOCKED] Invalid secret name syntax rejected" >&2
            continue
        fi
        env_var=$(printf '%s' "${sec_name}" | tr '[:lower:]-' '[:upper:]_')
        case "${env_var}" in
            OPENAI_API_KEY|ANTHROPIC_API_KEY|OPENROUTER_API_KEY|NVIDIA_API_KEY|NIM_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|GROQ_API_KEY|MISTRAL_API_KEY|COHERE_API_KEY|DEEPSEEK_API_KEY|TOGETHER_API_KEY|HF_TOKEN|HUGGINGFACE_TOKEN|GITHUB_TOKEN|AEGIS_*)
                ;;
            *)
                echo "    [BLOCKED] Refusing to export non-allowlisted secret env var '${env_var}'" >&2
                continue
                ;;
        esac
        if val=$(gcloud secrets versions access latest --secret="${sec_name}" --project="${PROJECT_ID}" 2>/dev/null); then
            export "${env_var}=${val}"
            echo "    [OK] Loaded secret resource '${sec_name}' into \$${env_var} (value redacted)"
        else
            echo "    [WARN] Secret '${sec_name}' unavailable in Secret Manager; leaving \$${env_var} unset"
        fi
    done
fi

# 4. Pinned Rust Toolchain from rust-toolchain.toml + sccache (fast-path if golden image hydrated)
echo "[+] Step 4: Configuring pinned Rust toolchain and sccache (golden_hydrated=${GOLDEN_HYDRATED})..."
if [ "${GOLDEN_HYDRATED}" -eq 0 ]; then
    export RUSTUP_HOME="/root/.rustup"
    export CARGO_HOME="/root/.cargo"
    export PATH="${CARGO_HOME}/bin:/root/.local/bin:${PATH}"
fi

RUST_CHANNEL="1.100.1"
if [ -f "${WORKSPACE}/rust-toolchain.toml" ]; then
    PARSED_CHANNEL=$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "${WORKSPACE}/rust-toolchain.toml" | head -n 1)
    if [ -n "${PARSED_CHANNEL}" ]; then
        RUST_CHANNEL="${PARSED_CHANNEL}"
    fi
fi
echo "    Pinned Rust toolchain: ${RUST_CHANNEL}"

ARCH="$(uname -m)"
if [ "${GOLDEN_HYDRATED}" -eq 0 ] && ! command -v rustup &>/dev/null; then
    RUSTUP_INIT_BIN="/tmp/rustup-init"
    RUSTUP_URL="https://static.rust-lang.org/rustup/dist/${ARCH}-unknown-linux-gnu/rustup-init"
    curl --proto '=https' --tlsv1.2 -fsSL "${RUSTUP_URL}" -o "${RUSTUP_INIT_BIN}"
    if [ -n "${RUSTUP_INIT_SHA256}" ]; then
        printf '%s  %s\n' "${RUSTUP_INIT_SHA256}" "${RUSTUP_INIT_BIN}" | sha256sum -c -
    else
        curl --proto '=https' --tlsv1.2 -fsSL "${RUSTUP_URL}.sha256" -o "${RUSTUP_INIT_BIN}.sha256"
        EXPECTED_RUSTUP_SHA="$(awk '{print $1}' "${RUSTUP_INIT_BIN}.sha256")"
        if [[ ! "${EXPECTED_RUSTUP_SHA}" =~ ^[0-9a-fA-F]{64}$ ]]; then
            echo "[-] Fail-closed: invalid rustup-init SHA-256 digest" >&2
            exit 1
        fi
        printf '%s  %s\n' "${EXPECTED_RUSTUP_SHA}" "${RUSTUP_INIT_BIN}" | sha256sum -c -
    fi
    chmod 0755 "${RUSTUP_INIT_BIN}"
    "${RUSTUP_INIT_BIN}" -y --default-toolchain "${RUST_CHANNEL}" --profile minimal --component rustfmt,clippy
    rm -f "${RUSTUP_INIT_BIN}" "${RUSTUP_INIT_BIN}.sha256"
fi

[ -f "${CARGO_HOME}/env" ] && source "${CARGO_HOME}/env" || true
if [ "${GOLDEN_HYDRATED}" -eq 0 ]; then
    rustup toolchain install "${RUST_CHANNEL}" --profile minimal --component rustfmt,clippy
    rustup default "${RUST_CHANNEL}"
    rustup toolchain install nightly --profile minimal --component miri,rust-src,llvm-tools-preview
    cargo install --locked cargo-fuzz || true
    cargo install --locked cargo-nextest || true
fi

if command -v sccache &>/dev/null || cargo install --locked sccache >/dev/null 2>&1; then
    export SCCACHE_DIR="/opt/sccache"
    mkdir -p "${SCCACHE_DIR}"
    if [ -n "${SCCACHE_PREFIX}" ]; then
        gcloud storage rsync "${SCCACHE_PREFIX}" "${SCCACHE_DIR}" --quiet >/dev/null 2>&1 || true
    fi
    export RUSTC_WRAPPER="sccache"
fi

# 5. Pinned uv + CPython 3.14.7 Environment (fast-path if golden image hydrated)
echo "[+] Step 5: Configuring pinned uv and CPython 3.14.7..."
UV_VERSION="0.12.9"
if [ "${GOLDEN_HYDRATED}" -eq 0 ] && ! command -v uv &>/dev/null; then
    UV_ARCHIVE="/tmp/uv-${UV_VERSION}-${ARCH}-unknown-linux-gnu.tar.gz"
    UV_URL="https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-${ARCH}-unknown-linux-gnu.tar.gz"
    curl --proto '=https' --tlsv1.2 -fsSL "${UV_URL}" -o "${UV_ARCHIVE}"
    if [ -n "${UV_ARCHIVE_SHA256}" ]; then
        printf '%s  %s\n' "${UV_ARCHIVE_SHA256}" "${UV_ARCHIVE}" | sha256sum -c -
    else
        curl --proto '=https' --tlsv1.2 -fsSL "${UV_URL}.sha256" -o "${UV_ARCHIVE}.sha256"
        EXPECTED_UV_SHA="$(awk '{print $1}' "${UV_ARCHIVE}.sha256")"
        if [[ ! "${EXPECTED_UV_SHA}" =~ ^[0-9a-fA-F]{64}$ ]]; then
            echo "[-] Fail-closed: invalid uv SHA-256 digest" >&2
            exit 1
        fi
        printf '%s  %s\n' "${EXPECTED_UV_SHA}" "${UV_ARCHIVE}" | sha256sum -c -
    fi
    mkdir -p /root/.local/bin /tmp/uv-extract
    tar -xzf "${UV_ARCHIVE}" -C /tmp/uv-extract
    install -m 0755 "/tmp/uv-extract/uv-${ARCH}-unknown-linux-gnu/uv" /root/.local/bin/uv
    rm -rf /tmp/uv-extract "${UV_ARCHIVE}" "${UV_ARCHIVE}.sha256"
    export PATH="/root/.local/bin:${PATH}"
fi

if [ "${GOLDEN_HYDRATED}" -eq 0 ]; then
    uv python install 3.14.7
    uv venv --python 3.14.7 /opt/venv
fi
export VIRTUAL_ENV="/opt/venv"
export PATH="/opt/venv/bin:${PATH}"

if [ -f "uv.lock" ]; then
    uv sync --locked --extra dev --no-install-project || uv pip install --python /opt/venv/bin/python pytest psutil maturin==1.14.1 fastapi uvicorn blake3 pyyaml jsonschema
else
    uv pip install --python /opt/venv/bin/python pytest psutil maturin==1.14.1 fastapi uvicorn blake3 pyyaml jsonschema
fi
uv pip install --python /opt/venv/bin/python maturin==1.14.1 pytest psutil || true
uv pip install --python /opt/venv/bin/python -e . --no-build-isolation || true

echo "    Verified Python runtime: $(python --version)"
echo "    Verified Rust runtime:   $(rustc --version)"

# 6. Enable cgroup v2 controllers
echo "[+] Step 6: Checking cgroup v2 configuration..."
if [ -d "/sys/fs/cgroup" ]; then
    echo "+cpu +memory +pids" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
fi

# ------------------------------------------------------------------------------
# 7. Execute Verification Gates
# ------------------------------------------------------------------------------
echo "================================================================================"
echo "  Executing Cloud Verification Gates"
echo "================================================================================"

# --- NV-001: Linux cgroup v2 live enforcement ---
echo "[+] [NV-001] Running Linux cgroup v2 live probe..."
NV001_RECEIPT="${EVIDENCE_DIR}/linux_cgroup_live_receipt.json"
systemctl enable --now docker || true
docker info --format '{{json .}}' > "${EVIDENCE_DIR}/docker_daemon_info.json" 2>/dev/null || true

cargo test --locked -p aegis-nerve --test linux_cgroup_native_probe -- --ignored > /tmp/cgroup_native.log 2>&1 || true

echo "[+] [P4-L1-L5] Running aegis-nerve Rust library unit & property tests..."
if cargo test --locked -p aegis-nerve --lib --no-default-features > "${EVIDENCE_DIR}/rust_lib_tests.log" 2>&1; then
    RUST_LIB_STATUS="PASS"
    RUST_LIB_VERIFIED=true
else
    RUST_LIB_STATUS="FAILED"
    RUST_LIB_VERIFIED=false
fi
cat <<EOF > "${EVIDENCE_DIR}/rust_lib_test_receipt.json"
{
  "schema": "aegis-rust-lib-test-receipt-v1",
  "truth_claim": false,
  "status": "${RUST_LIB_STATUS}",
  "verified": ${RUST_LIB_VERIFIED},
  "verified_at_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF

if [ -f "scripts/linux_cgroup_live_probe.py" ]; then
    if ! python scripts/linux_cgroup_live_probe.py --output "${NV001_RECEIPT}"; then
        cat <<EOF > "${NV001_RECEIPT}"
{
  "schema": "aegis-linux-cgroup-v2-live-probe-v1",
  "truth_claim": false,
  "status": "FAILED",
  "verified": false,
  "error": "linux_cgroup_live_probe.py failed",
  "verified_at_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF
    fi
    if [ -f "${NV001_RECEIPT}" ]; then
        python - "${NV001_RECEIPT}" <<'PY' || true
import json
import sys
from pathlib import Path

receipt_path = Path(sys.argv[1])
data = json.loads(receipt_path.read_text(encoding="utf-8"))
data["truth_claim"] = False
data["verified"] = data.get("status") == "LIVE VERIFIED"
receipt_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
PY
    fi
fi

# --- NV-005: Hardware Policy Freeze (H1/H2) ---
echo "[+] [NV-005] Running Hardware Policy Benchmark for ${TIER}..."
if [ -f "scripts/resource_policy_benchmark.py" ]; then
    UPPER_TIER=$(echo "${TIER}" | tr '[:lower:]' '[:upper:]')
    export AEGIS_MACHINE_TYPE="${TIER}"
    if ! python scripts/resource_policy_benchmark.py \
        --profile "${UPPER_TIER}" \
        --proven \
        --output "${EVIDENCE_DIR}/resource_policy_${UPPER_TIER}_receipt.json" \
        --summary "${EVIDENCE_DIR}/resource_policy_${UPPER_TIER}_summary.md"; then
        cat <<EOF > "${EVIDENCE_DIR}/resource_policy_${UPPER_TIER}_receipt.json"
{
  "schema": "aegis-resource-policy-benchmark-v1",
  "truth_claim": false,
  "profile": "${UPPER_TIER}",
  "status": "FAILED",
  "verified": false,
  "error": "resource_policy_benchmark failed for ${UPPER_TIER}",
  "verified_at_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF
    fi

    if [ "${UPPER_TIER}" = "H2" ]; then
        if ! python scripts/resource_policy_benchmark.py \
            --profile "H1" \
            --proven \
            --output "${EVIDENCE_DIR}/resource_policy_H1_receipt.json" \
            --summary "${EVIDENCE_DIR}/resource_policy_H1_summary.md"; then
            cat <<EOF > "${EVIDENCE_DIR}/resource_policy_H1_receipt.json"
{
  "schema": "aegis-resource-policy-benchmark-v1",
  "truth_claim": false,
  "profile": "H1",
  "status": "FAILED",
  "verified": false,
  "error": "resource_policy_benchmark failed for H1",
  "verified_at_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF
        fi
    fi
fi

# --- NV-007: Fuzz Campaign Evidence ---
echo "[+] [NV-007] Running cargo fuzz campaign..."
FUZZ_RECEIPT="${EVIDENCE_DIR}/fuzz_campaign_receipt.json"
if [ -d "fuzz" ]; then
    cd fuzz
    fuzz_targets=(
        "resource_contract" "protocol_frame" "archive_prefix" "runtime_ffi_contract"
        "wasm_bridge_frame" "datalog_policy_kernel" "aip_v2_codec_frame" "hypergraph_csr_parser"
        "browser_witness_packet" "replay_learning_decoder" "wasm_sandbox_guard"
        "shm_seqlock_frame" "mvcc_transaction_log" "artifact_sealer_envelope" "resource_admission_request"
    )
    fuzz_failures=0
    total_crashes=0
    fuzz_extra_args=("-max_total_time=${FUZZ_MAX_TOTAL_TIME}")
    if [ "${FUZZ_RUNS}" -gt 0 ] 2>/dev/null; then
        fuzz_extra_args+=("-runs=${FUZZ_RUNS}")
    fi
    for target in "${fuzz_targets[@]}"; do
        echo "    Running fuzz target: ${target} (${fuzz_extra_args[*]})..."
        if ! cargo +nightly fuzz run "${target}" -- "${fuzz_extra_args[@]}" > "/tmp/fuzz_${target}.log" 2>&1; then
            echo "    [!] Warning: fuzz target ${target} returned non-zero exit code"
            fuzz_failures=$((fuzz_failures + 1))
        fi
        crashes=$(find . -maxdepth 2 -name "crash-*" 2>/dev/null | wc -l)
        total_crashes=$((total_crashes + crashes))
    done
    cd "${WORKSPACE}"
    if [ -f "scripts/sanitize_fuzz_logs.py" ]; then
        python scripts/sanitize_fuzz_logs.py || true
    fi

    if [ "${total_crashes}" -eq 0 ] && [ "${fuzz_failures}" -eq 0 ]; then
        FUZZ_STATUS="PASS"
        FUZZ_VERIFIED=true
    else
        FUZZ_STATUS="FAILED"
        FUZZ_VERIFIED=false
    fi

    cat <<EOF > "${FUZZ_RECEIPT}"
{
  "schema": "aegis-fuzz-campaign-receipt-v1",
  "truth_claim": false,
  "status": "${FUZZ_STATUS}",
  "verified": ${FUZZ_VERIFIED},
  "duration_seconds_per_target": ${FUZZ_MAX_TOTAL_TIME},
  "max_runs_cap": ${FUZZ_RUNS},
  "targets_exercised": ["resource_contract", "protocol_frame", "archive_prefix", "runtime_ffi_contract", "wasm_bridge_frame", "datalog_policy_kernel", "aip_v2_codec_frame", "hypergraph_csr_parser", "browser_witness_packet", "replay_learning_decoder", "wasm_sandbox_guard", "shm_seqlock_frame", "mvcc_transaction_log", "artifact_sealer_envelope", "resource_admission_request"],
  "crashes_discovered": ${total_crashes},
  "fuzz_failures": ${fuzz_failures},
  "verified_at_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "platform": "Linux $(uname -r) $(uname -m) Cloud VM",
  "toolchain": "$(rustc --version 2>/dev/null || echo 'unknown')"
}
EOF
else
    cat <<EOF > "${FUZZ_RECEIPT}"
{
  "schema": "aegis-fuzz-campaign-receipt-v1",
  "truth_claim": false,
  "status": "FAILED",
  "verified": false,
  "crashes_discovered": 0,
  "error": "fuzz directory missing",
  "verified_at_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF
fi

# --- NV-008-L: Linux Wheel Parity (CPython 3.14.7) ---
echo "[+] [NV-008-L] Building and verifying Linux native wheel..."
WHEEL_RECEIPT="${EVIDENCE_DIR}/wheel_parity_linux_receipt.json"
mkdir -p /tmp/dist
maturin build --release -o /tmp/dist --interpreter /opt/venv/bin/python > /tmp/maturin_build.log 2>&1 || true
WHEEL_FILE=$(find /tmp/dist -name "*.whl" 2>/dev/null | head -n 1)
if [ -n "${WHEEL_FILE}" ]; then
    echo "    Found wheel: ${WHEEL_FILE}"
    rm -rf /tmp/wheel_test_venv
    uv venv --python 3.14.7 /tmp/wheel_test_venv
    uv pip install --python /tmp/wheel_test_venv/bin/python blake3 "${WHEEL_FILE}" || true
    if AEGIS_DESKTOP_SIDECAR=1 /tmp/wheel_test_venv/bin/python -c 'import aegis_cognition; from aegis_cognition import aegis_nerve; print("Wheel and ABI loaded successfully:", dir(aegis_nerve))'; then
        cat <<EOF > "${WHEEL_RECEIPT}"
{
  "schema": "aegis-wheel-parity-receipt-v1",
  "truth_claim": false,
  "platform": "Linux $(uname -m) (glibc)",
  "wheel_filename": "$(basename "${WHEEL_FILE}")",
  "wheel_sha256": "$(sha256sum "${WHEEL_FILE}" | awk '{print $1}')",
  "verified": true,
  "status": "PROVEN",
  "python_version": "$(/tmp/wheel_test_venv/bin/python --version)",
  "verified_at_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF
    else
        cat <<EOF > "${WHEEL_RECEIPT}"
{
  "schema": "aegis-wheel-parity-receipt-v1",
  "truth_claim": false,
  "platform": "Linux $(uname -m) (glibc)",
  "wheel_filename": "$(basename "${WHEEL_FILE}")",
  "verified": false,
  "status": "FAILED",
  "error": "Failed importing aegis_cognition or aegis_nerve ABI from installed wheel",
  "verified_at_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF
    fi
else
    cat <<EOF > "${WHEEL_RECEIPT}"
{
  "schema": "aegis-wheel-parity-receipt-v1",
  "truth_claim": false,
  "platform": "Linux $(uname -m)",
  "verified": false,
  "status": "FAILED",
  "error": "No wheel artifact produced by maturin",
  "verified_at_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF
fi

# --- NV-013: Miri & ASan Closure ---
echo "[+] [NV-013] Running Miri and AddressSanitizer evidence..."
MIRI_ASAN_RECEIPT="${EVIDENCE_DIR}/miri_asan_receipt.json"
MIRI_STATUS="PASS"
ASAN_STATUS="PASS"
(MIRIFLAGS="-Zmiri-disable-isolation" cargo +nightly miri test --locked -p aegis-nerve --test resource_contract_matrix --no-default-features > /tmp/miri.log 2>&1) || MIRI_STATUS="FAIL"
(RUSTFLAGS="-Z sanitizer=address" cargo +nightly test --locked -p aegis-nerve --test resource_contract_matrix --target "$(uname -m)-unknown-linux-gnu" -Zbuild-std --no-default-features > /tmp/asan.log 2>&1) || ASAN_STATUS="FAIL"

OVERALL_STATUS="PASS"
if [ "${MIRI_STATUS}" != "PASS" ] || [ "${ASAN_STATUS}" != "PASS" ]; then
    OVERALL_STATUS="FAILED"
fi

cat <<EOF > "${MIRI_ASAN_RECEIPT}"
{
  "schema": "aegis-miri-asan-evidence-receipt-v1",
  "truth_claim": false,
  "status": "${OVERALL_STATUS}",
  "verified": $([ "${OVERALL_STATUS}" = "PASS" ] && echo true || echo false),
  "miri_status": "${MIRI_STATUS}",
  "asan_status": "${ASAN_STATUS}",
  "tested_module": "core/rust/tests/resource_contract_matrix.rs",
  "platform": "Linux $(uname -m) Cloud VM",
  "toolchain": "$(rustc +nightly --version 2>/dev/null || echo 'unknown')",
  "verified_at_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF

# --- NV-014: Communication Payload Benchmark ---
echo "[+] [NV-014] Running communication payload benchmark..."
NV014_RECEIPT="${EVIDENCE_DIR}/communication_payload_receipt.json"
if [ -f "scripts/communication_payload_benchmark.py" ]; then
    if ! python scripts/communication_payload_benchmark.py --output "${NV014_RECEIPT}"; then
        cat <<EOF > "${NV014_RECEIPT}"
{
  "schema": "aegis-communication-payload-benchmark-v1",
  "truth_claim": false,
  "status": "FAILED",
  "verified": false,
  "error": "communication_payload_benchmark.py returned non-zero",
  "verified_at_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF
    fi
fi

# --- NV-017: QuickJS Cold Start Gate ---
echo "[+] [NV-017] Running QuickJS cold start gate..."
NV017_RECEIPT="${EVIDENCE_DIR}/quickjs_full_interpreter_cold_start_capture.json"
if [ -f "scripts/quickjs_cold_start_gate.py" ]; then
    if [ -f "artifacts/quickjs_full_interpreter.wasm" ]; then
        if ! command -v wasmtime &>/dev/null; then
            WASMTIME_VERSION="v50.0.4"
            WASMTIME_TARBALL="wasmtime-${WASMTIME_VERSION}-${ARCH}-linux.tar.xz"
            WASMTIME_URL="https://github.com/bytecodealliance/wasmtime/releases/download/${WASMTIME_VERSION}/${WASMTIME_TARBALL}"
            if curl --proto '=https' --tlsv1.2 -fsSL "${WASMTIME_URL}" -o "/tmp/${WASMTIME_TARBALL}"; then
                WASMTIME_VERIFIED=0
                if [ -n "${WASMTIME_ARCHIVE_SHA256}" ]; then
                    if printf '%s  %s\n' "${WASMTIME_ARCHIVE_SHA256}" "/tmp/${WASMTIME_TARBALL}" | sha256sum -c -; then
                        WASMTIME_VERIFIED=1
                    fi
                elif curl --proto '=https' --tlsv1.2 -fsSL "https://github.com/bytecodealliance/wasmtime/releases/download/${WASMTIME_VERSION}/SHA256SUMS" -o /tmp/wasmtime.SHA256SUMS; then
                    EXPECTED_WT_SHA="$(awk -v f="${WASMTIME_TARBALL}" '$2 == f || $2 == ("*" f) {print $1; exit}' /tmp/wasmtime.SHA256SUMS)"
                    if [[ "${EXPECTED_WT_SHA}" =~ ^[0-9a-fA-F]{64}$ ]] && printf '%s  %s\n' "${EXPECTED_WT_SHA}" "/tmp/${WASMTIME_TARBALL}" | sha256sum -c -; then
                        WASMTIME_VERIFIED=1
                    fi
                fi
                if [ "${WASMTIME_VERIFIED}" -eq 1 ]; then
                    mkdir -p /tmp/wasmtime-extract
                    tar -xJf "/tmp/${WASMTIME_TARBALL}" -C /tmp/wasmtime-extract
                    install -m 0755 "/tmp/wasmtime-extract/wasmtime-${WASMTIME_VERSION}-${ARCH}-linux/wasmtime" /usr/local/bin/wasmtime
                fi
                rm -rf /tmp/wasmtime-extract "/tmp/${WASMTIME_TARBALL}" /tmp/wasmtime.SHA256SUMS
            fi
        fi
        if command -v wasmtime &>/dev/null; then
            cat << 'EOF_QJS' > /usr/local/bin/qjs-wasm-runner
#!/usr/bin/env bash
set -euo pipefail
exec wasmtime run "$1" "$(cat "$2")"
EOF_QJS
            chmod +x /usr/local/bin/qjs-wasm-runner
            export AEGIS_QUICKJS_WASM_PATH="${WORKSPACE}/artifacts/quickjs_full_interpreter.wasm"
            export AEGIS_QUICKJS_FULL_INTERPRETER_RUNNER_JSON='["/usr/local/bin/qjs-wasm-runner", "{runtime}", "{script}"]'
        fi
    fi
    python scripts/quickjs_cold_start_gate.py --write-capture || true
    python scripts/quickjs_cold_start_gate.py || true
    if [ -f "artifacts/quickjs_full_interpreter_cold_start_capture.json" ]; then
        cp artifacts/quickjs_full_interpreter_cold_start_capture.json "${EVIDENCE_DIR}/"
    fi
    if [ -f "artifacts/quickjs_cold_start_gate_report.json" ]; then
        cp artifacts/quickjs_cold_start_gate_report.json "${EVIDENCE_DIR}/"
    fi
fi
if [ ! -f "${NV017_RECEIPT}" ]; then
    cat <<EOF > "${NV017_RECEIPT}"
{
  "schema": "aegis-quickjs-full-interpreter-cold-start-capture-v1",
  "truth_claim": false,
  "status": "FAILED",
  "verified": false,
  "error": "Failed generating quickjs cold start capture",
  "verified_at_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF
fi

# --- NV-020: Trust Policy Owner & Cross-Cell Binding ---
echo "[+] [NV-020] Verifying trust policy hash across constructor matrix..."
TRUST_RECEIPT="${EVIDENCE_DIR}/trust_policy_hash_receipt.json"
export AEGIS_DESKTOP_SIDECAR=1
export PYTHONPATH="${WORKSPACE}:${PYTHONPATH:-}"
python - "${TRUST_RECEIPT}" <<'PY'
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

trust_receipt_path = Path(sys.argv[1])
try:
    from core.python.aegis.trust_policy import trust_policy_hash, trust_policy_payload
    from aegis_cognition.config import trust_policy_hash as config_hash

    matrix = {}
    all_match = True
    for level in ("DEV", "STAGING", "PROD"):
        ch = config_hash(level)
        th = trust_policy_hash(level)
        payload = trust_policy_payload(level)
        match = ch == th
        if not match:
            all_match = False
        matrix[level] = {
            "config_hash": ch,
            "canonical_hash": th,
            "hash_match": match,
            "missing_artifact_policy": payload.get("missing_artifact_policy"),
        }

    receipt = {
        "schema": "aegis-trust-policy-cross-cell-receipt-v1",
        "truth_claim": False,
        "verified": all_match,
        "status": "PROVEN" if all_match else "FAILED",
        "matrix": matrix,
        "verified_at_utc": datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }
except Exception as err:
    receipt = {
        "schema": "aegis-trust-policy-cross-cell-receipt-v1",
        "truth_claim": False,
        "verified": False,
        "status": "FAILED",
        "error": f"Import or execution error: {err}",
        "matrix": {},
        "verified_at_utc": datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }

trust_receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
print("NV-020 verification complete: status =", receipt["status"])
PY

# Sync sccache back to GCS if enabled
if [ -n "${SCCACHE_PREFIX}" ] && [ -d "/opt/sccache" ]; then
    gcloud storage rsync /opt/sccache "${SCCACHE_PREFIX}" --quiet >/dev/null 2>&1 || true
fi

# Generate PROVENANCE.json for evidence dir (all dynamic values passed via argv; zero shell interpolation)
python - "${EVIDENCE_DIR}" "${WORKSPACE}" "${ZONE}" "${TIER}" "${RUN_ID}" <<'PY' || true
import json
import sys
from pathlib import Path
from scripts.cloud_m8.provenance import build_provenance_manifest

evidence_dir, workspace, zone, tier, run_id = sys.argv[1:6]
manifest = build_provenance_manifest(
    Path(evidence_dir),
    root=Path(workspace),
    tier=f"gcp-{zone}-{tier}",
    exact_command=f"startup_compute.sh (run_id={run_id})",
)
(Path(evidence_dir) / "PROVENANCE.json").write_text(
    json.dumps(manifest, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
PY

# ------------------------------------------------------------------------------
# 8. Package and Upload Evidence to Unique Run Prefix
# ------------------------------------------------------------------------------
echo "================================================================================"
echo "  Packaging Evidence Receipts"
echo "================================================================================"

EVIDENCE_ARCHIVE="/tmp/evidence-${VM_NAME}.tar.gz"
tar -czf "${EVIDENCE_ARCHIVE}" -C "${EVIDENCE_DIR}" .

if [ -n "${GCS_BUCKET}" ]; then
    echo "[+] Uploading evidence to ${GCS_RUN_URI}/evidence-${VM_NAME}.tar.gz..."
    gcloud storage cp "${EVIDENCE_ARCHIVE}" "${GCS_RUN_URI}/evidence-${VM_NAME}.tar.gz"

    echo "[+] Writing completion sentinel to ${GCS_RUN_URI}/DONE-${VM_NAME}..."
    echo "DONE $(date -u +"%Y-%m-%dT%H:%M:%SZ")" > /tmp/DONE
    gcloud storage cp /tmp/DONE "${GCS_RUN_URI}/DONE-${VM_NAME}"
fi

echo "[+] Startup execution finished successfully at $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
exit 0
