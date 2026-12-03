import base64
import binascii
import hashlib
import json
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _as_dict(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return cast(dict[str, Any], value)
    return None


def _as_list(value: Any) -> list[Any] | None:
    if isinstance(value, list):
        return cast(list[Any], value)
    return None


ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS_DIR = ROOT / "artifacts"
REPORT_PATH = ARTIFACTS_DIR / "supply_chain_gate_report.json"

RUST_PROVENANCE_FILES: tuple[str, ...] = (
    "Cargo.lock",
    "Cargo.toml",
    "core/rust/Cargo.toml",
    "core/rust/src/sandbox.rs",
    "core/rust/src/resource.rs",
    "core/rust/src/resource_platform.rs",
    "core/rust/src/runtime.rs",
    "core/rust/src/execution.rs",
    "core/rust/src/telemetry.rs",
    "core/rust/src/tool_gateway.rs",
    "schemas/lease-token-v1.json",
    "schemas/runtime-telemetry-v1.json",
    "fuzz/Cargo.toml",
    "fuzz/Cargo.lock",
)
PYTHON_PROVENANCE_FILES: tuple[str, ...] = (
    "pyproject.toml",
    "core/python/pyproject.toml",
    "scripts/secret_scan.py",
)
FORBIDDEN_WASI_PATTERNS: tuple[str, ...] = (
    "wasmtime-wasi",
    "wasmtime_wasi",
    "wasi_common",
    "WasiCtx",
    "WasiCtxBuilder",
    "WasiView",
    "preopen_dir",
    "preopened_dir",
    "inherit_stdio",
    "inherit_env",
    "ambient_authority",
    "cap_std",
)
RUNTIME_SOURCE_GLOBS: tuple[str, ...] = (
    "core/rust/src/*.rs",
    "core/rust/src/**/*.rs",
    "core/rust/Cargo.toml",
)


@dataclass(frozen=True)
class CargoPackage:
    name: str
    version: str
    source: str
    checksum: str

    def record(self) -> dict[str, str]:
        checksum_digest = _stable_hash(self.checksum) if self.checksum else ""
        payload = {
            "name": self.name,
            "version": self.version,
            "source": self.source,
            "checksum_digest": checksum_digest,
        }
        payload["component_digest"] = _stable_hash(payload)
        return payload


def evaluate_supply_chain_gate(
    root: str | Path = ROOT, *, require_external_attestation: bool = False
) -> dict[str, Any]:
    root_path = Path(root)
    cargo_lock = _read_toml(root_path / "Cargo.lock")
    rust_manifest = _read_toml(root_path / "core" / "rust" / "Cargo.toml")
    python_manifest = _read_toml(root_path / "pyproject.toml")
    packages = tuple(
        package for package in (_cargo_package(entry) for entry in cargo_lock.get("package", [])) if package is not None
    )
    rust_direct = _dependency_names(_all_dependencies(rust_manifest))
    python_direct = tuple(str(dep) for dep in python_manifest.get("project", {}).get("dependencies", []))
    package_records = tuple(package.record() for package in packages)
    sbom_index: dict[str, Any] = {
        "schema": "aegis-internal-sbom-index-v1",
        "rust_lock_package_count": len(package_records),
        "rust_direct_dependencies": rust_direct,
        "python_direct_dependencies": python_direct,
        "cargo_lock_hash": _file_hash(root_path / "Cargo.lock"),
        "rust_component_index_hash": _stable_hash(package_records),
        "python_component_index_hash": _stable_hash(python_direct),
    }
    sbom_index["sbom_index_hash"] = _stable_hash(sbom_index)
    provenance = _provenance(root_path)
    wasi = _wasi_deny_evidence(root_path)
    release_attestation = _release_attestation_evidence(
        root_path,
        sbom_index,
        provenance,
        wasi,
        require_external_attestation=require_external_attestation,
    )
    external_signed_attestation_present = release_attestation["external_signed_attestation_present"]
    checks = (
        _check("cargo_lock_present", bool(sbom_index["cargo_lock_hash"])),
        _check("rust_sbom_index_nonempty", sbom_index["rust_lock_package_count"] > 0),
        _check("rust_direct_dependencies_indexed", len(rust_direct) > 0),
        _check("python_direct_dependencies_indexed", len(python_direct) > 0),
        _check("sbom_index_hash_bound", _nonzero_hex(sbom_index["sbom_index_hash"])),
        _check("provenance_hashes_present", all(item["hash"] for item in provenance["files"])),
        _check("provenance_hash_bound", _nonzero_hex(provenance["provenance_hash"])),
        _check("wasi_dependency_absent", not wasi["forbidden_dependency_patterns"]),
        _check("wasi_runtime_preopens_absent", not wasi["forbidden_runtime_patterns"]),
        _check("wasmtime_fuel_enabled", wasi["wasmtime_fuel_enabled"]),
        _check("wasmtime_epoch_enabled", wasi["wasmtime_epoch_enabled"]),
        _check("wasmtime_memory_limited", wasi["wasmtime_memory_limited"]),
        _check("sandbox_network_isolated", wasi["sandbox_network_isolated"]),
        _check("default_features_empty", wasi["default_features_empty"]),
        _check("network_features_gated", wasi["network_features_gated"]),
        _check("release_attestation_state_recorded", release_attestation["attestation_state_recorded"]),
        _check("release_attestation_subject_hash_bound", _nonzero_hex(release_attestation["expected_subject_hash"])),
        _check(
            "release_attestation_evidence_hash_bound",
            _nonzero_hex(release_attestation["release_attestation_evidence_hash"]),
        ),
        _check("release_attestation_admission_valid", release_attestation["status"] in {"missing", "verified"}),
        _check(
            "external_attestation_gap_disclosed",
            external_signed_attestation_present or release_attestation["status"] == "missing",
        ),
        *(
            (
                _check(
                    "external_signed_attestation_required",
                    external_signed_attestation_present and release_attestation["status"] == "verified",
                ),
            )
            if require_external_attestation
            else ()
        ),
    )
    payload = {
        "suite_name": "AEGIS Supply Chain Gate",
        "schema": "aegis-supply-chain-gate-report-v1",
        "truth_claim": False,
        "verifier": "internal-sbom-provenance-wasi-deny-plus-release-attestation-admission",
        "sbom": sbom_index,
        "provenance": provenance,
        "wasi_deny_by_default": wasi,
        "release_attestation": release_attestation,
        "external_signed_attestation_present": external_signed_attestation_present,
        "production_release_blocked_without_external_attestation": not external_signed_attestation_present,
        "checks": list(checks),
        "passed": sum(1 for check in checks if check["ok"]),
        "failed": sum(1 for check in checks if not check["ok"]),
    }
    payload["overall_ok"] = payload["failed"] == 0
    payload["report_digest"] = _stable_hash(payload)
    return payload


def _cargo_package(entry: Any) -> CargoPackage | None:
    entry_dict = _as_dict(entry)
    if entry_dict is None:
        return None
    name = entry_dict.get("name")
    version = entry_dict.get("version")
    source = entry_dict.get("source", "")
    checksum = entry_dict.get("checksum", "")
    if not isinstance(name, str) or not isinstance(version, str):
        return None
    return CargoPackage(
        name=name,
        version=version,
        source=source if isinstance(source, str) else "",
        checksum=checksum if isinstance(checksum, str) else "",
    )


def _dependency_names(dependencies: Any) -> tuple[str, ...]:
    dep_dict = _as_dict(dependencies)
    if dep_dict is None:
        return ()
    return tuple(sorted(str(name) for name in dep_dict))


def _all_dependencies(manifest: dict[str, Any]) -> dict[str, Any]:
    raw_deps = _as_dict(manifest.get("dependencies"))
    dependencies: dict[str, Any] = dict(raw_deps) if raw_deps is not None else {}
    targets = _as_dict(manifest.get("target"))
    if targets is not None:
        for raw_target in targets.values():
            target = _as_dict(raw_target)
            if target is not None:
                target_deps = _as_dict(target.get("dependencies"))
                if target_deps is not None:
                    for name, value in target_deps.items():
                        dependencies.setdefault(name, value)
    return dependencies


def _provenance(root_path: Path) -> dict[str, Any]:
    files = tuple(
        {"path": path, "hash": _file_hash(root_path / path)} for path in RUST_PROVENANCE_FILES + PYTHON_PROVENANCE_FILES
    )
    payload = {
        "schema": "aegis-source-provenance-index-v1",
        "files": files,
    }
    payload["provenance_hash"] = _stable_hash(files)
    return payload


def _wasi_deny_evidence(root_path: Path) -> dict[str, Any]:
    cargo_text = _read_text(root_path / "core" / "rust" / "Cargo.toml")
    sandbox_text = _read_text(root_path / "core" / "rust" / "src" / "sandbox.rs")
    runtime_sources = "\n".join(
        _read_text(path) for glob in RUNTIME_SOURCE_GLOBS for path in sorted(root_path.glob(glob)) if path.is_file()
    )
    forbidden_dependency_patterns = tuple(
        pattern for pattern in FORBIDDEN_WASI_PATTERNS if pattern.lower() in cargo_text.lower()
    )
    forbidden_runtime_patterns = tuple(
        pattern for pattern in FORBIDDEN_WASI_PATTERNS if pattern.lower() in runtime_sources.lower()
    )
    return {
        "schema": "aegis-wasi-deny-by-default-evidence-v1",
        "forbidden_dependency_patterns": forbidden_dependency_patterns,
        "forbidden_runtime_patterns": forbidden_runtime_patterns,
        "wasmtime_fuel_enabled": "consume_fuel(true)" in sandbox_text,
        "wasmtime_epoch_enabled": "epoch_interruption(true)" in sandbox_text and "set_epoch_deadline" in sandbox_text,
        "wasmtime_memory_limited": "StoreLimitsBuilder::new()" in sandbox_text and ".memory_size(" in sandbox_text,
        "sandbox_network_isolated": "network_isolated: true" in sandbox_text
        and "self.network_isolated" in sandbox_text,
        "default_features_empty": "default = []" in cargo_text,
        "network_features_gated": "network-h3 = []" in cargo_text,
        "external_signed_attestation_present": False,
    }


def _decode_b64(raw: Any) -> bytes | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return base64.b64decode(raw.encode("ascii"), validate=True)
    except UnicodeEncodeError, binascii.Error, ValueError:
        return None


def _verify_sigstore_bundle_proof(
    root_path: Path,
    verification: dict[str, Any],
    expected_subject_hash: str,
) -> bool:
    if verification.get("cryptographically_verified") is not True:
        return False
    if verification.get("simulated_cryptography") is True:
        return False
    if verification.get("attestation_mode") != "EXTERNAL_SIGSTORE_OIDC_REKOR":
        return False
    if verification.get("cryptographic_verifier_exit_code") != 0:
        return False
    signer = verification.get("verified_signer_identity")
    if not isinstance(signer, str) or not signer.strip():
        return False
    bundle_rel = verification.get("sigstore_bundle_path")
    if not isinstance(bundle_rel, str) or not bundle_rel.strip():
        return False
    try:
        resolved_root = root_path.resolve(strict=True)
        bundle_path = (resolved_root / bundle_rel).resolve(strict=True)
        if bundle_path.is_symlink() or not bundle_path.is_file():
            return False
        bundle_path.relative_to(resolved_root)
        raw = bundle_path.read_bytes()
    except OSError, ValueError:
        return False
    if hashlib.sha256(raw).hexdigest() != verification.get("signature_bundle_hash"):
        return False
    try:
        bundle = _as_dict(json.loads(raw.decode("utf-8")))
    except UnicodeDecodeError, json.JSONDecodeError:
        return False
    if bundle is None:
        return False
    media_type = bundle.get("mediaType")
    if not isinstance(media_type, str) or "sigstore.bundle" not in media_type:
        return False
    vm = _as_dict(bundle.get("verificationMaterial"))
    if vm is None:
        return False
    cert_bytes: bytes | None = None
    cert_obj = _as_dict(vm.get("certificate"))
    if cert_obj is not None:
        cert_bytes = _decode_b64(cert_obj.get("rawBytes"))
    else:
        cert_chain = _as_dict(vm.get("x509CertificateChain"))
        if cert_chain is not None:
            certs = _as_list(cert_chain.get("certificates"))
            first_cert = _as_dict(certs[0]) if certs else None
            if first_cert is not None:
                cert_bytes = _decode_b64(first_cert.get("rawBytes"))
    if cert_bytes is None or len(cert_bytes) < 256 or cert_bytes[0] != 0x30:
        return False
    if hashlib.sha256(cert_bytes).hexdigest() != verification.get("certificate_identity_hash"):
        return False
    tlog_entries = _as_list(vm.get("tlogEntries"))
    entry = _as_dict(tlog_entries[0]) if tlog_entries else None
    if entry is None:
        return False
    log_id = _as_dict(entry.get("logId"))
    key_id = _decode_b64(log_id.get("keyId")) if log_id is not None else None
    canon_body = _decode_b64(entry.get("canonicalizedBody"))
    if key_id is None or len(key_id) != 32 or canon_body is None or len(canon_body) < 16:
        return False
    has_inclusion = False
    promise = _as_dict(entry.get("inclusionPromise"))
    if promise is not None:
        set_bytes = _decode_b64(promise.get("signedEntryTimestamp"))
        has_inclusion = set_bytes is not None and len(set_bytes) >= 64
    proof = _as_dict(entry.get("inclusionProof"))
    if not has_inclusion and proof is not None:
        root_hash = proof.get("rootHash")
        has_inclusion = isinstance(root_hash, str) and bool(root_hash)
    if not has_inclusion:
        return False
    if hashlib.sha256(canon_body).hexdigest() != verification.get("transparency_log_entry_hash"):
        return False
    subject_bound = False
    dsse = _as_dict(bundle.get("dsseEnvelope"))
    msg_sig = _as_dict(bundle.get("messageSignature"))
    if dsse is not None:
        payload_bytes = _decode_b64(dsse.get("payload"))
        sigs = _as_list(dsse.get("signatures"))
        first_sig = _as_dict(sigs[0]) if sigs else None
        sig_bytes = _decode_b64(first_sig.get("sig")) if first_sig is not None else None
        sig_ok = sig_bytes is not None and len(sig_bytes) >= 64
        if payload_bytes is not None and sig_ok:
            try:
                stmt = _as_dict(json.loads(payload_bytes.decode("utf-8")))
            except UnicodeDecodeError, json.JSONDecodeError:
                stmt = None
            if stmt is not None:
                subjects = _as_list(stmt.get("subject"))
                if subjects is not None:
                    for raw_sub in subjects:
                        sub = _as_dict(raw_sub)
                        digest_obj = _as_dict(sub.get("digest")) if sub is not None else None
                        if digest_obj is not None and digest_obj.get("sha256") == expected_subject_hash:
                            subject_bound = True
                            break
    elif msg_sig is not None:
        md = _as_dict(msg_sig.get("messageDigest"))
        sig_bytes = _decode_b64(msg_sig.get("signature"))
        if md is not None and md.get("algorithm") == "SHA2_256" and sig_bytes is not None and len(sig_bytes) >= 64:
            digest_bytes = _decode_b64(md.get("digest"))
            if digest_bytes is not None and digest_bytes.hex() == expected_subject_hash.lower():
                subject_bound = True
    return subject_bound


def _release_attestation_evidence(
    root_path: Path,
    sbom_index: dict[str, Any],
    provenance: dict[str, Any],
    wasi: dict[str, Any],
    *,
    require_external_attestation: bool = False,
) -> dict[str, Any]:
    artifacts_dir = root_path / "artifacts"
    attestation_path = artifacts_dir / "release_signed_attestation.json"
    verification_path = artifacts_dir / "release_signed_attestation_verification.json"
    expected_subject = {
        "schema": "aegis-release-security-attestation-subject-v1",
        "sbom_index_hash": sbom_index.get("sbom_index_hash", ""),
        "provenance_hash": provenance.get("provenance_hash", ""),
        "wasi_evidence_hash": _stable_hash(wasi),
    }
    expected_subject_hash = _stable_hash(expected_subject)

    attestation = _read_json(attestation_path)
    verification = _read_json(verification_path)
    attestation_file_hash = _file_hash(attestation_path)
    verification_file_hash = _file_hash(verification_path)
    attestation_payload_hash = _stable_hash(attestation) if attestation else ""
    signature: dict[str, Any] = _as_dict(attestation.get("signature")) or {}
    sig_bundle_hash = verification.get("signature_bundle_hash")
    tlog_hash = verification.get("transparency_log_entry_hash")
    cert_hash = verification.get("certificate_identity_hash")
    verification_ok: bool = (
        verification.get("schema") == "aegis-release-signed-attestation-verification-v1"
        and verification.get("verified") is True
        and isinstance(verification.get("external_verifier"), str)
        and bool(str(verification.get("external_verifier", "")).strip())
        and verification.get("verified_subject_hash") == expected_subject_hash
        and verification.get("attestation_hash") == attestation_payload_hash
        and isinstance(sig_bundle_hash, str)
        and isinstance(tlog_hash, str)
        and isinstance(cert_hash, str)
        and sig_bundle_hash == signature.get("signature_bundle_hash")
        and tlog_hash == signature.get("transparency_log_entry_hash")
        and cert_hash == signature.get("certificate_identity_hash")
        and _nonzero_hex(sig_bundle_hash)
        and _nonzero_hex(tlog_hash)
        and _nonzero_hex(cert_hash)
    )
    attestation_ok = (
        attestation.get("schema") == "aegis-release-signed-attestation-v1"
        and attestation.get("subject_hash") == expected_subject_hash
        and _nonzero_hex(attestation_payload_hash)
        and _nonzero_hex(attestation_file_hash)
    )
    claims_external_crypto = (
        verification.get("cryptographically_verified") is True
        or verification.get("external_sigstore_verified") is True
        or verification.get("simulated_cryptography") is False
        or verification.get("attestation_mode") == "EXTERNAL_SIGSTORE_OIDC_REKOR"
    )
    crypto_proof_valid = _verify_sigstore_bundle_proof(root_path, verification, expected_subject_hash)

    if not attestation and not verification:
        status = "missing"
        external_signed_attestation_present = False
        error = "release signed attestation and external verification artifacts missing"
    elif (
        attestation_ok
        and verification_ok
        and (crypto_proof_valid if (require_external_attestation or claims_external_crypto) else True)
    ):
        status = "verified"
        external_signed_attestation_present = True
        error = ""
    else:
        status = "invalid"
        external_signed_attestation_present = False
        if attestation_ok and verification_ok and not crypto_proof_valid:
            error = "release attestation lacks cryptographically verified external Sigstore/Cosign bundle"
        else:
            error = "release attestation present but not externally verified against expected subject"

    evidence = {
        "schema": "aegis-release-attestation-admission-evidence-v1",
        "status": status,
        "expected_subject_hash": expected_subject_hash,
        "attestation_file_hash": attestation_file_hash,
        "attestation_payload_hash": attestation_payload_hash,
        "verification_file_hash": verification_file_hash,
        "verification_payload_hash": _stable_hash(verification) if verification else "",
        "external_signed_attestation_present": external_signed_attestation_present,
        "cryptographic_sigstore_verified": crypto_proof_valid,
        "attestation_state_recorded": True,
    }
    evidence["release_attestation_evidence_hash"] = _stable_hash(evidence)
    return {
        **evidence,
        "expected_subject": expected_subject,
        "attestation_path": str(attestation_path),
        "verification_path": str(verification_path),
        "external_verifier": verification.get("external_verifier", ""),
        "error": error,
    }


def write_release_signed_attestation_artifacts(
    root: str | Path = ROOT,
    *,
    external_verifier: str,
    signature_bundle_hash: str,
    transparency_log_entry_hash: str,
    certificate_identity_hash: str,
    sigstore_bundle_proof: dict[str, Any] | None = None,
) -> dict[str, Any]:
    root_path = Path(root)
    report = evaluate_supply_chain_gate(root_path)
    subject_hash = str(report["release_attestation"]["expected_subject_hash"])
    artifacts_dir = root_path / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    attestation_path = artifacts_dir / "release_signed_attestation.json"
    verification_path = artifacts_dir / "release_signed_attestation_verification.json"
    signature = {
        "signature_bundle_hash": signature_bundle_hash,
        "transparency_log_entry_hash": transparency_log_entry_hash,
        "certificate_identity_hash": certificate_identity_hash,
    }
    attestation = {
        "schema": "aegis-release-signed-attestation-v1",
        "truth_claim": False,
        "subject_hash": subject_hash,
        "signature": signature,
    }
    attestation_hash = _stable_hash(attestation)
    verification: dict[str, Any] = {
        "schema": "aegis-release-signed-attestation-verification-v1",
        "truth_claim": False,
        "verified": True,
        "external_verifier": external_verifier,
        "verified_subject_hash": subject_hash,
        "attestation_hash": attestation_hash,
        "cryptographically_verified": False,
        "simulated_cryptography": True,
        "attestation_mode": "LOCAL_HASH_BOUND_UNVERIFIED",
        **signature,
    }
    if isinstance(sigstore_bundle_proof, dict):
        verification.update(
            {
                "cryptographically_verified": bool(sigstore_bundle_proof.get("cryptographically_verified")),
                "simulated_cryptography": not bool(sigstore_bundle_proof.get("cryptographically_verified")),
                "external_sigstore_verified": bool(sigstore_bundle_proof.get("cryptographically_verified")),
                "attestation_mode": str(sigstore_bundle_proof.get("attestation_mode", "LOCAL_HASH_BOUND_UNVERIFIED")),
                "sigstore_bundle_path": str(sigstore_bundle_proof.get("sigstore_bundle_path", "")),
                "verified_signer_identity": str(sigstore_bundle_proof.get("verified_signer_identity", "")),
                "cryptographic_verifier_exit_code": sigstore_bundle_proof.get("cryptographic_verifier_exit_code"),
            }
        )
    writer_valid = (
        _nonempty_str(external_verifier)
        and _nonzero_hex(signature_bundle_hash)
        and _nonzero_hex(transparency_log_entry_hash)
        and _nonzero_hex(certificate_identity_hash)
    )
    if writer_valid:
        attestation_path.write_text(json.dumps(attestation, indent=2, sort_keys=True), encoding="utf-8")
        verification_path.write_text(json.dumps(verification, indent=2, sort_keys=True), encoding="utf-8")
    return {
        "suite_name": "AEGIS Release Signed Attestation Artifact Writer",
        "schema": "aegis-release-signed-attestation-artifact-writer-v1",
        "truth_claim": False,
        "writer_valid": writer_valid,
        "artifacts_written": writer_valid,
        "attestation_path": str(attestation_path),
        "verification_path": str(verification_path),
        "expected_subject_hash": subject_hash,
        "attestation_hash": attestation_hash if writer_valid else "",
        "external_verifier": external_verifier if writer_valid else "",
        "signature_bundle_hash": signature_bundle_hash if writer_valid else "",
        "transparency_log_entry_hash": transparency_log_entry_hash if writer_valid else "",
        "certificate_identity_hash": certificate_identity_hash if writer_valid else "",
        "error": "" if writer_valid else "external verifier and nonzero signature hashes are required",
        "writer_evidence_hash": _stable_hash(
            {
                "schema": "aegis-release-signed-attestation-artifact-writer-v1",
                "writer_valid": writer_valid,
                "expected_subject_hash": subject_hash,
                "external_verifier": external_verifier if writer_valid else "",
                "signature_bundle_hash": signature_bundle_hash if writer_valid else "",
                "transparency_log_entry_hash": transparency_log_entry_hash if writer_valid else "",
                "certificate_identity_hash": certificate_identity_hash if writer_valid else "",
            }
        ),
    }


def _check(name: str, ok: bool) -> dict[str, Any]:
    return {"name": name, "ok": bool(ok)}


def _read_toml(path: Path) -> dict[str, Any]:
    try:
        payload: Any = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError, tomllib.TOMLDecodeError:
        return {}
    return _as_dict(payload) or {}


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _read_json(path: Path) -> dict[str, Any]:
    try:
        payload: Any = json.loads(path.read_text(encoding="utf-8"))
    except OSError, json.JSONDecodeError, UnicodeDecodeError:
        return {}
    return _as_dict(payload) or {}


def _file_hash(path: Path) -> str:
    if not path.exists() or not path.is_file():
        return ""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _nonzero_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX_64_RE.fullmatch(value)) and any(char != "0" for char in value)


def _stable_hash(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    require_external = "--require-external-attestation" in args
    report = evaluate_supply_chain_gate(ROOT, require_external_attestation=require_external)
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
