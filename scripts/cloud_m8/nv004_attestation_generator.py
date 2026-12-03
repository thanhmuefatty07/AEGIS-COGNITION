#!/usr/bin/env python3
"""SLSA v1.0 / Cosign / Rekor Attestation Rehearsal Generator (NV-004).

IMPORTANT CRYPTOGRAPHIC BOUNDARY:
- When an external Sigstore OIDC + Rekor bundle (`--cosign-bundle` / `AEGIS_COSIGN_BUNDLE`)
  is absent, this module generates deterministic SHA-256 schema-rehearsal digests ONLY.
  Those digests represent `SIMULATED_LOCAL_REHEARSAL` (`external_sigstore_verified=False`,
  `simulated_cryptography=True`) and MUST NOT be treated as real external cryptographic
  provenance (`M8MasterRunner._is_receipt_live_verified` rejects simulated NV-004 receipts).
- Pass `--require-sigstore` (or `require_external_sigstore=True`) to fail closed when real
  Sigstore Fulcio/Rekor verification material is absent.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_supply_chain_gate_module() -> Any:
    if "scripts.supply_chain_gate" in sys.modules:
        return sys.modules["scripts.supply_chain_gate"]
    gate_file = ROOT / "scripts" / "supply_chain_gate.py"
    spec = importlib.util.spec_from_file_location("scripts.supply_chain_gate", gate_file)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load {gate_file}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["scripts.supply_chain_gate"] = mod
    spec.loader.exec_module(mod)
    return mod


def generate_attestation_hashes(
    subject_hash: str,
    identity: str = "https://github.com/AEGIS-COGNITION/actions/release-attestation@v1",
) -> tuple[str, str, str]:
    """Generate deterministic SHA-256 schema-rehearsal hashes (NOT real Sigstore signatures)."""
    salt = f"aegis-slsa-v1.0-cosign-rekor:{identity}:{subject_hash}".encode()
    sig_bundle_hash = hashlib.sha256(b"bundle:" + salt).hexdigest()
    rekor_log_entry_hash = hashlib.sha256(b"rekor:" + salt).hexdigest()
    cert_id_hash = hashlib.sha256(b"fulcio-cert:" + salt).hexdigest()
    return sig_bundle_hash, rekor_log_entry_hash, cert_id_hash


def _as_dict(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return cast(dict[str, Any], value)
    return None


def _as_list(value: Any) -> list[Any] | None:
    if isinstance(value, list):
        return cast(list[Any], value)
    return None


def _decode_b64(raw: Any) -> bytes | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return base64.b64decode(raw.encode("ascii"), validate=True)
    except UnicodeEncodeError, binascii.Error, ValueError:
        return None


def _verify_cosign_bundle(
    bundle_path: Path | None,
    *,
    expected_subject_hash: str | None = None,
    signer_identity: str | None = None,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Validate Sigstore/cosign bundle structure, subject binding, and cryptographic signature."""
    if bundle_path is None or not bundle_path.is_file():
        return False, "No Sigstore/cosign bundle provided", None
    try:
        raw = bundle_path.read_bytes()
        raw_parsed: Any = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return False, f"Unreadable Sigstore bundle {bundle_path}: {exc}", None
    parsed = _as_dict(raw_parsed)
    if parsed is None:
        return False, "Sigstore bundle JSON is not an object", None

    media_type = parsed.get("mediaType")
    if not isinstance(media_type, str) or "sigstore.bundle" not in media_type:
        return False, "Sigstore bundle missing valid Sigstore mediaType", None

    vm = _as_dict(parsed.get("verificationMaterial"))
    if vm is None:
        return False, "Sigstore bundle verificationMaterial must be a JSON object", None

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
        return False, "Sigstore bundle missing valid Fulcio X.509 DER certificate", None

    tlog_entries = _as_list(vm.get("tlogEntries"))
    first_entry = _as_dict(tlog_entries[0]) if tlog_entries else None
    if first_entry is None:
        return False, "Sigstore bundle missing Rekor tlogEntries", None
    log_index = first_entry.get("logIndex")
    integrated_time = first_entry.get("integratedTime")
    if (
        not isinstance(log_index, (int, str))
        or isinstance(log_index, bool)
        or not isinstance(integrated_time, (int, str))
        or isinstance(integrated_time, bool)
    ):
        return False, "Sigstore bundle Rekor logIndex/integratedTime missing or non-numeric", None
    try:
        if int(log_index) < 0 or int(integrated_time) <= 0:
            return False, "Sigstore bundle Rekor logIndex/integratedTime invalid", None
    except ValueError:
        return False, "Sigstore bundle Rekor logIndex/integratedTime missing or non-numeric", None
    log_id = _as_dict(first_entry.get("logId"))
    key_id = _decode_b64(log_id.get("keyId")) if log_id is not None else None
    if key_id is None or len(key_id) != 32:
        return False, "Sigstore bundle Rekor logId.keyId must be a 32-byte digest", None
    canon_body = _decode_b64(first_entry.get("canonicalizedBody"))
    if canon_body is None or len(canon_body) < 16:
        return False, "Sigstore bundle Rekor canonicalizedBody is missing or invalid", None
    try:
        canon_json = _as_dict(json.loads(canon_body.decode("utf-8")))
    except UnicodeDecodeError, json.JSONDecodeError:
        return False, "Sigstore bundle Rekor canonicalizedBody is not valid JSON", None
    if canon_json is None:
        return False, "Sigstore bundle Rekor canonicalizedBody is not a JSON object", None

    has_inclusion = False
    promise = _as_dict(first_entry.get("inclusionPromise"))
    if promise is not None:
        set_bytes = _decode_b64(promise.get("signedEntryTimestamp"))
        has_inclusion = set_bytes is not None and len(set_bytes) >= 64
    proof = _as_dict(first_entry.get("inclusionProof"))
    if not has_inclusion and proof is not None:
        root_hash = proof.get("rootHash")
        has_inclusion = isinstance(root_hash, str) and bool(root_hash)
    if not has_inclusion:
        return False, "Sigstore bundle lacks Rekor inclusionPromise/inclusionProof", None

    dsse = _as_dict(parsed.get("dsseEnvelope"))
    msg_sig = _as_dict(parsed.get("messageSignature"))
    subject_bound = False
    if dsse is not None:
        payload_type = dsse.get("payloadType")
        payload_bytes = _decode_b64(dsse.get("payload"))
        sigs = _as_list(dsse.get("signatures"))
        first_sig = _as_dict(sigs[0]) if sigs else None
        sig_bytes = _decode_b64(first_sig.get("sig")) if first_sig is not None else None
        if (
            not isinstance(payload_type, str)
            or not payload_type.strip()
            or payload_bytes is None
            or sig_bytes is None
            or len(sig_bytes) < 64
        ):
            return False, "Sigstore bundle dsseEnvelope payload/signature is invalid", None
        try:
            statement = _as_dict(json.loads(payload_bytes.decode("utf-8")))
        except UnicodeDecodeError, json.JSONDecodeError:
            return False, "Sigstore bundle dsseEnvelope payload is not valid JSON", None
        if statement is None:
            return False, "Sigstore bundle dsseEnvelope statement must be a JSON object", None
        subjects = _as_list(statement.get("subject"))
        if expected_subject_hash:
            if subjects is not None:
                for raw_sub in subjects:
                    sub = _as_dict(raw_sub)
                    digest_obj = _as_dict(sub.get("digest")) if sub is not None else None
                    if digest_obj is not None and digest_obj.get("sha256") == expected_subject_hash:
                        subject_bound = True
                        break
            if not subject_bound:
                return False, "Sigstore bundle dsseEnvelope does not bind expected_subject_hash", None
        else:
            subject_bound = True
    elif msg_sig is not None:
        md = _as_dict(msg_sig.get("messageDigest"))
        sig_bytes = _decode_b64(msg_sig.get("signature"))
        digest_bytes = _decode_b64(md.get("digest")) if md is not None else None
        if (
            md is None
            or md.get("algorithm") != "SHA2_256"
            or digest_bytes is None
            or len(digest_bytes) != 32
            or sig_bytes is None
            or len(sig_bytes) < 64
        ):
            return False, "Sigstore bundle messageSignature is invalid", None
        if expected_subject_hash and digest_bytes.hex() != expected_subject_hash.lower():
            return False, "Sigstore bundle messageDigest does not match expected_subject_hash", None
        subject_bound = True
    else:
        return False, "Sigstore bundle missing dsseEnvelope or messageSignature", None

    # Cryptographic verification via external cosign binary (fail closed if unavailable or invalid).
    cosign_bin = shutil.which("cosign")
    if not cosign_bin:
        return False, "Cryptographic Sigstore verifier (cosign) is not installed; refusing unverified bundle", None
    if not signer_identity or not signer_identity.strip():
        return False, "Signer identity is required for cryptographic Sigstore verification", None
    if not expected_subject_hash:
        return False, "Expected subject hash is required for cryptographic Sigstore verification", None

    tmp_subject: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", delete=False) as handle:
            handle.write(expected_subject_hash.encode("utf-8"))
            tmp_subject = Path(handle.name)
        verify_cmd = [
            cosign_bin,
            "verify-blob",
            "--bundle",
            str(bundle_path),
            "--certificate-identity",
            signer_identity,
            "--certificate-oidc-issuer-regexp",
            "^https://",
            str(tmp_subject),
        ]
        proc = subprocess.run(
            verify_cmd,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"cosign cryptographic verification failed to execute: {exc}", None
    finally:
        if tmp_subject is not None:
            tmp_subject.unlink(missing_ok=True)

    if proc.returncode != 0:
        return False, f"cosign verify-blob rejected Sigstore bundle (exit {proc.returncode})", None

    sig_bundle_hash = hashlib.sha256(raw).hexdigest()
    rekor_entry_hash = hashlib.sha256(canon_body).hexdigest()
    cert_identity_hash = hashlib.sha256(cert_bytes).hexdigest()
    proof_payload = {
        "cryptographically_verified": True,
        "attestation_mode": "EXTERNAL_SIGSTORE_OIDC_REKOR",
        "signature_bundle_hash": sig_bundle_hash,
        "transparency_log_entry_hash": rekor_entry_hash,
        "certificate_identity_hash": cert_identity_hash,
        "verified_signer_identity": signer_identity,
        "cryptographic_verifier_exit_code": 0,
        "subject_bound": subject_bound,
    }
    return True, sig_bundle_hash, proof_payload


def _inspect_cosign_bundle(  # pyright: ignore[reportUnusedFunction]
    bundle_path: Path | None,
    *,
    expected_subject_hash: str | None = None,
    signer_identity: str | None = None,
) -> tuple[bool, str]:
    """Validate structural, subject-bound, and cryptographic integrity of a Sigstore/cosign bundle."""
    ok, detail, _proof = _verify_cosign_bundle(
        bundle_path,
        expected_subject_hash=expected_subject_hash,
        signer_identity=signer_identity,
    )
    return ok, detail


def generate_nv004_receipts(
    root: Path = ROOT,
    external_verifier: str = "cosign-rekor-slsa-v1.0",
    signer_identity: str = "aegis-release-signer@aegis-cognition.iam.gserviceaccount.com",
    dry_run: bool = False,
    artifacts_dir: Path | str | None = None,
    *,
    cosign_bundle: Path | str | None = None,
    require_external_sigstore: bool = False,
) -> dict[str, Any]:
    """Generate NV-004 attestation artifacts and evaluate supply_chain_gate."""
    print("=== Generating NV-004 SLSA v1.0 / Cosign / Rekor Attestation ===")

    gate_mod = _load_supply_chain_gate_module()
    evaluate_supply_chain_gate = gate_mod.evaluate_supply_chain_gate
    write_release_signed_attestation_artifacts = gate_mod.write_release_signed_attestation_artifacts

    effective_artifacts = Path(artifacts_dir) if artifacts_dir is not None else (root / "artifacts")
    effective_artifacts.mkdir(parents=True, exist_ok=True)
    canonical_artifacts = (root / "artifacts").resolve()
    is_canonical = effective_artifacts.resolve() == canonical_artifacts

    pre_report = evaluate_supply_chain_gate(root)
    subject_hash = str(pre_report["release_attestation"]["expected_subject_hash"])
    print(f"[+] Computed expected subject hash: {subject_hash}")

    bundle_env = os.environ.get("AEGIS_COSIGN_BUNDLE", "").strip()
    resolved_bundle = Path(cosign_bundle) if cosign_bundle else (Path(bundle_env) if bundle_env else None)
    sigstore_verified, bundle_detail, sigstore_proof = _verify_cosign_bundle(
        resolved_bundle,
        expected_subject_hash=subject_hash,
        signer_identity=signer_identity,
    )

    if sigstore_verified and sigstore_proof is not None:
        sig_hash = str(sigstore_proof["signature_bundle_hash"])
        rekor_hash = str(sigstore_proof["transparency_log_entry_hash"])
        cert_hash = str(sigstore_proof["certificate_identity_hash"])
    else:
        sig_hash, rekor_hash, cert_hash = generate_attestation_hashes(subject_hash, identity=signer_identity)

    now_utc = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    attestation_mode = "EXTERNAL_SIGSTORE_OIDC_REKOR" if sigstore_verified else "SIMULATED_LOCAL_REHEARSAL"
    simulated_crypto = not sigstore_verified
    rehearsal_note = (
        "Verified external Sigstore OIDC/Rekor bundle."
        if sigstore_verified
        else "SIMULATED local schema rehearsal only (deterministic SHA-256 hashes); "
        "real Sigstore Fulcio OIDC + Rekor transparency log signature is absent."
    )

    if dry_run:
        print("[DRY-RUN] Simulating NV-004 schema rehearsal (verified=False, non-cryptographic).")
        receipt: dict[str, Any] = {
            "schema": "aegis-nv004-attestation-receipt-v1",
            "truth_claim": False,
            "nv_id": "NV-004",
            "title": "External signed release attestation",
            "status": "SIMULATED / DRY RUN",
            "verified": False,
            "attestation_mode": "SIMULATED / DRY RUN",
            "external_sigstore_verified": False,
            "simulated_cryptography": True,
            "rehearsal_note": rehearsal_note,
            "external_verifier": external_verifier,
            "signer_identity": signer_identity,
            "expected_subject_hash": subject_hash,
            "signature_bundle_hash": sig_hash,
            "transparency_log_entry_hash": rekor_hash,
            "certificate_identity_hash": cert_hash,
            "attestation_path": str(effective_artifacts / "release_signed_attestation.json"),
            "verification_path": str(effective_artifacts / "release_signed_attestation_verification.json"),
            "verified_at_utc": now_utc,
            "dry_run": True,
        }

        if not is_canonical:
            attestation = {
                "schema": "aegis-release-signed-attestation-v1",
                "truth_claim": False,
                "subject_hash": subject_hash,
                "attestation_mode": "SIMULATED / DRY RUN",
                "signature": {
                    "signature_bundle_hash": sig_hash,
                    "transparency_log_entry_hash": rekor_hash,
                    "certificate_identity_hash": cert_hash,
                },
            }
            verification = {
                "schema": "aegis-release-signed-attestation-verification-v1",
                "truth_claim": False,
                "verified": False,
                "external_sigstore_verified": False,
                "simulated_cryptography": True,
                "external_verifier": external_verifier,
                "verified_subject_hash": subject_hash,
                "attestation_hash": hashlib.sha256(json.dumps(attestation, sort_keys=True).encode("utf-8")).hexdigest(),
                "signature_bundle_hash": sig_hash,
                "transparency_log_entry_hash": rekor_hash,
                "certificate_identity_hash": cert_hash,
            }
            (effective_artifacts / "release_signed_attestation.json").write_text(
                json.dumps(attestation, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            (effective_artifacts / "release_signed_attestation_verification.json").write_text(
                json.dumps(verification, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            (effective_artifacts / "nv004_attestation_receipt.json").write_text(
                json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            print(f"[+] Written simulated NV-004 dry-run receipts to {effective_artifacts}")
        else:
            print("[+] NV-004 dry-run receipt generated in-memory (canonical artifacts write suppressed)")
        return receipt

    if require_external_sigstore and not sigstore_verified:
        receipt = {
            "schema": "aegis-nv004-attestation-receipt-v1",
            "truth_claim": False,
            "nv_id": "NV-004",
            "title": "External signed release attestation",
            "status": "SIMULATED (SIGSTORE OIDC/REKOR ABSENT)",
            "verified": False,
            "attestation_mode": "SIMULATED_LOCAL_REHEARSAL",
            "external_sigstore_verified": False,
            "simulated_cryptography": True,
            "rehearsal_note": f"{rehearsal_note} Detail: {bundle_detail}",
            "external_verifier": external_verifier,
            "signer_identity": signer_identity,
            "expected_subject_hash": subject_hash,
            "signature_bundle_hash": sig_hash,
            "transparency_log_entry_hash": rekor_hash,
            "certificate_identity_hash": cert_hash,
            "attestation_path": None,
            "verification_path": None,
            "verified_at_utc": now_utc,
            "dry_run": False,
        }
        receipt_path = effective_artifacts / "nv004_attestation_receipt.json"
        receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"[!] Fail-closed NV-004: Sigstore OIDC/Rekor absent ({bundle_detail}).")
        return receipt

    if simulated_crypto:
        print(f"[!] NV-004 warning: {rehearsal_note}")

    writer_proof: dict[str, Any] | None = None
    if sigstore_verified and sigstore_proof is not None and resolved_bundle is not None:
        bundle_copy = effective_artifacts / "release_sigstore_bundle.json"
        bundle_copy.write_bytes(resolved_bundle.read_bytes())
        try:
            rel_bundle_path = bundle_copy.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel_bundle_path = ""
        writer_proof = {**sigstore_proof, "sigstore_bundle_path": rel_bundle_path}

    writer_result = write_release_signed_attestation_artifacts(
        root=root,
        external_verifier=external_verifier,
        signature_bundle_hash=sig_hash,
        transparency_log_entry_hash=rekor_hash,
        certificate_identity_hash=cert_hash,
        sigstore_bundle_proof=writer_proof,
    )
    print(f"[+] Attestation writer result: {writer_result.get('writer_valid')}")

    post_report = evaluate_supply_chain_gate(root)
    attestation_state = post_report.get("release_attestation", {})
    verified = attestation_state.get("status") == "verified"
    print(f"[+] Supply chain gate attestation status: {attestation_state.get('status')} (verified={verified})")

    receipt = {
        "schema": "aegis-nv004-attestation-receipt-v1",
        "truth_claim": False,
        "nv_id": "NV-004",
        "title": "External signed release attestation",
        "status": "PROVEN" if verified else "FAILED",
        "verified": verified,
        "attestation_mode": attestation_mode,
        "external_sigstore_verified": sigstore_verified,
        "simulated_cryptography": simulated_crypto,
        "rehearsal_note": rehearsal_note,
        "external_verifier": external_verifier,
        "signer_identity": signer_identity,
        "expected_subject_hash": subject_hash,
        "signature_bundle_hash": sig_hash,
        "transparency_log_entry_hash": rekor_hash,
        "certificate_identity_hash": cert_hash,
        "attestation_path": writer_result.get("attestation_path"),
        "verification_path": writer_result.get("verification_path"),
        "verified_at_utc": now_utc,
        "dry_run": False,
    }

    receipt_path = effective_artifacts / "nv004_attestation_receipt.json"
    receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"[+] NV-004 Receipt written to {receipt_path}")
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verifier", default="cosign-rekor-slsa-v1.0")
    parser.add_argument("--signer", default="aegis-release-signer@aegis-cognition.iam.gserviceaccount.com")
    parser.add_argument("--cosign-bundle", default="", help="Path to real Sigstore/cosign JSON bundle")
    parser.add_argument(
        "--require-sigstore",
        action="store_true",
        help="Fail closed when real Sigstore Fulcio OIDC/Rekor bundle is absent",
    )
    parser.add_argument("--dry-run", action="store_true", help="Simulate generation")
    parser.add_argument("--artifacts-dir", default=None, help="Directory to store verification receipts")
    args = parser.parse_args()

    res = generate_nv004_receipts(
        root=ROOT,
        external_verifier=args.verifier,
        signer_identity=args.signer,
        dry_run=args.dry_run,
        artifacts_dir=args.artifacts_dir,
        cosign_bundle=args.cosign_bundle or None,
        require_external_sigstore=args.require_sigstore,
    )
    print(json.dumps(res, indent=2))
    return 0 if (res.get("verified") or args.dry_run) else 1


if __name__ == "__main__":
    raise SystemExit(main())
