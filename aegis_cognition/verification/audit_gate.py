"""Gate 5: Blinded Ed25519-signed SoD AdversarialAuditGate with counterexample veto & Phase-5 3rd-verifier."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Sequence
from dataclasses import dataclass, field

from .contracts import canonical_hash

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 Signature Primitives (stdlib-only)
# ---------------------------------------------------------------------------

_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)
_ED25519_BY = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P


def _ed25519_recover_x(y: int, sign_bit: int) -> int | None:
    if y >= _ED25519_P:
        return None
    xx = (y * y - 1) * pow(_ED25519_D * y * y + 1, _ED25519_P - 2, _ED25519_P) % _ED25519_P
    x = pow(xx, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - xx) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if (x * x - xx) % _ED25519_P != 0:
        return None
    if x == 0 and sign_bit != 0:
        return None
    if (x & 1) != sign_bit:
        x = _ED25519_P - x
    return x


_ED25519_BX = _ed25519_recover_x(_ED25519_BY, 0)
assert _ED25519_BX is not None
_ED25519_BASE: tuple[int, int, int, int] = (
    _ED25519_BX,
    _ED25519_BY,
    1,
    (_ED25519_BX * _ED25519_BY) % _ED25519_P,
)
_ED25519_IDENTITY: tuple[int, int, int, int] = (0, 1, 1, 0)


def _point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % _ED25519_P
    c = (2 * _ED25519_D * t1 * t2) % _ED25519_P
    d = (2 * z1 * z2) % _ED25519_P
    e = (b - a) % _ED25519_P
    f = (d - c) % _ED25519_P
    g = (d + c) % _ED25519_P
    h = (b + a) % _ED25519_P
    return (
        (e * f) % _ED25519_P,
        (g * h) % _ED25519_P,
        (f * g) % _ED25519_P,
        (e * h) % _ED25519_P,
    )


def _point_scalarmult(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    acc = _ED25519_IDENTITY
    cur = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _point_add(acc, cur)
        cur = _point_add(cur, cur)
        k >>= 1
    return acc


def _point_encode(point: tuple[int, int, int, int]) -> bytes:
    x_coord, y_coord, z_coord, _ = point
    z_inv = pow(z_coord, _ED25519_P - 2, _ED25519_P)
    x = (x_coord * z_inv) % _ED25519_P
    y = (y_coord * z_inv) % _ED25519_P
    raw = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        raw[31] |= 0x80
    return bytes(raw)


def _point_decode(encoded: bytes) -> tuple[int, int, int, int] | None:
    if len(encoded) != 32:
        return None
    y_bytes = bytearray(encoded)
    sign_bit = (y_bytes[31] >> 7) & 1
    y_bytes[31] &= 0x7F
    y = int.from_bytes(y_bytes, "little")
    x = _ed25519_recover_x(y, sign_bit)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED25519_P)


def _points_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _ED25519_P == 0 and (y1 * z2 - y2 * z1) % _ED25519_P == 0


def _secret_scalar_and_prefix(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar_bytes = bytearray(digest[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 127
    scalar_bytes[31] |= 64
    return int.from_bytes(scalar_bytes, "little"), digest[32:]


def ed25519_public_key(secret_seed: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from a 32-byte seed."""
    scalar, _ = _secret_scalar_and_prefix(secret_seed)
    return _point_encode(_point_scalarmult(_ED25519_BASE, scalar))


def ed25519_sign(secret_seed: bytes, message: bytes) -> bytes:
    """Sign message deterministically under RFC 8032 Ed25519."""
    scalar, prefix = _secret_scalar_and_prefix(secret_seed)
    pub = _point_encode(_point_scalarmult(_ED25519_BASE, scalar))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED25519_L
    r_enc = _point_encode(_point_scalarmult(_ED25519_BASE, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _ED25519_L
    s = (r + k * scalar) % _ED25519_L
    return r_enc + s.to_bytes(32, "little")


def _is_small_order_point(point: tuple[int, int, int, int]) -> bool:
    """Return True if [8]P == identity (rejects identity and all 7 non-trivial Ed25519 torsion points)."""
    p2 = _point_add(point, point)
    p4 = _point_add(p2, p2)
    p8 = _point_add(p4, p4)
    return _points_equal(p8, _ED25519_IDENTITY)


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify 64-byte RFC 8032 Ed25519 signature strictly (rejects small-order points, s==0, non-canonical R/A/S)."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_point = _point_decode(public_key)
    r_point = _point_decode(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if a_point is None or r_point is None or not (0 < s < _ED25519_L):
        return False
    if _is_small_order_point(a_point) or _is_small_order_point(r_point):
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _ED25519_L
    lhs = _point_scalarmult(_ED25519_BASE, s)
    rhs = _point_add(r_point, _point_scalarmult(a_point, k))
    return _points_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# Gate 5: Blinded SoD Adversarial Audit Gate
# ---------------------------------------------------------------------------


def make_author_commitment(*, author_id: str, finding_ids: Sequence[str], nonce: str) -> str:
    """Create SHA-256 blinded commitment tying author identity to findings prior to audit."""
    if not author_id.strip() or not nonce.strip():
        raise ValueError("author_id and nonce must be non-empty")
    return canonical_hash(
        {
            "schema": "aegis-author-commitment-v1",
            "author_id": author_id,
            "finding_ids": sorted(finding_ids),
            "nonce": nonce,
        }
    )


def canonical_vote_payload(
    *,
    action: str,
    finding_id: str,
    auditor_id: str,
    vote: str,
    source_revision: str,
    plan_hash: str,
    author_commitment: str,
    receipts_digest: str,
    counterexample_executed: bool = False,
    counterexample_digest: str = "",
) -> bytes:
    """Serialize canonical signing payload for Ed25519 audit votes (binding counterexample evidence)."""
    if action not in {"FINALIZE_FINDING", "VETO_FINDING", "THIRD_VERIFIER_ATTEST"}:
        raise ValueError(f"invalid audit vote action: {action}")
    body = {
        "action": action,
        "finding_id": finding_id,
        "auditor_id": auditor_id,
        "vote": vote,
        "source_revision": source_revision,
        "plan_hash": plan_hash,
        "author_commitment": author_commitment,
        "receipts_digest": receipts_digest,
        "counterexample_executed": bool(counterexample_executed),
        "counterexample_digest": str(counterexample_digest),
    }
    return canonical_hash(body).encode("ascii")


@dataclass(frozen=True)
class AuditVote:
    action: str
    finding_id: str
    auditor_id: str
    vote: str  # "APPROVE" | "VETO" | "ATTEST_REPLACEMENT"
    source_revision: str
    plan_hash: str
    author_commitment: str
    receipts_digest: str
    public_key_hex: str
    signature_hex: str
    counterexample_executed: bool = False
    counterexample_digest: str = ""

    @classmethod
    def sign(
        cls,
        *,
        secret_seed: bytes,
        action: str,
        finding_id: str,
        auditor_id: str,
        vote: str,
        source_revision: str,
        plan_hash: str,
        author_commitment: str,
        receipts_digest: str,
        counterexample_executed: bool = False,
        counterexample_digest: str = "",
    ) -> AuditVote:
        pub = ed25519_public_key(secret_seed)
        msg = canonical_vote_payload(
            action=action,
            finding_id=finding_id,
            auditor_id=auditor_id,
            vote=vote,
            source_revision=source_revision,
            plan_hash=plan_hash,
            author_commitment=author_commitment,
            receipts_digest=receipts_digest,
            counterexample_executed=counterexample_executed,
            counterexample_digest=counterexample_digest,
        )
        sig = ed25519_sign(secret_seed, msg)
        return cls(
            action=action,
            finding_id=finding_id,
            auditor_id=auditor_id,
            vote=vote,
            source_revision=source_revision,
            plan_hash=plan_hash,
            author_commitment=author_commitment,
            receipts_digest=receipts_digest,
            public_key_hex=pub.hex(),
            signature_hex=sig.hex(),
            counterexample_executed=counterexample_executed,
            counterexample_digest=counterexample_digest,
        )

    def verify_signature(self) -> bool:
        try:
            pub = bytes.fromhex(self.public_key_hex)
            sig = bytes.fromhex(self.signature_hex)
            msg = canonical_vote_payload(
                action=self.action,
                finding_id=self.finding_id,
                auditor_id=self.auditor_id,
                vote=self.vote,
                source_revision=self.source_revision,
                plan_hash=self.plan_hash,
                author_commitment=self.author_commitment,
                receipts_digest=self.receipts_digest,
                counterexample_executed=self.counterexample_executed,
                counterexample_digest=self.counterexample_digest,
            )
        except ValueError:
            return False
        return ed25519_verify(pub, msg, sig)


@dataclass(frozen=True)
class AuditChainEntry:
    sequence: int
    verdict: str
    receipt_hash: str
    previous_hash: str
    entry_hash: str


@dataclass(frozen=True)
class AdversarialAuditReceipt:
    verdict: str
    finding_id: str
    author_commitment: str
    receipts_digest: str
    auditor_ids: tuple[str, ...]
    vetoed_by_counterexample: bool
    third_verifier_verified: bool
    reasons: tuple[str, ...]
    receipt_hash: str
    source_revision: str = ""
    plan_hash: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "gate": "GATE_5_ADVERSARIAL_AUDIT_SOD",
            "verdict": self.verdict,
            "finding_id": self.finding_id,
            "source_revision": self.source_revision,
            "plan_hash": self.plan_hash,
            "author_commitment": self.author_commitment,
            "receipts_digest": self.receipts_digest,
            "auditor_ids": list(self.auditor_ids),
            "vetoed_by_counterexample": self.vetoed_by_counterexample,
            "third_verifier_verified": self.third_verifier_verified,
            "reasons": list(self.reasons),
            "receipt_hash": self.receipt_hash,
        }


@dataclass
class AdversarialAuditGate:
    """Blinded separation-of-duties adversarial audit gate with tamper-evident hash chain."""

    chain: list[AuditChainEntry] = field(default_factory=lambda: list[AuditChainEntry]())

    def evaluate(
        self,
        *,
        finding_id: str,
        author_id: str,
        author_nonce: str,
        author_commitment: str,
        source_revision: str,
        plan_hash: str,
        verified_receipt_digests: Sequence[str],
        votes: Sequence[AuditVote],
        trusted_auditor_keys: dict[str, str] | None = None,
        material_replacement: bool = False,
    ) -> AdversarialAuditReceipt:
        reasons: list[str] = []
        norm_author = author_id.strip().casefold()
        if not finding_id.strip() or not norm_author:
            reasons.append("INVALID_FINDING_OR_AUTHOR")
        else:
            expected_commitment = make_author_commitment(
                author_id=author_id,
                finding_ids=(finding_id,),
                nonce=author_nonce,
            )
            if not hmac.compare_digest(author_commitment, expected_commitment):
                reasons.append("AUTHOR_COMMITMENT_MISMATCH")

        if not source_revision.strip() or not plan_hash.strip():
            reasons.append("INVALID_REVISION_OR_PLAN_HASH")

        if not verified_receipt_digests:
            reasons.append("MISSING_VERIFIED_RECEIPT_DIGESTS")
            expected_receipts_digest = ""
        else:
            expected_receipts_digest = canonical_hash(sorted(verified_receipt_digests))

        if not votes:
            reasons.append("MISSING_AUDITOR_VOTES")

        trusted_norm: dict[str, str] | None = None
        if trusted_auditor_keys is not None:
            trusted_norm = {k.strip().casefold(): v.strip().lower() for k, v in trusted_auditor_keys.items()}

        auditor_ids: list[str] = []
        approved_auditors_norm: set[str] = set()
        approved_pubkeys: set[str] = set()
        pubkey_to_auditor: dict[str, str] = {}
        auditor_to_pubkey: dict[str, str] = {}
        vetoed = False
        third_verifier_ok = not material_replacement

        for vote in votes:
            norm_auditor = vote.auditor_id.strip().casefold()
            norm_pk = vote.public_key_hex.strip().lower()
            if vote.finding_id != finding_id:
                reasons.append("VOTE_FINDING_ID_MISMATCH")
            if not norm_auditor:
                reasons.append("INVALID_AUDITOR_ID")
            elif norm_auditor == norm_author:
                reasons.append("SOD_SELF_CERTIFICATION")
            if not hmac.compare_digest(vote.source_revision, source_revision):
                reasons.append("VOTE_SOURCE_REVISION_MISMATCH")
            if not hmac.compare_digest(vote.plan_hash, plan_hash):
                reasons.append("VOTE_PLAN_HASH_MISMATCH")
            if not hmac.compare_digest(vote.author_commitment, author_commitment):
                reasons.append("VOTE_AUTHOR_COMMITMENT_MISMATCH")
            if expected_receipts_digest and not hmac.compare_digest(vote.receipts_digest, expected_receipts_digest):
                reasons.append("RECEIPTS_DIGEST_MISMATCH")
            if trusted_norm is not None:
                expected_pk = trusted_norm.get(norm_auditor)
                if not expected_pk or not hmac.compare_digest(expected_pk, norm_pk):
                    reasons.append(f"UNTRUSTED_AUDITOR_KEY:{vote.auditor_id}")
            if norm_pk:
                prev_auditor = pubkey_to_auditor.get(norm_pk)
                if prev_auditor is not None and prev_auditor != norm_auditor:
                    reasons.append("DUPLICATE_AUDITOR_PUBLIC_KEY")
                else:
                    pubkey_to_auditor[norm_pk] = norm_auditor
            if norm_auditor:
                prev_pk = auditor_to_pubkey.get(norm_auditor)
                if prev_pk is not None and prev_pk != norm_pk:
                    reasons.append(f"AUDITOR_KEY_CONFLICT:{vote.auditor_id}")
                else:
                    auditor_to_pubkey[norm_auditor] = norm_pk
            sig_ok = vote.verify_signature()
            if not sig_ok:
                reasons.append(f"INVALID_ED25519_SIGNATURE:{vote.auditor_id}")

            auditor_ids.append(vote.auditor_id)
            if vote.vote == "VETO":
                if vote.counterexample_executed and len(vote.counterexample_digest) >= 32 and sig_ok:
                    vetoed = True
                    reasons.append(f"FATAL_COUNTEREXAMPLE:{vote.auditor_id}")
                else:
                    reasons.append(f"UNPROVEN_CLAIM:{vote.auditor_id}")
            elif vote.vote == "APPROVE" and vote.action == "FINALIZE_FINDING":
                if norm_auditor and norm_auditor != norm_author and sig_ok:
                    approved_auditors_norm.add(norm_auditor)
                    if norm_pk:
                        approved_pubkeys.add(norm_pk)
            elif (
                vote.vote == "ATTEST_REPLACEMENT"
                and vote.action == "THIRD_VERIFIER_ATTEST"
                and norm_auditor
                and norm_auditor != norm_author
                and norm_auditor not in approved_auditors_norm
                and norm_pk not in approved_pubkeys
                and sig_ok
            ):
                third_verifier_ok = True

        if not vetoed and not approved_auditors_norm:
            reasons.append("NO_INDEPENDENT_APPROVAL")
        if material_replacement:
            distinct_third = [
                v.auditor_id
                for v in votes
                if v.action == "THIRD_VERIFIER_ATTEST"
                and v.vote == "ATTEST_REPLACEMENT"
                and v.auditor_id.strip().casefold() not in {"", norm_author}
                and v.auditor_id.strip().casefold() not in approved_auditors_norm
                and v.public_key_hex.strip().lower() not in approved_pubkeys
                and v.verify_signature()
            ]
            third_verifier_ok = bool(distinct_third)
            if not third_verifier_ok:
                reasons.append("PHASE5_MISSING_THIRD_VERIFIER")

        verdict = "PASS" if not reasons and not vetoed else "FAIL"
        receipt_body = {
            "verdict": verdict,
            "finding_id": finding_id,
            "source_revision": source_revision,
            "plan_hash": plan_hash,
            "author_commitment": author_commitment,
            "receipts_digest": expected_receipts_digest,
            "auditor_ids": sorted(set(auditor_ids)),
            "vetoed_by_counterexample": vetoed,
            "third_verifier_verified": third_verifier_ok,
            "reasons": sorted(set(reasons)),
        }
        receipt_hash = canonical_hash(receipt_body)
        prev_hash = self.chain[-1].entry_hash if self.chain else ("0" * 64)
        seq = len(self.chain) + 1
        entry_hash = canonical_hash(
            {
                "sequence": seq,
                "verdict": verdict,
                "receipt_hash": receipt_hash,
                "previous_hash": prev_hash,
            }
        )
        self.chain.append(
            AuditChainEntry(
                sequence=seq,
                verdict=verdict,
                receipt_hash=receipt_hash,
                previous_hash=prev_hash,
                entry_hash=entry_hash,
            )
        )
        return AdversarialAuditReceipt(
            verdict=verdict,
            finding_id=finding_id,
            author_commitment=author_commitment,
            receipts_digest=expected_receipts_digest,
            auditor_ids=tuple(sorted(set(auditor_ids))),
            vetoed_by_counterexample=vetoed,
            third_verifier_verified=third_verifier_ok,
            reasons=tuple(sorted(set(reasons))),
            receipt_hash=receipt_hash,
            source_revision=source_revision,
            plan_hash=plan_hash,
        )

    def verify_chain(self) -> bool:
        prev = "0" * 64
        for idx, entry in enumerate(self.chain, start=1):
            if entry.sequence != idx or entry.previous_hash != prev:
                return False
            recomputed = canonical_hash(
                {
                    "sequence": entry.sequence,
                    "verdict": entry.verdict,
                    "receipt_hash": entry.receipt_hash,
                    "previous_hash": entry.previous_hash,
                }
            )
            if not hmac.compare_digest(entry.entry_hash, recomputed):
                return False
            prev = entry.entry_hash
        return True


__all__ = [
    "AdversarialAuditGate",
    "AdversarialAuditReceipt",
    "AuditChainEntry",
    "AuditVote",
    "canonical_vote_payload",
    "ed25519_public_key",
    "ed25519_sign",
    "ed25519_verify",
    "make_author_commitment",
]
