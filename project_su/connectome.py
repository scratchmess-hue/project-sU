"""
Pillar 3: Un-hackable Connectomes — DP-Federated Learning + 2048-bit Schnorr ZKP.

Major hardening over the initial prototype:
  - Upgrades SchnorrZKP from insecure 61-bit Mersenne prime (2^61 - 1, broken in
    milliseconds by Pollard's rho) to RFC 3526 Group 14 (2048-bit MODP safe prime
    p = 2q + 1, prime-order subgroup q, generator g = 2).
  - Strict subgroup & range validation on public keys, commitments `t`, and
    responses `s` during verification.
  - Full 256-bit Fiat-Shamir challenge via SHA3-256 with domain separation and
    length-prefixed framing binding (hospital_id, round_id, gradient_payload)
    to prevent cross-round proof replay and forgery.
  - TRUE per-sample L2 gradient clipping (||g_i||_2 <= C) BEFORE averaging,
    guaranteeing exact substitution sensitivity Delta_2 = 2C / n.
  - Cryptographically secure Gaussian noise (Box-Muller over `secrets.randbelow`)
    instead of Python's non-cryptographic Mersenne Twister `random.gauss`.
  - Exact Rényi Differential Privacy (RDP) composition & conversion to (eps, delta)-DP.

Defensibility note:
  - The Schnorr ZKP proves authorized identity & gradient provenance/integrity
    (anti-forgery and non-repudiation). It does NOT prove honest local training
    over uncorrupted clinical MRI voxels — that requires verifiable computation
    (e.g., zk-SNARKs over the training circuit).
  - The cortical-folding dataset is purely synthetic; no real patient PHI is used.
"""

from __future__ import annotations

import hashlib
import math
import random
import secrets
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple


DOMAIN_SCHNORR = b"sU-schnorr-zkp-rfc3526-g14-v1"

# RFC 3526 Section 3 — 2048-bit MODP Safe Prime (Group 14)
RFC3526_GROUP14_P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)


def _lp(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin primality test (used to self-verify group parameters)."""
    if n < 2:
        return False
    for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == sp:
            return True
        if n % sp == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _secure_uniform_01() -> float:
    """Cryptographically secure uniform float strictly in (0, 1]."""
    return (secrets.randbits(53) + 1) / float(1 << 53)


def secure_gauss(mu: float, sigma: float) -> float:
    """CSPRNG Box-Muller Gaussian sample using Python `secrets`."""
    if sigma < 0.0:
        raise ValueError("Standard deviation sigma must be >= 0.")
    if sigma == 0.0:
        return mu
    u1 = _secure_uniform_01()
    u2 = _secure_uniform_01()
    z = math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)
    return mu + sigma * z


@dataclass(frozen=True)
class SchnorrProof:
    """Non-interactive Fiat-Shamir Schnorr proof (t, s)."""

    t: int
    s: int


class SchnorrZKP:
    """
    Fiat-Shamir Non-Interactive Schnorr ZKP over RFC 3526 Group 14 (2048-bit MODP).

    Because p = 2q + 1 is a safe prime with p === 7 (mod 8), g = 2 is a quadratic
    residue generating the exact prime-order-q subgroup.
    """

    P: int = int(RFC3526_GROUP14_P_HEX, 16)
    Q: int = (P - 1) // 2
    G: int = 2

    @classmethod
    def _is_valid_subgroup_element(cls, y: int) -> bool:
        return 1 < y < cls.P - 1 and pow(y, cls.Q, cls.P) == 1

    @classmethod
    def keygen(cls) -> Tuple[int, int]:
        priv = secrets.randbelow(cls.Q - 1) + 1
        pub = pow(cls.G, priv, cls.P)
        return priv, pub

    @classmethod
    def _challenge(cls, hospital_id: str, round_id: int, pub: int, t: int, context: bytes) -> int:
        pub_b = pub.to_bytes(256, "big")
        t_b = t.to_bytes(256, "big")
        msg = (
            _lp(DOMAIN_SCHNORR)
            + _lp(hospital_id.encode("utf-8"))
            + struct.pack(">Q", round_id)
            + _lp(pub_b)
            + _lp(t_b)
            + _lp(context)
        )
        digest = hashlib.sha3_256(msg).digest()
        return int.from_bytes(digest, "big") % cls.Q

    @classmethod
    def prove(
        cls,
        priv: int,
        pub: int,
        hospital_id: str,
        round_id: int,
        context: bytes,
    ) -> SchnorrProof:
        if not (1 <= priv < cls.Q):
            raise ValueError("Invalid private scalar.")
        if not cls._is_valid_subgroup_element(pub):
            raise ValueError("Invalid public key subgroup element.")
        r = secrets.randbelow(cls.Q - 1) + 1
        t = pow(cls.G, r, cls.P)
        c = cls._challenge(hospital_id, round_id, pub, t, context)
        s = (r + c * priv) % cls.Q
        return SchnorrProof(t=t, s=s)

    @classmethod
    def verify(
        cls,
        pub: int,
        proof: SchnorrProof,
        hospital_id: str,
        round_id: int,
        context: bytes,
    ) -> bool:
        if round_id < 0:
            return False
        if not cls._is_valid_subgroup_element(pub):
            return False
        if not cls._is_valid_subgroup_element(proof.t):
            return False
        if not (0 <= proof.s < cls.Q):
            return False
        c = cls._challenge(hospital_id, round_id, pub, proof.t, context)
        lhs = pow(cls.G, proof.s, cls.P)
        rhs = (proof.t * pow(pub, c, cls.P)) % cls.P
        return lhs == rhs


class RDPAccountant:
    """
    Exact Rényi Differential Privacy (RDP) accountant for Gaussian mechanisms.

    For full-batch Gaussian noise with multiplier z = sigma / sensitivity,
    each step satisfies (alpha, alpha / (2 * z^2))-RDP. Composition sums RDP
    across rounds, then converts to standard (epsilon, delta)-DP via Mironov (2017).
    """

    DEFAULT_ORDERS: Tuple[float, ...] = (
        1.5, 2.0, 3.0, 4.0, 5.0, 8.0, 12.0, 16.0, 24.0, 32.0, 48.0, 64.0, 128.0, 256.0
    )

    def __init__(self, delta: float = 1e-5, orders: Sequence[float] = DEFAULT_ORDERS):
        if not (0.0 < delta < 1.0):
            raise ValueError("delta must be in (0, 1).")
        self.delta = delta
        self.orders = tuple(orders)
        self._rdp_totals = [0.0 for _ in self.orders]
        self.steps = 0

    def step(self, noise_multiplier: float) -> None:
        if noise_multiplier <= 0.0:
            raise ValueError("noise_multiplier must be > 0.")
        z2 = noise_multiplier * noise_multiplier
        for i, alpha in enumerate(self.orders):
            self._rdp_totals[i] += alpha / (2.0 * z2)
        self.steps += 1

    def get_epsilon(self) -> Tuple[float, float]:
        """Return (best_epsilon, best_alpha) at the accountant's target delta."""
        if self.steps == 0:
            return 0.0, self.orders[0]
        log_inv_delta = math.log(1.0 / self.delta)
        best_eps = float("inf")
        best_alpha = self.orders[0]
        for rdp_eps, alpha in zip(self._rdp_totals, self.orders):
            eps = rdp_eps + log_inv_delta / (alpha - 1.0)
            if eps < best_eps:
                best_eps = eps
                best_alpha = alpha
        return best_eps, best_alpha


def canonicalize_gradient(grad: Sequence[float]) -> bytes:
    """Deterministic serialization bound inside the Schnorr Fiat-Shamir hash."""
    return ",".join(f"{g:.6f}" for g in grad).encode("ascii")


def _sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-x)
        return 1.0 / (1.0 + z)
    z = math.exp(x)
    return z / (1.0 + z)


class DifferentiallyPrivateHospital:
    """
    Neurology center node participating in DP-Federated Learning.

    Raw synthetic cortical-folding biomarker samples never leave this object.
    Each patient's gradient is clipped to L2 norm <= clip_norm BEFORE averaging,
    establishing exact substitution sensitivity Delta_2 = 2 * clip_norm / n.
    """

    def __init__(
        self,
        hospital_id: str,
        true_weights: Sequence[float],
        n_patients: int = 80,
    ):
        self.id = hospital_id
        self._priv, self.pub = SchnorrZKP.keygen()
        self.dim = len(true_weights)
        rng = random.Random(f"sU-cohort-{hospital_id}")
        self.data: List[Tuple[List[float], float]] = []
        for _ in range(n_patients):
            x = [rng.uniform(-1.0, 1.0) for _ in range(self.dim)]
            logit = sum(xi * wi for xi, wi in zip(x, true_weights)) + rng.gauss(0.0, 0.25)
            y = 1.0 if logit > 0.0 else 0.0
            self.data.append((x, y))

    @property
    def n_patients(self) -> int:
        return len(self.data)

    def _per_sample_clipped_avg(
        self, global_w: Sequence[float], clip_norm: float
    ) -> List[float]:
        """Compute average of per-sample L2-clipped logistic-regression gradients."""
        avg = [0.0] * self.dim
        for x, y in self.data:
            pred = _sigmoid(sum(xi * wi for xi, wi in zip(x, global_w)))
            err = pred - y
            g = [err * xi for xi in x]
            norm = math.sqrt(sum(v * v for v in g))
            scale = min(1.0, clip_norm / norm) if norm > 0.0 else 1.0
            for i in range(self.dim):
                avg[i] += g[i] * scale
        inv_n = 1.0 / len(self.data)
        return [v * inv_n for v in avg]

    def sensitivity(self, clip_norm: float) -> float:
        """Substitution-adjacency L2 sensitivity for averaged clipped gradients."""
        return (2.0 * clip_norm) / len(self.data)

    def compute_dp_gradient_and_proof(
        self,
        global_w: Sequence[float],
        round_id: int,
        clip_norm: float = 1.0,
        noise_multiplier: float = 3.0,
    ) -> Tuple[List[float], SchnorrProof, float]:
        """
        Return (dp_gradient, schnorr_proof, sigma) with exact DP sensitivity scaling.
        """
        avg_grad = self._per_sample_clipped_avg(global_w, clip_norm)
        sens = self.sensitivity(clip_norm)
        sigma = noise_multiplier * sens
        dp_grad = [g + secure_gauss(0.0, sigma) for g in avg_grad]
        context = canonicalize_gradient(dp_grad)
        proof = SchnorrZKP.prove(self._priv, self.pub, self.id, round_id, context)
        return dp_grad, proof, sigma


@dataclass(frozen=True)
class RoundMetrics:
    round_id: int
    accepted: int
    rejected: int
    cosine_similarity: float
    test_accuracy: float
    cumulative_epsilon: float
    best_alpha: float
    delta: float


class FederatedAggregator:
    """
    Coordinator that verifies 2048-bit Schnorr proofs, aggregates valid DP
    gradients, enforces cross-round anti-replay, and tracks RDP privacy budget.
    """

    def __init__(
        self,
        registered_pubkeys: Dict[str, int],
        delta: float = 1e-5,
    ):
        self.registered_pubkeys = dict(registered_pubkeys)
        self.accountant = RDPAccountant(delta=delta)
        self.seen_proofs: set[Tuple[str, int]] = set()
        self.rejected_events: List[str] = []

    def aggregate_round(
        self,
        round_id: int,
        global_w: Sequence[float],
        submissions: Sequence[Tuple[str, Sequence[float], SchnorrProof]],
        noise_multiplier: float,
        learning_rate: float = 1.2,
        true_weights: Optional[Sequence[float]] = None,
        test_set: Optional[Sequence[Tuple[Sequence[float], float]]] = None,
    ) -> Tuple[List[float], RoundMetrics]:
        valid_grads: List[Sequence[float]] = []
        rejected = 0

        for hospital_id, grad, proof in submissions:
            if hospital_id not in self.registered_pubkeys:
                rejected += 1
                self.rejected_events.append(f"round {round_id}: unknown hospital {hospital_id}")
                continue
            if (hospital_id, round_id) in self.seen_proofs:
                rejected += 1
                self.rejected_events.append(f"round {round_id}: duplicate submission {hospital_id}")
                continue
            if len(grad) != len(global_w):
                rejected += 1
                self.rejected_events.append(f"round {round_id}: dim mismatch {hospital_id}")
                continue
            pub = self.registered_pubkeys[hospital_id]
            ctx = canonicalize_gradient(grad)
            if not SchnorrZKP.verify(pub, proof, hospital_id, round_id, ctx):
                rejected += 1
                self.rejected_events.append(f"round {round_id}: invalid ZKP for {hospital_id}")
                continue

            self.seen_proofs.add((hospital_id, round_id))
            valid_grads.append(grad)

        new_w = list(global_w)
        if valid_grads:
            for i in range(len(new_w)):
                avg_g = sum(g[i] for g in valid_grads) / len(valid_grads)
                new_w[i] -= learning_rate * avg_g
            self.accountant.step(noise_multiplier)

        eps, alpha = self.accountant.get_epsilon()
        cos_sim = 0.0
        if true_weights is not None:
            w_norm = math.sqrt(sum(a * a for a in new_w))
            t_norm = math.sqrt(sum(b * b for b in true_weights))
            if w_norm > 0 and t_norm > 0:
                cos_sim = sum(a * b for a, b in zip(new_w, true_weights)) / (w_norm * t_norm)

        acc = 0.0
        if test_set:
            correct = sum(
                1
                for x, y in test_set
                if (1.0 if sum(xi * wi for xi, wi in zip(x, new_w)) > 0.0 else 0.0) == y
            )
            acc = correct / len(test_set)

        metrics = RoundMetrics(
            round_id=round_id,
            accepted=len(valid_grads),
            rejected=rejected,
            cosine_similarity=cos_sim,
            test_accuracy=acc,
            cumulative_epsilon=eps,
            best_alpha=alpha,
            delta=self.accountant.delta,
        )
        return new_w, metrics


def make_synthetic_test_set(
    true_weights: Sequence[float], count: int = 200, seed: int = 2026
) -> List[Tuple[List[float], float]]:
    """Generate clean held-out synthetic cortical-folding evaluation cohort."""
    rng = random.Random(seed)
    items: List[Tuple[List[float], float]] = []
    for _ in range(count):
        x = [rng.uniform(-1.0, 1.0) for _ in range(len(true_weights))]
        y = 1.0 if sum(xi * wi for xi, wi in zip(x, true_weights)) > 0.0 else 0.0
        items.append((x, y))
    return items
