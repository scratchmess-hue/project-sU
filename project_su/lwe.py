"""
Pillar 2: Zero-Knowledge Thought — Exact LWE Linearly Homomorphic Motor Decoder.

Important technical distinction (defensibility note):
  This module implements exact Learning With Errors (LWE) *linearly homomorphic*
  encryption (depth-1 inner product with plaintext cloud model weights), NOT
  bootstrapped Fully Homomorphic Encryption (FHE).

Hardening implemented over the initial prototype:
  - Explicit role separation: LWEClient (secret key stays strictly on the BCI
    implant) vs. LWECloudEvaluator (sees only ciphertexts and public params).
  - Centered Binomial Distribution (CBD) noise sampling (ML-KEM style, eta=2)
    driven by CSPRNG `secrets`, instead of ad-hoc uniform integers.
  - Rigorous noise-growth & plaintext wrap-around budget verification:
      * Worst-case accumulated error: |sum(w_i * e_i)| <= eta * ||w||_1 < delta / 2
      * Plaintext range guard:        |sum(w_i * x_i)| < q / (2 * delta)
  - Exact client-side error/margin inspection during testing and benchmarking.
  - Multi-dimension real latency benchmarking against the 50 ms motor-control budget.
  - Transparent documentation of demo vs. production PQ lattice dimensions (production
    uses RLWE/CKKS/BFV in native SIMD at n >= 1024 for 128-bit PQ lattice security).
"""

from __future__ import annotations

import math
import secrets
import statistics
import time
from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple


def sample_cbd(eta: int) -> int:
    """Sample from centered binomial distribution CBD_eta in [-eta, eta]."""
    pos = bin(secrets.randbits(eta)).count("1")
    neg = bin(secrets.randbits(eta)).count("1")
    return pos - neg


@dataclass(frozen=True)
class LWEParams:
    """Public parameters for exact LWE linearly homomorphic encryption."""

    dim: int = 16
    q: int = 1 << 24          # Ciphertext modulus (2^24 = 16,777,216)
    delta: int = 1 << 12      # Scaling factor (2^12 = 4,096)
    eta: int = 2              # CBD noise parameter: error in [-eta, eta]

    def __post_init__(self) -> None:
        if self.dim < 1:
            raise ValueError("LWE dimension must be >= 1.")
        if self.delta < 4 or self.q <= 2 * self.delta:
            raise ValueError("Require delta >= 4 and q > 2 * delta.")
        if self.eta < 1:
            raise ValueError("CBD eta must be >= 1.")

    @property
    def max_plaintext_abs(self) -> int:
        """Largest |m| representable without modular wrap-around."""
        return (self.q // (2 * self.delta)) - 1

    @property
    def max_error_budget(self) -> int:
        """Strict upper bound on |sum(w_i * e_i)| before rounding flips."""
        return (self.delta // 2) - 1


@dataclass(frozen=True)
class LWECiphertext:
    """Public ciphertext tuple (a, b) with zero secret-key material."""

    a: Tuple[int, ...]
    b: int


@dataclass(frozen=True)
class LWEBudgetReport:
    """Analytic worst-case correctness budget for a linear dot product."""

    safe: bool
    l1_weight_norm: int
    worst_case_noise: int
    max_error_budget: int
    noise_margin_bits: float
    worst_case_plaintext: int
    max_plaintext_abs: int
    reason: str


def check_dot_budget(
    params: LWEParams, weights: Sequence[int], max_abs_feature: int
) -> LWEBudgetReport:
    """Check analytically that inner product cannot overflow noise or modulus."""
    l1_w = sum(abs(w) for w in weights)
    worst_noise = params.eta * l1_w
    max_err = params.max_error_budget
    margin_ratio = max_err / worst_noise if worst_noise > 0 else float("inf")
    margin_bits = (
        math.log2(margin_ratio)
        if margin_ratio > 0 and math.isfinite(margin_ratio)
        else (float("inf") if worst_noise == 0 else float("-inf"))
    )

    worst_pt = l1_w * max_abs_feature
    max_pt = params.max_plaintext_abs

    if worst_noise > max_err:
        return LWEBudgetReport(
            safe=False,
            l1_weight_norm=l1_w,
            worst_case_noise=worst_noise,
            max_error_budget=max_err,
            noise_margin_bits=margin_bits,
            worst_case_plaintext=worst_pt,
            max_plaintext_abs=max_pt,
            reason=(
                f"NOISE OVERFLOW RISK: worst-case noise {worst_noise} > budget {max_err}."
            ),
        )
    if worst_pt > max_pt:
        return LWEBudgetReport(
            safe=False,
            l1_weight_norm=l1_w,
            worst_case_noise=worst_noise,
            max_error_budget=max_err,
            noise_margin_bits=margin_bits,
            worst_case_plaintext=worst_pt,
            max_plaintext_abs=max_pt,
            reason=(
                f"MODULUS WRAP RISK: worst-case |dot|={worst_pt} > max {max_pt}."
            ),
        )
    return LWEBudgetReport(
        safe=True,
        l1_weight_norm=l1_w,
        worst_case_noise=worst_noise,
        max_error_budget=max_err,
        noise_margin_bits=margin_bits,
        worst_case_plaintext=worst_pt,
        max_plaintext_abs=max_pt,
        reason=(
            f"BUDGET OK: noise {worst_noise}/{max_err} "
            f"({margin_bits:.2f} bits headroom), |dot| {worst_pt}/{max_pt}"
        ),
    )


class LWEClient:
    """
    On-implant BCI endpoint holding the private LWE secret key.

    Secret key `_sk` never leaves this object.
    """

    def __init__(self, params: LWEParams | None = None):
        self.params = params or LWEParams()
        self._sk: Tuple[int, ...] = tuple(
            secrets.randbelow(self.params.q) for _ in range(self.params.dim)
        )

    def encrypt(self, m: int) -> LWECiphertext:
        p = self.params
        if abs(m) > p.max_plaintext_abs:
            raise ValueError(
                f"Plaintext {m} exceeds safe range +/-{p.max_plaintext_abs}."
            )
        a = tuple(secrets.randbelow(p.q) for _ in range(p.dim))
        noise = sample_cbd(p.eta)
        dot = sum(ai * si for ai, si in zip(a, self._sk)) % p.q
        b = (dot + noise + p.delta * m) % p.q
        return LWECiphertext(a=a, b=b)

    def decrypt(self, ct: LWECiphertext) -> int:
        value, _noise = self.decrypt_with_noise(ct)
        return value

    def decrypt_with_noise(self, ct: LWECiphertext) -> Tuple[int, int]:
        """Decrypt ciphertext and return (plaintext_int, residual_error_int)."""
        p = self.params
        if len(ct.a) != p.dim:
            raise ValueError(f"Ciphertext dim {len(ct.a)} != expected {p.dim}.")
        dot = sum(ai * si for ai, si in zip(ct.a, self._sk)) % p.q
        v = (ct.b - dot) % p.q
        if v >= p.q // 2:
            v -= p.q
        decoded = round(v / p.delta)
        residual_noise = v - decoded * p.delta
        return decoded, residual_noise


class LWECloudEvaluator:
    """
    Untrusted cloud inference server.

    Holds ONLY public LWE parameters — zero access to the patient's secret key.
    """

    def __init__(self, params: LWEParams):
        self.params = params

    def homomorphic_dot(
        self,
        ciphertexts: Sequence[LWECiphertext],
        weights: Sequence[int],
    ) -> LWECiphertext:
        if len(ciphertexts) != len(weights):
            raise ValueError("Ciphertext and weight lengths must match.")
        if not ciphertexts:
            raise ValueError("At least one ciphertext is required.")

        p = self.params
        dim = p.dim
        q = p.q
        a_res = [0] * dim
        b_res = 0
        for ct, w in zip(ciphertexts, weights):
            if len(ct.a) != dim:
                raise ValueError(f"Ciphertext dim {len(ct.a)} != expected {dim}.")
            w_mod = w % q
            for i in range(dim):
                a_res[i] = (a_res[i] + w_mod * ct.a[i]) % q
            b_res = (b_res + w_mod * ct.b) % q
        return LWECiphertext(a=tuple(a_res), b=b_res)


def benchmark_lwe_dimensions(
    dims: Sequence[int] = (16, 32, 64, 128, 256),
    trials: int = 12,
    spike_features: Sequence[int] = (4, -3, 7, 2, -5, 6, 1, -2),
    cloud_weights: Sequence[int] = (3, -2, 5, 1, -4, 2, 6, -3),
) -> List[Dict[str, float]]:
    """Measure real end-to-end encrypt + cloud eval + decrypt latency across LWE dims."""
    expected = sum(x * w for x, w in zip(spike_features, cloud_weights))
    results: List[Dict[str, float]] = []

    for dim in dims:
        params = LWEParams(dim=dim)
        client = LWEClient(params)
        cloud = LWECloudEvaluator(params)

        enc_ms: List[float] = []
        eval_ms: List[float] = []
        dec_ms: List[float] = []
        tot_ms: List[float] = []
        max_noise_abs = 0

        for _ in range(trials):
            t0 = time.perf_counter()
            cts = [client.encrypt(x) for x in spike_features]
            t1 = time.perf_counter()
            ct_out = cloud.homomorphic_dot(cts, cloud_weights)
            t2 = time.perf_counter()
            decoded, noise = client.decrypt_with_noise(ct_out)
            t3 = time.perf_counter()

            assert decoded == expected, f"LWE mismatch at dim={dim}: {decoded} != {expected}"
            max_noise_abs = max(max_noise_abs, abs(noise))

            enc_ms.append((t1 - t0) * 1000.0)
            eval_ms.append((t2 - t1) * 1000.0)
            dec_ms.append((t3 - t2) * 1000.0)
            tot_ms.append((t3 - t0) * 1000.0)

        tot_sorted = sorted(tot_ms)
        p95_idx = min(len(tot_sorted) - 1, math.ceil(0.95 * len(tot_sorted)) - 1)
        results.append(
            {
                "dim": dim,
                "trials": trials,
                "encrypt_median_ms": round(statistics.median(enc_ms), 3),
                "cloud_eval_median_ms": round(statistics.median(eval_ms), 3),
                "decrypt_median_ms": round(statistics.median(dec_ms), 3),
                "total_median_ms": round(statistics.median(tot_ms), 3),
                "total_p95_ms": round(tot_sorted[p95_idx], 3),
                "total_max_ms": round(tot_sorted[-1], 3),
                "max_observed_noise": max_noise_abs,
                "noise_budget": params.max_error_budget,
                "under_50ms": statistics.median(tot_ms) < 50.0,
            }
        )
    return results
