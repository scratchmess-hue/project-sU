"""
Project - sU: Unified Post-Quantum, Privacy-Preserving Neuro-Cryptographic Stack.

Zero-dependency (Python stdlib only) reference implementation spanning:
  1. Anti-Stuxnet DBS: SHA3-256 forward-secure hash ratchet, Shannon + FDA
     hardware-enforced biological circuit breaker, and ECG-coupled NFC ER break-glass.
  2. Zero-Knowledge Thought Decoding: Exact LWE linearly homomorphic inner-product
     decoder with CBD noise, strict noise-budget checks, and role separation.
  3. Un-hackable Connectomes: Per-sample clipped DP-Federated Learning with exact
     Rényi Differential Privacy (RDP) accounting and RFC 3526 2048-bit Schnorr ZKP.
"""

__version__ = "1.0.0"

from .dbs import (
    AuditEntry,
    BiologicalCircuitBreaker,
    BreakerDecision,
    ClinicianProgrammer,
    HashRatchet,
    PostQuantumDBSImplant,
    StimWaveform,
    generate_ecg_rr_intervals,
)
from .lwe import (
    LWEBudgetReport,
    LWECiphertext,
    LWEClient,
    LWECloudEvaluator,
    LWEParams,
    benchmark_lwe_dimensions,
)
from .connectome import (
    DifferentiallyPrivateHospital,
    FederatedAggregator,
    RDPAccountant,
    RoundMetrics,
    SchnorrProof,
    SchnorrZKP,
    secure_gauss,
)

__all__ = [
    "__version__",
    "AuditEntry",
    "BiologicalCircuitBreaker",
    "BreakerDecision",
    "ClinicianProgrammer",
    "HashRatchet",
    "PostQuantumDBSImplant",
    "StimWaveform",
    "generate_ecg_rr_intervals",
    "LWEBudgetReport",
    "LWECiphertext",
    "LWEClient",
    "LWECloudEvaluator",
    "LWEParams",
    "benchmark_lwe_dimensions",
    "DifferentiallyPrivateHospital",
    "FederatedAggregator",
    "RDPAccountant",
    "RoundMetrics",
    "SchnorrProof",
    "SchnorrZKP",
    "secure_gauss",
]
