# Project - sU Threat Model, Guarantees & Honest Limitations

This document defines precisely **what Project - sU guarantees mathematically**, **which attacks it defeats**, and **where research-prototype boundaries sit** compared to a certified clinical/production deployment.

---

## 1. Pillar 1 — Anti-Stuxnet DBS & Biophysical Circuit Breaker

### Defended Threat Model
| Threat | Mechanism | Verified? |
|---|---|---|
| Quantum adversary breaking RSA/ECC pairing signatures | Symmetric HMAC-SHA3-256 + forward-secure SHA3-256 ratchet (~128-bit Grover security bound) | Yes (unit + integration) |
| Stale command replay | Monotonic `epoch` check + forward ratcheting on every valid auth | Yes |
| Blind DoS desynchronization (forged MACs) | Ratchet advances **only** after constant-time `hmac.compare_digest` succeeds | Yes |
| **Compromised-key Stuxnet attack** (valid MAC, lethal waveform) | Hardware-enforced `BiologicalCircuitBreaker` executes **after** authentication | Yes (4 attack classes blocked) |
| DC electrolysis / pH tissue injury | Biphasic enforcement (`phase_count >= 2`) & charge-balance tolerance (`1.00 ± 0.05`) | Yes |
| Excessive charge / seizure induction | Shannon (1992) `log10(D) + log10(Q) <= 1.85` (or `1.75` conservative), FDA `D <= 30 µC/cm²/phase`, `f <= 250 Hz`, `I <= 10 mA`, `duty <= 50%` | Yes |
| Repeated malicious pulses with stolen key | Persistent `safe_mode` latch after `max_breaker_trips` consecutive trips | Yes |
| Remote SDR ER break-glass spoofing | Requires physical NFC near-field challenge-response (`<2 cm`) + live patient ECG RR match | Yes |
| Static/flatline or replayed ECG spoofing | HRV std-dev floor (`>= 5 ms`), physiological RR bounds (`30–220 bpm`), anti-replay SHA3-256 digest cache | Yes |
| Implant log tampering | SHA3-256 hash-chained `audit_log` | Yes |

### Honest Non-Goals / Production Gaps
- Real implantable hardware requires **isolated analog/digital silicon** enforcing the Shannon and charge-density clamp independently of firmware MCU execution.
- Symmetric ratcheting alone assumes an initially provisioned shared 256-bit key; production clinic pairing should layer **ML-KEM (FIPS 203)** or physical out-of-band pairing.
- Simulated NFC coupling (`<2 cm`) stands in for hardware magnetic field-strength detection / reed-switch interlocks.
- Software audit chain detects post-hoc edits in memory; physical tamper resistance requires a secure element (e.g., EAL6+ / TPM-class enclave).

---

## 2. Pillar 2 — Zero-Knowledge Thought Decoding (Exact LWE Linearly Homomorphic Encryption)

### Exact Cryptographic Scope
- **Important distinction:** This module implements **exact LWE *linearly homomorphic* encryption** (computing a depth-1 inner product `⟨x, w⟩` between encrypted spike features and plaintext cloud model weights), **not** bootstrapped Fully Homomorphic Encryption (FHE).
- Role separation is enforced in code: `LWECloudEvaluator` receives only public parameters `(dim, q, delta, eta)` and `(a, b)` ciphertexts — zero secret key material.
- Noise is sampled from a **Centered Binomial Distribution** (`CBD_eta`, `eta=2`) via Python's CSPRNG `secrets`, mirroring ML-KEM's noise family.
- Analytic correctness bounds are enforced by `check_dot_budget()`:
  - Worst-case noise growth: $|\sum_i w_i e_i| \le \eta \|w\|_1 < \Delta / 2$
  - Modular wrap-around guard: $|\sum_i w_i x_i| < q / (2\Delta)$

### Honest Non-Goals / Production Gaps
- `dim = 16` is a **functional & latency demonstration** parameter, **not** cryptographically resistant against lattice reduction (BKZ). Production deployments targeting 128-bit post-quantum security should use **RLWE-based CKKS / BFV** (e.g., OpenFHE, SEAL, Lattigo) with ring degree $n \ge 1024$–$4096$ compiled in C++/Rust with SIMD/NEON acceleration — which achieves both 128-bit lattice security **and** `< 50 ms` inference.
- Raw linear LWE is **IND-CPA** (not IND-CCA2): ciphertexts are malleable without an authenticated envelope. Production pipelines should wrap ciphertexts with AEAD/MAC or integrity commitments against active cloud tampering.

---

## 3. Pillar 3 — Un-hackable Connectomes (DP-FL + RFC 3526 2048-bit Schnorr ZKP)

### Cryptographic & Privacy Upgrades
- **Schnorr ZKP Group:** Upgraded from the original insecure 61-bit Mersenne prime (`2^61 - 1`, trivially broken via Pollard's rho) to **RFC 3526 Group 14 (2048-bit MODP safe prime)** where `p = 2q + 1`, `q` is prime, and `g = 2` generates the prime-order-`q` subgroup. Both `p` and `q` primality and `ord(g) = q` are verified at runtime via Miller-Rabin.
- **Strict verification checks:** Rejects out-of-range `t`, `s`, `pub`, and non-subgroup elements.
- **Fiat-Shamir binding:** Full 256-bit `SHA3-256` challenge with domain separation and length-prefixed framing binding `(hospital_id, round_id, pub, t, canonical_gradient)` — blocks gradient forgery, identity spoofing, and cross-round proof replays.
- **True per-sample DP clipping:** Every patient's gradient `g_i` is clipped to `||g_i||_2 <= C` **before** averaging over `n` local patients, guaranteeing exact substitution sensitivity $\Delta_2 = 2C / n$ (empirically tested in both `project_su.py` and `pytest`).
- **CSPRNG Gaussian noise:** Box-Muller sampling driven by `secrets.randbits(53)` instead of Python's Mersenne Twister `random.gauss`.
- **Exact RDP privacy accounting:** Sums per-round Gaussian Rényi DP across orders `α ∈ [1.5 .. 256]` and converts to `(ε, δ)`-DP via Mironov (2017) at `δ = 1e-5`.

### Honest Non-Goals / Production Gaps
- **What Schnorr ZKP proves (and does not prove):** Schnorr ZKP proves that a registered hospital holding the private key authorized this exact gradient digest for this exact round (provenance, integrity, non-repudiation). It does **not** prove the gradient was faithfully computed from honest MRI scans or correctly clipped — that requires verifiable ML (zk-SNARK/zk-STARK circuits).
- **Post-quantum note:** Classic discrete-log Schnorr (even at 2048-bit MODP) provides ~112-bit *classical* security and is vulnerable to Shor's algorithm on a cryptographically relevant quantum computer; a future full-PQ revision should swap the hospital provenance proof for **ML-DSA (FIPS 204)** or hash-based **SLH-DSA (FIPS 205)**.
- **Clinical data:** The cortical-folding dataset is **100% synthetic**; no patient PHI, IRB-regulated MRI voxels, or clinical validation claims are made.
