# Project - sU

**Unified Post-Quantum, Privacy-Preserving Neuro-Cryptographic Stack** — zero third-party dependencies (pure Python 3 standard library).

![Tests](https://img.shields.io/badge/pytest-21%20passed-emerald)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none%20(stdlib)-emerald)
![License](https://img.shields.io/badge/license-MIT-slate)

Project - sU connects three end-to-end cryptographic and biophysical layers spanning **implant → cloud → global clinical research**:

1. **Anti-Stuxnet DBS & Hardware Biophysical Circuit Breaker (`project_su/dbs.py`)**
   - Forward-secure symmetric authentication via **HMAC-SHA3-256** + monotonic epoch hash ratchet (~128-bit Grover post-quantum security bound).
   - Non-desynchronizing rejection: invalid MACs or stale replays never advance the implant's ratchet.
   - **Post-authentication** `BiologicalCircuitBreaker` neutralizing even compromised-key attacks:
     - Shannon (1992) neural-damage criterion: $\log_{10}(D) + \log_{10}(Q) \le 1.85$ (configurable conservative `1.75`)
     - Clinical/FDA charge-density ceiling: $D \le 30.0\ \mu\text{C/cm}^2\text{/phase}$
     - Biphasic charge-balance enforcement (`phase_count >= 2`, `ratio ∈ [0.95, 1.05]`), amplitude ceiling (`≤ 10 mA`), seizure-frequency ceiling (`≤ 250 Hz`), duty-cycle limit (`≤ 50%`), and `NaN`/`Inf`/non-positive rejection.
   - Persistent `safe_mode` latch after consecutive breaker trips; SHA3-256 hash-chained `audit_log`.
   - **Proximity-bound ER Break-Glass:** Requires NFC near-field challenge-response (`< 2 cm`), physiological RR bounds (`30–220 bpm`), HRV entropy check (`std ≥ 5 ms`), anti-replay digest check, and live **MAE + Pearson correlation match** against the implant's internal cardiac sensor (blocks remote SDR attacks and mismatched/flatline ECGs).

2. **Zero-Knowledge Thought Decoding — Exact LWE Linearly Homomorphic Motor Decoder (`project_su/lwe.py`)**
   - Strict role separation: `LWEClient` keeps secret key `_sk` on-implant; `LWECloudEvaluator` receives only public parameters and `(a, b)` ciphertexts.
   - CSPRNG **Centered Binomial Distribution** (`CBD_η`, `η=2`, ML-KEM noise family) error sampling via `secrets`.
   - Explicit worst-case noise-growth & modular wrap-around verification (`check_dot_budget()`).
   - Verified exact decoding (`expected=99, decoded=99`) in **0.49 ms** at `n=16` (`6.43 ms` median at `n=256`, well inside the **50 ms** motor-control budget).

3. **Un-hackable Connectomes — DP-Federated Learning + RFC 3526 2048-bit Schnorr ZKP (`project_su/connectome.py`)**
   - Upgraded from toy 61-bit primes to **RFC 3526 Group 14 (2048-bit MODP safe prime)** (`p = 2q + 1`, `g = 2`, Miller-Rabin verified at runtime) with strict subgroup/range validation.
   - Full 256-bit `SHA3-256` Fiat-Shamir challenge with domain separation binding `(hospital_id, round_id, pub, t, canonical_gradient)`.
   - **True per-sample L2 gradient clipping** (`||g_i||₂ ≤ C`) before averaging, enforcing exact substitution sensitivity $\Delta_2 = 2C / n$ (empirically verified).
   - CSPRNG Box-Muller Gaussian noise (`secrets.randbits(53)`) and exact **Rényi Differential Privacy (RDP)** composition converted to `(ε, δ)`-DP (`ε = 7.04, δ = 1e-5` over 15 rounds, `95.5%` accuracy, `0.997` cosine alignment on synthetic cortical-folding cohort).

---

## Verification Dashboard & Live Test Screenshots

### Telemetry Dashboard (generated directly from `docs/results.json`)
![Project - sU Verification Telemetry Dashboard](docs/screenshots/dashboard_overview.png)

### Verbatim Terminal Run (`python3 project_su.py && pytest -v`)
![Project - sU Terminal Verification Output](docs/screenshots/verification_terminal.png)

---

## Quickstart (Zero Dependencies)

```bash
git clone https://github.com/scratchmess-hue/project-sU.git
cd project-sU

# Run the standalone end-to-end verification suite
python3 project_su.py

# Regenerate telemetry JSON and self-contained HTML/SVG dashboard
python3 project_su.py --report docs/results.json --dashboard docs/dashboard.html

# Run the full 21-test adversarial & boundary suite (requires pytest)
pytest -v
```

---

## Measured Verification Snapshot

| Pillar | Guarantee / Metric | Live Result (`Python 3.14.11`) |
|---|---|---|
| **1. Anti-Stuxnet DBS** | Stolen-key attack classes blocked | **4 / 4** (High-Q `k=3.97`, Seizure `320 Hz`, Monophasic DC, FDA `D=35`) |
| **1. Anti-Stuxnet DBS** | Replay / Bad-MAC non-desync / SDR / ECG mismatch | All **rejected**; valid ER match granted (`MAE=1.2 ms, r=0.998`); 13-entry audit chain intact |
| **2. LWE Motor Decoder** | Plaintext vs. blind dot product | Exact (`99 == 99`), noise `≤ 24 / 2047` (`5.30 bits` headroom) |
| **2. LWE Motor Decoder** | Latency scaling vs. 50 ms budget | `n=16`: **0.49 ms** · `n=64`: **1.63 ms** · `n=256`: **6.43 ms** median |
| **3. DP-FL + ZKP** | Schnorr ZKP group & attacks | **RFC 3526 2048-bit** safe prime; forged gradient & cross-round replay rejected |
| **3. DP-FL + ZKP** | Empirical sensitivity & convergence | Obs `ΔL₂ = 0.01300 ≤ 0.02500`; 15 rounds → `cos = 0.997`, `acc = 95.5%`, `ε = 7.04` (`δ = 1e-5`) |

---

## Defensibility & Honest Scope

Read the full breakdown in **[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)**. In summary:
- **Linear HE vs. Full FHE:** Pillar 2 implements *exact LWE linearly homomorphic encryption* (depth-1 inner product with plaintext weights), not bootstrapped FHE. `dim=16` demonstrates correctness and pipeline speed; production 128-bit PQ security uses RLWE/CKKS/BFV (`n ≥ 1024`) in native C++/Rust SIMD.
- **Schnorr Provenance vs. Verifiable Training:** Pillar 3's 2048-bit Schnorr ZKP proves *authorized hospital provenance and round binding*, not honest execution over MRI voxels (which requires zk-SNARKs over training). Full post-quantum provenance would swap discrete-log Schnorr for **ML-DSA (FIPS 204)**.
- **Synthetic Data Only:** No real patient PHI, clinical MRI scans, or medical-device hardware certification claims are made. This is a self-contained, peer-reviewable research & engineering reference implementation.

---

## Repository Layout

```text
project-sU/
├── project_su.py                 # Standalone zero-dependency CLI & verification suite
├── project_su/
│   ├── __init__.py
│   ├── dbs.py                    # Pillar 1: PQ hash ratchet, Shannon+FDA breaker, ER break-glass
│   ├── lwe.py                    # Pillar 2: Exact LWE linear HE, CBD noise, budget & benchmarks
│   ├── connectome.py             # Pillar 3: RFC 3526 2048-bit Schnorr ZKP, per-sample DP-FL, RDP
│   └── report.py                 # Self-contained HTML/SVG dashboard generator (no external CDNs)
├── tests/
│   └── test_project_su.py        # 21 unit, boundary, and adversarial tests
├── docs/
│   ├── THREAT_MODEL.md           # Full threat model, exact proofs & honest limitations
│   ├── ci.yml.example            # GitHub Actions CI template (copy to .github/workflows/ci.yml)
│   ├── results.json              # Real captured verification telemetry
│   ├── dashboard.html            # Generated offline interactive dashboard
│   └── screenshots/
│       ├── dashboard_overview.png
│       └── verification_terminal.png
├── pyproject.toml
└── LICENSE                       # MIT
```

## License

MIT — see [LICENSE](LICENSE).
