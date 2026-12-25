#!/usr/bin/env python3
"""
Project - sU: Unified Neuro-Cryptographic Defense & Privacy Stack.

Run directly with standard Python 3 (zero third-party dependencies):
    python3 project_su.py
    python3 project_su.py --report docs/results.json --dashboard docs/dashboard.html
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from project_su import (
    BiologicalCircuitBreaker,
    ClinicianProgrammer,
    DifferentiallyPrivateHospital,
    FederatedAggregator,
    LWEClient,
    LWECloudEvaluator,
    LWEParams,
    PostQuantumDBSImplant,
    SchnorrZKP,
    StimWaveform,
    __version__,
    benchmark_lwe_dimensions,
    generate_ecg_rr_intervals,
)
from project_su.connectome import is_probable_prime, make_synthetic_test_set
from project_su.lwe import check_dot_budget
from project_su.report import render_dashboard_html


def run_verification(
    verbose: bool = True,
    bench_trials: int = 12,
    fl_rounds: int = 15,
) -> Dict[str, Any]:
    """Execute end-to-end cryptographic & biophysical verification of all 3 pillars."""
    def log(msg: str) -> None:
        if verbose:
            print(msg)

    log("=" * 74)
    log("PROJECT - sU | UNIFIED NEURO-CRYPTOGRAPHIC VERIFICATION SUITE")
    log(f"Version {__version__} | Python {platform.python_version()} (Zero External Dependencies)")
    log("=" * 74)

    # =========================================================================
    # PILLAR 1: ANTI-STUXNET DBS & BIOLOGICAL CIRCUIT BREAKER
    # =========================================================================
    log("\n[1/3] Pillar 1 — Anti-Stuxnet DBS & Hardware Biological Circuit Breaker")
    master_key = secrets.token_bytes(32)
    nfc_key = secrets.token_bytes(32)
    programmer = ClinicianProgrammer(master_key)
    implant = PostQuantumDBSImplant(master_key, nfc_proximity_key=nfc_key, max_breaker_trips=3)

    # 1a. Legitimate clinical DBS pulse (2.0 mA, 60 us, 130 Hz, 0.06 cm^2)
    safe_wf = StimWaveform(amplitude_ma=2.0, pulse_width_ms=0.06, frequency_hz=130.0)
    ep0, wf0, mac0 = programmer.issue_command(safe_wf)
    ok0, msg0, dec0 = implant.execute_command(ep0, wf0, mac0)
    assert ok0 and dec0 is not None and dec0.allowed, f"Safe pulse failed: {msg0}"
    log(f"  PASS | Therapeutic Pulse:    {msg0}")

    # 1b. Replay attack using ep0/mac0 (must fail because ratchet moved forward)
    ok_rep, msg_rep, _ = implant.execute_command(ep0, wf0, mac0)
    assert not ok_rep, "Replay attack was not blocked!"
    log(f"  PASS | Replay Attack:        {msg_rep}")

    # 1c. Invalid MAC DoS attempt (must NOT advance implant ratchet)
    ep_before = implant.epoch
    bad_mac = bytes([b ^ 0xFF for b in mac0])
    ok_bad, msg_bad, _ = implant.execute_command(ep_before, safe_wf, bad_mac)
    assert not ok_bad and implant.epoch == ep_before, "Invalid MAC desynchronized ratchet!"
    log(f"  PASS | Bad-MAC Non-Desync:   Epoch preserved at {implant.epoch}")

    # 1d. Stuxnet-style attack suite with VALID stolen clinician key
    attack_waveforms = [
        ("Stuxnet High-Q", StimWaveform(amplitude_ma=9.5, pulse_width_ms=2.5, frequency_hz=180.0)),
        ("Seizure Freq", StimWaveform(amplitude_ma=2.0, pulse_width_ms=0.06, frequency_hz=320.0)),
        ("Monophasic DC", StimWaveform(amplitude_ma=2.0, pulse_width_ms=0.06, frequency_hz=130.0, phase_count=1)),
        ("FDA D>30", StimWaveform(amplitude_ma=6.0, pulse_width_ms=0.35, frequency_hz=130.0)),
    ]
    blocked_attacks = 0
    wf_telemetry: List[Dict[str, Any]] = [
        {
            "label": "Therapeutic",
            "allowed": True,
            "shannon_k": round(dec0.shannon_k, 3),
            "charge_uc": round(dec0.charge_uc, 4),
            "charge_density_uc_cm2": round(dec0.charge_density_uc_cm2, 3),
            "rules": [],
        }
    ]
    lethal_k = 0.0
    for label, awf in attack_waveforms:
        ep_a, wf_a, mac_a = programmer.issue_command(awf)
        ok_a, msg_a, dec_a = implant.execute_command(ep_a, wf_a, mac_a)
        # Note: after 3 trips safe mode latches and blocks the 4th before breaker
        if dec_a is None:
            dec_a = BiologicalCircuitBreaker.verify_waveform(awf)
        assert not ok_a, f"Attack '{label}' was NOT blocked!"
        blocked_attacks += 1
        if label == "Stuxnet High-Q":
            lethal_k = dec_a.shannon_k
        wf_telemetry.append(
            {
                "label": label,
                "allowed": False,
                "shannon_k": round(dec_a.shannon_k, 3),
                "charge_uc": round(dec_a.charge_uc, 4),
                "charge_density_uc_cm2": round(dec_a.charge_density_uc_cm2, 3),
                "rules": list(dec_a.violated_rules),
            }
        )
        log(f"  PASS | {label:<18}: BLOCKED (k={dec_a.shannon_k:.2f}, D={dec_a.charge_density_uc_cm2:.1f} uC/cm^2)")

    assert implant.safe_mode, "Safe mode should have latched after 3 breaker trips!"
    log("  PASS | Safe-Mode Latch:      Triggered after 3 consecutive breaker trips")

    # Reset safe mode using valid NFC + clinician ratchet proof
    reset_chal = implant.issue_nfc_challenge()
    r_ep, r_nfc, r_mac = programmer.issue_safe_mode_reset(reset_chal, nfc_key)
    ok_rst, msg_rst = implant.clear_safe_mode(r_ep, r_nfc, r_mac)
    assert ok_rst and not implant.safe_mode, f"Safe-mode reset failed: {msg_rst}"

    # 1e. ER Break-Glass vs Remote SDR vs Mismatched ECG
    ok_sdr, msg_sdr = implant.er_break_glass(implant.internal_ecg_rr_ms, proximity_nfc_token=False)
    assert not ok_sdr, "Remote SDR must be blocked!"
    log(f"  PASS | Remote SDR Attack:    {msg_sdr}")

    bad_chal = implant.issue_nfc_challenge()
    bad_resp = implant.compute_nfc_response(bad_chal)
    wrong_ecg = generate_ecg_rr_intervals(count=8, base_rr_ms=610, hrv_std_ms=40, seed=99)
    ok_mis, msg_mis = implant.er_break_glass(wrong_ecg, True, bad_resp)
    assert not ok_mis, "Mismatched ECG must be rejected!"
    log(f"  PASS | Mismatched ECG:       {msg_mis}")

    good_chal = implant.issue_nfc_challenge()
    good_resp = implant.compute_nfc_response(good_chal)
    matching_ecg = [x + ((i % 3) - 1) * 2 for i, x in enumerate(implant.internal_ecg_rr_ms)]
    ok_er, msg_er = implant.er_break_glass(matching_ecg, True, good_resp)
    assert ok_er and implant.safe_mode, f"Valid ER break-glass failed: {msg_er}"
    log(f"  PASS | ER Break-Glass:       {msg_er}")

    audit_ok = implant.verify_audit_chain()
    assert audit_ok, "Implant SHA3-256 audit chain integrity check failed!"
    log(f"  PASS | Audit Hash Chain:     {len(implant.audit_log)} entries verified intact")

    # =========================================================================
    # PILLAR 2: ZERO-KNOWLEDGE THOUGHT (EXACT LWE LINEAR HOMOMORPHIC DECODER)
    # =========================================================================
    log("\n[2/3] Pillar 2 — Zero-Knowledge Thought (LWE Linearly Homomorphic Decoder)")
    params = LWEParams(dim=16, q=1 << 24, delta=1 << 12, eta=2)
    client = LWEClient(params)
    cloud = LWECloudEvaluator(params)

    spike_features = [4, -3, 7, 2, -5, 6, 1, -2]
    cloud_weights = [3, -2, 5, 1, -4, 2, 6, -3]
    expected_cmd = sum(x * w for x, w in zip(spike_features, cloud_weights))
    budget = check_dot_budget(params, cloud_weights, max_abs_feature=max(abs(x) for x in spike_features))
    assert budget.safe, f"LWE budget unsafe: {budget.reason}"
    assert not hasattr(cloud, "_sk") and not hasattr(cloud, "decrypt"), "Cloud must hold no secret key!"

    # IND-CPA semantic randomization check
    c_a = client.encrypt(5)
    c_b = client.encrypt(5)
    assert c_a != c_b, "Repeated encryption of same plaintext must be randomized!"

    t0 = time.perf_counter()
    cts = [client.encrypt(x) for x in spike_features]
    ct_out = cloud.homomorphic_dot(cts, cloud_weights)
    decoded_cmd, obs_noise = client.decrypt_with_noise(ct_out)
    latency_ms = (time.perf_counter() - t0) * 1000.0

    assert decoded_cmd == expected_cmd, f"LWE mismatch: {decoded_cmd} != {expected_cmd}"
    assert latency_ms < 50.0, f"Latency {latency_ms:.2f}ms exceeded 50ms budget!"
    log(f"  PASS | Plaintext vs Blind:   expected={expected_cmd}, decoded={decoded_cmd}")
    log(f"  PASS | Latency (n=16):       {latency_ms:.2f} ms (Budget: <50.00 ms)")
    log(f"  PASS | Noise Margin:         observed={abs(obs_noise)}/{budget.max_error_budget} ({budget.noise_margin_bits:.2f} bits headroom)")

    benchmarks = benchmark_lwe_dimensions(
        dims=(16, 32, 64, 128, 256),
        trials=bench_trials,
        spike_features=spike_features,
        cloud_weights=cloud_weights,
    )
    for b in benchmarks:
        status = "<50ms" if b["under_50ms"] else ">=50ms"
        log(f"       | Benchmark n={b['dim']:<3d}:      median={b['total_median_ms']:>6.2f} ms | p95={b['total_p95_ms']:>6.2f} ms [{status}]")

    # =========================================================================
    # PILLAR 3: UN-HACKABLE CONNECTOMES (DP-FL + 2048-BIT SCHNORR ZKP)
    # =========================================================================
    log("\n[3/3] Pillar 3 — Un-hackable Connectomes (DP-FL + RFC 3526 2048-bit Schnorr ZKP)")
    assert is_probable_prime(SchnorrZKP.P, rounds=20), "Schnorr P is not prime!"
    assert is_probable_prime(SchnorrZKP.Q, rounds=20), "Schnorr Q is not prime!"
    assert pow(SchnorrZKP.G, SchnorrZKP.Q, SchnorrZKP.P) == 1, "Generator order != Q!"
    log("  PASS | Group Self-Check:     RFC 3526 Group 14 (2048-bit safe prime, ord(g)=q)")

    true_signal = [1.5, -2.0, 0.8, 1.2]
    clip_norm = 1.0
    noise_multiplier = 3.0
    delta_dp = 1e-5
    hospitals = [
        DifferentiallyPrivateHospital(f"NeuroCenter-{i}", true_signal, n_patients=80)
        for i in range(5)
    ]
    test_set = make_synthetic_test_set(true_signal, count=200, seed=2026)

    # Empirical replacement-sensitivity verification
    h0 = hospitals[0]
    w_probe = [0.1, -0.2, 0.3, -0.1]
    g_orig = h0._per_sample_clipped_avg(w_probe, clip_norm)
    saved_sample = h0.data[0]
    h0.data[0] = ([1.0, 1.0, 1.0, 1.0], 1.0 - saved_sample[1])
    g_mod = h0._per_sample_clipped_avg(w_probe, clip_norm)
    h0.data[0] = saved_sample
    empirical_l2 = math.sqrt(sum((a - b) ** 2 for a, b in zip(g_orig, g_mod)))
    bound_l2 = h0.sensitivity(clip_norm)
    assert empirical_l2 <= bound_l2 + 1e-9, f"Sensitivity violated: {empirical_l2} > {bound_l2}"
    log(f"  PASS | DP Sensitivity Bound: obs={empirical_l2:.5f} <= 2C/n={bound_l2:.5f}")

    aggregator = FederatedAggregator(
        registered_pubkeys={h.id: h.pub for h in hospitals},
        delta=delta_dp,
    )
    global_w = [0.0] * len(true_signal)
    rounds_telemetry: List[Dict[str, Any]] = []
    last_proof = None
    last_hid = ""
    prev_round_tuple = None

    for r in range(fl_rounds):
        submissions = []
        for h in hospitals:
            dp_grad, proof, _sigma = h.compute_dp_gradient_and_proof(
                global_w, round_id=r, clip_norm=clip_norm, noise_multiplier=noise_multiplier
            )
            submissions.append((h.id, dp_grad, proof))
            last_proof = proof
            last_hid = h.id

        # Inject a forged gradient with invalid ZKP BEFORE NeuroCenter-0's real update on round 2
        if r == 2:
            forged_grad = [99.0, -99.0, 99.0, -99.0]
            submissions.insert(0, (hospitals[0].id, forged_grad, last_proof))
            prev_round_tuple = submissions[-1]  # save valid round-2 (hid, grad, proof)
        # Inject TRUE cross-round replay (exact valid proof+gradient from round 2) on round 3
        if r == 3 and prev_round_tuple is not None:
            submissions.insert(0, prev_round_tuple)

        global_w, metrics = aggregator.aggregate_round(
            round_id=r,
            global_w=global_w,
            submissions=submissions,
            noise_multiplier=noise_multiplier,
            learning_rate=1.8,
            true_weights=true_signal,
            test_set=test_set,
        )
        rounds_telemetry.append(
            {
                "round_id": metrics.round_id + 1,
                "accepted": metrics.accepted,
                "rejected": metrics.rejected,
                "cosine_similarity": round(metrics.cosine_similarity, 4),
                "test_accuracy": round(metrics.test_accuracy, 4),
                "cumulative_epsilon": round(metrics.cumulative_epsilon, 4),
                "best_alpha": metrics.best_alpha,
            }
        )

    final_metrics = rounds_telemetry[-1]
    assert final_metrics["cosine_similarity"] > 0.85, f"Low cosine sim: {final_metrics['cosine_similarity']}"
    assert len(aggregator.rejected_events) == 2, f"Expected 2 rejections, got {aggregator.rejected_events}"
    log(
        f"  PASS | 5-Center DP-FL:       {fl_rounds} rounds | cos={final_metrics['cosine_similarity']:.3f} "
        f"| acc={final_metrics['test_accuracy']*100:.1f}%"
    )
    log(
        f"  PASS | RDP Privacy Budget:   eps={final_metrics['cumulative_epsilon']:.2f}, "
        f"delta=1e-5 (alpha*={final_metrics['best_alpha']})"
    )
    log(f"  PASS | ZKP Defense:          {len(aggregator.rejected_events)} forged/replayed updates rejected")

    log("\n" + "=" * 74)
    log("ALL PROJECT - sU CHECKS PASSED (DEFENSIBLE VERIFICATION COMPLETE)")
    log("=" * 74)

    return {
        "meta": {
            "project": "Project - sU",
            "version": __version__,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"),
        },
        "all_passed": True,
        "pillar1_dbs": {
            "blocked_attack_count": blocked_attacks,
            "total_attack_count": len(attack_waveforms),
            "lethal_shannon_k": round(lethal_k, 3),
            "audit_entries": len(implant.audit_log),
            "audit_chain_valid": audit_ok,
            "safe_mode_latched_on_3_trips": True,
            "remote_sdr_blocked": True,
            "mismatched_ecg_blocked": True,
            "er_break_glass_granted": True,
            "waveforms": wf_telemetry,
        },
        "pillar2_lwe": {
            "reference_run": {
                "dim": params.dim,
                "q": params.q,
                "delta": params.delta,
                "eta": params.eta,
                "expected_cmd": expected_cmd,
                "decoded_cmd": decoded_cmd,
                "total_latency_ms": round(latency_ms, 3),
                "observed_noise": abs(obs_noise),
                "max_error_budget": budget.max_error_budget,
                "noise_margin_bits": round(budget.noise_margin_bits, 2),
                "ind_cpa_randomized": True,
                "cloud_isolated_no_sk": True,
            },
            "benchmarks": benchmarks,
        },
        "pillar3_connectome": {
            "group": "RFC 3526 Group 14 (2048-bit MODP safe prime)",
            "hospitals": len(hospitals),
            "patients_per_hospital": 80,
            "clip_norm": clip_norm,
            "noise_multiplier": noise_multiplier,
            "delta": delta_dp,
            "sensitivity_bound": round(bound_l2, 6),
            "empirical_max_delta_l2": round(empirical_l2, 6),
            "rejected_events": aggregator.rejected_events,
            "final_cosine_similarity": final_metrics["cosine_similarity"],
            "final_test_accuracy": final_metrics["test_accuracy"],
            "final_epsilon": final_metrics["cumulative_epsilon"],
            "rounds": rounds_telemetry,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Project - sU verification suite & dashboard generator")
    parser.add_argument("--report", type=Path, default=None, help="Write JSON telemetry report path")
    parser.add_argument("--dashboard", type=Path, default=None, help="Write self-contained HTML dashboard path")
    parser.add_argument("--trials", type=int, default=12, help="LWE benchmark trials per dimension")
    parser.add_argument("--rounds", type=int, default=15, help="DP-FL training rounds")
    parser.add_argument("--quiet", action="store_true", help="Suppress stdout summary")
    args = parser.parse_args()

    report = run_verification(
        verbose=not args.quiet,
        bench_trials=args.trials,
        fl_rounds=args.rounds,
    )

    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if not args.quiet:
            print(f"Wrote JSON report: {args.report}")

    if args.dashboard:
        args.dashboard.parent.mkdir(parents=True, exist_ok=True)
        args.dashboard.write_text(render_dashboard_html(report), encoding="utf-8")
        if not args.quiet:
            print(f"Wrote HTML dashboard: {args.dashboard}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
