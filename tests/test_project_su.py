"""
Comprehensive adversarial, boundary, cryptographic, and biophysical test suite
for Project - sU.
"""

from __future__ import annotations

import math
import secrets
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from project_su import (
    BiologicalCircuitBreaker,
    ClinicianProgrammer,
    DifferentiallyPrivateHospital,
    FederatedAggregator,
    LWEClient,
    LWECloudEvaluator,
    LWEParams,
    PostQuantumDBSImplant,
    RDPAccountant,
    SchnorrProof,
    SchnorrZKP,
    StimWaveform,
    generate_ecg_rr_intervals,
    secure_gauss,
)
from project_su.connectome import canonicalize_gradient, is_probable_prime, make_synthetic_test_set
from project_su.lwe import check_dot_budget


# =============================================================================
# PILLAR 1: ANTI-STUXNET DBS & BIOLOGICAL CIRCUIT BREAKER
# =============================================================================

class TestBiologicalCircuitBreaker:
    def test_standard_clinical_dbs_pulse_allowed(self):
        wf = StimWaveform(amplitude_ma=2.0, pulse_width_ms=0.06, frequency_hz=130.0)
        dec = BiologicalCircuitBreaker.verify_waveform(wf)
        assert dec.allowed
        assert dec.shannon_k <= 1.85
        assert dec.charge_density_uc_cm2 <= 30.0
        assert dec.violated_rules == ()

    def test_conservative_shannon_limit_enforced(self):
        # Find waveform between 1.75 and 1.85 if possible with D <= 30
        # For A = 0.25 cm^2: D = Q / 0.25 = 4Q; k = log10(4Q^2)
        # Want 1.75 < log10(4Q^2) <= 1.85 => 3.75 < Q <= 4.21
        wf = StimWaveform(amplitude_ma=4.0, pulse_width_ms=1.0, frequency_hz=100.0, electrode_area_cm2=0.25)
        assert BiologicalCircuitBreaker.verify_waveform(wf, conservative=False).allowed
        dec_cons = BiologicalCircuitBreaker.verify_waveform(wf, conservative=True)
        assert not dec_cons.allowed
        assert "shannon_limit" in dec_cons.violated_rules

    def test_fda_charge_density_ceiling_enforced(self):
        wf = StimWaveform(amplitude_ma=6.0, pulse_width_ms=0.35, frequency_hz=130.0, electrode_area_cm2=0.06)
        dec = BiologicalCircuitBreaker.verify_waveform(wf)
        assert not dec.allowed
        assert "charge_density_fda" in dec.violated_rules

    def test_blocks_nan_inf_and_non_positive(self):
        for bad in (
            StimWaveform(float("nan"), 0.06, 130.0),
            StimWaveform(2.0, float("inf"), 130.0),
            StimWaveform(0.0, 0.06, 130.0),
            StimWaveform(-2.0, 0.06, 130.0),
            StimWaveform(2.0, -0.06, 130.0),
            StimWaveform(2.0, 0.06, 130.0, electrode_area_cm2=0.0),
        ):
            assert not BiologicalCircuitBreaker.verify_waveform(bad).allowed

    def test_blocks_monophasic_and_imbalanced_dc(self):
        mono = StimWaveform(2.0, 0.06, 130.0, phase_count=1)
        assert "monophasic_dc" in BiologicalCircuitBreaker.verify_waveform(mono).violated_rules

        imbal = StimWaveform(2.0, 0.06, 130.0, charge_balance_ratio=1.2)
        assert "charge_imbalance" in BiologicalCircuitBreaker.verify_waveform(imbal).violated_rules

    def test_blocks_seizure_frequency_and_excess_duty_cycle(self):
        seizure = StimWaveform(2.0, 0.06, 300.0)
        assert "seizure_frequency" in BiologicalCircuitBreaker.verify_waveform(seizure).violated_rules

        duty = StimWaveform(1.0, 2.5, 130.0)  # 2 * 2.5 * 130 / 10 = 65%
        assert "duty_cycle" in BiologicalCircuitBreaker.verify_waveform(duty).violated_rules


class TestPostQuantumDBSImplant:
    def _pair(self, max_trips: int = 3):
        mk = secrets.token_bytes(32)
        nk = secrets.token_bytes(32)
        return ClinicianProgrammer(mk), PostQuantumDBSImplant(mk, nfc_proximity_key=nk, max_breaker_trips=max_trips), nk

    def test_short_master_key_rejected(self):
        with pytest.raises(ValueError):
            PostQuantumDBSImplant(b"too-short")

    def test_replay_and_invalid_mac_do_not_desync(self):
        prog, imp, _ = self._pair()
        wf = StimWaveform(2.0, 0.06, 130.0)
        ep0, wf0, mac0 = prog.issue_command(wf)

        ok, _, _ = imp.execute_command(ep0, wf0, mac0)
        assert ok and imp.epoch == 1

        # Replay of epoch 0 must fail and leave epoch at 1
        ok_rep, msg_rep, _ = imp.execute_command(ep0, wf0, mac0)
        assert not ok_rep and "Epoch mismatch" in msg_rep and imp.epoch == 1

        # Forged MAC at current epoch must fail and NOT advance epoch
        ep1, wf1, mac1 = prog.issue_command(wf)
        bad_mac = bytes([b ^ 1 for b in mac1])
        ok_bad, _, _ = imp.execute_command(ep1, wf1, bad_mac)
        assert not ok_bad and imp.epoch == 1

        # Valid epoch 1 command still succeeds!
        ok1, _, _ = imp.execute_command(ep1, wf1, mac1)
        assert ok1 and imp.epoch == 2

    def test_stolen_key_lethal_pulse_blocked_and_latches_safe_mode(self):
        prog, imp, nk = self._pair(max_trips=2)
        lethal = StimWaveform(9.5, 2.5, 180.0)

        for _ in range(2):
            ep, wf, mac = prog.issue_command(lethal)
            ok, msg, dec = imp.execute_command(ep, wf, mac)
            assert not ok and "KEY COMPROMISE MITIGATED" in msg
            assert dec is not None and not dec.allowed

        assert imp.safe_mode

        # Even valid therapeutic command is locked out until physical NFC reset
        ep_safe, wf_safe, mac_safe = prog.issue_command(StimWaveform(2.0, 0.06, 130.0))
        ok_locked, msg_locked, _ = imp.execute_command(ep_safe, wf_safe, mac_safe)
        assert not ok_locked and "SAFE MODE ACTIVE" in msg_locked

        # Physical NFC + clinician MAC clears safe mode
        chal = imp.issue_nfc_challenge()
        rep, rnfc, rmac = prog.issue_safe_mode_reset(chal, nk)
        ok_rst, _ = imp.clear_safe_mode(rep, rnfc, rmac)
        assert ok_rst and not imp.safe_mode
        assert imp.verify_audit_chain()

    def test_er_break_glass_blocks_sdr_flatline_mismatch_and_replay(self):
        _, imp, _ = self._pair()
        ref = imp.internal_ecg_rr_ms

        # Remote SDR (no NFC)
        ok, _ = imp.er_break_glass(ref, proximity_nfc_token=False)
        assert not ok

        # Flatline synthetic ECG (low HRV)
        chal = imp.issue_nfc_challenge()
        resp = imp.compute_nfc_response(chal)
        ok, msg = imp.er_break_glass([800] * 8, True, resp)
        assert not ok and "entropy" in msg.lower()

        # Wrong patient ECG
        chal = imp.issue_nfc_challenge()
        resp = imp.compute_nfc_response(chal)
        wrong = generate_ecg_rr_intervals(count=8, base_rr_ms=550, hrv_std_ms=30, seed=123)
        ok, msg = imp.er_break_glass(wrong, True, resp)
        assert not ok and "match" in msg.lower()

        # Implausible RR interval
        chal = imp.issue_nfc_challenge()
        resp = imp.compute_nfc_response(chal)
        ok, _ = imp.er_break_glass([150] * 8, True, resp)
        assert not ok

        # Valid matching live ECG + valid NFC challenge
        chal = imp.issue_nfc_challenge()
        resp = imp.compute_nfc_response(chal)
        matching = [x + 1 for x in ref]
        ok, _ = imp.er_break_glass(matching, True, resp)
        assert ok and imp.safe_mode

        # Replaying exact same ECG trace must be rejected
        chal2 = imp.issue_nfc_challenge()
        resp2 = imp.compute_nfc_response(chal2)
        ok_rep, msg_rep = imp.er_break_glass(matching, True, resp2)
        assert not ok_rep and "replayed" in msg_rep.lower()

    def test_audit_chain_detects_tampering(self):
        prog, imp, _ = self._pair()
        ep, wf, mac = prog.issue_command(StimWaveform(2.0, 0.06, 130.0))
        imp.execute_command(ep, wf, mac)
        assert imp.verify_audit_chain()

        # Tamper with an entry
        e = imp.audit_log[1]
        from project_su.dbs import AuditEntry
        imp.audit_log[1] = AuditEntry(e.seq, "TAMPERED", e.epoch, e.detail, e.prev_hash, e.entry_hash)
        assert not imp.verify_audit_chain()


# =============================================================================
# PILLAR 2: ZERO-KNOWLEDGE THOUGHT (EXACT LWE LINEAR HOMOMORPHIC DECODER)
# =============================================================================

class TestLWEMotorDecoder:
    def test_exact_homomorphic_dot_product_randomized(self):
        params = LWEParams(dim=32, q=1 << 24, delta=1 << 12, eta=2)
        client = LWEClient(params)
        cloud = LWECloudEvaluator(params)

        assert not hasattr(cloud, "_sk")
        assert not hasattr(cloud, "decrypt")

        xs = [4, -3, 7, 2, -5, 6, 1, -2]
        ws = [3, -2, 5, 1, -4, 2, 6, -3]
        expected = sum(x * w for x, w in zip(xs, ws))

        # IND-CPA semantic randomization
        assert client.encrypt(4) != client.encrypt(4)

        for _ in range(10):
            cts = [client.encrypt(x) for x in xs]
            out = cloud.homomorphic_dot(cts, ws)
            dec, noise = client.decrypt_with_noise(out)
            assert dec == expected
            assert abs(noise) <= params.eta * sum(abs(w) for w in ws)

    def test_budget_checker_catches_noise_and_modulus_overflow(self):
        params = LWEParams(dim=16, q=1 << 20, delta=1 << 10, eta=4)
        # max_error_budget = 511; worst noise = 4 * 200 = 800 > 511
        bad_noise = check_dot_budget(params, [200], max_abs_feature=1)
        assert not bad_noise.safe and "NOISE OVERFLOW" in bad_noise.reason

        # Large plaintext wrap-around: q/(2*delta) = 512
        bad_pt = check_dot_budget(LWEParams(dim=16, q=1 << 20, delta=1 << 10, eta=1), [10], max_abs_feature=100)
        assert not bad_pt.safe and "MODULUS WRAP" in bad_pt.reason

    def test_plaintext_out_of_range_raises(self):
        params = LWEParams(dim=8, q=1 << 16, delta=1 << 10, eta=1)
        client = LWEClient(params)
        with pytest.raises(ValueError):
            client.encrypt(params.max_plaintext_abs + 1)

    def test_dimension_mismatch_raises(self):
        client = LWEClient(LWEParams(dim=16))
        cloud = LWECloudEvaluator(LWEParams(dim=32))
        ct = client.encrypt(1)
        with pytest.raises(ValueError):
            cloud.homomorphic_dot([ct], [1])


# =============================================================================
# PILLAR 3: UN-HACKABLE CONNECTOMES (DP-FL + 2048-BIT SCHNORR ZKP)
# =============================================================================

class TestSchnorrZKP:
    def test_rfc3526_group14_safe_prime_and_generator(self):
        assert SchnorrZKP.P.bit_length() == 2048
        assert is_probable_prime(SchnorrZKP.P, rounds=20)
        assert is_probable_prime(SchnorrZKP.Q, rounds=20)
        assert pow(SchnorrZKP.G, SchnorrZKP.Q, SchnorrZKP.P) == 1

    def test_valid_proof_and_rejections(self):
        priv, pub = SchnorrZKP.keygen()
        ctx = b"0.123456,-0.654321"
        proof = SchnorrZKP.prove(priv, pub, "Hospital-A", 7, ctx)

        assert SchnorrZKP.verify(pub, proof, "Hospital-A", 7, ctx)
        # Wrong gradient context
        assert not SchnorrZKP.verify(pub, proof, "Hospital-A", 7, b"9.999999,-9.999999")
        # Wrong round (cross-round replay)
        assert not SchnorrZKP.verify(pub, proof, "Hospital-A", 8, ctx)
        # Wrong hospital identity
        assert not SchnorrZKP.verify(pub, proof, "Hospital-B", 7, ctx)
        # Out-of-range / trivial subgroup values
        assert not SchnorrZKP.verify(pub, SchnorrProof(t=1, s=0), "Hospital-A", 7, ctx)
        assert not SchnorrZKP.verify(pub, SchnorrProof(t=0, s=proof.s), "Hospital-A", 7, ctx)
        assert not SchnorrZKP.verify(pub, SchnorrProof(t=proof.t, s=SchnorrZKP.Q), "Hospital-A", 7, ctx)
        assert not SchnorrZKP.verify(1, proof, "Hospital-A", 7, ctx)
        assert not SchnorrZKP.verify(SchnorrZKP.P - 1, proof, "Hospital-A", 7, ctx)


class TestDPFederatedLearning:
    def test_secure_gauss_distribution_sanity(self):
        samples = [secure_gauss(0.0, 2.0) for _ in range(1500)]
        mean = sum(samples) / len(samples)
        std = math.sqrt(sum((x - mean) ** 2 for x in samples) / len(samples))
        assert abs(mean) < 0.25
        assert 1.7 < std < 2.3

    def test_rdp_accountant_monotonic_and_finite(self):
        acc = RDPAccountant(delta=1e-5)
        eps0, _ = acc.get_epsilon()
        assert eps0 == 0.0
        prev = 0.0
        for _ in range(10):
            acc.step(noise_multiplier=3.0)
            eps, alpha = acc.get_epsilon()
            assert eps > prev and math.isfinite(eps) and alpha > 1.0
            prev = eps

    def test_per_sample_clipping_enforces_exact_sensitivity(self):
        true_w = [1.0, -1.0, 0.5, 0.5]
        h = DifferentiallyPrivateHospital("Clinic-0", true_w, n_patients=60)
        w = [0.2, -0.3, 0.1, 0.4]
        clip = 0.8
        g1 = h._per_sample_clipped_avg(w, clip)
        orig = h.data[0]
        h.data[0] = ([10.0, -10.0, 10.0, -10.0], 1.0 - orig[1])
        g2 = h._per_sample_clipped_avg(w, clip)
        h.data[0] = orig
        delta_l2 = math.sqrt(sum((a - b) ** 2 for a, b in zip(g1, g2)))
        assert delta_l2 <= h.sensitivity(clip) + 1e-12

    def test_aggregator_converges_and_blocks_forged_and_duplicate(self):
        true_w = [1.5, -2.0, 0.8, 1.2]
        hospitals = [DifferentiallyPrivateHospital(f"H-{i}", true_w, n_patients=80) for i in range(4)]
        test_set = make_synthetic_test_set(true_w, count=150, seed=7)
        agg = FederatedAggregator({h.id: h.pub for h in hospitals}, delta=1e-5)
        gw = [0.0] * 4
        for r in range(10):
            subs = []
            for h in hospitals:
                dg, prf, _ = h.compute_dp_gradient_and_proof(gw, r, clip_norm=1.0, noise_multiplier=3.0)
                subs.append((h.id, dg, prf))
            if r == 1:
                # Duplicate + forged update
                subs.append((hospitals[0].id, [50.0, 50.0, 50.0, 50.0], subs[0][2]))
                subs.append(("RogueHospital", [1.0, 1.0, 1.0, 1.0], subs[0][2]))
            gw, metrics = agg.aggregate_round(
                r, gw, subs, noise_multiplier=3.0, learning_rate=1.8, true_weights=true_w, test_set=test_set
            )
            if r == 1:
                assert metrics.rejected == 2
        assert metrics.cosine_similarity > 0.80
        assert metrics.test_accuracy > 0.80
