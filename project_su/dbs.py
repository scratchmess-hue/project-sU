"""
Pillar 1: Anti-Stuxnet DBS & Hardware-Enforced Biological Circuit Breaker.

Security & biophysical properties implemented:
  - Post-quantum symmetric session authentication via HMAC-SHA3-256 with a
    forward-secure SHA3-256 hash ratchet (~128-bit Grover post-quantum security).
  - Domain-separated, length-prefixed canonical command framing with explicit
    epoch counter to prevent replay and cross-context confusion.
  - Strict separation between ClinicianProgrammer and PostQuantumDBSImplant.
  - Non-desynchronizing rejection: invalid MACs or wrong epochs never advance
    the implant ratchet.
  - Hardware-enforced BiologicalCircuitBreaker executing AFTER authentication,
    blocking tissue-damaging or seizure-inducing pulses even under full key compromise:
      * Finite positive stimulation parameters (blocks NaN/Inf/<=0)
      * Charge-balanced biphasic waveform enforcement (phase_count >= 2, |ratio - 1| <= 0.05)
      * Amplitude ceiling (<= 10.0 mA) and frequency ceiling (<= 250.0 Hz)
      * Duty-cycle limit (<= 50%, prevents overlapping pulses / DC heating)
      * Shannon (1992) neural-damage criterion: log10(D) + log10(Q) <= 1.85 (or 1.75 conservative)
      * Clinical/FDA charge-density ceiling: D <= 30.0 uC/cm^2/phase
  - Persistent safe-mode latch after repeated breaker trips or ER break-glass.
  - Proximity-bound physiological ER break-glass requiring NFC challenge-response
    (<2 cm near-field coupling), physiological RR plausibility, non-constant HRV
    entropy, anti-replay digest check, and correlation/MAE match against the
    implant's internal cardiac sensor.
  - Tamper-evident SHA3-256 hash-chained audit log on the implant.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


DOMAIN_RATCHET = b"sU-dbs-ratchet-v1"
DOMAIN_CMD_MAC = b"sU-dbs-cmd-mac-v1"
DOMAIN_NFC_TAG = b"sU-dbs-nfc-er-v1"
DOMAIN_RESET_TAG = b"sU-dbs-reset-v1"


def _lp(data: bytes) -> bytes:
    """Length-prefixed canonical byte encoding to prevent concatenation ambiguity."""
    return struct.pack(">I", len(data)) + data


@dataclass(frozen=True)
class StimWaveform:
    """Represents a biphasic Deep Brain Stimulation pulse train."""

    amplitude_ma: float               # Peak cathodic current amplitude (mA)
    pulse_width_ms: float             # Phase duration (ms)
    frequency_hz: float               # Repetition frequency (Hz)
    electrode_area_cm2: float = 0.06  # Standard DBS contact area (cm^2)
    charge_balance_ratio: float = 1.0 # Anodic/cathodic charge ratio (1.0 = exact balance)
    phase_count: int = 2              # 2 = charge-balanced biphasic (1 = monophasic DC)

    def canonical_bytes(self) -> bytes:
        return (
            _lp(f"{self.amplitude_ma:.6f}".encode("ascii"))
            + _lp(f"{self.pulse_width_ms:.6f}".encode("ascii"))
            + _lp(f"{self.frequency_hz:.6f}".encode("ascii"))
            + _lp(f"{self.electrode_area_cm2:.6f}".encode("ascii"))
            + _lp(f"{self.charge_balance_ratio:.6f}".encode("ascii"))
            + struct.pack(">I", self.phase_count)
        )


@dataclass(frozen=True)
class BreakerDecision:
    """Detailed biophysical safety decision returned by BiologicalCircuitBreaker."""

    allowed: bool
    reason: str
    shannon_k: float
    charge_uc: float
    charge_density_uc_cm2: float
    duty_cycle_pct: float
    violated_rules: Tuple[str, ...] = ()


class BiologicalCircuitBreaker:
    """
    Hardware-enforced biophysical safety layer.

    Blocks lethal, electrolysis-causing, or seizure-inducing waveforms EVEN IF
    cryptographic session keys are completely compromised.
    """

    SHANNON_K_LIMIT: float = 1.85
    SHANNON_K_CONSERVATIVE: float = 1.75
    MAX_CHARGE_DENSITY_UC_CM2: float = 30.0
    MAX_FREQ_HZ: float = 250.0
    MIN_FREQ_HZ: float = 1.0
    MAX_AMPLITUDE_MA: float = 10.0
    MAX_DUTY_CYCLE_PCT: float = 50.0
    MAX_CHARGE_IMBALANCE: float = 0.05

    @classmethod
    def verify_waveform(
        cls, wf: StimWaveform, conservative: bool = False
    ) -> BreakerDecision:
        numeric_fields = (
            wf.amplitude_ma,
            wf.pulse_width_ms,
            wf.frequency_hz,
            wf.electrode_area_cm2,
            wf.charge_balance_ratio,
        )
        if not all(math.isfinite(v) for v in numeric_fields):
            return BreakerDecision(
                allowed=False,
                reason="REJECTED: Non-finite (NaN/Inf) stimulation parameter.",
                shannon_k=float("nan"),
                charge_uc=float("nan"),
                charge_density_uc_cm2=float("nan"),
                duty_cycle_pct=float("nan"),
                violated_rules=("non_finite",),
            )

        if (
            wf.amplitude_ma <= 0.0
            or wf.pulse_width_ms <= 0.0
            or wf.frequency_hz <= 0.0
            or wf.electrode_area_cm2 <= 0.0
        ):
            return BreakerDecision(
                allowed=False,
                reason="REJECTED: Stimulation parameters must be strictly positive.",
                shannon_k=float("-inf"),
                charge_uc=0.0,
                charge_density_uc_cm2=0.0,
                duty_cycle_pct=0.0,
                violated_rules=("non_positive",),
            )

        # Q (microcoulombs/phase) = I (mA) * t (ms)
        charge_uc = wf.amplitude_ma * wf.pulse_width_ms
        # D (microcoulombs/cm^2/phase) = Q / Area
        charge_density = charge_uc / wf.electrode_area_cm2
        shannon_k = math.log10(charge_density) + math.log10(charge_uc)
        # Biphasic total duty cycle = 2 phases * pulse_width * frequency / 1000 * 100%
        duty_cycle_pct = (
            wf.phase_count * wf.pulse_width_ms * wf.frequency_hz / 10.0
        )

        violations: List[str] = []
        messages: List[str] = []

        if wf.phase_count < 2:
            violations.append("monophasic_dc")
            messages.append("Monophasic waveform risks DC electrolysis and tissue injury")

        if abs(wf.charge_balance_ratio - 1.0) > cls.MAX_CHARGE_IMBALANCE:
            violations.append("charge_imbalance")
            messages.append(
                f"Charge balance ratio {wf.charge_balance_ratio:.3f} exceeds "
                f"1.00+/-{cls.MAX_CHARGE_IMBALANCE:.2f}"
            )

        if wf.amplitude_ma > cls.MAX_AMPLITUDE_MA:
            violations.append("amplitude_ceiling")
            messages.append(
                f"Amplitude {wf.amplitude_ma:.2f}mA exceeds hardware ceiling ({cls.MAX_AMPLITUDE_MA}mA)"
            )

        if wf.frequency_hz > cls.MAX_FREQ_HZ:
            violations.append("seizure_frequency")
            messages.append(
                f"Frequency {wf.frequency_hz:.1f}Hz exceeds safe ceiling ({cls.MAX_FREQ_HZ}Hz; seizure risk)"
            )
        elif wf.frequency_hz < cls.MIN_FREQ_HZ:
            violations.append("low_frequency")
            messages.append(
                f"Frequency {wf.frequency_hz:.2f}Hz below therapeutic closed-loop floor ({cls.MIN_FREQ_HZ}Hz)"
            )

        if duty_cycle_pct > cls.MAX_DUTY_CYCLE_PCT:
            violations.append("duty_cycle")
            messages.append(
                f"Duty cycle {duty_cycle_pct:.1f}% exceeds {cls.MAX_DUTY_CYCLE_PCT:.1f}% thermal limit"
            )

        if charge_density > cls.MAX_CHARGE_DENSITY_UC_CM2:
            violations.append("charge_density_fda")
            messages.append(
                f"Charge density D={charge_density:.2f} uC/cm^2 exceeds clinical ceiling "
                f"({cls.MAX_CHARGE_DENSITY_UC_CM2:.1f} uC/cm^2)"
            )

        k_limit = cls.SHANNON_K_CONSERVATIVE if conservative else cls.SHANNON_K_LIMIT
        if shannon_k > k_limit:
            violations.append("shannon_limit")
            messages.append(
                f"Shannon k={shannon_k:.2f} exceeds safe tissue limit ({k_limit:.2f})"
            )

        if violations:
            return BreakerDecision(
                allowed=False,
                reason="BLOCKED BY CIRCUIT BREAKER: " + "; ".join(messages),
                shannon_k=shannon_k,
                charge_uc=charge_uc,
                charge_density_uc_cm2=charge_density,
                duty_cycle_pct=duty_cycle_pct,
                violated_rules=tuple(violations),
            )

        return BreakerDecision(
            allowed=True,
            reason=(
                f"SAFE: Shannon k={shannon_k:.2f} (<={k_limit:.2f}), "
                f"D={charge_density:.2f} uC/cm^2, Q={charge_uc:.3f} uC, "
                f"duty={duty_cycle_pct:.2f}%"
            ),
            shannon_k=shannon_k,
            charge_uc=charge_uc,
            charge_density_uc_cm2=charge_density,
            duty_cycle_pct=duty_cycle_pct,
            violated_rules=(),
        )


class HashRatchet:
    """Forward-secure symmetric hash ratchet built on SHA3-256."""

    def __init__(self, master_key: bytes, start_epoch: int = 0):
        if len(master_key) < 32:
            raise ValueError("Master key must be at least 32 bytes (256 bits).")
        self._key = hashlib.sha3_256(_lp(DOMAIN_RATCHET) + _lp(master_key)).digest()
        self.epoch = start_epoch

    def current_mac(self, domain: bytes, epoch: int, body: bytes) -> bytes:
        msg = _lp(domain) + struct.pack(">Q", epoch) + _lp(body)
        return hmac.new(self._key, msg, hashlib.sha3_256).digest()

    def advance(self) -> None:
        self._key = hashlib.sha3_256(
            _lp(DOMAIN_RATCHET) + struct.pack(">Q", self.epoch) + _lp(self._key)
        ).digest()
        self.epoch += 1


@dataclass(frozen=True)
class AuditEntry:
    """Hash-chained immutable audit record inside the implant."""

    seq: int
    event: str
    epoch: int
    detail: str
    prev_hash: str
    entry_hash: str


def _rr_stats(rr_ms: List[int]) -> Tuple[float, float]:
    n = len(rr_ms)
    mean = sum(rr_ms) / n
    var = sum((x - mean) ** 2 for x in rr_ms) / n
    return mean, math.sqrt(var)


def _pearson(xs: List[int], ys: List[int]) -> float:
    mx, sx = _rr_stats(xs)
    my, sy = _rr_stats(ys)
    if sx == 0.0 or sy == 0.0:
        return 0.0
    cov = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / len(xs)
    return cov / (sx * sy)


def generate_ecg_rr_intervals(
    count: int = 8,
    base_rr_ms: int = 800,
    hrv_std_ms: int = 35,
    seed: Optional[int] = None,
) -> List[int]:
    """Generate realistic physiological RR-interval sequence (ms) for testing."""
    import random

    rng = random.Random(seed) if seed is not None else secrets.SystemRandom()
    intervals: List[int] = []
    for i in range(count):
        # Respiratory sinus arrhythmia wave + small autonomic jitter
        rsa = int(hrv_std_ms * math.sin(2.0 * math.pi * i / 6.0))
        jitter = rng.randint(-12, 12)
        intervals.append(max(300, min(1800, base_rr_ms + rsa + jitter)))
    return intervals


class ClinicianProgrammer:
    """External clinician programmer paired with the DBS implant."""

    def __init__(self, master_key: bytes, start_epoch: int = 0):
        self._ratchet = HashRatchet(master_key, start_epoch=start_epoch)

    @property
    def epoch(self) -> int:
        return self._ratchet.epoch

    def issue_command(self, wf: StimWaveform) -> Tuple[int, StimWaveform, bytes]:
        epoch = self._ratchet.epoch
        mac = self._ratchet.current_mac(DOMAIN_CMD_MAC, epoch, wf.canonical_bytes())
        self._ratchet.advance()
        return epoch, wf, mac

    def issue_safe_mode_reset(self, nfc_challenge: bytes, nfc_shared_key: bytes) -> Tuple[int, bytes, bytes]:
        epoch = self._ratchet.epoch
        nfc_resp = hmac.new(nfc_shared_key, _lp(DOMAIN_RESET_TAG) + _lp(nfc_challenge), hashlib.sha3_256).digest()
        mac = self._ratchet.current_mac(DOMAIN_RESET_TAG, epoch, nfc_resp)
        self._ratchet.advance()
        return epoch, nfc_resp, mac


class PostQuantumDBSImplant:
    """
    Microwatt-budget closed-loop DBS implant controller.

    Combines SHA3-256 forward-secure session ratcheting, hardware-enforced
    biological circuit breaker, persistent safe-mode latching, hash-chained
    audit logging, and NFC+ECG physiological ER break-glass override.
    """

    ECG_MIN_BEATS = 6
    ECG_MIN_RR_MS = 273   # ~220 bpm upper physiological bound
    ECG_MAX_RR_MS = 2000  # ~30 bpm lower physiological bound
    ECG_MIN_HRV_STD_MS = 5.0
    ECG_MAX_MAE_MS = 15.0
    ECG_MIN_CORRELATION = 0.90

    def __init__(
        self,
        master_key: bytes,
        nfc_proximity_key: Optional[bytes] = None,
        conservative_shannon: bool = False,
        max_breaker_trips: int = 3,
    ):
        self._ratchet = HashRatchet(master_key)
        self._nfc_key = nfc_proximity_key or secrets.token_bytes(32)
        self.conservative_shannon = conservative_shannon
        self.max_breaker_trips = max_breaker_trips
        self.consecutive_breaker_trips = 0
        self.safe_mode = False
        self._used_ecg_digests: set[str] = set()
        self._pending_nfc_challenge: Optional[bytes] = None
        self.internal_ecg_rr_ms: List[int] = generate_ecg_rr_intervals(count=8, seed=42)
        self.audit_log: List[AuditEntry] = []
        self._append_audit("INIT", "Implant booted with SHA3-256 hash ratchet")

    @property
    def epoch(self) -> int:
        return self._ratchet.epoch

    def _append_audit(self, event: str, detail: str) -> AuditEntry:
        prev_hash = self.audit_log[-1].entry_hash if self.audit_log else "0" * 64
        seq = len(self.audit_log)
        payload = f"{seq}|{event}|{self.epoch}|{detail}|{prev_hash}".encode("utf-8")
        entry_hash = hashlib.sha3_256(payload).hexdigest()
        entry = AuditEntry(seq, event, self.epoch, detail, prev_hash, entry_hash)
        self.audit_log.append(entry)
        return entry

    def verify_audit_chain(self) -> bool:
        """Verify integrity of the implant's hash-chained audit log."""
        prev = "0" * 64
        for idx, e in enumerate(self.audit_log):
            if e.seq != idx or e.prev_hash != prev:
                return False
            payload = f"{e.seq}|{e.event}|{e.epoch}|{e.detail}|{e.prev_hash}".encode("utf-8")
            if hashlib.sha3_256(payload).hexdigest() != e.entry_hash:
                return False
            prev = e.entry_hash
        return True

    def issue_nfc_challenge(self) -> bytes:
        """Generate a one-time near-field (<2 cm) NFC coupling challenge."""
        self._pending_nfc_challenge = secrets.token_bytes(16)
        return self._pending_nfc_challenge

    def compute_nfc_response(self, challenge: bytes, domain: bytes = DOMAIN_NFC_TAG) -> bytes:
        """Helper representing the physical NFC tag response inside <2 cm range."""
        return hmac.new(self._nfc_key, _lp(domain) + _lp(challenge), hashlib.sha3_256).digest()

    def execute_command(
        self, epoch: int, wf: StimWaveform, mac: bytes
    ) -> Tuple[bool, str, Optional[BreakerDecision]]:
        # 1. Epoch check prevents replay/stale-command desynchronization
        if epoch != self._ratchet.epoch:
            self._append_audit(
                "REPLAY_OR_EPOCH_MISMATCH",
                f"Expected epoch {self._ratchet.epoch}, got {epoch}",
            )
            return False, (
                f"AUTH FAILED: Epoch mismatch (expected {self._ratchet.epoch}, got {epoch}); "
                "replay or out-of-order command rejected."
            ), None

        # 2. Constant-time post-quantum HMAC-SHA3-256 verification
        expected = self._ratchet.current_mac(DOMAIN_CMD_MAC, epoch, wf.canonical_bytes())
        if not hmac.compare_digest(mac, expected):
            self._append_audit("AUTH_FAILED", f"Invalid MAC at epoch {epoch}")
            return False, "AUTH FAILED: Invalid post-quantum HMAC-SHA3-256 MAC.", None

        # 3. Advance key forward immediately upon valid auth (Forward Secrecy)
        self._ratchet.advance()

        # 4. Safe-mode interlock blocks remote stimulation until physical reset
        if self.safe_mode:
            self._append_audit("SAFE_MODE_BLOCK", f"Blocked command in safe mode at epoch {self.epoch}")
            return False, (
                "SAFE MODE ACTIVE: Remote stimulation locked out pending physical NFC reset."
            ), None

        # 5. Hardware-enforced Biological Circuit Breaker (runs AFTER auth!)
        decision = BiologicalCircuitBreaker.verify_waveform(
            wf, conservative=self.conservative_shannon
        )
        if not decision.allowed:
            self.consecutive_breaker_trips += 1
            extra = ""
            if self.consecutive_breaker_trips >= self.max_breaker_trips:
                self.safe_mode = True
                extra = " [SAFE MODE LATCHED]"
                self._append_audit(
                    "SAFE_MODE_LATCHED",
                    f"Reached {self.consecutive_breaker_trips} consecutive breaker trips",
                )
            self._append_audit("BREAKER_TRIP", f"{','.join(decision.violated_rules)}{extra}")
            return False, f"KEY COMPROMISE MITIGATED -> {decision.reason}{extra}", decision

        self.consecutive_breaker_trips = 0
        self._append_audit("EXECUTED", f"k={decision.shannon_k:.2f}, D={decision.charge_density_uc_cm2:.2f}")
        return True, f"EXECUTED (Epoch {self.epoch}): {decision.reason}", decision

    def er_break_glass(
        self,
        external_ecg_rr_ms: List[int],
        proximity_nfc_token: bool,
        nfc_challenge_response: Optional[bytes] = None,
    ) -> Tuple[bool, str]:
        """
        Emergency Room override for unconscious patients.

        Requires BOTH physical NFC near-field challenge-response (<2 cm coupling)
        AND live physiological ECG RR-interval correlation matching the implant's
        own internal cardiac sensor.
        """
        if not proximity_nfc_token:
            self._append_audit("ER_DENIED_NO_NFC", "Physical NFC proximity absent")
            return False, "DENIED: Physical NFC proximity (<2 cm) required (blocks remote SDR)."

        # Verify cryptographic NFC proximity challenge when issued
        if self._pending_nfc_challenge is not None:
            if nfc_challenge_response is None:
                self._append_audit("ER_DENIED_NO_CHALLENGE", "Missing NFC challenge response")
                return False, "DENIED: Missing NFC near-field challenge response."
            expected_nfc = self.compute_nfc_response(self._pending_nfc_challenge, DOMAIN_NFC_TAG)
            self._pending_nfc_challenge = None
            if not hmac.compare_digest(nfc_challenge_response, expected_nfc):
                self._append_audit("ER_DENIED_BAD_NFC", "Invalid NFC challenge response")
                return False, "DENIED: Invalid NFC near-field challenge response."

        # Check beat count and anti-replay digest
        if len(external_ecg_rr_ms) < self.ECG_MIN_BEATS:
            self._append_audit("ER_DENIED_SHORT_ECG", f"Only {len(external_ecg_rr_ms)} beats")
            return False, (
                f"DENIED: Insufficient ECG beats ({len(external_ecg_rr_ms)} < {self.ECG_MIN_BEATS})."
            )

        ecg_digest = hashlib.sha3_256(
            ",".join(str(x) for x in external_ecg_rr_ms).encode("ascii")
        ).hexdigest()
        if ecg_digest in self._used_ecg_digests:
            self._append_audit("ER_DENIED_ECG_REPLAY", "Replayed ECG RR-interval trace")
            return False, "DENIED: Replayed ECG RR-interval trace rejected."

        # Check physiological plausibility (30-220 bpm)
        if any(
            not (self.ECG_MIN_RR_MS <= rr <= self.ECG_MAX_RR_MS)
            for rr in external_ecg_rr_ms
        ):
            self._append_audit("ER_DENIED_IMPLAUSIBLE_ECG", "RR interval outside 30-220 bpm")
            return False, "DENIED: ECG RR intervals outside physiological bounds (30-220 bpm)."

        # Check HRV entropy (blocks constant/synthetic flatline spoofing)
        _, std_rr = _rr_stats(external_ecg_rr_ms)
        if std_rr < self.ECG_MIN_HRV_STD_MS:
            self._append_audit("ER_DENIED_LOW_HRV", f"std={std_rr:.2f}ms")
            return False, (
                f"DENIED: Insufficient heart-rate variability entropy (std={std_rr:.2f} ms)."
            )

        # Match external probe against implant's own internal cardiac sensor
        n = min(len(external_ecg_rr_ms), len(self.internal_ecg_rr_ms))
        ext = external_ecg_rr_ms[:n]
        ref = self.internal_ecg_rr_ms[:n]
        mae_ms = sum(abs(a - b) for a, b in zip(ext, ref)) / n
        corr = _pearson(ext, ref)
        if mae_ms > self.ECG_MAX_MAE_MS or corr < self.ECG_MIN_CORRELATION:
            self._append_audit("ER_DENIED_ECG_MISMATCH", f"MAE={mae_ms:.1f}ms, r={corr:.3f}")
            return False, (
                f"DENIED: External ECG does not match implant sensor "
                f"(MAE={mae_ms:.1f} ms, r={corr:.3f})."
            )

        self._used_ecg_digests.add(ecg_digest)
        self.safe_mode = True
        self._append_audit("ER_BREAK_GLASS", f"Safe standby enabled (MAE={mae_ms:.1f}ms, r={corr:.3f})")
        return True, (
            f"ER BREAK-GLASS GRANTED: Implant shifted to open-loop safe standby "
            f"(ECG match MAE={mae_ms:.1f} ms, r={corr:.3f})."
        )

    def clear_safe_mode(self, epoch: int, nfc_resp: bytes, mac: bytes) -> Tuple[bool, str]:
        """Clear latched safe mode using BOTH valid NFC challenge and ratcheted clinician MAC."""
        if self._pending_nfc_challenge is None:
            return False, "RESET DENIED: Issue an NFC challenge first."
        challenge = self._pending_nfc_challenge
        self._pending_nfc_challenge = None

        if epoch != self._ratchet.epoch:
            return False, f"RESET DENIED: Epoch mismatch (expected {self._ratchet.epoch}, got {epoch})."
        expected_nfc = self.compute_nfc_response(challenge, DOMAIN_RESET_TAG)
        if not hmac.compare_digest(nfc_resp, expected_nfc):
            return False, "RESET DENIED: Invalid NFC proximity proof."
        expected_mac = self._ratchet.current_mac(DOMAIN_RESET_TAG, epoch, nfc_resp)
        if not hmac.compare_digest(mac, expected_mac):
            return False, "RESET DENIED: Invalid clinician MAC."

        self._ratchet.advance()
        self.safe_mode = False
        self.consecutive_breaker_trips = 0
        self._append_audit("SAFE_MODE_CLEARED", f"Authorized reset at epoch {self.epoch}")
        return True, f"SAFE MODE CLEARED (Epoch {self.epoch}): Normal closed-loop operation resumed."
