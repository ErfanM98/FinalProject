#!/usr/bin/env python3
"""
Benchmark key generation ONLY (no signing or verification) for ML-DSA
(44, 65, 87) vs. ECDSA-P256.

Measures everything in two separate passes so `tracemalloc` overhead never
contaminates CPU cycle or timing measurements:
1. Performance & energy/telemetry pass:
   - Hardware CPU cycles via Linux `perf_event_open` (PERF_COUNT_HW_CPU_CYCLES)
     with estimated `perf_counter_ns()` fallback on macOS/restricted kernels.
   - Wall time (ms) and CPU time (ms).
   - Energy (mJ) via Intel RAPL (x86 Linux) or optional USB-C meter model
     (`--idle-watts <W> --active-watts <W>`). Left blank otherwise.
   - Raspberry Pi `vcgencmd` telemetry (temp, core voltage, ARM clock, throttle
     flags) captured outside the timed region.
   - Serialized key sizes (`pk_bytes`, `sk_bytes`).
2. Memory pass (separate `tracemalloc` pass):
   - Per-call Python heap peak (`tracemalloc`).
   - Process `VmRSS` before/after/delta and OS peak RSS (`ru_maxrss`).

Outputs:
- benchmark_keygen_raw.csv     (every single trial measurement)
- benchmark_keygen_summary.csv (averages & peaks per algorithm)
- Formatted summary table printed to the terminal
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import ctypes.util
import gc
import os
import platform
import re
import resource
import shutil
import statistics
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path
import oqs

# ---------------------------------------------------------------------------
# 1. Configuration & Imports (adjust ML-DSA / ECDSA imports if paths differ)
# ---------------------------------------------------------------------------
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from mldsa import MLDSA

MLDSA_MODES = [
    ("ML-DSA-44", MLDSA.ML_DSA_44),
    ("ML-DSA-65", MLDSA.ML_DSA_65),
    ("ML-DSA-87", MLDSA.ML_DSA_87),
]


def ecdsa_keygen():
    sk = ec.generate_private_key(ec.SECP256R1())
    pk = sk.public_key()
    return pk, sk


def get_key_sizes(alg_name: str, pk, sk) -> tuple[int, int]:
    """Return (public_key_bytes, secret_key_bytes)."""
    if alg_name == "ECDSA-P256":
        # Raw EC point (65 B uncompressed SEC1) and 256-bit scalar (32 B) for an
        # apples-to-apples comparison against raw FIPS 204 ML-DSA byte arrays.
        pk_bytes = len(
            pk.public_bytes(
                encoding=serialization.Encoding.X962,
                format=serialization.PublicFormat.UncompressedPoint,
            )
        )
        sk_bytes = (sk.curve.key_size + 7) // 8
        return pk_bytes, sk_bytes

    # Custom ML-DSA implementation returns raw byte strings
    return len(pk), len(sk)


RAW_CSV = Path("benchmark_keygen_raw_libq.csv")
SUMMARY_CSV = Path("benchmark_keygen_summary_linq.csv")

DEFAULT_TRIALS = 20
FALLBACK_CPU_FREQ_HZ = 1_500_000_000


# ---------------------------------------------------------------------------
# 2. Hardware CPU Cycle Counter (Linux perf_event_open + safe fallback)
# ---------------------------------------------------------------------------
class CycleCounter:
    """Measures CPU cycles for a single operation using Linux perf_event_open."""

    _SYS_PERF_EVENT_OPEN = {
        "x86_64": 298,
        "aarch64": 241,
        "armv7l": 364,
    }
    _PERF_TYPE_HARDWARE = 0
    _PERF_COUNT_HW_CPU_CYCLES = 0
    _PERF_FLAG_FD_CLOEXEC = 1 << 3
    _PERF_EVENT_IOC_RESET = 0x2403
    _PERF_EVENT_IOC_ENABLE = 0x2400
    _PERF_EVENT_IOC_DISABLE = 0x2401

    class _PerfEventAttr(ctypes.Structure):
        _fields_ = [
            ("type", ctypes.c_uint32),
            ("size", ctypes.c_uint32),
            ("config", ctypes.c_uint64),
            ("sample_period_or_freq", ctypes.c_uint64),
            ("sample_type", ctypes.c_uint64),
            ("read_format", ctypes.c_uint64),
            ("flags", ctypes.c_uint64),
            ("wakeup_events_or_watermark", ctypes.c_uint32),
            ("bp_type", ctypes.c_uint32),
            ("config1", ctypes.c_uint64),
            ("config2", ctypes.c_uint64),
            ("branch_sample_type", ctypes.c_uint64),
            ("sample_regs_user", ctypes.c_uint64),
            ("sample_stack_user", ctypes.c_uint32),
            ("clockid", ctypes.c_int32),
            ("sample_regs_intr", ctypes.c_uint64),
            ("aux_watermark", ctypes.c_uint32),
            ("sample_max_stack", ctypes.c_uint16),
            ("__reserved_2", ctypes.c_uint16),
        ]

    def __init__(self, fallback_freq_hz: int = FALLBACK_CPU_FREQ_HZ) -> None:
        self.fallback_freq_hz = fallback_freq_hz
        self.using_hardware_perf = False
        self._fd = -1
        self._libc = None
        self._init_perf()

    def _init_perf(self) -> None:
        if sys.platform != "linux":
            return
        syscall_nr = self._SYS_PERF_EVENT_OPEN.get(platform.machine())
        if syscall_nr is None:
            return
        try:
            libc_name = ctypes.util.find_library("c") or "libc.so.6"
            libc = ctypes.CDLL(libc_name, use_errno=True)

            attr = self._PerfEventAttr()
            attr.type = self._PERF_TYPE_HARDWARE
            attr.size = ctypes.sizeof(attr)
            attr.config = self._PERF_COUNT_HW_CPU_CYCLES
            # Bit 0=disabled, Bit 5=exclude_kernel, Bit 6=exclude_hv
            attr.flags = (1 << 0) | (1 << 5) | (1 << 6)

            fd = libc.syscall(
                syscall_nr,
                ctypes.byref(attr),
                0,
                -1,
                -1,
                self._PERF_FLAG_FD_CLOEXEC,
            )
            if fd >= 0:
                self._fd = fd
                self._libc = libc
                self.using_hardware_perf = True
        except OSError:
            self._fd = -1

    def start(self) -> None:
        if self.using_hardware_perf:
            self._libc.ioctl(self._fd, self._PERF_EVENT_IOC_RESET, 0)
            self._libc.ioctl(self._fd, self._PERF_EVENT_IOC_ENABLE, 0)

    def stop(self, elapsed_ns: int) -> int:
        if self.using_hardware_perf:
            self._libc.ioctl(self._fd, self._PERF_EVENT_IOC_DISABLE, 0)
            raw = os.read(self._fd, 8)
            return int.from_bytes(raw, byteorder=sys.byteorder, signed=False)
        return int(elapsed_ns * self.fallback_freq_hz / 1_000_000_000)

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1


# ---------------------------------------------------------------------------
# 3. Memory, Energy & Raspberry Pi Telemetry Helpers
# ---------------------------------------------------------------------------
def get_os_peak_rss_kb() -> int:
    ru_maxrss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return ru_maxrss // 1024 if sys.platform == "darwin" else ru_maxrss


def get_current_rss_kb() -> int:
    status_path = Path("/proc/self/status")
    if status_path.exists():
        for line in status_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return get_os_peak_rss_kb()


def find_rapl_energy_path() -> tuple[Path | None, int | None]:
    base = Path("/sys/class/powercap")
    if not base.exists():
        return None, None
    for energy_file in sorted(base.glob("intel-rapl:*/energy_uj")):
        try:
            _ = int(energy_file.read_text(encoding="utf-8").strip())
            max_file = energy_file.parent / "max_energy_range_uj"
            max_uj = int(max_file.read_text(encoding="utf-8").strip()) if max_file.exists() else None
            return energy_file, max_uj
        except OSError:
            continue
    return None, None


def read_rapl_uj(path: Path) -> int:
    return int(path.read_text(encoding="utf-8").strip())


def run_vcgencmd(arg: str) -> str | None:
    if not shutil.which("vcgencmd"):
        return None
    try:
        proc = subprocess.run(
            ["vcgencmd", *arg.split()],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def read_pi_telemetry() -> dict:
    info = {"temp_c": None, "core_volts": None, "arm_freq_mhz": None, "throttled": None}
    temp_raw = run_vcgencmd("measure_temp")
    if temp_raw:
        m = re.search(r"([0-9.]+)", temp_raw)
        if m:
            info["temp_c"] = float(m.group(1))
    volt_raw = run_vcgencmd("measure_volts core")
    if volt_raw:
        m = re.search(r"([0-9.]+)", volt_raw)
        if m:
            info["core_volts"] = float(m.group(1))
    freq_raw = run_vcgencmd("measure_clock arm")
    if freq_raw and "=" in freq_raw:
        try:
            info["arm_freq_mhz"] = int(freq_raw.split("=", 1)[1]) / 1_000_000
        except ValueError:
            pass
    thr_raw = run_vcgencmd("get_throttled")
    if thr_raw and "=" in thr_raw:
        info["throttled"] = thr_raw.split("=", 1)[1]
    return info


# ---------------------------------------------------------------------------
# 4. CLI & Main Benchmark Workflow
# ---------------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Benchmark key generation (cycles, time, memory, energy, key sizes)."
    )
    parser.add_argument(
        "--trials",
        type=int,
        default=DEFAULT_TRIALS,
        help=f"Number of keygen trials per algorithm (default: {DEFAULT_TRIALS}).",
    )
    parser.add_argument(
        "--idle-watts",
        type=float,
        default=None,
        help="Measured idle board power (W) from an inline USB-C power meter.",
    )
    parser.add_argument(
        "--active-watts",
        type=float,
        default=None,
        help="Measured single-core active power (W) from an inline USB-C power meter.",
    )
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("--trials must be >= 1.")
    if (args.idle_watts is None) != (args.active_watts is None):
        parser.error("Provide both --idle-watts and --active-watts together (or neither).")
    return args


def main() -> None:
    args = parse_args()
    counter = CycleCounter()
    rapl_path, rapl_max_uj = find_rapl_energy_path()
    has_vcgencmd = shutil.which("vcgencmd") is not None

    cycle_label = (
        "hardware perf_event_open (PERF_COUNT_HW_CPU_CYCLES)"
        if counter.using_hardware_perf
        else f"ESTIMATED fallback ({FALLBACK_CPU_FREQ_HZ / 1e9:.2f} GHz)"
    )
    if rapl_path is not None:
        energy_label = f"Intel RAPL ({rapl_path})"
    elif args.idle_watts is not None and args.active_watts is not None:
        energy_label = f"external meter model (idle={args.idle_watts:.2f} W, active={args.active_watts:.2f} W)"
    else:
        energy_label = "telemetry only (pass --idle-watts & --active-watts for Joules on Pi 4)"

    print(f"Trials per algorithm: {args.trials}")
    print(f"Cycle source        : {cycle_label}")
    print(f"Energy source       : {energy_label}")
    print(f"vcgencmd telemetry  : {'enabled' if has_vcgencmd else 'not available'}\n")

    mldsa_instances = {name: MLDSA(mode_const) for name, mode_const in MLDSA_MODES}
    schemes = [("ECDSA-P256", ecdsa_keygen)]
    for name, _ in MLDSA_MODES:
        schemes.append((name, mldsa_instances[name].keygen))

    raw_rows: list[dict] = []
    summary_rows: list[dict] = []

    try:
        for alg_name, keygen_fn in schemes:
            print(f"Benchmarking keygen for {alg_name} ({args.trials} trials)...")

            cycles_list: list[int] = []
            wall_ms_list: list[float] = []
            cpu_ms_list: list[float] = []
            energy_mj_list: list[float] = []
            py_peak_kb_list: list[float] = []
            rss_delta_kb_list: list[int] = []
            pk_sizes: list[int] = []
            sk_sizes: list[int] = []
            temps: list[float] = []
            max_os_rss_kb = 0
            energy_source = "telemetry_only"

            # Pass 1: CPU cycles, timing, energy/telemetry, and key sizes
            # (kept free of tracemalloc overhead)
            tel_before = read_pi_telemetry()
            pass1_records: list[dict] = []
            for trial in range(1, args.trials + 1):
                gc.collect()
                e0 = read_rapl_uj(rapl_path) if rapl_path is not None else None
                w0_ns = time.perf_counter_ns()
                c0_ns = time.process_time_ns()
                counter.start()

                pk, sk = keygen_fn()

                elapsed_ns = time.perf_counter_ns() - w0_ns
                cycles = counter.stop(elapsed_ns)
                cpu_ns = time.process_time_ns() - c0_ns
                e1 = read_rapl_uj(rapl_path) if rapl_path is not None else None

                wall_s = elapsed_ns / 1_000_000_000
                cpu_s = cpu_ns / 1_000_000_000
                energy_j: float | None = None
                if e0 is not None and e1 is not None:
                    delta_uj = e1 - e0
                    if delta_uj < 0 and rapl_max_uj is not None:
                        delta_uj += rapl_max_uj
                    energy_j = delta_uj / 1_000_000
                    energy_source = "intel_rapl"
                elif args.idle_watts is not None and args.active_watts is not None:
                    dynamic_s = min(cpu_s, wall_s)
                    energy_j = (args.idle_watts * wall_s) + ((args.active_watts - args.idle_watts) * dynamic_s)
                    energy_source = "meter_model"

                pk_b, sk_b = get_key_sizes(alg_name, pk, sk)
                cycles_list.append(cycles)
                wall_ms_list.append(wall_s * 1000)
                cpu_ms_list.append(cpu_s * 1000)
                pk_sizes.append(pk_b)
                sk_sizes.append(sk_b)
                if energy_j is not None:
                    energy_mj_list.append(energy_j * 1000)

                pass1_records.append({
                    "cycles": cycles,
                    "wall_ms": wall_s * 1000,
                    "cpu_ms": cpu_s * 1000,
                    "energy_mj": "" if energy_j is None else f"{energy_j * 1000:.6f}",
                    "energy_source": energy_source,
                    "pk_bytes": pk_b,
                    "sk_bytes": sk_b,
                })
                del pk, sk

            tel_after = read_pi_telemetry()
            for t in (tel_before["temp_c"], tel_after["temp_c"]):
                if t is not None:
                    temps.append(t)

            # Pass 2: Memory (isolated tracemalloc + OS RSS)
            for trial in range(1, args.trials + 1):
                gc.collect()
                rss_before_kb = get_current_rss_kb()
                tracemalloc.start()
                try:
                    pk, sk = keygen_fn()
                    _, py_peak_bytes = tracemalloc.get_traced_memory()
                finally:
                    tracemalloc.stop()
                rss_after_kb = get_current_rss_kb()
                os_peak_rss_kb = get_os_peak_rss_kb()
                del pk, sk

                py_peak_kb = py_peak_bytes / 1024
                rss_delta_kb = rss_after_kb - rss_before_kb
                py_peak_kb_list.append(py_peak_kb)
                rss_delta_kb_list.append(rss_delta_kb)
                max_os_rss_kb = max(max_os_rss_kb, rss_after_kb, os_peak_rss_kb)

                rec = pass1_records[trial - 1]
                raw_rows.append({
                    "algorithm": alg_name,
                    "trial": trial,
                    "cycles": rec["cycles"],
                    "wall_ms": f"{rec['wall_ms']:.4f}",
                    "cpu_ms": f"{rec['cpu_ms']:.4f}",
                    "energy_mj": rec["energy_mj"],
                    "energy_source": rec["energy_source"],
                    "py_peak_kb": f"{py_peak_kb:.2f}",
                    "rss_before_kb": rss_before_kb,
                    "rss_after_kb": rss_after_kb,
                    "rss_delta_kb": rss_delta_kb,
                    "os_peak_rss_kb": os_peak_rss_kb,
                    "pk_bytes": rec["pk_bytes"],
                    "sk_bytes": rec["sk_bytes"],
                    "temp_c": tel_after["temp_c"],
                    "core_volts": tel_after["core_volts"],
                    "arm_freq_mhz": tel_after["arm_freq_mhz"],
                    "throttled": tel_after["throttled"],
                })

            summary_rows.append({
                "algorithm": alg_name,
                "trials": args.trials,
                "avg_cycles": statistics.mean(cycles_list),
                "avg_wall_ms": statistics.mean(wall_ms_list),
                "avg_cpu_ms": statistics.mean(cpu_ms_list),
                "avg_energy_mj": "" if not energy_mj_list else statistics.mean(energy_mj_list),
                "energy_source": energy_source,
                "avg_py_peak_kb": statistics.mean(py_peak_kb_list),
                "avg_rss_delta_kb": statistics.mean(rss_delta_kb_list),
                "max_os_rss_mb": max_os_rss_kb / 1024,
                "pk_bytes": pk_sizes[0],
                "sk_bytes": sk_sizes[0],
                "avg_temp_c": "" if not temps else round(statistics.mean(temps), 1),
            })
    finally:
        counter.close()

    with open(RAW_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "algorithm",
                "trial",
                "cycles",
                "wall_ms",
                "cpu_ms",
                "energy_mj",
                "energy_source",
                "py_peak_kb",
                "rss_before_kb",
                "rss_after_kb",
                "rss_delta_kb",
                "os_peak_rss_kb",
                "pk_bytes",
                "sk_bytes",
                "temp_c",
                "core_volts",
                "arm_freq_mhz",
                "throttled",
            ],
        )
        writer.writeheader()
        writer.writerows(raw_rows)

    with open(SUMMARY_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "algorithm",
                "trials",
                "avg_cycles",
                "avg_wall_ms",
                "avg_cpu_ms",
                "avg_energy_mj",
                "energy_source",
                "avg_py_peak_kb",
                "avg_rss_delta_kb",
                "max_os_rss_mb",
                "pk_bytes",
                "sk_bytes",
                "avg_temp_c",
            ],
        )
        writer.writeheader()
        writer.writerows(summary_rows)

    print(f"\nKey Generation Averages ({args.trials} trials):")
    header = (
        f"{'Algorithm':<11} | {'Avg Cycles':>13} | {'Wall(ms)':>8} | "
        f"{'PyPeak(KB)':>10} | {'mJ':>8} | {'PK(B)':>5} | {'SK(B)':>5}"
    )
    print(header)
    print("-" * len(header))
    for row in summary_rows:
        mj = "N/A" if row["avg_energy_mj"] == "" else f"{row['avg_energy_mj']:,.2f}"
        print(
            f"{row['algorithm']:<11} | "
            f"{row['avg_cycles']:>13,.0f} | "
            f"{row['avg_wall_ms']:>8,.2f} | "
            f"{row['avg_py_peak_kb']:>10,.2f} | "
            f"{mj:>8} | "
            f"{row['pk_bytes']:>5} | "
            f"{row['sk_bytes']:>5}"
        )

    print(f"\nNote: ECDSA-P256 sizes are raw SEC1 uncompressed PK (65 B) & scalar SK (32 B).")
    print(f"Saved raw measurements to: {RAW_CSV}")
    print(f"Saved summary averages to: {SUMMARY_CSV}")

