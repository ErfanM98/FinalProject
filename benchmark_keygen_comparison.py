#!/usr/bin/env python3
"""
Standalone keygen benchmark comparing:
- ECDSA-P256 (cryptography)
- Custom pure-Python ML-DSA (44, 65, 87)
- liboqs ML-DSA (44, 65, 87) via oqs-python

Measures in two separate passes so `tracemalloc` never contaminates timing or
CPU cycle measurements:
1. Pass 1 (Performance & Telemetry):
   - Wall-clock time (ms): Mean, SD, CV (%)
   - CPU cycles via Linux `perf_event_open` (PERF_COUNT_HW_CPU_CYCLES)
     with `perf_counter_ns()` fallback on macOS/restricted kernels: Mean, SD
   - Raspberry Pi `vcgencmd` temperature (°C) outside the timed region
2. Pass 2 (Memory):
   - Per-call Python heap peak via `tracemalloc` (KB): Mean, SD, CV (%)
   - Process peak OS RSS (MB) via `VmRSS` / `ru_maxrss`

Outputs:
- benchmark_keygen_all_raw.csv     (per-trial measurements)
- benchmark_keygen_all_summary.csv (summary dataset matching both tables)
- Formatted Markdown tables printed to the terminal
"""

from __future__ import annotations

import argparse
import contextlib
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
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from mldsa import MLDSA

DEFAULT_TRIALS = 20
DEFAULT_COOLDOWN_S = 5.0
FALLBACK_CPU_FREQ_HZ = 1_500_000_000

RAW_CSV = Path("benchmark_keygen_all_raw.csv")
SUMMARY_CSV = Path("benchmark_keygen_all_summary.csv")
TABLE1_CSV = Path("benchmark_keygen_table1_performance.csv")
TABLE2_CSV = Path("benchmark_keygen_table2_memory.csv")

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
        pk_bytes = len(
            pk.public_bytes(
                encoding=serialization.Encoding.X962,
                format=serialization.PublicFormat.UncompressedPoint,
            )
        )
        sk_bytes = (sk.curve.key_size + 7) // 8
        return pk_bytes, sk_bytes
    return len(pk), len(sk)


# ---------------------------------------------------------------------------
# Hardware CPU Cycle Counter (Linux perf_event_open + safe fallback)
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
# Memory & Raspberry Pi Telemetry Helpers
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
    info = {"temp_c": None, "arm_freq_mhz": None, "throttled": None}
    temp_raw = run_vcgencmd("measure_temp")
    if temp_raw:
        m = re.search(r"([0-9.]+)", temp_raw)
        if m:
            info["temp_c"] = float(m.group(1))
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


def mean_sd_cv(values: list[float] | list[int]) -> tuple[float, float, float]:
    """Return (mean, sample_sd, cv_percent)."""
    mean_val = statistics.mean(values)
    sd_val = statistics.stdev(values) if len(values) > 1 else 0.0
    cv_pct = (sd_val / mean_val * 100.0) if mean_val != 0 else 0.0
    return mean_val, sd_val, cv_pct


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Benchmark keygen for ECDSA-P256, custom ML-DSA, and liboqs ML-DSA."
    )
    parser.add_argument(
        "--trials",
        type=int,
        default=DEFAULT_TRIALS,
        help=f"Number of keygen trials per algorithm (default: {DEFAULT_TRIALS}).",
    )
    parser.add_argument(
        "--cooldown",
        type=float,
        default=DEFAULT_COOLDOWN_S,
        help=f"Idle cooldown seconds between algorithms (default: {DEFAULT_COOLDOWN_S}).",
    )
    parser.add_argument(
        "--raw-csv",
        type=Path,
        default=RAW_CSV,
        help=f"Output path for raw per-trial CSV (default: {RAW_CSV}).",
    )
    parser.add_argument(
        "--summary-csv",
        type=Path,
        default=SUMMARY_CSV,
        help=f"Output path for summary CSV (default: {SUMMARY_CSV}).",
    )
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("--trials must be >= 1.")
    if args.cooldown < 0:
        parser.error("--cooldown must be >= 0.")
    return args


def main() -> None:
    args = parse_args()
    counter = CycleCounter()

    cycle_label = (
        "hardware perf_event_open (PERF_COUNT_HW_CPU_CYCLES)"
        if counter.using_hardware_perf
        else f"ESTIMATED fallback ({FALLBACK_CPU_FREQ_HZ / 1e9:.2f} GHz)"
    )
    print(f"Trials per algorithm: {args.trials}")
    print(f"Cooldown between    : {args.cooldown:.1f}s")
    print(f"Cycle source        : {cycle_label}")
    print(f"vcgencmd telemetry  : {'enabled' if shutil.which('vcgencmd') else 'not available'}\n")

    raw_rows: list[dict] = []
    summary_rows: list[dict] = []

    with contextlib.ExitStack() as stack:
        schemes: list[tuple[str, object]] = [("ECDSA-P256", ecdsa_keygen)]

        for name, mode_const in MLDSA_MODES:
            inst = MLDSA(mode_const)
            schemes.append((name, inst.keygen))

        for name, _ in MLDSA_MODES:
            sig = stack.enter_context(oqs.Signature(name))

            def make_oqs_keygen(s=sig):
                def _keygen():
                    pk = s.generate_keypair()
                    sk = s.export_secret_key()
                    return pk, sk
                return _keygen

            schemes.append((f"liboqs {name}", make_oqs_keygen()))

        try:
            for idx_alg, (alg_name, keygen_fn) in enumerate(schemes):
                if idx_alg > 0 and args.cooldown > 0:
                    print(f"Cooling down for {args.cooldown:.1f}s...")
                    time.sleep(args.cooldown)

                print(f"Benchmarking {alg_name} ({args.trials} trials)...")

                # Warmup (2 runs outside timing/memory)
                for _ in range(2):
                    keygen_fn()

                cycles_list: list[int] = []
                wall_ms_list: list[float] = []
                py_peak_kb_list: list[float] = []
                pk_sizes: list[int] = []
                sk_sizes: list[int] = []
                temps: list[float] = []
                max_os_rss_kb = 0

                # Pass 1: Wall-clock timing, CPU cycles, temperature, key sizes
                tel_before = read_pi_telemetry()
                if tel_before["temp_c"] is not None:
                    temps.append(tel_before["temp_c"])

                pass1_records: list[dict] = []
                for _ in range(args.trials):
                    gc.collect()
                    w0_ns = time.perf_counter_ns()
                    counter.start()

                    pk, sk = keygen_fn()

                    elapsed_ns = time.perf_counter_ns() - w0_ns
                    cycles = counter.stop(elapsed_ns)

                    wall_ms = elapsed_ns / 1_000_000.0
                    pk_b, sk_b = get_key_sizes(alg_name, pk, sk)
                    del pk, sk

                    cycles_list.append(cycles)
                    wall_ms_list.append(wall_ms)
                    pk_sizes.append(pk_b)
                    sk_sizes.append(sk_b)
                    pass1_records.append({
                        "wall_ms": wall_ms,
                        "cycles": cycles,
                        "pk_bytes": pk_b,
                        "sk_bytes": sk_b,
                    })

                tel_after = read_pi_telemetry()
                if tel_after["temp_c"] is not None:
                    temps.append(tel_after["temp_c"])
                if tel_after["throttled"] is not None or tel_after["arm_freq_mhz"] is not None:
                    print(
                        f"  Pi telemetry: temp={tel_after['temp_c']}°C, "
                        f"arm={tel_after['arm_freq_mhz']} MHz, throttled={tel_after['throttled']}"
                    )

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

                    py_peak_kb = py_peak_bytes / 1024.0
                    py_peak_kb_list.append(py_peak_kb)
                    max_os_rss_kb = max(max_os_rss_kb, rss_after_kb, os_peak_rss_kb)

                    rec = pass1_records[trial - 1]
                    raw_rows.append({
                        "algorithm": alg_name,
                        "trial": trial,
                        "wall_ms": f"{rec['wall_ms']:.6f}",
                        "cpu_cycles": rec["cycles"],
                        "py_peak_kb": f"{py_peak_kb:.4f}",
                        "rss_before_kb": rss_before_kb,
                        "rss_after_kb": rss_after_kb,
                        "os_peak_rss_kb": os_peak_rss_kb,
                        "pk_bytes": rec["pk_bytes"],
                        "sk_bytes": rec["sk_bytes"],
                        "temp_c": "" if tel_after["temp_c"] is None else f"{tel_after['temp_c']:.1f}",
                        "arm_freq_mhz": "" if tel_after["arm_freq_mhz"] is None else f"{tel_after['arm_freq_mhz']:.1f}",
                        "throttled": "" if tel_after["throttled"] is None else tel_after["throttled"],
                    })

                mean_wall, sd_wall, cv_wall = mean_sd_cv(wall_ms_list)
                mean_cyc, sd_cyc, _ = mean_sd_cv(cycles_list)
                mean_py_peak, sd_py_peak, cv_py_peak = mean_sd_cv(py_peak_kb_list)
                avg_temp = "" if not temps else round(statistics.mean(temps), 1)

                summary_rows.append({
                    "algorithm": alg_name,
                    "trials": args.trials,
                    "mean_wall_ms": mean_wall,
                    "sd_wall_ms": sd_wall,
                    "cv_wall_pct": cv_wall,
                    "mean_cycles": mean_cyc,
                    "sd_cycles": sd_cyc,
                    "avg_temp_c": avg_temp,
                    "arm_freq_mhz": "" if tel_after["arm_freq_mhz"] is None else tel_after["arm_freq_mhz"],
                    "throttled": "" if tel_after["throttled"] is None else tel_after["throttled"],
                    "mean_py_peak_kb": mean_py_peak,
                    "sd_py_peak_kb": sd_py_peak,
                    "cv_py_peak_pct": cv_py_peak,
                    "max_os_rss_mb": max_os_rss_kb / 1024.0,
                    "pk_bytes": pk_sizes[0],
                    "sk_bytes": sk_sizes[0],
                })
        finally:
            counter.close()

    with open(args.raw_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "algorithm",
                "trial",
                "wall_ms",
                "cpu_cycles",
                "py_peak_kb",
                "rss_before_kb",
                "rss_after_kb",
                "os_peak_rss_kb",
                "pk_bytes",
                "sk_bytes",
                "temp_c",
                "arm_freq_mhz",
                "throttled",
            ],
        )
        writer.writeheader()
        writer.writerows(raw_rows)

    with open(args.summary_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "algorithm",
                "trials",
                "mean_wall_ms",
                "sd_wall_ms",
                "cv_wall_pct",
                "mean_cycles",
                "sd_cycles",
                "avg_temp_c",
                "arm_freq_mhz",
                "throttled",
                "mean_py_peak_kb",
                "sd_py_peak_kb",
                "cv_py_peak_pct",
                "max_os_rss_mb",
                "pk_bytes",
                "sk_bytes",
            ],
        )
        writer.writeheader()
        writer.writerows(summary_rows)

    table_rows = list(summary_rows)
    if args.trials >= 2:
        ecdsa_warm = [r for r in raw_rows if r["algorithm"] == "ECDSA-P256" and int(r["trial"]) >= 2]
        w_wall = [float(r["wall_ms"]) for r in ecdsa_warm]
        w_cyc = [float(r["cpu_cycles"]) for r in ecdsa_warm]
        w_py = [float(r["py_peak_kb"]) for r in ecdsa_warm]
        w_rss_mb = max(max(int(r["rss_after_kb"]), int(r["os_peak_rss_kb"])) for r in ecdsa_warm) / 1024.0
        w_temps = [float(r["temp_c"]) for r in ecdsa_warm if r["temp_c"] != ""]
        mw, sdw, cvw = mean_sd_cv(w_wall)
        mc, sdc, _ = mean_sd_cv(w_cyc)
        mp, sdp, cvp = mean_sd_cv(w_py)
        warm_row = {
            "algorithm": f"ECDSA-P256 (warm, trials 2–{args.trials})",
            "trials": len(ecdsa_warm),
            "mean_wall_ms": mw,
            "sd_wall_ms": sdw,
            "cv_wall_pct": cvw,
            "mean_cycles": mc,
            "sd_cycles": sdc,
            "avg_temp_c": "" if not w_temps else round(statistics.mean(w_temps), 1),
            "mean_py_peak_kb": mp,
            "sd_py_peak_kb": sdp,
            "cv_py_peak_pct": cvp,
            "max_os_rss_mb": w_rss_mb,
            "pk_bytes": summary_rows[0]["pk_bytes"],
            "sk_bytes": summary_rows[0]["sk_bytes"],
        }
        table_rows.insert(1, warm_row)

    t1_fields = [
        "Algorithm",
        "Mean Wall-Clock (ms)",
        "SD Wall-Clock (ms)",
        "CV (%)",
        "Mean CPU Cycles",
        "SD CPU Cycles",
        "Avg Temp (°C)",
    ]
    with open(TABLE1_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=t1_fields)
        writer.writeheader()
        for row in table_rows:
            writer.writerow({
                "Algorithm": row["algorithm"],
                "Mean Wall-Clock (ms)": f"{row['mean_wall_ms']:.4f}",
                "SD Wall-Clock (ms)": f"{row['sd_wall_ms']:.4f}",
                "CV (%)": f"{row['cv_wall_pct']:.2f}",
                "Mean CPU Cycles": f"{row['mean_cycles']:.0f}",
                "SD CPU Cycles": f"{row['sd_cycles']:.0f}",
                "Avg Temp (°C)": "" if row["avg_temp_c"] == "" else f"{row['avg_temp_c']:.1f}",
            })

    t2_fields = [
        "Algorithm",
        "Mean Py Peak (KB)",
        "SD Py Peak (KB)",
        "CV (%)",
        "Max OS RSS (MB)",
    ]
    with open(TABLE2_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=t2_fields)
        writer.writeheader()
        for row in table_rows:
            writer.writerow({
                "Algorithm": row["algorithm"],
                "Mean Py Peak (KB)": f"{row['mean_py_peak_kb']:.2f}",
                "SD Py Peak (KB)": f"{row['sd_py_peak_kb']:.2f}",
                "CV (%)": f"{row['cv_py_peak_pct']:.2f}",
                "Max OS RSS (MB)": f"{row['max_os_rss_mb']:.2f}",
            })

    print(f"\n### Performance & Cycles ({args.trials} trials)")
    print(
        "| **Algorithm** | **Mean Wall-Clock (ms)** | **SD Wall-Clock (ms)** | "
        "**CV (%)** | **Mean CPU Cycles** | **SD CPU Cycles** | **Avg Temp (°C)** |"
    )
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for row in table_rows:
        temp_str = "N/A" if row["avg_temp_c"] == "" else f"{row['avg_temp_c']:.1f}"
        print(
            f"| {row['algorithm']} | {row['mean_wall_ms']:.4f} | {row['sd_wall_ms']:.4f} | "
            f"{row['cv_wall_pct']:.2f} | {row['mean_cycles']:,.0f} | "
            f"{row['sd_cycles']:,.0f} | {temp_str} |"
        )

    print(f"\n### Memory ({args.trials} trials)")
    print(
        "| **Algorithm** | **Mean Py Peak (KB)** | **SD Py Peak (KB)** | "
        "**CV (%)** | **Max OS RSS (MB)** |"
    )
    print("| --- | ---: | ---: | ---: | ---: |")
    for row in table_rows:
        print(
            f"| {row['algorithm']} | {row['mean_py_peak_kb']:.2f} | "
            f"{row['sd_py_peak_kb']:.2f} | {row['cv_py_peak_pct']:.2f} | "
            f"{row['max_os_rss_mb']:.2f} |"
        )

    print(f"\nSaved raw dataset to    : {args.raw_csv}")
    print(f"Saved summary dataset to: {args.summary_csv}")
    print(f"Saved Table 1 CSV to    : {TABLE1_CSV}")
    print(f"Saved Table 2 CSV to    : {TABLE2_CSV}")


if __name__ == "__main__":
    main()
