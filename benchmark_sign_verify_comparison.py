#!/usr/bin/env python3
"""
Standalone sign & verify benchmark comparing:
- ECDSA-P256 (cryptography, SHA-256)
- Custom pure-Python ML-DSA (44, 65, 87)
- liboqs ML-DSA (44, 65, 87) via oqs-python

Across all 5 existing payload files in `benchmark_data/` (64KB, 512KB, 2MB,
20MB, 100MB). Key fairness rules:
- One keypair per algorithm family is generated upfront and reused across ALL
  5 payload files.
- For each ML-DSA security mode (44, 65, 87), the exact same (pk, sk) byte
  pair is used by both custom `mldsa` and `liboqs`.
- ECDSA-P256 uses its own SECP256R1 keypair across all 5 payload files.

Measures in two separate passes per (file, algorithm, operation) so
`tracemalloc` never contaminates wall-clock timing or CPU cycle counts:
1. Pass 1 (Performance & Telemetry):
   - Wall-clock time (ms): Mean, SD, CV (%)
   - CPU cycles via Linux `perf_event_open` (PERF_COUNT_HW_CPU_CYCLES)
     with `perf_counter_ns()` fallback on macOS/restricted kernels: Mean, SD
   - Raspberry Pi `vcgencmd` temperature (°C), ARM clock, and throttle flags
2. Pass 2 (Memory):
   - Per-call Python heap peak via `tracemalloc` (KB): Mean, SD, CV (%)
   - Process peak OS RSS (MB) via `VmRSS` / `ru_maxrss`

Outputs:
- benchmark_sign_verify_raw.csv
- benchmark_sign_verify_summary.csv
- benchmark_sign_table1_performance.csv
- benchmark_sign_table2_memory.csv
- benchmark_verify_table1_performance.csv
- benchmark_verify_table2_memory.csv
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
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from mldsa import MLDSA

DEFAULT_TRIALS = 5
DEFAULT_COOLDOWN_S = 2.0
FALLBACK_CPU_FREQ_HZ = 1_500_000_000

DATA_DIR = Path("benchmark_data")
FILE_SPECS = [
    ("64KB", 64 * 1024),
    ("512KB", 512 * 1024),
    ("2MB", 2 * 1024 * 1024),
    ("20MB", 20 * 1024 * 1024),
    ("100MB", 100 * 1024 * 1024),
]

# RAW_CSV = Path("benchmark_sign_verify_raw.csv")
# SUMMARY_CSV = Path("benchmark_sign_verify_summary.csv")
# SIGN_TABLE1_CSV = Path("benchmark_sign_table1_performance.csv")
# SIGN_TABLE2_CSV = Path("benchmark_sign_table2_memory.csv")
# VERIFY_TABLE1_CSV = Path("benchmark_verify_table1_performance.csv")
# VERIFY_TABLE2_CSV = Path("benchmark_verify_table2_memory.csv")

RAW_CSV = Path("benchmark_sign_verify_raw_tmp.csv")
SUMMARY_CSV = Path("benchmark_sign_verify_summary_tmp.csv")
SIGN_TABLE1_CSV = Path("benchmark_sign_table1_performance_tmp.csv")
SIGN_TABLE2_CSV = Path("benchmark_sign_table2_memory_tmp.csv")
VERIFY_TABLE1_CSV = Path("benchmark_verify_table1_performance_tmp.csv")
VERIFY_TABLE2_CSV = Path("benchmark_verify_table2_memory_tmp.csv")

MLDSA_MODES = [
    # ("ML-DSA-44", MLDSA.ML_DSA_44),
    # ("ML-DSA-65", MLDSA.ML_DSA_65),
    ("ML-DSA-87", MLDSA.ML_DSA_87),
]


def ecdsa_keygen():
    sk = ec.generate_private_key(ec.SECP256R1())
    pk = sk.public_key()
    return pk, sk


def ecdsa_sign(sk, data: bytes) -> bytes:
    return sk.sign(data, ec.ECDSA(hashes.SHA256()))


def ecdsa_verify(pk, data: bytes, signature: bytes) -> bool:
    pk.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    return True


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
# Memory, Payload & Raspberry Pi Telemetry Helpers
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


def load_existing_files(data_dir: Path, specs: list[tuple[str, int]]) -> list[tuple[str, int, Path]]:
    files: list[tuple[str, int, Path]] = []
    missing: list[str] = []
    for label, expected_bytes in specs:
        path = data_dir / f"payload_{label}.bin"
        if not path.exists():
            missing.append(str(path))
            continue
        actual_bytes = path.stat().st_size
        if actual_bytes != expected_bytes:
            raise ValueError(
                f"{path} size mismatch: expected {expected_bytes} bytes, found {actual_bytes} bytes."
            )
        files.append((label, actual_bytes, path))
    if missing:
        raise FileNotFoundError("Missing payload file(s):\n  " + "\n  ".join(missing))
    return files


def mean_sd_cv(values: list[float] | list[int]) -> tuple[float, float, float]:
    mean_val = statistics.mean(values)
    sd_val = statistics.stdev(values) if len(values) > 1 else 0.0
    cv_pct = (sd_val / mean_val * 100.0) if mean_val != 0 else 0.0
    return mean_val, sd_val, cv_pct


def benchmark_operation(
    *,
    file_label: str,
    size_bytes: int,
    alg_name: str,
    operation: str,
    fn,
    trials: int,
    counter: CycleCounter,
    raw_rows: list[dict],
) -> tuple[dict, object]:
    """Run warmup + Pass 1 (timing/cycles/temp) + Pass 2 (memory) for one operation."""
    last_result = fn()  # 1 warmup call outside timing/memory

    cycles_list: list[int] = []
    wall_ms_list: list[float] = []
    py_peak_kb_list: list[float] = []
    temps: list[float] = []
    max_os_rss_kb = 0

    tel_before = read_pi_telemetry()
    if tel_before["temp_c"] is not None:
        temps.append(tel_before["temp_c"])

    pass1_records: list[dict] = []
    for _ in range(trials):
        gc.collect()
        w0_ns = time.perf_counter_ns()
        counter.start()

        res = fn()

        elapsed_ns = time.perf_counter_ns() - w0_ns
        cycles = counter.stop(elapsed_ns)
        wall_ms = elapsed_ns / 1_000_000.0

        last_result = res
        cycles_list.append(cycles)
        wall_ms_list.append(wall_ms)
        pass1_records.append({"wall_ms": wall_ms, "cycles": cycles})

    tel_after = read_pi_telemetry()
    if tel_after["temp_c"] is not None:
        temps.append(tel_after["temp_c"])

    for trial in range(1, trials + 1):
        gc.collect()
        rss_before_kb = get_current_rss_kb()
        tracemalloc.start()
        try:
            res = fn()
            _, py_peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        rss_after_kb = get_current_rss_kb()
        os_peak_rss_kb = get_os_peak_rss_kb()
        del res

        py_peak_kb = py_peak_bytes / 1024.0
        py_peak_kb_list.append(py_peak_kb)
        max_os_rss_kb = max(max_os_rss_kb, rss_after_kb, os_peak_rss_kb)

        rec = pass1_records[trial - 1]
        raw_rows.append({
            "file": file_label,
            "size_bytes": size_bytes,
            "algorithm": alg_name,
            "operation": operation,
            "trial": trial,
            "wall_ms": f"{rec['wall_ms']:.6f}",
            "cpu_cycles": rec["cycles"],
            "py_peak_kb": f"{py_peak_kb:.4f}",
            "rss_before_kb": rss_before_kb,
            "rss_after_kb": rss_after_kb,
            "os_peak_rss_kb": os_peak_rss_kb,
            "temp_c": "" if tel_after["temp_c"] is None else f"{tel_after['temp_c']:.1f}",
            "arm_freq_mhz": "" if tel_after["arm_freq_mhz"] is None else f"{tel_after['arm_freq_mhz']:.1f}",
            "throttled": "" if tel_after["throttled"] is None else tel_after["throttled"],
        })

    mean_wall, sd_wall, cv_wall = mean_sd_cv(wall_ms_list)
    mean_cyc, sd_cyc, _ = mean_sd_cv(cycles_list)
    mean_py_peak, sd_py_peak, cv_py_peak = mean_sd_cv(py_peak_kb_list)
    avg_temp = "" if not temps else round(statistics.mean(temps), 1)

    summary = {
        "file": file_label,
        "size_bytes": size_bytes,
        "algorithm": alg_name,
        "operation": operation,
        "trials": trials,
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
    }
    return summary, last_result


def write_and_print_tables(op_label: str, rows: list[dict], t1_path: Path, t2_path: Path) -> None:
    t1_fields = [
        "File",
        "Algorithm",
        "Mean Wall-Clock (ms)",
        "SD Wall-Clock (ms)",
        "CV (%)",
        "Mean CPU Cycles",
        "SD CPU Cycles",
        "Avg Temp (°C)",
    ]
    with open(t1_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=t1_fields)
        writer.writeheader()
        for r in rows:
            writer.writerow({
                "File": r["file"],
                "Algorithm": r["algorithm"],
                "Mean Wall-Clock (ms)": f"{r['mean_wall_ms']:.4f}",
                "SD Wall-Clock (ms)": f"{r['sd_wall_ms']:.4f}",
                "CV (%)": f"{r['cv_wall_pct']:.2f}",
                "Mean CPU Cycles": f"{r['mean_cycles']:.0f}",
                "SD CPU Cycles": f"{r['sd_cycles']:.0f}",
                "Avg Temp (°C)": "" if r["avg_temp_c"] == "" else f"{r['avg_temp_c']:.1f}",
            })

    t2_fields = [
        "File",
        "Algorithm",
        "Mean Py Peak (KB)",
        "SD Py Peak (KB)",
        "CV (%)",
        "Max OS RSS (MB)",
    ]
    with open(t2_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=t2_fields)
        writer.writeheader()
        for r in rows:
            writer.writerow({
                "File": r["file"],
                "Algorithm": r["algorithm"],
                "Mean Py Peak (KB)": f"{r['mean_py_peak_kb']:.2f}",
                "SD Py Peak (KB)": f"{r['sd_py_peak_kb']:.2f}",
                "CV (%)": f"{r['cv_py_peak_pct']:.2f}",
                "Max OS RSS (MB)": f"{r['max_os_rss_mb']:.2f}",
            })

    print(f"\n### {op_label} — Performance & Cycles")
    print(
        "| **File** | **Algorithm** | **Mean Wall-Clock (ms)** | **SD Wall-Clock (ms)** | "
        "**CV (%)** | **Mean CPU Cycles** | **SD CPU Cycles** | **Avg Temp (°C)** |"
    )
    print("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for r in rows:
        temp_str = "N/A" if r["avg_temp_c"] == "" else f"{r['avg_temp_c']:.1f}"
        print(
            f"| {r['file']} | {r['algorithm']} | {r['mean_wall_ms']:.4f} | {r['sd_wall_ms']:.4f} | "
            f"{r['cv_wall_pct']:.2f} | {r['mean_cycles']:,.0f} | "
            f"{r['sd_cycles']:,.0f} | {temp_str} |"
        )

    print(f"\n### {op_label} — Memory")
    print(
        "| **File** | **Algorithm** | **Mean Py Peak (KB)** | **SD Py Peak (KB)** | "
        "**CV (%)** | **Max OS RSS (MB)** |"
    )
    print("| --- | --- | ---: | ---: | ---: | ---: |")
    for r in rows:
        print(
            f"| {r['file']} | {r['algorithm']} | {r['mean_py_peak_kb']:.2f} | "
            f"{r['sd_py_peak_kb']:.2f} | {r['cv_py_peak_pct']:.2f} | "
            f"{r['max_os_rss_mb']:.2f} |"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Benchmark sign & verify for ECDSA-P256, custom ML-DSA, and liboqs ML-DSA."
    )
    parser.add_argument(
        "--trials",
        type=int,
        default=DEFAULT_TRIALS,
        help=f"Number of sign/verify trials per file & algorithm (default: {DEFAULT_TRIALS}).",
    )
    parser.add_argument(
        "--cooldown",
        type=float,
        default=DEFAULT_COOLDOWN_S,
        help=f"Idle cooldown seconds between algorithms (default: {DEFAULT_COOLDOWN_S}).",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=DATA_DIR,
        help=f"Directory with payload_*.bin files (default: {DATA_DIR}).",
    )
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("--trials must be >= 1.")
    if args.cooldown < 0:
        parser.error("--cooldown must be >= 0.")
    return args


def main() -> None:
    args = parse_args()
    test_files = load_existing_files(args.data_dir, FILE_SPECS)
    counter = CycleCounter()

    cycle_label = (
        "hardware perf_event_open (PERF_COUNT_HW_CPU_CYCLES)"
        if counter.using_hardware_perf
        else f"ESTIMATED fallback ({FALLBACK_CPU_FREQ_HZ / 1e9:.2f} GHz)"
    )
    print(f"Payload files       : {', '.join(lbl for lbl, _, _ in test_files)}")
    print(f"Trials per op       : {args.trials}")
    print(f"Cooldown between    : {args.cooldown:.1f}s")
    print(f"Cycle source        : {cycle_label}")
    print(f"vcgencmd telemetry  : {'enabled' if shutil.which('vcgencmd') else 'not available'}\n")

    # Generate ONE keypair per algorithm family upfront and reuse across all files.
    # Both custom mldsa and liboqs share the exact same (pk, sk) per ML-DSA mode.
    ecdsa_pk, ecdsa_sk = ecdsa_keygen()
    mldsa_instances = {name: MLDSA(mode_const) for name, mode_const in MLDSA_MODES}
    shared_mldsa_keys = {
        name: mldsa_instances[name].keygen()
        for name, _ in MLDSA_MODES
    }

    raw_rows: list[dict] = []
    summary_rows: list[dict] = []

    with contextlib.ExitStack() as stack:
        oqs_signers = {
            name: stack.enter_context(
                oqs.Signature(name, secret_key=shared_mldsa_keys[name][1])
            )
            for name, _ in MLDSA_MODES
        }

        try:
            for file_idx, (file_label, size_bytes, path) in enumerate(test_files):
                print(f"\n=== Payload {path.name} ({file_label}) ===")
                data = path.read_bytes()

                schemes: list[tuple[str, object, object]] = [
                    (
                        "ECDSA-P256",
                        lambda d=data: ecdsa_sign(ecdsa_sk, d),
                        lambda sig, d=data: ecdsa_verify(ecdsa_pk, d, sig),
                    )
                ]
                for name, _ in MLDSA_MODES:
                    inst = mldsa_instances[name]
                    pk, sk = shared_mldsa_keys[name]
                    schemes.append((
                        name,
                        lambda d=data, i=inst, s=sk: i.sign(s, d),
                        lambda sig, d=data, i=inst, p=pk: i.verify(p, d, sig),
                    ))
                for name, _ in MLDSA_MODES:
                    signer = oqs_signers[name]
                    pk, _ = shared_mldsa_keys[name]
                    schemes.append((
                        f"liboqs {name}",
                        lambda d=data, o=signer: o.sign(d),
                        lambda sig, d=data, o=signer, p=pk: o.verify(d, sig, p),
                    ))

                for alg_idx, (alg_name, sign_fn, verify_fn) in enumerate(schemes):
                    if (file_idx > 0 or alg_idx > 0) and args.cooldown > 0:
                        time.sleep(args.cooldown)

                    print(f"  Benchmarking {alg_name} ({file_label}, {args.trials} trials)...")
                    sign_sum, signature = benchmark_operation(
                        file_label=file_label,
                        size_bytes=size_bytes,
                        alg_name=alg_name,
                        operation="sign",
                        fn=sign_fn,
                        trials=args.trials,
                        counter=counter,
                        raw_rows=raw_rows,
                    )
                    summary_rows.append(sign_sum)

                    verify_sum, ok = benchmark_operation(
                        file_label=file_label,
                        size_bytes=size_bytes,
                        alg_name=alg_name,
                        operation="verify",
                        fn=lambda s=signature: verify_fn(s),
                        trials=args.trials,
                        counter=counter,
                        raw_rows=raw_rows,
                    )
                    assert ok, f"{alg_name} verification failed on {file_label}"
                    summary_rows.append(verify_sum)

                del data
                gc.collect()
        finally:
            counter.close()

    with open(RAW_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "file",
                "size_bytes",
                "algorithm",
                "operation",
                "trial",
                "wall_ms",
                "cpu_cycles",
                "py_peak_kb",
                "rss_before_kb",
                "rss_after_kb",
                "os_peak_rss_kb",
                "temp_c",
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
                "file",
                "size_bytes",
                "algorithm",
                "operation",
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
            ],
        )
        writer.writeheader()
        writer.writerows(summary_rows)

    sign_rows = [r for r in summary_rows if r["operation"] == "sign"]
    # verify_rows = [r for r in summary_rows if r["operation"] == "verify"]

    write_and_print_tables("Sign", sign_rows, SIGN_TABLE1_CSV, SIGN_TABLE2_CSV)
    # write_and_print_tables("Verify", verify_rows, VERIFY_TABLE1_CSV, VERIFY_TABLE2_CSV)

    print(f"\nSaved raw dataset to        : {RAW_CSV}")
    print(f"Saved summary dataset to    : {SUMMARY_CSV}")
    print(f"Saved Sign Table 1 CSV to   : {SIGN_TABLE1_CSV}")
    print(f"Saved Sign Table 2 CSV to   : {SIGN_TABLE2_CSV}")
    print(f"Saved Verify Table 1 CSV to : {VERIFY_TABLE1_CSV}")
    print(f"Saved Verify Table 2 CSV to : {VERIFY_TABLE2_CSV}")


if __name__ == "__main__":
    main()
