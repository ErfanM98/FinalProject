#!/usr/bin/env python3
"""
Benchmark memory usage of ML-DSA (44, 65, 87) vs. ECDSA-P256 across the
5 existing payload files in `benchmark_data/` (does NOT re-create files).

Per-operation memory metrics recorded:
- py_peak_bytes : Peak Python heap allocation during the single call
                  (measured with `tracemalloc`). Note: C extensions such as
                  OpenSSL inside `cryptography` allocate outside Python's heap.
- rss_after_kb  : Process resident set size (VmRSS) immediately after the call
                  (from /proc/self/status on Linux; normalized to KB).
- os_peak_rss_kb: OS-level high-water mark RSS (resource.getrusage ru_maxrss,
                  normalized to KB on both Linux and macOS).

Outputs:
- benchmark_memory_raw.csv     (every key/file/mode/operation measurement)
- benchmark_memory_summary.csv (averages and peaks per file size & algorithm)
- Formatted summary table printed to the terminal
"""

from __future__ import annotations

import csv
import gc
import resource
import statistics
import sys
import tracemalloc
from pathlib import Path

# ---------------------------------------------------------------------------
# 1. Configuration & Imports (adjust ML-DSA / ECDSA imports if paths differ)
# ---------------------------------------------------------------------------
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from mldsa import MLDSA
MLDSA_MODES = [
    ("ML-DSA-44", 44),
    ("ML-DSA-65", 65),
    ("ML-DSA-87", 87),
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

DATA_DIR = Path("benchmark_data")
RAW_CSV = Path("benchmark_memory_raw.csv")
SUMMARY_CSV = Path("benchmark_memory_summary.csv")

NUM_KEYS = 5
FILE_SPECS = [
    ("64KB", 64 * 1024),
    ("512KB", 512 * 1024),
    ("2MB", 2 * 1024 * 1024),
    ("20MB", 20 * 1024 * 1024),
    ("100MB", 100 * 1024 * 1024),
]


# ---------------------------------------------------------------------------
# 2. Memory Measurement Helpers
# ---------------------------------------------------------------------------
def get_os_peak_rss_kb() -> int:
    """Return process peak RSS normalized to kilobytes."""
    ru_maxrss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # On Linux ru_maxrss is in KB; on macOS it is in bytes.
    if sys.platform == "darwin":
        return ru_maxrss // 1024
    return ru_maxrss


def get_current_rss_kb() -> int:
    """Read current VmRSS (KB) from /proc/self/status on Linux."""
    status_path = Path("/proc/self/status")
    if status_path.exists():
        for line in status_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return get_os_peak_rss_kb()


def measure_memory(fn, *args, **kwargs):
    """
    Run `fn(*args, **kwargs)` and return:
        (result, py_peak_bytes, rss_before_kb, rss_after_kb, os_peak_rss_kb)
    """
    gc.collect()
    rss_before_kb = get_current_rss_kb()

    tracemalloc.start()
    try:
        result = fn(*args, **kwargs)
        _, py_peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    rss_after_kb = get_current_rss_kb()
    os_peak_rss_kb = get_os_peak_rss_kb()
    return result, py_peak_bytes, rss_before_kb, rss_after_kb, os_peak_rss_kb


# ---------------------------------------------------------------------------
# 3. Existing Payload File Lookup (No Re-Creation)
# ---------------------------------------------------------------------------
def load_existing_files(data_dir: Path, specs: list[tuple[str, int]]) -> list[tuple[str, int, Path]]:
    """Verify all 5 existing payload files are present and match expected sizes."""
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
        raise FileNotFoundError(
            "Missing payload file(s) — run benchmark_mldsa_ecdsa_cycles.py first "
            "or place them in benchmark_data/:\n  " + "\n  ".join(missing)
        )
    return files


# ---------------------------------------------------------------------------
# 4. Main Benchmark Workflow
# ---------------------------------------------------------------------------
def main() -> None:
    test_files = load_existing_files(DATA_DIR, FILE_SPECS)
    print(f"Found all {len(test_files)} existing payload files in {DATA_DIR}/.\n")

    print(f"Generating {NUM_KEYS} random keypairs for ECDSA-P256 and ML-DSA (44, 65, 87)...")
    ecdsa_keys = [ecdsa_keygen() for _ in range(NUM_KEYS)]
    mldsa_instances = {name: MLDSA(mode_const) for name, mode_const in MLDSA_MODES}
    mldsa_keys = {
        name: [inst.keygen() for _ in range(NUM_KEYS)]
        for name, inst in mldsa_instances.items()
    }
    print("Key generation complete.\n")

    raw_rows: list[dict] = []
    summary_rows: list[dict] = []

    for label, size_bytes, path in test_files:
        print(f"Benchmarking memory for {path.name} ({label})...")
        data = path.read_bytes()

        schemes = [("ECDSA-P256", ecdsa_sign, ecdsa_verify, ecdsa_keys)]
        for name, _ in MLDSA_MODES:
            inst = mldsa_instances[name]
            schemes.append((name, inst.sign, inst.verify, mldsa_keys[name]))

        for alg_name, sign_fn, verify_fn, keys in schemes:
            sign_py_peaks: list[int] = []
            verify_py_peaks: list[int] = []
            sign_rss_deltas: list[int] = []
            verify_rss_deltas: list[int] = []
            max_rss_kb = 0
            signatures: list[bytes] = []

            # Sign with all 5 keys
            for key_idx in range(NUM_KEYS):
                _, sk = keys[key_idx]
                sig, py_peak, rss_before, rss_after, os_peak = measure_memory(sign_fn, sk, data)
                signatures.append(sig)
                sign_py_peaks.append(py_peak)
                sign_rss_deltas.append(rss_after - rss_before)
                max_rss_kb = max(max_rss_kb, rss_after, os_peak)
                raw_rows.append({
                    "file": label,
                    "size_bytes": size_bytes,
                    "algorithm": alg_name,
                    "operation": "sign",
                    "key_index": key_idx + 1,
                    "py_peak_bytes": py_peak,
                    "rss_before_kb": rss_before,
                    "rss_after_kb": rss_after,
                    "rss_delta_kb": rss_after - rss_before,
                    "os_peak_rss_kb": os_peak,
                    "valid": True,
                })

            # Verify with the same 5 public keys
            for key_idx in range(NUM_KEYS):
                pk, _ = keys[key_idx]
                ok, py_peak, rss_before, rss_after, os_peak = measure_memory(
                    verify_fn, pk, data, signatures[key_idx]
                )
                assert ok, f"{alg_name} verification failed on {label}, key #{key_idx + 1}"
                verify_py_peaks.append(py_peak)
                verify_rss_deltas.append(rss_after - rss_before)
                max_rss_kb = max(max_rss_kb, rss_after, os_peak)
                raw_rows.append({
                    "file": label,
                    "size_bytes": size_bytes,
                    "algorithm": alg_name,
                    "operation": "verify",
                    "key_index": key_idx + 1,
                    "py_peak_bytes": py_peak,
                    "rss_before_kb": rss_before,
                    "rss_after_kb": rss_after,
                    "rss_delta_kb": rss_after - rss_before,
                    "os_peak_rss_kb": os_peak,
                    "valid": ok,
                })

            summary_rows.append({
                "file": label,
                "size_bytes": size_bytes,
                "algorithm": alg_name,
                "sign_avg_py_peak_kb": statistics.mean(sign_py_peaks) / 1024,
                "verify_avg_py_peak_kb": statistics.mean(verify_py_peaks) / 1024,
                "sign_avg_rss_delta_kb": statistics.mean(sign_rss_deltas),
                "verify_avg_rss_delta_kb": statistics.mean(verify_rss_deltas),
                "max_os_rss_mb": max_rss_kb / 1024,
            })

        del data
        gc.collect()

    with open(RAW_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "file",
                "size_bytes",
                "algorithm",
                "operation",
                "key_index",
                "py_peak_bytes",
                "rss_before_kb",
                "rss_after_kb",
                "rss_delta_kb",
                "os_peak_rss_kb",
                "valid",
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
                "sign_avg_py_peak_kb",
                "verify_avg_py_peak_kb",
                "sign_avg_rss_delta_kb",
                "verify_avg_rss_delta_kb",
                "max_os_rss_mb",
            ],
        )
        writer.writeheader()
        writer.writerows(summary_rows)

    print("\nAverage Memory Usage Across 5 Keys:")
    header = (
        f"{'File':<7} | {'Algorithm':<11} | {'Sign PyPeak(KB)':>15} | "
        f"{'Vrfy PyPeak(KB)':>15} | {'OS Peak(MB)':>11}"
    )
    print(header)
    print("-" * len(header))
    for row in summary_rows:
        print(
            f"{row['file']:<7} | "
            f"{row['algorithm']:<11} | "
            f"{row['sign_avg_py_peak_kb']:>15,.2f} | "
            f"{row['verify_avg_py_peak_kb']:>15,.2f} | "
            f"{row['max_os_rss_mb']:>11,.2f}"
        )

    print(f"\nNote: tracemalloc captures Python heap allocations only; ECDSA via OpenSSL")
    print(f"allocates mostly in C. Check rss_delta_kb/max_os_rss_mb for OS-level footprint.")
    print(f"Saved raw measurements to: {RAW_CSV}")
    print(f"Saved summary averages to: {SUMMARY_CSV}")

