"""Regenerate article datasets and verify their exact bytes."""

import argparse
import csv
import gzip
import hashlib
import io
import json
from datetime import date
from fractions import Fraction as Q
from pathlib import Path

from zopfli.gzip import compress

from cyberrisk_engine import NOMINAL, ORIGINAL
from cyberrisk_engine.experiments import boundaries, factorial, grid, missing_cases, oracle_comparison, sensitivity
from cyberrisk_engine.policy import exact

ROOT = Path(__file__).resolve().parents[1] / "datasets"
GENERATION_DATE = "2026-12-01"
VERSION = "1.0.0"


def text(value):
    value = exact(value)
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")) if isinstance(value, (dict, list)) else value


def create(root, area, file, rows, fields, method, limitations, *, number=GENERATION_DATE,
           license_ref="CC0-1.0", provenance="Article V7, deterministic synthetic model"):
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=list(fields), lineterminator="\n")
    writer.writeheader()
    count = 0
    for row in rows:
        writer.writerow({key: text(row[key]) for key in fields})
        count += 1
    data = buffer.getvalue().encode("utf-8")
    blob = compress(data, numiterations=5) if file.endswith(".gz") else data
    target = root / area / file
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(blob)
    return {
        "name": file.removesuffix(".gz").removesuffix(".csv"),
        "file": file, "area": area, "version": VERSION,
        "generated_on": date.fromisoformat(number).isoformat(), "count": count,
        "sha256": hashlib.sha256(blob).hexdigest(), "schema": fields,
        "provenance": provenance, "method": method, "limitations": limitations,
        "license": license_ref,
    }


def grid_rows():
    for k, i, j, c, score, denominator, priority, alert in grid(ORIGINAL, (0, 1)):
        yield {"k": k, "e": Q(i, 100), "v": Q(j, 10), "c": c, "score": Q(score, denominator),
               "priority": priority, "alert": alert}


def sources():
    # Verified descriptive public values used by Article V7 §4.1.2.
    yield {"cve_id": "CVE-2021-44228", "cvss": "10", "cvss_version": "3.1", "kev": 1,
           "kev_added": "2021-12-10", "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
           "kev_url": "https://github.com/cisagov/kev-data",
           "observed_on": "2026-12-01"}


def write_all(root):
    manifest = []
    synthetic = "Synthetic design states. The measures do not model an empirical population."
    rational = "exact decimal or fraction"
    groups = sensitivity()
    specs = (
        ("base_grid.csv.gz", grid_rows(), {"k": "0/1", "e": rational, "v": rational, "c": "int",
         "score": rational, "priority": "str", "alert": "bool"}, "Algorithm 1 · complete article grid"),
        ("boundary_cases.csv", boundaries(), {"case": "str", "policy": "JSON", "analytic": "JSON",
         "envelope": "JSON", "grid": "JSON", "oracle": "JSON", "witness": "JSON",
         "witness_inputs": "JSON"}, "Algorithm 3 · six directional cases"),
        ("policy_configurations.csv", factorial()["cases"], {"policy": "JSON", "reachable": "JSON",
         "contradiction": "bool", "states": "int", "agrees": "bool"}, "Algorithm 2 · factorial grid comparison"),
        ("rational_oracle_cases.csv", oracle_comparison()["cases"], {"group": "str", "policy": "JSON",
         "agrees": "bool", "analytic": "JSON", "oracle": "JSON"}, "Algorithm 4 · Fourier–Motzkin regression"),
        ("missing_signal_cases.csv", (r for r in missing_cases() if r["missing_e"] or r["missing_v"]),
         {"k": "0/1", "e": "nullable rational", "v": "nullable rational", "c": "int",
          "missing_e": "bool", "missing_v": "bool", "low": rational, "high": rational,
          "ambiguous_priority": "bool", "indeterminate_alert": "bool"}, "Algorithm 1 · incomplete observable states"),
        ("weighted_coverage_results.csv", groups["weighted_coverage"], {"measure": "str", "threshold": rational,
          "total_mass": "int", "high_mass": "int", "coverage": rational}, "Algorithm 3 · six design measures"),
        ("robust_threshold_results.csv", ({"nominal_threshold": NOMINAL.high, **r} for r in groups["robustness"]),
         {"nominal_threshold": rational, "rho": rational, "L": rational, "B": rational,
          "reachable_interval": "nullable JSON", "positive_interval": "nullable JSON",
          "optimal_threshold": "nullable rational", "slack": "nullable rational"}, "Algorithms 3–4 · exact box parameter sweep"),
    )
    for filename, rows, fields, method in specs:
        manifest.append(create(root, "synthetic", filename, rows, fields, method, synthetic))
    manifest.append(create(root, "public", "public_cve_sample.csv", sources(),
                           {"cve_id": "str", "cvss": rational, "cvss_version": "str", "kev": "0/1",
                            "kev_added": "ISO date", "nvd_url": "URL", "kev_url": "URL", "observed_on": "ISO date"},
                           "Article §4.1.2 cross-checked against NVD and CISA KEV",
                           "One public reference record. EPSS and organizational inputs are absent.",
                           license_ref="NIST NVD public-domain notice and CISA KEV CC0-1.0; see datasets/README.md",
                           provenance="NIST NVD and CISA KEV"))
    folder = root / "metadata"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "manifest.json").write_text(json.dumps({"items": manifest}, ensure_ascii=False, indent=2) + "\n",
                                          encoding="utf-8", newline="\n")
    return manifest


def check(root):
    manifest = json.loads((root / "metadata" / "manifest.json").read_text(encoding="utf-8"))
    for item in manifest["items"]:
        filepath = root / item["area"] / item["file"]
        digest = hashlib.sha256(filepath.read_bytes()).hexdigest()
        if digest != item["sha256"]:
            raise SystemExit(f"SHA-256 mismatch: {item['file']}")
        opener = gzip.open if filepath.suffix == ".gz" else open
        with opener(filepath, "rt", encoding="utf-8", newline="") as contents:
            if sum(1 for _ in csv.DictReader(contents)) != item["count"]:
                raise SystemExit(f"Count mismatch: {item['file']}")
        print(f"{item['count']:7} {item['file']} {digest}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not args.check:
        write_all(args.output)
    check(args.output)


if __name__ == "__main__":
    main()
