"""Dump per-rule conversion digests for the differential pySigma audit.

Used by ``dev/diff_pysigma.sh``: two Python environments, one per pySigma
line, each dump this script's output; the digests are then diffed. Rule
metadata is excluded because pySigma >= 2.0 sanitizes it (see
``docs/limitations.md``), so only query and structural output is compared.

Usage: python dev/diff_pysigma.py <sigma-checkout> > digests.tsv
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import yaml
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError, SigmaFeatureNotSupportedByBackendError

from sigma.backends.victorialogs import VictoriaLogsBackend
from sigma.pipelines.victorialogs import pipelines

CATEGORIES = [
    "linux",
    "network",
    "web",
    "application",
    "category",
    "macos",
    "windows",
    "cloud",
    "identity",
]
FORMATS = ("default", "vmalert", "grafana_alerting")


def strip_metadata(value: object) -> object:
    """Drop description fields so pySigma's metadata sanitization is ignored."""
    if isinstance(value, list):
        return [strip_metadata(item) for item in value]
    if isinstance(value, dict):
        return {key: strip_metadata(item) for key, item in value.items() if key != "description"}
    return value


def is_correlation_rule(path: Path) -> bool:
    text = path.read_text()
    return "\ncorrelation:" in text or text.lstrip().startswith("correlation:")


def main() -> None:
    corpus = Path(sys.argv[1]) / "rules"
    backend = VictoriaLogsBackend()
    sources = {"none": None, **{name: fn() for name, fn in pipelines.items()}}

    files = sorted(
        path
        for category in CATEGORIES
        if (corpus / category).is_dir()
        for path in (corpus / category).rglob("*.yml")
    )
    for path in files:
        if is_correlation_rule(path):
            continue
        try:
            collection = SigmaCollection.from_yaml(path.read_text())
        except (yaml.YAMLError, SigmaError):
            continue

        for pipeline_name, pipeline in sources.items():
            try:
                processed = collection if pipeline is None else pipeline.apply(collection)
            except Exception as exc:
                print(
                    f"{path.relative_to(corpus)}|{pipeline_name}|-\t"
                    f"pipeline_error\t{type(exc).__name__}"
                )
                continue

            for output_format in FORMATS:
                key = f"{path.relative_to(corpus)}|{pipeline_name}|{output_format}"
                try:
                    converted = backend.convert(
                        processed,
                        output_format=None if output_format == "default" else output_format,
                    )
                except SigmaFeatureNotSupportedByBackendError as exc:
                    print(f"{key}\tunsupported\t{type(exc).__name__}")
                    continue
                except NotImplementedError:
                    print(f"{key}\tunsupported\tNotImplementedError")
                    continue
                except SigmaError as exc:
                    print(f"{key}\tsigma_error\t{type(exc).__name__}")
                    continue
                except Exception as exc:
                    print(f"{key}\tbug\t{type(exc).__name__}: {exc}")
                    continue

                queries = converted if isinstance(converted, list) else [converted]
                if output_format == "default":
                    payload: object = queries
                else:
                    payload = [strip_metadata(yaml.safe_load(query)) for query in queries]
                digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[
                    :12
                ]
                print(f"{key}\tok\t{digest}")


if __name__ == "__main__":
    main()
