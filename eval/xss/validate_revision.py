"""Read-only validation or one-time locking of an XSS dataset revision."""

import argparse
from pathlib import Path

from eval.common.validators.dataset import lock_dataset, validate_dataset


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", type=Path)
    parser.add_argument("--repo-root", type=Path, default=Path.cwd())
    parser.add_argument("--catalog", type=Path)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--locked", action="store_true")
    action.add_argument("--lock", action="store_true")
    args = parser.parse_args()
    try:
        if args.lock:
            if args.catalog is None:
                parser.error("--lock requires --catalog")
            report = lock_dataset(args.revision, args.repo_root, args.catalog)
        else:
            report = validate_dataset(
                args.revision,
                args.repo_root,
                catalog_path=args.catalog,
                require_locked=args.locked,
            )
    except (OSError, ValueError) as exc:
        print(f"FAIL: {exc}")
        return 1
    for warning in report.warnings:
        print(f"WARNING: {warning}")
    for error in report.errors:
        print(f"ERROR: {error}")
    if report.valid:
        print(f"PASS: {report.case_count} cases, {report.input_count} inputs")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
