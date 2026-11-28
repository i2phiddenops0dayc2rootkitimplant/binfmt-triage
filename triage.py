#!/usr/bin/env python3
"""Static triage CLI for ELF and PE files."""

import argparse
import sys
from pathlib import Path

from triage import __version__
from triage.core import analyze_file
from triage.errors import MalformedFileError, PathEscapeError, TriageError, UsageError, UnsupportedFormatError
from triage.paths import ensure_within
from triage.report import to_json, to_markdown


def build_parser():
    parser = argparse.ArgumentParser(
        prog="triage.py",
        description="Inspect an ELF or PE file without executing it.",
    )
    parser.add_argument("file", help="file to inspect; must resolve inside --root")
    parser.add_argument(
        "--root",
        required=True,
        metavar="DIR",
        help="directory that bounds every file path used by this command",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="report format (default: json)",
    )
    parser.add_argument(
        "--output",
        default="-",
        metavar="PATH",
        help="write the report here, or '-' for stdout (default: stdout)",
    )
    parser.add_argument(
        "--min-string-length",
        type=int,
        default=6,
        metavar="N",
        help="shortest printable run to count (default: 6)",
    )
    parser.add_argument(
        "--max-items",
        type=int,
        default=25,
        metavar="N",
        help="maximum symbols, imports, and string samples to emit (default: 25)",
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.min_string_length < 3:
        parser.error("--min-string-length must be at least 3")
    if args.max_items < 1:
        parser.error("--max-items must be at least 1")

    try:
        source = ensure_within(args.root, args.file, kind="file")
        report = analyze_file(
            source,
            min_string_length=args.min_string_length,
            max_items=args.max_items,
        )
        rendered = to_markdown(report) if args.format == "markdown" else to_json(report)
        if args.output == "-":
            sys.stdout.write(rendered)
        else:
            target = ensure_within(args.root, args.output, must_exist=False, kind="file")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(rendered, encoding="utf-8")
            sys.stdout.write("Wrote %s\n" % target.name)
        return 0
    except (PathEscapeError, UsageError) as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 2
    except (UnsupportedFormatError, MalformedFileError, TriageError) as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
