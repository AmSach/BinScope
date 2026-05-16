"""Command-line interface for BinScope."""

import argparse
import sys
from pathlib import Path

from binscope import BinScope
from binscope.report import TrustReport


def cmd_analyze(args):
    scope = BinScope(args.binary)
    result = scope.analyze()
    trust = TrustReport(result)
    print(trust.format())
    return 0


def cmd_hash(args):
    scope = BinScope(args.binary)
    result = scope.analyze()
    print(f"SHA256: {result.sha256}")
    print(f"Size:   {result.size:,} bytes")
    if args.entropy:
        print(f"Entropy: {result.entropy:.4f}")
    return 0


def cmd_diff(args):
    scope1 = BinScope(args.binary1)
    scope2 = BinScope(args.binary2)
    r1 = scope1.analyze()
    r2 = scope2.analyze()

    print(f"=== Diff: {Path(args.binary1).name} vs {Path(args.binary2).name} ===")
    print(f"  SHA256:    {r1.sha256[:16]}... vs {r2.sha256[:16]}...")
    print(f"  Size:     {r1.size:,} vs {r2.size:,} ({r2.size - r1.size:+,} bytes)")
    print(f"  Entropy:  {r1.entropy:.4f} vs {r2.entropy:.4f} ({r2.entropy - r1.entropy:+.4f})")
    print(f"  Type:     {r1.binary_type} vs {r2.binary_type}")

    if r1.sha256 == r2.sha256:
        print("  IDENTICAL — no changes")
    return 0


def cmd_report(args):
    scope = BinScope(args.binary)
    result = scope.analyze()
    trust = TrustReport(result)
    if args.json:
        print(trust.to_json())
    else:
        print(trust.format())
    return 0


def cmd_sections(args):
    scope = BinScope(args.binary)
    result = scope.analyze()
    print(f"=== Sections: {args.binary} ===")
    for s in result.sections:
        pct = s.size / result.size * 100 if result.size > 0 else 0
        print(f"  .{s.name:<12} {s.size:>8,} bytes ({pct:5.1f}%)  entropy={s.entropy:.2f}  [{s.flags}]")
    return 0


def cmd_symbols(args):
    scope = BinScope(args.binary)
    result = scope.analyze()
    print(f"=== Symbols: {args.binary} ===")
    if result.exports:
        print(f"\nExports ({len(result.exports)}):")
        for s in result.exports:
            print(f"  {s.name} @ 0x{s.address:x}")
    if result.imports:
        print(f"\nImports ({len(result.imports)}):")
        for s in result.imports:
            print(f"  {s.name}")
    if not result.exports and not result.imports:
        print("  No symbols extracted (binary may be stripped)")
    return 0


def main():
    parser = argparse.ArgumentParser(
        prog="binscope",
        description="Binary Scope Analyzer — verify compiled binaries from LLM source",
    )
    sub = parser.add_subparsers(dest="command")

    # analyze
    p_analyze = sub.add_parser("analyze", help="Full binary analysis")
    p_analyze.add_argument("binary", help="Path to binary")
    p_analyze.set_defaults(func=cmd_analyze)

    # hash
    p_hash = sub.add_parser("hash", help="Quick hash + optional entropy")
    p_hash.add_argument("binary", help="Path to binary")
    p_hash.add_argument("--entropy", action="store_true", help="Show entropy")
    p_hash.set_defaults(func=cmd_hash)

    # diff
    p_diff = sub.add_parser("diff", help="Compare two binaries")
    p_diff.add_argument("binary1", help="Original binary")
    p_diff.add_argument("binary2", help="Modified binary")
    p_diff.set_defaults(func=cmd_diff)

    # report
    p_report = sub.add_parser("report", help="Generate trust report")
    p_report.add_argument("binary", help="Path to binary")
    p_report.add_argument("--json", action="store_true", help="JSON output")
    p_report.set_defaults(func=cmd_report)

    # sections
    p_sections = sub.add_parser("sections", help="Show section map")
    p_sections.add_argument("binary", help="Path to binary")
    p_sections.set_defaults(func=cmd_sections)

    # symbols
    p_symbols = sub.add_parser("symbols", help="Show exported/imported symbols")
    p_symbols.add_argument("binary", help="Path to binary")
    p_symbols.set_defaults(func=cmd_symbols)

    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        return 1

    try:
        return args.func(args)
    except FileNotFoundError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())