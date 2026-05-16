# BinScope — Binary Scope Analyzer for LLM Outputs

**Verify, profile, and trust-check compiled binaries from AI-generated source code.**

When you compile code from an LLM, how do you know the binary is actually derived from that source? BinScope provides cryptographic evidence, entropy profiling, and structural analysis to verify binary authenticity and detect injected/malicious artifacts.

## Features

- **SHA256 hashing** — provenance chain from source → object → binary
- **Entropy profiling** — detect embedded payloads, compressed sections, obfuscation
- **Section analysis** — map .text, .data, .rodata, .bss with sizes and entropies
- **Symbol extraction** — exported functions and imported symbols
- **Diff mode** — compare two binaries (pre/post modification)
- **Trust report** — JSON summary of all findings

## Installation

```bash
pip install binscope
# or from source
pip install -e .
```

## Usage

```bash
# Full analysis
binscope analyze ./mybinary

# Quick hash + entropy only
binscope hash ./mybinary --entropy

# Compare two binaries
binscope diff ./original ./modified

# Trust report (JSON)
binscope report ./mybinary --json

# Section map
binscope sections ./mybinary

# Symbol audit
binscope symbols ./mybinary
```

## Examples

```python
from binscope import BinScope

scope = BinScope("path/to/binary")
result = scope.analyze()

print(f"SHA256: {result.sha256}")
print(f"Entropy: {result.entropy:.4f}")
print(f"Suspicious: {result.suspicious}")

# Full report
report = scope.trust_report()
print(report.summary)
```

## Output Format

```
=== BinScope Report ===
File: ./mybinary
SHA256: a3f2...9c1d
Size: 245760 bytes (240.0 KB)
Type: ELF64 x86-64
Entropy: 6.8421 (normal .text section)

Sections:
  .text   188416  6.91 entropy  [RX]
  .data    32768  7.23 entropy  [RW]
  .rodata  16384  3.12 entropy  [R]
  .bss      8192  0.00 entropy  [RW]

Exports: 12 functions
Imports: 8 libraries, 24 symbols

Trust: HIGH
```

## When to Use

- You compiled LLM-generated C/C++ and want to verify the binary
- Suspect an AI code snippet injected extra behavior
- Comparing original GCC output vs LLM-modified builds
- Auditing dependency-substituted binaries

## Requirements

- Python 3.10+
- No external dependencies (stdlib only)
- Optional: `xxd` for hexdump features

## License

MIT