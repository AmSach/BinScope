# BinScope: Verify AI-Generated Binaries Are Actually What They Claim

When an LLM generates C code and you compile it, how do you know the resulting binary actually came from that source? That's the problem BinScope solves.

## The Problem

LLMs are increasingly used to write code that gets compiled and deployed. But there's a gap:

1. You ask an LLM for a C library
2. It gives you code
3. You compile it
4. You ship the `.so` file

But what if the LLM subtly modified the code? What if a compromised context window injected extra behavior? What if the compilation environment itself was tampered with?

Traditional tools (checksums, signatures) verify integrity — but they don't verify **provenance**. A binary can be intact and still be wrong.

## What BinScope Does

BinScope is a binary analysis tool that gives you:

- **SHA256 hash** — the cryptographic fingerprint
- **Entropy profile** — detect compressed/encrypted payloads embedded in the binary
- **Section map** — .text, .data, .rodata with sizes and entropies
- **Symbol audit** — exported/imported functions
- **Trust score** — 0-100 with reasoning

### Quick Example

```bash
pip install binscope
binscope analyze ./my-awesome-lib.so
```

Output:
```
=== BinScope Report ===
File: ./my-awesome-lib.so
SHA256: a3f2e8...9c1d
Size: 245760 bytes (240.0 KB)
Type: ELF64 x86-64
Entropy: 6.8421 (normal .text section)

Sections:
  .text      188416  6.91 entropy  [RX]
  .data       32768  7.23 entropy  [RW]
  .rodata     16384  3.12 entropy  [R]
  .bss         8192  0.00 entropy  [RW]

Exports: 12 functions
Imports: 8 libraries, 24 symbols

Trust: HIGH (85/100)
```

### Comparing Binaries

```bash
binscope diff ./original ./post-modification
```

Shows you exactly what changed: size delta, entropy shift, symbol diff.

## How Entropy Detection Works

Shannon entropy measures information density. Normal compiled code has entropy around 6-7 bits/byte — predictable patterns in .text, zero-filled .bss.

Anomalies:
- **>7.5 entropy** — possible compressed/packed payload
- **>8.0 entropy** — likely encrypted section or obfuscated code
- **Non-zero .bss** — uninitialized data that should be zero

```python
import math
from collections import Counter

def calculate_entropy(data: bytes) -> float:
    counter = Counter(data)
    entropy = 0.0
    for count in counter.values():
        p = count / len(data)
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy
```

## Why This Matters for AI Code

When you use an LLM to generate security-critical code (auth, crypto, parsing):

1. **Input validation** — LLM might skip bounds checks under certain prompts
2. **Dependency injection** — subtle import substitution
3. **Compilation environment** — if the LLM recommends a compiler flag, could it be malicious?

BinScope doesn't replace trust in your LLM provider — it gives you **evidence**, not faith.

## Architecture

BinScope parses ELF, PE, and Mach-O formats natively in Python — no external dependencies for core analysis. Section headers, symbol tables, and string tables are all extracted with stdlib `struct`.

The trust score algorithm:
- Base: 75
- Low entropy (<6.0): +10
- High entropy (>7.5): -20
- Suspicious sections: -30
- Unknown format: -10
- Large binary (>500MB): -15

Final score clamped to [0, 100], mapped to HIGH/MEDIUM/LOW/CRITICAL.

## Installation

```bash
pip install binscope
# or from source
git clone https://github.com/AmSach/BinScope
cd BinScope && pip install -e .
```

## What's Next

Planned features:
- **YARA rule matching** — scan for known malicious patterns
- **BFV (Binary Firmware Verification)** — for embedded/IoT
- **SBOM generation** — attach Software Bill of Materials to binaries
- **LLM diff** — compare source code changes against binary diffs

## Get Started

```bash
binscope hash /usr/bin/ls --entropy
binscope report /path/to/your-binary --json > audit.json
```

Code is on [GitHub](https://github.com/AmSach/BinScope). Issues and PRs welcome.