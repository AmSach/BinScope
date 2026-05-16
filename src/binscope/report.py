"""Trust report generation."""

import json
import math
from dataclasses import dataclass
from typing import Optional

from .core import AnalysisResult, BinScope


@dataclass
class TrustScore:
    level: str  # HIGH, MEDIUM, LOW, UNKNOWN
    score: float  # 0-100
    factors: list[str]

    def to_dict(self) -> dict:
        return {"level": self.level, "score": self.score, "factors": self.factors}


class TrustReport:
    """Generate human-readable and JSON trust reports for binaries."""

    def __init__(self, result: AnalysisResult):
        self.result = result

    def compute_trust(self) -> TrustScore:
        score = 75.0  # base
        factors = []

        # Entropy scoring
        if self.result.entropy < 6.0:
            score += 10
            factors.append("Low entropy — typical compiled code")
        elif self.result.entropy > 7.5:
            score -= 20
            factors.append("High entropy — possible obfuscation")
        else:
            score += 5
            factors.append("Normal entropy range")

        # Suspicious indicators
        if self.result.suspicious:
            score -= 30
            for reason in self.result.suspicious_reasons:
                factors.append(f"SUSPICIOUS: {reason}")

        # Section analysis
        section_count = len(self.result.sections)
        if section_count == 0:
            score -= 10
            factors.append("No sections detected — raw binary or unknown format")
        elif section_count < 5:
            score -= 5
            factors.append(f"Few sections ({section_count}) — minimal binary or stripped")
        else:
            factors.append(f"Normal section count ({section_count})")

        # Symbol analysis
        export_count = len(self.result.exports)
        if export_count > 0:
            factors.append(f"{export_count} exported functions")
        if export_count > 50:
            score -= 5
            factors.append("Many exports — possible library")

        # Binary type
        if self.result.binary_type != "unknown":
            factors.append(f"Format: {self.result.binary_type}")
        else:
            score -= 10
            factors.append("Unknown binary format")

        # Size sanity check
        size_mb = self.result.size / (1024 * 1024)
        if size_mb > 500:
            score -= 15
            factors.append("Extremely large binary (>500MB)")
        elif size_mb > 100:
            score -= 5
            factors.append(f"Large binary ({size_mb:.1f}MB)")

        # Clamp score
        score = max(0.0, min(100.0, score))

        # Determine level
        if score >= 80:
            level = "HIGH"
        elif score >= 60:
            level = "MEDIUM"
        elif score >= 40:
            level = "LOW"
        else:
            level = "CRITICAL"

        return TrustScore(level=level, score=score, factors=factors)

    def format(self) -> str:
        """Format as human-readable text."""
        result = self.result
        trust = self.compute_trust()

        lines = [
            "=" * 50,
            "BinScope Trust Report",
            "=" * 50,
            f"File:       {result.file_path}",
            f"SHA256:     {result.sha256}",
            f"Size:       {result.size:,} bytes ({result.size / 1024:.1f} KB)",
            f"Type:       {result.binary_type}",
            f"Entropy:    {result.entropy:.4f}",
            "",
            f"Trust Score: {trust.level} ({trust.score:.0f}/100)",
        ]

        for factor in trust.factors:
            lines.append(f"  • {factor}")

        lines.append("")

        if result.sections:
            lines.append("Sections:")
            for s in result.sections:
                lines.append(f"  .{s.name:<12} {s.size:>8,} bytes  entropy={s.entropy:.2f}  [{s.flags}]")

        lines.append("")

        if result.exports:
            lines.append(f"Exports: {len(result.exports)} functions")
            for sym in result.exports[:20]:
                lines.append(f"  0x{sym.address:x}  {sym.name}")
            if len(result.exports) > 20:
                lines.append(f"  ... and {len(result.exports) - 20} more")

        if result.imports:
            lines.append(f"Imports: {len(result.imports)} symbols")
            for sym in result.imports[:20]:
                lines.append(f"  {sym.name}")
            if len(result.imports) > 20:
                lines.append(f"  ... and {len(result.imports) - 20} more")

        lines.append("")
        lines.append("=" * 50)

        return "\n".join(lines)

    def to_json(self) -> str:
        """Format as JSON."""
        result = self.result
        trust = self.compute_trust()

        return json.dumps({
            "file": result.file_path,
            "sha256": result.sha256,
            "size_bytes": result.size,
            "binary_type": result.binary_type,
            "entropy": round(result.entropy, 4),
            "trust": trust.to_dict(),
            "sections": [
                {
                    "name": s.name,
                    "size_bytes": s.size,
                    "entropy": round(s.entropy, 2),
                    "flags": s.flags,
                }
                for s in result.sections
            ],
            "exports": [
                {"name": s.name, "address": hex(s.address), "kind": s.kind}
                for s in result.exports
            ],
            "imports": [
                {"name": s.name, "address": hex(s.address) if s.address else None, "kind": s.kind}
                for s in result.imports
            ],
            "suspicious": result.suspicious,
            "suspicious_reasons": result.suspicious_reasons,
        }, indent=2)

    @property
    def summary(self) -> str:
        """Short summary for quick output."""
        trust = self.compute_trust()
        return f"{self.result.binary_type} | {self.result.size / 1024:.1f}KB | entropy={self.result.entropy:.2f} | Trust: {trust.level}"