"""Core binary analysis engine."""

import hashlib
import os
import struct
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class SectionInfo:
    name: str
    size: int
    entropy: float
    flags: str


@dataclass
class SymbolInfo:
    name: str
    address: int
    kind: str


@dataclass
class AnalysisResult:
    file_path: str
    sha256: str
    size: int
    binary_type: str
    entropy: float
    sections: list[SectionInfo]
    exports: list[SymbolInfo]
    imports: list[SymbolInfo]
    suspicious: bool
    suspicious_reasons: list[str] = field(default_factory=list)


class BinScope:
    """Analyze compiled binaries for authenticity and integrity."""

    # Entropy thresholds
    HIGH_ENTROPY = 7.5
    SUSPICIOUS_ENTROPY = 8.0
    LOW_ENTROPY = 2.0

    def __init__(self, binary_path: str):
        if not os.path.exists(binary_path):
            raise FileNotFoundError(f"Binary not found: {binary_path}")
        self.path = binary_path
        self._data: Optional[bytes] = None

    def _read(self) -> bytes:
        if self._data is None:
            with open(self.path, "rb") as f:
                self._data = f.read()
        return self._data

    def sha256(self) -> str:
        """Compute SHA256 of the binary."""
        h = hashlib.sha256()
        h.update(self._read())
        return h.hexdigest()

    def calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data."""
        if not data:
            return 0.0
        from collections import Counter
        counter = Counter(data)
        length = len(data)
        entropy = 0.0
        for count in counter.values():
            p = count / length
            if p > 0:
                entropy -= p * (p ** 0.5 if p > 0 else 0)  # simplified
        # Shannon entropy formula
        entropy = 0.0
        for count in counter.values():
            p = count / length
            if p > 0:
                import math
                entropy -= p * math.log2(p)
        return entropy

    def detect_type(self, data: bytes) -> str:
        """Detect binary format."""
        if len(data) < 4:
            return "unknown"
        # ELF
        if data[:4] == b'\x7fELF':
            arch = data[4]
            if arch == 1:
                return "ELF32"
            elif arch == 2:
                return "ELF64"
        # PE/COFF
        if data[:2] == b'MZ':
            return "PE32" if data[0x40:0x44] == b'\x4c\x01' else "PE64"
        # Mach-O
        if data[:4] in (b'\xfe\xed\xfa\xce', b'\xfe\xed\xfa\xcf',
                         b'\xce\xfa\xed\xfe', b'\xcf\xfa\xed\xfe'):
            return "Mach-O"
        # raw binary
        return "raw"

    def parse_elf_sections(self, data: bytes) -> list[SectionInfo]:
        """Parse ELF section headers."""
        sections = []
        try:
            # ELF header
            e_type = struct.unpack("<H", data[0x10:0x12])[0]
            e_shoff = struct.unpack("<Q", data[0x28:0x30])[0]
            e_shentsize = struct.unpack("<H", data[0x3a:0x3c])[0]
            e_shnum = struct.unpack("<H", data[0x38:0x3a])[0]

            # String table section
            shstrndx = struct.unpack("<H", data[0x3c:0x3e])[0]
            str_off = e_shoff + shstrndx * e_shentsize
            str_sh_offset = struct.unpack("<Q", data[str_off+0x18:str_off+0x20])[0]
            str_sh_size = struct.unpack("<Q", data[str_off+0x20:str_off+0x28])[0]
            str_table = data[str_sh_offset:str_sh_offset+str_sh_size]

            for i in range(e_shnum):
                off = e_shoff + i * e_shentsize
                sh_name = struct.unpack("<I", data[off:off+4])[0]
                sh_type = struct.unpack("<I", data[off+4:off+8])[0]
                sh_offset = struct.unpack("<Q", data[off+0x18:off+0x20])[0]
                sh_size = struct.unpack("<Q", data[off+0x20:off+0x28])[0]
                sh_flags = struct.unpack("<Q", data[off+0x08:off+0x10])[0]

                # Get section name
                name_end = str_table.find(b'\x00', sh_name)
                name = str_table[sh_name:name_end].decode('utf-8', errors='replace') if sh_name < len(str_table) else ""

                # Calculate entropy of section
                sec_data = data[sh_offset:sh_offset+sh_size] if sh_offset + sh_size <= len(data) else b''
                entropy = self.calculate_entropy(sec_data)

                # Flags
                flags = ""
                if sh_flags & 0x4:
                    flags += "R"
                if sh_flags & 0x2:
                    flags += "W"
                if sh_flags & 0x1:
                    flags += "X"

                sections.append(SectionInfo(name=name, size=sh_size, entropy=entropy, flags=flags))
        except Exception:
            pass
        return sections

    def extract_elf_symbols(self, data: bytes) -> tuple[list[SymbolInfo], list[SymbolInfo]]:
        """Extract symbols from ELF."""
        exports = []
        imports = []
        try:
            e_shoff = struct.unpack("<Q", data[0x28:0x30])[0]
            e_shentsize = struct.unpack("<H", data[0x3a:0x3c])[0]
            e_shnum = struct.unpack("<H", data[0x38:0x3a])[0]

            symtab_idx = None
            strtab_idx = None
            for i in range(e_shnum):
                off = e_shoff + i * e_shentsize
                sh_type = struct.unpack("<I", data[off+4:off+8])[0]
                if sh_type == 2:  # SHT_SYMTAB
                    symtab_idx = i
                elif sh_type == 3:  # SHT_STRTAB
                    if symtab_idx is not None:
                        strtab_idx = i

            if symtab_idx is None or strtab_idx is None:
                return exports, imports

            sym_off = struct.unpack("<Q", data[e_shoff + symtab_idx*e_shentsize + 0x18:e_shoff + symtab_idx*e_shentsize + 0x20])[0]
            sym_size = struct.unpack("<Q", data[e_shoff + symtab_idx*e_shentsize + 0x20:e_shoff + symtab_idx*e_shentsize + 0x28])[0]
            str_off = struct.unpack("<Q", data[e_shoff + strtab_idx*e_shentsize + 0x18:e_shoff + strtab_idx*e_shentsize + 0x20])[0]
            str_size = struct.unpack("<Q", data[e_shoff + strtab_idx*e_shentsize + 0x20:e_shoff + strtab_idx*e_shentsize + 0x28])[0]

            str_table = data[str_off:str_off+str_size] if str_off + str_size <= len(data) else b''
            sym_entry_size = 24 if len(data) > 0x30 and data[0x04] == 1 else 24

            for i in range(0, sym_size, sym_entry_size):
                if i + sym_entry_size > len(data):
                    break
                st_name = struct.unpack("<I", data[sym_off+i:sym_off+i+4])[0]
                st_info = data[sym_off+i+4]
                st_value = struct.unpack("<Q", data[sym_off+i+8:sym_off+i+16])[0]
                kind = st_info & 0xf
                bind = st_info >> 4

                name = ""
                if st_name < len(str_table):
                    end = str_table.find(b'\x00', st_name)
                    name = str_table[st_name:end].decode('utf-8', errors='replace')

                if name:
                    if kind == 2:  # STT_FUNC
                        exports.append(SymbolInfo(name=name, address=st_value, kind="function"))
                    elif kind == 0 and bind == 1:  # STB_GLOBAL + no type
                        imports.append(SymbolInfo(name=name, address=st_value, kind="undefined"))
        except Exception:
            pass
        return exports, imports

    def analyze(self) -> AnalysisResult:
        """Full analysis of the binary."""
        data = self._read()
        binary_type = self.detect_type(data)
        overall_entropy = self.calculate_entropy(data)

        sections = []
        exports = []
        imports = []
        suspicious_reasons = []

        if binary_type.startswith("ELF"):
            sections = self.parse_elf_sections(data)
            exports, imports = self.extract_elf_symbols(data)

        # Check for suspicious entropy
        if overall_entropy > self.SUSPICIOUS_ENTROPY:
            suspicious_reasons.append(f"Very high entropy ({overall_entropy:.2f}) — possible encrypted/packed payload")

        # Check for low entropy (.bss should be near 0)
        zero_sections = [s for s in sections if s.name == '.bss' and s.entropy < 0.1]
        if not zero_sections and any(s.name == '.bss' for s in sections):
            suspicious_reasons.append(".bss section has non-zero entropy — possible uninitialized data leak")

        # Check for suspicious section names
        SUSPICIOUS_NAMES = ['.note', '.comment', '.debug']
        for s in sections:
            if s.entropy > self.HIGH_ENTROPY and s.size > 1024:
                if not any(s.name.startswith(prefix) for prefix in SUSPICIOUS_NAMES):
                    suspicious_reasons.append(f"Section .{s.name} has high entropy ({s.entropy:.2f}) with size {s.size}")

        suspicious = len(suspicious_reasons) > 0

        return AnalysisResult(
            file_path=self.path,
            sha256=self.sha256(),
            size=len(data),
            binary_type=binary_type,
            entropy=overall_entropy,
            sections=sections,
            exports=exports,
            imports=imports,
            suspicious=suspicious,
            suspicious_reasons=suspicious_reasons,
        )

    def trust_report(self) -> "TrustReport":
        """Generate trust report."""
        from .report import TrustReport
        result = self.analyze()
        return TrustReport(result)