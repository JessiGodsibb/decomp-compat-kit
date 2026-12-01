#!/usr/bin/env python3
"""cw_verify.py — the judged CodeWarrior lane: compile C with mwccps2, compare with the original bytes.

verify_decomp.py and match_kit.py judge SCE ee-gcc code. A Metrowerks CodeWarrior title
(Silent Hill 2, Yakuza, Wild Arms 4: `.comment` MW MIPS C Compiler, `sq` callee saves) had
no judge: its functions could be compiled (cw_run.py) and looked at, never ruled on. This
is the judge, with the same rule as the ee-gcc lanes: the tool compiles, the tool compares,
and nobody's "it looks the same" counts.

  cw_verify.py check   FILE.c ...        every function the files define, one verdict each
  cw_verify.py sweep   FILE.c            the same files under every --tools x --flags
                                         combination: which release and options reproduce
                                         a seed set (the compile contract of a new title)
  cw_verify.py init    NAME [--forms N] [--author A] [--sandbox DIR] [--seed FILE.c]
  cw_verify.py form    SANDBOX "one changed hypothesis"     compile, judge NAME, charge a form
  cw_verify.py verdict SANDBOX           final machine verdict (JSON); charges nothing
  cw_verify.py best    SANDBOX           restore the lowest-diff form
  cw_verify.py disasm  NAME [--range A:B]   the card, then the original with calls and $gp data named
  cw_verify.py data    ADDR [--span N]   absolute data near ADDR: struct bases, members, who touches them
                                         (A:B are byte offsets from the function's first instruction)
  cw_verify.py self-test                 object reader, relocation and verdict checks; no compiler needed

What is compared. A CodeWarrior object holds one `.text` section per function with REL
relocations. Each function is placed at the address its name has in the symbol table (a
`name,0xVA,size` list, the kit's symbols.csv, or a name that spells its address:
`func_00144400`, `FUN_...`, `D_0044E0F0`, `DAT_...`), every relocated field is filled in from
the same table, and the words are compared with the original's. A field whose symbol the
table does not know is masked on both sides and counted, and the address the original holds
there is reported (`harvest`): with --addresses FILE those go into a per-game address file,
where one name may only ever have one address. A second function that needs the same name
somewhere else is DIFFERENT, not a match. String literals and other initialised local data
need no name: the original must hold the object's bytes at the address it encodes.

Verdicts.  IDENTICAL        every word equal, every relocation resolved (Tier A)
           IDENTICAL-MASKED  every word equal with N fields masked: a lead until the names
                             are in the table (Tier B; never written to a ledger)
           REORDER           same instructions, another order: statement or declaration order
           REGISTERS         same operations, other registers: declaration order or a type
           IMMEDIATE         same instructions, other constants or offsets
           SIZE_DIFF         longer or shorter than the original
           DIFFERENT         anything else
           NOT_COMPILED      the compiler's message is shown
           NO_ADDRESS        the table has no address for the function's name
A match whose C breaks a rule (inline asm, `asm` functions, `__I_` intrinsics, a `#pragma`
beside the function, offset casts, placeholder names, goto, register pinning) is CHEAT.
Options that change code belong in the contract (--flags, --pragma), where every function
of the title shares them, never next to one function.

The loop (`init`, `form`) keeps match_kit's discipline: one hypothesis per form, a form
ceiling, a NO PROGRESS stop after K charged forms without a lower diff_words, records the
worker cannot edit into a match. `form` exits 0 judged, 2 at the ceiling or NO PROGRESS,
3 on a tooling failure (no runner, no compiler).

Contract (what must be the same for every function of a title): --tools DIR (mwccps2.exe;
default $CW_TOOLS or ~/cwps2/3.04), --flags "-O4,p ...", --prefix FILE (a prefix header,
copied with a PRAGMA_PS2.h beside it; default DIR/PS2_Support/PREFIX_PS2.h when present),
--pragma "divbyzerocheck on" (repeatable; written after the prefix), --as-of YYYY-MM-DD
(cw_run.py's clock, for a license that has expired), -I DIR. --contract FILE.json holds the
same keys; a decomp-target/1 manifest (--target or DECOMP_TARGET) may carry it as a contract
with `"kind": "mwccps2"` and supplies the image (units), the symbol table and the ledger.

Image: --image FILE is an ELF, a Metrowerks MWo overlay record, or a flat image with --base.
`_gp` comes from --gp, the table's `_gp` row, or the ELF's .reginfo; an overlay is linked
against the root program's, so pass --gp (or a table that has it) for one.

Exit (check): 0 every judged function IDENTICAL or IDENTICAL-MASKED, 1 otherwise, 2 tooling.
"""
from __future__ import annotations

import argparse
import collections
import csv
import difflib
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
E = "<"
R_32, R_26, R_HI16, R_LO16, R_GPREL16, R_LITERAL = 2, 4, 5, 6, 7, 8
RELOC_NAME = {R_32: "R_MIPS_32", R_26: "R_MIPS_26", R_HI16: "HI16", R_LO16: "LO16", R_GPREL16: "GPREL16", R_LITERAL: "LITERAL"}
FIELD = {R_26: 0x03FFFFFF, R_HI16: 0xFFFF, R_LO16: 0xFFFF, R_GPREL16: 0xFFFF, R_LITERAL: 0xFFFF, R_32: 0xFFFFFFFF}
STT_OBJECT, STT_FUNC, STT_SECTION = 1, 2, 3
SHT_REL, SHT_RELA, SHT_NOBITS, SHF_EXEC = 9, 4, 8, 4
AUTO_NAME = re.compile(r"^(?:func|FUN|sub|fn|D|DAT|jtbl|lbl|L|PTR)_([0-9A-Fa-f]{6,8})$")
GOOD = ("IDENTICAL", "IDENTICAL-MASKED")
NO_PROGRESS_DEFAULT = 4
SANDBOXES = Path(os.environ.get("CW_SANDBOXES", Path.home() / ".cache" / "decomp-match-cw")).expanduser()
DEFAULT_SWEEP = ("-O2", "-O3", "-O4", "-O4,p", "-O4,s")


def s16(v: int) -> int:
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def sha256_file(p) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


# ------------------------------------------------------------------ original


class Original:
    """The original image: bytes at an address, and the `_gp` an ELF records."""

    def __init__(self, path: Path, base=None):
        d = Path(path).read_bytes()
        self.path, self.name, self.gp = Path(path), Path(path).name, None
        self.segments = []
        if d[:3] == b"MWo" and len(d) >= 0x40:
            load, = struct.unpack_from(E + "I", d, 8)
            self.segments.append((load, d))
        elif d[:4] == b"\x7fELF":
            phoff, shoff = struct.unpack_from(E + "II", d, 0x1C)
            phent, phnum, shent, shnum, shstrndx = struct.unpack_from(E + "HHHHH", d, 0x2A)
            for k in range(phnum):
                typ, off, va, _pa, filesz = struct.unpack_from(E + "5I", d, phoff + k * phent)
                if typ == 1 and filesz:
                    self.segments.append((va, d[off:off + filesz]))
            if shoff and shnum and shstrndx < shnum and shoff + shnum * shent <= len(d):
                secs = [struct.unpack_from(E + "10I", d, shoff + i * shent) for i in range(shnum)]
                for s in secs:
                    b = secs[shstrndx][4] + s[0]
                    if d[b:b + 9] == b".reginfo\0" and s[5] >= 24:
                        self.gp = struct.unpack_from(E + "I", d, s[4] + 20)[0] or None
        elif base is not None:
            self.segments.append((base, d))
        else:
            raise ValueError(f"{path}: not an ELF or an MWo record; give --base for a flat image")
        if not self.segments:
            raise ValueError(f"{path}: no file-backed bytes")

    def read(self, va: int, n: int):
        for sva, blob in self.segments:
            if sva <= va and va + n <= sva + len(blob):
                return blob[va - sva:va - sva + n]
        return None

    def words(self, va: int, n: int):
        b = self.read(va, n * 4)
        return list(struct.unpack(E + f"{n}I", b)) if b is not None else None


# -------------------------------------------------------------------- symbols


class Table:
    """name -> (va, size). Rows from the kit's symbols.csv or `name,va,size` lines, plus an
    address file (`name,0xVA` lines that harvesting maintains) and `@addr NAME 0xVA`
    annotations of the source. A name that spells its address needs no row."""

    def __init__(self):
        self.by_name: dict = {}
        self.by_va: dict = {}
        self.gp = None
        self.conflicts: list = []

    def add(self, name, va, size=0, source="table"):
        old = self.by_name.get(name)
        if old and old[0] != va:
            self.conflicts.append((name, old[0], va, source))
            return False
        if not old or (size and not old[1]):
            self.by_name[name] = (va, size)
        if size or va not in self.by_va:
            self.by_va[va] = (name, size)
        if name == "_gp":
            self.gp = va
        return True

    def load(self, path: Path, binary=None):
        text = Path(path).read_text()
        first = text.split("\n", 1)[0]
        if first.startswith("binary,"):
            rows = list(csv.DictReader(text.splitlines()))
            mine = [r for r in rows if not binary or r["binary"] == binary] or rows
            for r in mine:
                if r["name"]:
                    self.add(r["name"], int(r["va"], 16), int(r["size"] or 0), "symbols")
        else:
            for line in text.splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                m = re.match(r"^\s*(\S+)\s*=\s*(0x[0-9A-Fa-f]+)\s*;\s*(?://.*size:(0x[0-9A-Fa-f]+))?", line)
                if m:                                  # splat form
                    self.add(m.group(1), int(m.group(2), 16), int(m.group(3) or "0", 16), "symbols")
                    continue
                parts = [x.strip() for x in line.split(",")]
                if len(parts) >= 2:
                    self.add(parts[0], int(parts[1], 0), int(parts[2], 0) if len(parts) > 2 and parts[2] else 0, "symbols")

    def value(self, name: str):
        if name in self.by_name:
            return self.by_name[name][0]
        m = AUTO_NAME.match(name)
        return int(m.group(1), 16) if m else None

    def size_at(self, va: int) -> int:
        return self.by_va.get(va, (None, 0))[1]

    def name_at(self, va: int):
        return self.by_va.get(va, (None, 0))[0]

    def containing(self, va: int, reach: int = 0x1000, unsized_reach: int = 0x40):
        """'name+0xOFF' for an unnamed address inside (or just above) a named data object:
        a sized object when VA falls inside it; for an address-file name (no size) the
        nearest one below within UNSIZED_REACH, marked with '?' (the object's extent is
        unknown; wave-4 workers found guesses 0x100+ above a name were separate objects).
        Functions (names spelling a code address, or sized rows below 0x400000 that are
        code) are not data and never contain anything here."""
        import bisect
        if not hasattr(self, "_sorted") or self._sorted_n != len(self.by_va):
            self._sorted = sorted(self.by_va)
            self._sorted_n = len(self.by_va)
        k = bisect.bisect_right(self._sorted, va) - 1
        while k >= 0:
            base = self._sorted[k]
            if va - base > reach:
                return None
            name, size = self.by_va[base]
            if base != va and name and not AUTO_NAME.match(name) and name != "_gp":
                if size and base + size > va:
                    return f"{name}+{va - base:#x}"
                if not size:
                    return f"{name}+{va - base:#x}?" if va - base <= unsized_reach else None
            if base != va and size and base + size <= va and name and not AUTO_NAME.match(name):
                return None                       # past the end of a sized object: not inside anything named
            k -= 1
        return None


def annotations(text: str) -> dict:
    return {m.group(1): int(m.group(2), 16) for m in re.finditer(r"@addr\s+([A-Za-z_.$@][\w.$@]*)\s+(0x[0-9A-Fa-f]+)", text)}


# --------------------------------------------------------------------- object


class Obj:
    """A relocatable ELF as mwccps2 writes it: one executable section per function, REL
    (or RELA) relocations per section, locals named `@N` for literals."""

    def __init__(self, data: bytes):
        if data[:4] != b"\x7fELF" or struct.unpack_from(E + "H", data, 16)[0] != 1:
            raise ValueError("not a relocatable ELF object")
        self.d = data
        shoff, = struct.unpack_from(E + "I", data, 0x20)
        shent, shnum, shstrndx = struct.unpack_from(E + "HHH", data, 0x2E)
        keys = ("nameoff", "typ", "flags", "addr", "off", "size", "link", "info", "align", "entsz")
        self.secs = [dict(zip(keys, struct.unpack_from(E + "10I", data, shoff + i * shent))) for i in range(shnum)]
        tab = self.secs[shstrndx]["off"]
        for s in self.secs:
            b = tab + s["nameoff"]
            s["name"] = data[b:data.index(b"\0", b)].decode("latin1")
        self.syms = []
        for s in self.secs:
            if s["typ"] == 2:
                strtab = self.secs[s["link"]]["off"]
                for k in range(s["size"] // 16):
                    no, val, size, info, _other, shndx = struct.unpack_from(E + "IIIBBH", data, s["off"] + k * 16)
                    b = strtab + no
                    self.syms.append(dict(name=data[b:data.index(b"\0", b)].decode("latin1"), value=val, size=size,
                                          type=info & 15, bind=info >> 4, shndx=shndx))
        self.relocs = collections.defaultdict(list)          # section index -> [(offset, type, symbol index, addend|None)]
        for s in self.secs:
            if s["typ"] in (SHT_REL, SHT_RELA):
                es = 8 if s["typ"] == SHT_REL else 12
                for k in range(s["size"] // es):
                    off, info = struct.unpack_from(E + "II", data, s["off"] + k * es)
                    add = struct.unpack_from(E + "i", data, s["off"] + k * es + 8)[0] if es == 12 else None
                    self.relocs[s["info"]].append((off, info & 0xFF, info >> 8, add))
        self.comment = ""
        for s in self.secs:
            if s["name"] == ".comment" and s["typ"] != SHT_NOBITS:
                self.comment = data[s["off"]:s["off"] + s["size"]].split(b"\0")[0].decode("latin1")

    def functions(self) -> list:
        out = []
        for i, y in enumerate(self.syms):
            if y["type"] == STT_FUNC and 0 < y["shndx"] < len(self.secs) and self.secs[y["shndx"]]["flags"] & SHF_EXEC:
                size = y["size"] or (self.secs[y["shndx"]]["size"] - y["value"])
                out.append(dict(name=y["name"], shndx=y["shndx"], value=y["value"], size=size, index=i))
        return out

    def section_bytes(self, shndx: int, off: int, n: int):
        s = self.secs[shndx]
        if s["typ"] == SHT_NOBITS or off + n > s["size"]:
            return None
        return self.d[s["off"] + off:s["off"] + off + n]


# ---------------------------------------------------------------------- judge


def judge_function(obj: Obj, f: dict, orig: Original, table: Table, gp, va: int) -> dict:
    """Relocate one function of OBJ to VA and compare it with the original."""
    n = f["size"] // 4
    sec = obj.secs[f["shndx"]]
    raw = struct.unpack_from(E + f"{n}I", obj.d, sec["off"] + f["value"])      # as assembled: addends are read from here
    ours = list(raw)                                                           # relocated in place
    theirs = orig.words(va, n)
    if theirs is None:
        return dict(verdict="NO_ADDRESS", detail=f"{va:#x}+{f['size']:#x} is not inside {orig.name}", diff_words=None)
    lo, hi = f["value"], f["value"] + f["size"]
    rel = sorted((r for r in obj.relocs.get(f["shndx"], []) if lo <= r[0] < hi), key=lambda r: r[0])
    mask = [0] * n
    resolved, masked, harvest, notes = 0, [], [], []
    forced = set()

    def original_address(i, typ, k):
        """The address the original encodes at word I for a relocation of type TYP (paired
        with word K for HI16/LO16), before the addend is taken off."""
        if typ == R_26:
            return ((va + i * 4) & 0xF0000000) | ((theirs[i] & 0x03FFFFFF) << 2)
        if typ in (R_GPREL16, R_LITERAL):
            return None if gp is None else (gp + s16(theirs[i])) & 0xFFFFFFFF
        if typ == R_32:
            return theirs[i]
        if k is None:
            return None
        h, l = (i, k) if typ == R_HI16 else (k, i)
        return (((theirs[h] & 0xFFFF) << 16) + s16(theirs[l])) & 0xFFFFFFFF

    def pair_of(j):
        """Index (into rel) of the relocation a HI16/LO16 pairs with: a LO16 takes the nearest
        HI16 of its symbol before it, a HI16 the first LO16 of its symbol after it."""
        off, typ, sym, _a = rel[j]
        if typ == R_HI16:
            cands = [x for x in range(len(rel)) if rel[x][1] == R_LO16 and rel[x][2] == sym and rel[x][0] > off]
            return min(cands, key=lambda x: rel[x][0]) if cands else None
        cands = [x for x in range(len(rel)) if rel[x][1] == R_HI16 and rel[x][2] == sym and rel[x][0] < off]
        return max(cands, key=lambda x: rel[x][0]) if cands else None

    for j, (off, typ, symi, addend) in enumerate(rel):
        i = (off - lo) // 4
        if typ not in FIELD or symi >= len(obj.syms):
            mask[i] = 0xFFFFFFFF
            masked.append(f"(relocation type {typ})")
            continue
        sym = obj.syms[symi]
        w = raw[i]
        k = None
        if typ in (R_HI16, R_LO16):
            pj = pair_of(j)
            k = (rel[pj][0] - lo) // 4 if pj is not None else None
        # the addend the object carries (REL: in the instruction; RELA: in the entry)
        if addend is not None:
            a = addend
        elif typ == R_26:
            a = (w & 0x03FFFFFF) << 2
        elif typ in (R_GPREL16, R_LITERAL):
            a = s16(w)
        elif typ == R_32:
            a = w
        elif k is not None:
            h, l = (i, k) if typ == R_HI16 else (k, i)
            a = ((raw[h] & 0xFFFF) << 16) + s16(raw[l])
        else:
            a = s16(w) if typ == R_LO16 else (w & 0xFFFF) << 16
        name = sym["name"]
        local_def = 0 < sym["shndx"] < len(obj.secs)
        s_va = None
        if sym["type"] == STT_FUNC and local_def and table.value(name) is None:
            s_va = None                                   # another function of this object without an address
        else:
            s_va = table.value(name)
        encoded = original_address(i, typ, k)
        if s_va is None and local_def and encoded is not None and sym["type"] != STT_FUNC:
            # initialised local data (a string literal, a static table): accepted where the
            # original holds the same bytes; nothing to compare for .bss/.sbss
            size = sym["size"] or 0
            mine = obj.section_bytes(sym["shndx"], sym["value"], size) if size else None
            if mine is not None:
                there = orig.read((encoded - a) & 0xFFFFFFFF, size)
                if there == mine:
                    s_va = (encoded - a) & 0xFFFFFFFF
                    notes.append(f"{name}: content-verified at {s_va:#x} ({size} bytes)")
                else:
                    forced.add(i)
                    notes.append(f"{name}: the original does not hold these {size} bytes at {(encoded - a) & 0xFFFFFFFF:#x}")
                    continue
        if s_va is None:
            mask[i] |= FIELD[typ]
            masked.append(name)
            if encoded is not None:
                harvest.append((name, (encoded - a) & 0xFFFFFFFF, RELOC_NAME[typ]))
            continue
        target = (s_va + a) & 0xFFFFFFFF
        if typ == R_26:
            ours[i] = (w & 0xFC000000) | ((target >> 2) & 0x03FFFFFF)
        elif typ in (R_GPREL16, R_LITERAL):
            if gp is None:
                mask[i] |= 0xFFFF
                masked.append(name + " ($gp unknown)")
                continue
            ours[i] = (w & 0xFFFF0000) | ((target - gp) & 0xFFFF)
        elif typ == R_32:
            ours[i] = target
        elif typ == R_HI16:
            ours[i] = (w & 0xFFFF0000) | (((target + 0x8000) >> 16) & 0xFFFF)
        else:
            ours[i] = (w & 0xFFFF0000) | (target & 0xFFFF)
        resolved += 1
    a_m = [w & ~m & 0xFFFFFFFF for w, m in zip(ours, mask)]
    b_m = [w & ~m & 0xFFFFFFFF for w, m in zip(theirs, mask)]
    diffs = [i for i in range(n) if a_m[i] != b_m[i] or i in forced]
    size_orig = table.size_at(va)
    names = sorted(set(masked))
    res = dict(size_ours=f["size"], size_orig=size_orig or None, resolved=resolved, masked=len(masked), masked_names=names,
               harvest=sorted(set(harvest)), notes=notes, ours=ours, theirs=theirs, mask=mask, diff_index=diffs)
    if size_orig and size_orig != f["size"]:
        longer = orig.words(va, max(n, size_orig // 4)) or theirs
        tail_is_padding = size_orig > f["size"] and not diffs and not any(longer[n:size_orig // 4])
        if not tail_is_padding:
            full = longer[:size_orig // 4]
            dw = sum(1 for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=[w & 0xFC00003F for w in ours], b=[w & 0xFC00003F for w in full],
                                                                        autojunk=False).get_opcodes() if tag != "equal" for _ in range(max(i2 - i1, j2 - j1)))
            res.update(verdict="SIZE_DIFF", diff_words=max(dw, abs(n - len(full)), 1), theirs=full,
                       detail=f"size {f['size']} B vs {size_orig} B original")
            return res
    if not diffs:
        res.update(verdict="IDENTICAL" if not masked else "IDENTICAL-MASKED", diff_words=0,
                   detail=(f"{n} words, {resolved} relocation(s) resolved" + (f", {len(masked)} field(s) masked: {', '.join(names[:6])}" if masked else "")
                           + ("" if size_orig else "; size unchecked: the table has no size for this address")))
        return res
    kind, why = classify(a_m, b_m)
    res.update(verdict=kind, diff_words=len(diffs), detail=f"{len(diffs)}/{n} words differ: {why}")
    return res


def signature(w: int) -> int:
    """The operation of an instruction without its registers and immediates."""
    op = w >> 26
    if op == 0:
        return w & 0x3F
    if op == 1:
        return (1 << 26) | (w & 0x001F0000)
    if op in (0x10, 0x11, 0x12):
        return (op << 26) | (w & 0x03E00000) | (w & 0x3F if (w >> 21) & 0x10 else 0)
    if op == 0x1C:
        return (op << 26) | (w & 0x7FF)
    return op << 26


def classify(a: list, b: list) -> tuple:
    if collections.Counter(a) == collections.Counter(b):
        return "REORDER", "the same instructions in another order (statement order, declaration order, operand order)"
    if [signature(x) for x in a] == [signature(x) for x in b]:
        regs = any((x ^ y) & 0x03FFF800 if (x >> 26) in (0, 0x1C) else (x ^ y) & 0x03FF0000 for x, y in zip(a, b))
        if not regs:
            return "IMMEDIATE", "the same instructions with other constants or offsets (a struct member, a literal, a count)"
        return "REGISTERS", "the same operations on other registers (declaration order of locals, a parameter's type or width)"
    if collections.Counter(signature(x) for x in a) == collections.Counter(signature(x) for x in b):
        return "REORDER", "the same operations in another order and on other registers (expression shape, statement order)"
    return "DIFFERENT", "another instruction sequence (control flow, a missed or extra operation, an option of the contract)"


def disassembler():
    try:
        import rabbitizer
    except ImportError:
        return lambda w, va: f".word {w:#010x}"

    def dis(w, va, origin=None):
        ins = rabbitizer.Instruction(w, vram=va, category=rabbitizer.InstrCategory.R5900)
        parts = ins.disassemble().split("#")
        t = parts[0].rstrip()
        if t.lstrip().startswith(".word") and len(parts) > 1 and parts[1].strip():
            t = parts[1].strip()            # the R5900's cvt.w.s: decoded, but printed as a comment beside .word
        return branch_target(t, va, origin)
    return dis


BRANCH_OPERAND = re.compile(r"\. \+ 4 \+ \((-?0x[0-9A-Fa-f]+) << 2\)")


def branch_target(text: str, va: int, origin=None) -> str:
    """`. + 4 + (0xC << 2)` as the place it lands: an offset from ORIGIN (the function's first
    instruction, the column a listing shows) or an address."""
    def sub(m):
        t = va + 4 + (int(m.group(1), 16) << 2)
        return f"+{t - origin:#x}" if origin is not None and t >= origin else f"{t:#x}"
    return BRANCH_OPERAND.sub(sub, text)


def render_rows(res: dict, va: int, full=False, context=1) -> list:
    if "ours" not in res:
        return []
    raw_dis = disassembler()

    def dis(w, at):
        try:
            return raw_dis(w, at, va)
        except TypeError:                    # the fallback without rabbitizer takes two arguments
            return raw_dis(w, at)
    a, b, mask = res["ours"], res["theirs"], res["mask"]
    lines = []
    if len(a) != len(b):
        sm = difflib.SequenceMatcher(a=[signature(x) for x in a], b=[signature(x) for x in b], autojunk=False)
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal" and not full:
                lines.append(f"      ... {i2 - i1} matching row(s)")
                continue
            for k in range(max(i2 - i1, j2 - j1)):
                x = dis(a[i1 + k], va + (i1 + k) * 4) if i1 + k < i2 else ""
                y = dis(b[j1 + k], va + (j1 + k) * 4) if j1 + k < j2 else ""
                lines.append(f"  {'!' if tag != 'equal' else ' '} {(j1 + k) * 4:4x}  ours {x:34} orig {y}")
        return lines
    bad = set(res["diff_index"])
    show = set(range(len(a))) if full else {j for i in bad for j in range(i - context, i + context + 1) if 0 <= j < len(a)}
    prev = -1
    for i in sorted(show):
        if i != prev + 1:
            lines.append("      ...")
        prev = i
        m = " (masked field)" if mask[i] else ""
        lines.append(f"  {'!' if i in bad else ' '} {i * 4:4x}  ours {dis(a[i], va + i * 4):34} orig {dis(b[i], va + i * 4)}{m}")
    return lines


# ------------------------------------------------------------------- contract


def find_prefix(tools: Path):
    for cand in (tools / "PS2_Support" / "PREFIX_PS2.h", tools.parent / "test" / "PREFIX_PS2.h"):
        if cand.is_file() and (cand.parent / "PRAGMA_PS2.h").is_file():
            return cand
    for cand in list((tools / "PS2_Support").rglob("PREFIX_PS2.h")) if (tools / "PS2_Support").is_dir() else []:
        return cand
    # A bare compiler directory (the decomp.me archive's builds carry only the .exe files):
    # borrow the PS2_Support of a full install next to it. PREFIX_PS2.h declares long128 /
    # u_long128 and sets section pragmas only, the same header across the 3.0 line.
    for root in (tools.parent, tools.parent.parent):
        for d in sorted(root.iterdir()) if root.is_dir() else []:
            cand = d / "PS2_Support" / "PREFIX_PS2.h"
            if d != tools and cand.is_file() and (cand.parent / "PRAGMA_PS2.h").is_file():
                return cand
    return None


def load_contract(args) -> dict:
    c = dict(tools=None, flags=None, prefix=None, pragmas=[], as_of=None, include=[], name=None)
    target = getattr(args, "target_obj", None)
    if target:
        name = target.get("default_contract")
        tc = (target.get("contracts") or {}).get(name) or {}
        if tc.get("kind") == "mwccps2":
            c.update({k: tc[k] for k in ("tools", "flags", "prefix", "pragmas", "as_of", "include") if tc.get(k)}, name=name)
    if getattr(args, "contract", None):
        c.update(json.loads(Path(args.contract).read_text()))
    for k in ("tools", "flags", "prefix", "as_of"):
        v = getattr(args, k, None)
        if v:
            c[k] = v[0] if isinstance(v, list) else v
    if getattr(args, "pragma", None):
        c["pragmas"] = list(args.pragma)
    if getattr(args, "include", None):
        c["include"] = list(args.include)
    c["tools"] = str(Path(os.path.expandvars(str(c["tools"] or os.environ.get("CW_TOOLS", "~/cwps2/3.04")))).expanduser())
    c["flags"] = c["flags"] if c["flags"] is not None else "-O4,p"
    c["as_of"] = c["as_of"] or os.environ.get("CW_AS_OF") or None
    if c["prefix"] is None and not getattr(args, "no_prefix", False):
        p = find_prefix(Path(c["tools"]))
        c["prefix"] = str(p) if p else None
    elif getattr(args, "no_prefix", False):
        c["prefix"] = None
    return c


def contract_id(c: dict) -> str:
    exe = Path(c["tools"]) / "mwccps2.exe"
    sha = sha256_file(exe)[:12] if exe.is_file() else "missing"
    return f"mwccps2 {Path(c['tools']).name} ({sha}) {c['flags']}" + ("".join(f" #pragma {p};" for p in c["pragmas"]))


def compile_c(src: Path, contract: dict, work: Path) -> tuple:
    """(object path | None, compiler output). The source is compiled inside WORK next to a
    generated prefix header, so the contract's pragmas reach every function the same way."""
    work.mkdir(parents=True, exist_ok=True)
    tools = Path(contract["tools"])
    if not (tools / "mwccps2.exe").is_file():
        return None, f"TOOLING: {tools / 'mwccps2.exe'} not found (--tools, CW_TOOLS)"
    local = work / src.name
    if src.resolve() != local.resolve():
        shutil.copyfile(src, local)
    lines = []
    if contract.get("prefix"):
        p = Path(contract["prefix"]).expanduser()
        if not p.is_file():
            return None, f"TOOLING: prefix header {p} not found"
        shutil.copyfile(p, work / p.name)
        for sib in p.parent.glob("PRAGMA_*.h"):
            shutil.copyfile(sib, work / sib.name)
        lines.append(f'#include "{p.name}"')
    lines += [f"#pragma {x}" for x in contract.get("pragmas") or []]
    (work / "cw_contract_prefix.h").write_text("\n".join(lines) + "\n")
    out = work / (src.stem + ".o")
    if out.exists():
        out.unlink()
    cmd = [sys.executable, str(HERE / "cw_run.py"), "--tools", str(tools)]
    if contract.get("as_of"):
        cmd += ["--as-of", contract["as_of"]]
    cmd += ["--", "mwccps2", "-c"] + contract["flags"].split() + ["-prefix", "cw_contract_prefix.h", "-I" + str(work)]
    for inc in [str(src.resolve().parent)] + [str(Path(os.path.expandvars(str(x))).expanduser()) for x in contract.get("include") or []]:
        cmd += ["-I" + inc]
    cmd += ["-o", str(out), str(local)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=work, timeout=600)
    except subprocess.TimeoutExpired:
        return None, "TOOLING: mwccps2 did not finish in 600 s"
    text = "\n".join(l for l in (r.stdout + r.stderr).splitlines()
                     if l.strip() and "fixme:" not in l and not l.startswith("wine:") and "MWCIncludes" not in l
                     and "Usage Warning" not in l)
    if (r.returncode == 2 and ("no runner" in text or "not found" in text or "no license.dat" in text)) \
            or r.returncode == 124 or text.startswith("TIMEOUT"):
        return None, "TOOLING: " + text.strip()
    if not out.is_file() or out.stat().st_size == 0:
        return None, text.strip() or f"mwccps2 exit {r.returncode} and no object"
    return out, text.strip()


# ---------------------------------------------------------------------- lint


def lint(text: str, name: str) -> list:
    """match_kit's anti-cheat rules on NAME's body, plus what only CodeWarrior offers."""
    findings = []
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("match_kit", HERE / "match_kit.py")
        mk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mk)
        body = mk.function_text(text, name)
        rules, placeholder = mk.RULES, mk.PLACEHOLDER
    except Exception:                                    # the ee-gcc tool is not importable here: the CodeWarrior rules still run
        body, rules, placeholder = None, [], None
    if body is None:
        m = re.search(r"^[^\n;{}#]*\b" + re.escape(name) + r"\s*\([^;{]*\)\s*\{", text, re.M)
        if m:
            depth, i = 0, m.end() - 1
            while i < len(text):
                depth += {"{": 1, "}": -1}.get(text[i], 0)
                if depth == 0:
                    break
                i += 1
            body = text[m.start():i + 1]
    if body is None:
        return [dict(rule="missing", text=f"{name} has no C definition")]
    for rule, pattern, why in rules:
        for m in pattern.finditer(body):
            findings.append(dict(rule=rule, why=why, text=m.group(0)[:80]))
    if placeholder:
        for m in set(placeholder.findall(body)):
            findings.append(dict(rule="placeholder-name", why="name from evidence, not a placeholder", text=m))
    if re.match(r"^\s*(static\s+)?asm\b", body):
        findings.append(dict(rule="asm-function", why="an `asm` function is assembly, not a decompiled function", text=body.split("{")[0].strip()[:80]))
    for m in re.finditer(r"\b__I_\w+|\b__asm_start\b|\b__evaluate\b", body):
        findings.append(dict(rule="intrinsic", why="instruction intrinsics are inline assembly", text=m.group(0)))
    for m in re.finditer(r"^\s*#\s*pragma\b[^\n]*", text, re.M):
        findings.append(dict(rule="pragma", why="an option that changes code belongs in the contract (--pragma), shared by every function",
                             text=m.group(0).strip()[:80]))
    seen = {}
    for f in findings:
        seen.setdefault((f["rule"], f["text"]), f)
    return list(seen.values())


# --------------------------------------------------------------------- checks


def setup(args):
    """(original, table, gp, contract) from the options, a contract file or a target manifest."""
    target = None
    tpath = getattr(args, "target", None) or os.environ.get("DECOMP_TARGET")
    if tpath:
        tpath = Path(tpath).expanduser()
        target = json.loads(tpath.read_text())
        root = tpath.parent

        def rel(p):
            q = Path(os.path.expandvars(str(p))).expanduser()
            return q if q.is_absolute() else root / q
        unit = getattr(args, "unit", None) or next(iter(target.get("units") or {"main": {}}))
        if not getattr(args, "image", None) and (target.get("units") or {}).get(unit):
            args.image = rel(target.get("game_dir", ".")) / target["units"][unit]["binary"]
        if not getattr(args, "symbols", None) and target.get("symbols"):
            args.symbols = [rel(target["symbols"])]
        if not getattr(args, "addresses", None) and target.get("addresses"):
            args.addresses = rel(target["addresses"])
        if getattr(args, "gp", None) is None and target.get("gp"):
            args.gp = int(str(target["gp"]), 16)
        for name, c in (target.get("contracts") or {}).items():
            for k in ("tools", "prefix"):
                if c.get(k) and not str(c[k]).startswith(("~", "/", "$")):
                    c[k] = str(rel(c[k]))
        args.target_obj = target
    if not getattr(args, "image", None):
        raise ValueError("no original image: --image FILE (or a target manifest with units)")
    orig = Original(args.image, getattr(args, "base", None))
    table = Table()
    for p in getattr(args, "symbols", None) or []:
        table.load(Path(p), getattr(args, "binary", None) or orig.name)
    if getattr(args, "addresses", None) and Path(args.addresses).is_file():
        for line in Path(args.addresses).read_text().splitlines():
            parts = [x.strip() for x in line.split("#", 1)[0].split(",")]
            if len(parts) >= 2 and parts[0]:
                table.add(parts[0], int(parts[1], 0), 0, "addresses")
    gp = args.gp if getattr(args, "gp", None) is not None else (table.gp or orig.gp)
    return orig, table, gp, load_contract(args)


def judge_file(src: Path, orig: Original, table: Table, gp, contract: dict, work: Path, only=None, style=True) -> dict:
    text = src.read_text(errors="replace")
    local = Table()
    local.by_name, local.by_va, local.gp = dict(table.by_name), dict(table.by_va), table.gp
    for name, va in annotations(text).items():
        local.add(name, va, 0, "annotation")
    obj_path, log = compile_c(src, contract, work)
    out = dict(source=str(src), compiler_output=log, functions=[], comment=None)
    if obj_path is None:
        out["verdict"] = "TOOLING" if log.startswith("TOOLING") else "NOT_COMPILED"
        return out
    obj = Obj(obj_path.read_bytes())
    out["comment"] = obj.comment
    for f in obj.functions():
        if only and f["name"] != only:
            continue
        va = local.value(f["name"])
        if va is None:
            out["functions"].append(dict(name=f["name"], verdict="NO_ADDRESS", diff_words=None,
                                         detail="the symbol table has no address for this name"))
            continue
        res = judge_function(obj, f, orig, local, gp, va)
        res.update(name=f["name"], va=va, source=src.name)
        if res["verdict"] in GOOD and style:
            cheats = lint(text, f["name"])
            if cheats:
                res.update(verdict="CHEAT", cheats=cheats)
        out["functions"].append(res)
    return out


def harvest_into(path: Path, results: list, table: Table) -> tuple:
    """Addresses read from IDENTICAL-MASKED functions go into the address file; a name that
    already has another address is a conflict and is not written."""
    known = {}
    if path.is_file():
        for line in path.read_text().splitlines():
            parts = [x.strip() for x in line.split("#", 1)[0].split(",")]
            if len(parts) >= 2 and parts[0]:
                known[parts[0]] = int(parts[1], 0)
    added, conflicts = [], []
    for r in results:
        if r.get("verdict") != "IDENTICAL-MASKED":
            continue
        per = collections.defaultdict(set)
        for name, va, _typ in r.get("harvest") or []:
            per[name].add(va)
        for name, vas in per.items():
            if name.startswith("@") or len(vas) != 1:
                if len(vas) > 1:
                    conflicts.append((name, sorted(vas), r["name"]))
                continue
            va = next(iter(vas))
            old = known.get(name, table.value(name))
            if old is not None and old != va:
                conflicts.append((name, [old, va], r["name"]))
            elif old is None:
                known[name] = va
                added.append((name, va, r["name"]))
    if added:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a") as fh:
            for name, va, fn in added:
                fh.write(f"{name},{va:#x}  # harvested from {fn}\n")
    return added, conflicts


def print_function(res: dict, full=False):
    va = f"{res['va']:#x}" if res.get("va") is not None else "-"
    print(f"  {res['name']:28} {va:>10}  {res['verdict']:16} {res.get('detail', '')}")
    for c in res.get("cheats") or []:
        print(f"      CHEAT {c['rule']}: {c['text']}  -- {c.get('why', '')}")
    for note in res.get("notes") or []:
        print(f"      {note}")
    if res["verdict"] not in GOOD + ("NO_ADDRESS", "CHEAT"):
        for line in render_rows(res, res["va"], full=full):
            print("    " + line)
    if res["verdict"] == "IDENTICAL-MASKED" and res.get("harvest"):
        per = collections.defaultdict(set)
        for name, a, _t in res["harvest"]:
            per[name].add(a)
        print("      harvest: " + ", ".join(f"{n}={'/'.join(f'{a:#x}' for a in sorted(v))}" for n, v in sorted(per.items())[:10]))
        amb = [n for n, v in per.items() if len(v) > 1]
        if amb:
            print(f"      AMBIGUOUS HARVEST: {', '.join(amb)} came out at more than one address: a member offset or an array "
                  "stride in your declaration is wrong (the masked fields hid it). This cannot reach Tier A until the "
                  "declaration puts every field at one base: `data ADDR` shows the block")
        print("      Tier B until those are in the address file (`check --addresses FILE` writes them; a sandbox form does not)")


def cmd_check(args) -> int:
    try:
        orig, table, gp, contract = setup(args)
    except (OSError, ValueError, KeyError) as e:
        print(e, file=sys.stderr)
        return 2
    print(f"original {orig.name}   compiler {contract_id(contract)}   _gp {'%#x' % gp if gp else 'unknown'}")
    work = Path(args.work) if args.work else Path(tempfile.mkdtemp(prefix="cw-verify-"))
    totals, all_results, report = collections.Counter(), [], []
    for src in args.sources:
        r = judge_file(Path(src), orig, table, gp, contract, work, args.function, style=not args.no_lint)
        report.append(r)
        print(f"{src}:" + (f"  {r['verdict']}" if r.get("verdict") else ""))
        if r.get("verdict") in ("NOT_COMPILED", "TOOLING"):
            print("    " + r["compiler_output"].replace("\n", "\n    "))
            totals[r["verdict"]] += 1
            continue
        for f in r["functions"]:
            totals[f["verdict"]] += 1
            all_results.append(f)
            print_function(f, args.full)
    if args.addresses:
        added, conflicts = harvest_into(Path(args.addresses), all_results, table)
        if added:
            print(f"harvested {len(added)} address(es) into {args.addresses}; run again to resolve them")
        for name, vas, fn in conflicts:
            print(f"CONFLICT: {name} is at {' and '.join(f'{v:#x}' for v in vas)} (seen in {fn}): one of the functions names the wrong object")
            totals["CONFLICT"] += 1
    if args.ledger:
        write_ledger(Path(args.ledger), all_results, args.unit or "main", contract)
    print("totals: " + ", ".join(f"{k} {v}" for k, v in totals.most_common()))
    if args.json:
        slim = [dict(r, functions=[{k: v for k, v in f.items() if k not in ("ours", "theirs", "mask")} for f in r["functions"]]) for r in report]
        Path(args.json).write_text(json.dumps(dict(original=orig.name, contract=contract, contract_id=contract_id(contract),
                                                   totals=dict(totals), files=slim), indent=1))
    if not args.work:
        shutil.rmtree(work, ignore_errors=True)
    if totals.get("TOOLING"):
        return 2
    return 0 if totals and all(k in GOOD for k in totals) else 1


def write_ledger(path: Path, results: list, unit: str, contract: dict):
    """Tier-A rows only, in ledger.py's columns."""
    rows = {}
    if path.is_file():
        for line in path.read_text().splitlines():
            if line and not line.startswith("#"):
                p = line.split("\t")
                rows[(p[0], p[2])] = p
    stamp = time.strftime("%Y-%m-%d")
    for r in results:
        if r.get("verdict") == "IDENTICAL":
            rows[(unit, r["name"])] = [unit, f"{r['va']:#x}", r["name"], str(r["size_ours"]), r.get("source", ""),
                                       f"mwccps2 {Path(contract['tools']).name} {contract['flags']}", stamp]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("# Tier-A (byte-identical, relocations applied) functions, CodeWarrior lane. Re-verify: tools/cw_verify.py check\n"
                    "# unit\taddr\tfunction\tbytes\tsource\tlane\tverified\n" + "".join("\t".join(v) + "\n" for v in sorted(rows.values())))


def cmd_sweep(args) -> int:
    try:
        orig, table, gp, base = setup(args)
    except (OSError, ValueError, KeyError) as e:
        print(e, file=sys.stderr)
        return 2
    tools = [str(Path(t).expanduser()) for t in (args.tools or [base["tools"]])]
    flag_sets = args.flags or list(DEFAULT_SWEEP)
    pragma_sets = [[]] + ([list(args.pragma)] if args.pragma else [])
    cells, names = [], None
    shared_prefix = base.get("prefix")
    if shared_prefix is None and not getattr(args, "no_prefix", False):
        for t in tools:
            fp = find_prefix(Path(t))
            if fp:
                shared_prefix = str(fp)
                break
    print(f"prefix: {shared_prefix or 'none'} (the same for every release)")
    print(f"original {orig.name}; {len(tools)} release(s) x {len(flag_sets)} flag set(s) x {len(pragma_sets)} pragma set(s)")
    for t in tools:
        for fl in flag_sets:
            for pr in pragma_sets:
                # one prefix header for every cell: releases are compared on the same source
                c = dict(base, tools=t, flags=fl, pragmas=pr, prefix=shared_prefix)
                per, tooling, failed = {}, None, []
                with tempfile.TemporaryDirectory(prefix="cw-sweep-") as td:
                    for src in args.sources:
                        r = judge_file(Path(src), orig, table, gp, c, Path(td), style=False)
                        if r.get("verdict") in ("NOT_COMPILED", "TOOLING"):
                            tooling = r["compiler_output"].splitlines()[-1][:90] if r["compiler_output"] else r["verdict"]
                            failed.append(Path(src).name)
                            continue
                        for f in r["functions"]:
                            per[f["name"]] = (f["verdict"], f.get("diff_words"))
                names = names or sorted(per)
                good = sum(1 for v, _d in per.values() if v in GOOD)
                cells.append(dict(tools=Path(t).name, flags=fl, pragmas=pr, identical=good, judged=len(per), error=tooling,
                                  not_compiled=failed,
                                  functions={k: dict(verdict=v, diff_words=d) for k, (v, d) in per.items()}))
                label = f"{Path(t).name:8} {fl:14} {'+pragma' if pr else '':8}"
                if failed and per:      # a file this release cannot compile shrinks the denominator: say so
                    label += f" [NOT COMPILED: {', '.join(failed)}]"
                print(f"  {label} {good:3}/{len(per):<3} " + (f"[{tooling}]" if tooling and not per else
                      " ".join(f"{k[-8:]}:{'ok' if per[k][0] in GOOD else per[k][1]}" for k in sorted(per))[:150]))
    best = max((c["identical"] for c in cells), default=0)
    winners = [c for c in cells if c["identical"] == best and best]
    if winners:
        print(f"best: {best} of {winners[0]['judged']} under " + "; ".join(f"{c['tools']} {c['flags']}{' +pragma' if c['pragmas'] else ''}" for c in winners[:8])
              + ("" if len(winners) == 1 else f"  ({len(winners)} combinations tie: these functions do not separate them)"))
    if args.json:
        Path(args.json).write_text(json.dumps(dict(original=orig.name, cells=cells), indent=1))
    return 0 if best else 1


# ----------------------------------------------------------------------- loop


def progress_state(forms: list) -> dict:
    best_form = best_diff = None
    without = 0
    for f in forms:
        if f.get("verdict") == "NOT_COMPILED":
            continue        # a typo is not a failed hypothesis: it spends budget, not the no-progress window
        if f.get("verdict") == "CHEAT" and f.get("diff_words") is None:
            without += 1
            continue
        if f.get("verdict") == "CHEAT":
            continue
        dw = f.get("diff_words")
        lower = dw is not None and (best_diff is None or dw < best_diff)
        if lower:
            best_diff, best_form = dw, f["n"]
        without = 0 if lower else without + 1
    return dict(best_form=best_form, best_diff_words=best_diff, forms_without_progress=without)


def named_listing(orig: Original, table: Table, gp, va: int, size: int, lo=0, hi=None) -> list:
    raw_dis = disassembler()

    def dis(w, at):
        try:
            return raw_dis(w, at, va)
        except TypeError:
            return raw_dis(w, at)
    ws = orig.words(va, size // 4) or []
    absmap = {off: a for off, a, _k in abs_refs(ws, va)}
    out = []
    for i, w in enumerate(ws):
        off = i * 4
        if off < lo or (hi is not None and off >= hi):
            continue
        note = ""
        op = w >> 26
        if op in (2, 3):
            t = ((va + off) & 0xF0000000) | ((w & 0x03FFFFFF) << 2)
            note = f"   # {table.name_at(t) or 'func_%08X' % t}"
        elif gp and ((w >> 21) & 31) == 28 and op >= 0x20:
            a = (gp + s16(w)) & 0xFFFFFFFF
            note = f"   # gp data {table.name_at(a) or '%#x (unnamed: name it from its use)' % a}"
        elif off in absmap:
            a = absmap[off]
            note = f"   # data {table.name_at(a) or table.containing(a) or '%#x' % a}"
        out.append(f"  {off:4x}: {dis(w, va + off)}{note}")
    return out


CONTRACT_NOTE = ("C of this contract: int 32 bits, long 64, pointers 32; the prefix header declares long128 and "
                 "u_long128 (128-bit integers: assigning one is an lq/sq pair); only the contract's -I directories "
                 "are on the include path, so declare what you call")


def gpr_use(w: int) -> tuple:
    """(registers read, registers written) of one instruction: enough to tell an argument
    register that is read from one that is only set up."""
    op, rs, rt, rd, fn = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, w & 0x3F
    if w == 0:
        return (), ()
    if op == 0:
        if fn in (8, 9):
            return (rs,), ((rd,) if fn == 9 else ())
        if fn in (0, 2, 3, 0x38, 0x3A, 0x3B, 0x3C, 0x3E, 0x3F):      # shifts by a constant
            return (rt,), (rd,)
        if fn in (0x10, 0x12):
            return (), (rd,)
        return (rs, rt), ((rd,) if rd else ())
    if op == 1:
        return (rs,), ()
    if op in (2, 3):
        return (), ()
    if op in (4, 5, 20, 21):
        return (rs, rt), ()
    if op in (6, 7, 22, 23):
        return (rs,), ()
    if op == 15:
        return (), (rt,)
    if 8 <= op <= 14 or op in (0x18, 0x19):
        return (rs,), (rt,)
    if op in (0x10, 0x11, 0x12):
        return ((rt,), ()) if rs in (4, 5, 6) else (((), (rt,)) if rs in (0, 1, 2) else ((), ()))
    if op == 0x1C:
        return (rs, rt), (rd,)
    if op in (0x31, 0x35, 0x36, 0x39, 0x3D, 0x3E, 0x2F):               # FPU/COP2 loads and stores, cache: the base only
        return (rs,), ()
    if op in (0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x1F, 0x3F):   # stores
        return (rs, rt), ()
    return (rs,), (rt,)                                                # loads


def float_args_read(ws: list) -> list:
    """$f12-$f19 read before anything writes them (float arguments), up to the first call."""
    read, written = [], set()
    for w in ws:
        op = w >> 26
        if op == 3 or (op == 0 and (w & 0x3F) == 9):
            break
        if op == 0x11 and ((w >> 21) & 31) in (16, 17, 20):          # COP1 arithmetic: fs, ft read; fd written
            fmt, ft, fs, fd = (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, (w >> 6) & 31
            fn = w & 0x3F
            srcs = (fs,) if fn in (4, 5, 6, 7, 0x24, 0x20, 0x21) else (fs, ft)
            if fn >= 0x30:                                           # compares write no register
                srcs, dst = (fs, ft), None
            elif fn in (0x18, 0x19, 0x1C, 0x1D):                     # madd/msub accumulator forms
                dst = None
            else:
                dst = fd
            for r in srcs:
                if 12 <= r <= 19 and r not in written and f"$f{r}" not in read:
                    read.append(f"$f{r}")
            if dst is not None:
                written.add(dst)
        elif op == 0x11 and ((w >> 21) & 31) in (0, 4):              # mfc1 reads fs; mtc1 writes fs
            fs = (w >> 11) & 31
            if ((w >> 21) & 31) == 0:
                if 12 <= fs <= 19 and fs not in written and f"$f{fs}" not in read:
                    read.append(f"$f{fs}")
            else:
                written.add(fs)
        elif op == 0x39:                                             # swc1 reads ft
            ft = (w >> 16) & 31
            if 12 <= ft <= 19 and ft not in written and f"$f{ft}" not in read:
                read.append(f"$f{ft}")
        elif op == 0x31:                                             # lwc1 writes ft
            written.add((w >> 16) & 31)
    return read


def argument_use(ws: list) -> tuple:
    """(argument registers read before anything writes them, argument registers still
    untouched at the first call). The second list is what the bytes cannot settle: such a
    register reaches the callee as it came in, whether or not the source passed it on."""
    names = {4: "$a0", 5: "$a1", 6: "$a2", 7: "$a3", 8: "$t0", 9: "$t1", 10: "$t2", 11: "$t3"}
    read, written, untouched = [], set(), None
    for i, w in enumerate(ws):
        if (w >> 26) == 3 or ((w >> 26) == 0 and (w & 0x3F) == 9):
            use = gpr_use(ws[i + 1]) if i + 1 < len(ws) else ((), ())      # the delay slot runs before the call
            for r in use[0]:
                if r in names and r not in written and names[r] not in read:
                    read.append(names[r])
            written.update(use[1])
            if untouched is None:
                untouched = [names[r] for r in (4, 5, 6, 7) if r not in written]
            written.update(range(2, 16))                                   # a call clobbers the caller-saved registers
            continue
        r_, w_ = gpr_use(w)
        for r in r_:
            if r in names and r not in written and names[r] not in read:
                read.append(names[r])
        written.update(w_)
    return read, untouched


def gp_xref(orig: Original, table: Table, gp: int, addr: int) -> str:
    """Who else touches a $gp global: sites, functions, and the functions that write it."""
    off = (addr - gp) & 0xFFFF
    starts = sorted(a for a, (_n, size) in table.by_va.items() if size)
    import bisect
    funcs, writers, sites = set(), [], 0
    for sva, blob in orig.segments:
        if not starts or not (sva <= starts[0] < sva + len(blob)):
            continue
        end = min(len(blob), starts[-1] + table.size_at(starts[-1]) - sva)
        ws = struct.unpack_from(E + f"{end // 4}I", blob, 0)
        for i, w in enumerate(ws):
            if (w & 0x03E0FFFF) == ((28 << 21) | off) and (w >> 26) >= 0x20:
                at = sva + i * 4
                k = bisect.bisect_right(starts, at) - 1
                if k < 0 or at >= starts[k] + table.size_at(starts[k]):
                    continue
                sites += 1
                funcs.add(starts[k])
                if (w >> 26) in (0x28, 0x29, 0x2B, 0x3F, 0x39, 0x1F) and starts[k] not in writers:
                    writers.append(starts[k])
    if not sites:
        return ""
    wtxt = ", ".join(table.name_at(a) or f"func_{a:08X}" for a in writers[:3]) + (" ..." if len(writers) > 3 else "")
    return f" ({sites} sites in {len(funcs)} functions" + (f"; written by {wtxt}" if writers else "; never written through $gp") + ")"


STORE_OPS = (0x28, 0x29, 0x2B, 0x3F, 0x39, 0x1F, 0x3D)


def abs_refs(ws: list, va: int = 0) -> list:
    """(offset, address, kind) for every `lui r,HI` paired with an addiu/ori or a load/store
    through r: the absolute data a function touches (CodeWarrior reaches all but small
    globals this way). kind is 'addr' (address taken), 'load' or 'store'. The pairing is
    linear, which is what the compiler emits; a branch between the two halves is rare."""
    his, out, clear_after = {}, [], False
    for i, w in enumerate(ws):
        if clear_after:                 # the instruction after a jump is its delay slot: it still runs
            clear_after = False
            pending = True
        else:
            pending = False
        op, rs, rt = w >> 26, (w >> 21) & 31, (w >> 16) & 31
        if op == 15:
            his[rt] = (w & 0xFFFF) << 16
        elif rs in his and op == 0x0D:  # lui/ori builds a constant (a float's bits), not an address
            his.pop(rt, None)
        elif rs in his and (op == 9 or op >= 0x20):
            a = (his[rs] + s16(w)) & 0xFFFFFFFF
            if a < 0x02000000:          # EE main RAM; anything above is a constant that happens to pair
                kind = "addr" if op == 9 else ("store" if op in STORE_OPS else "load")
                out.append((i * 4, a, kind))
            if op == 9 or (op not in STORE_OPS and rt != rs):
                his.pop(rt, None)
            elif op not in STORE_OPS:
                his.pop(rs, None)
        elif op in (2, 3) or (op == 0 and (w & 0x3F) in (8, 9)) or 4 <= op <= 7 or op == 1 or 20 <= op <= 23:
            clear_after = True          # a branch or jump: pairs do not survive past its delay slot
        else:
            for r in gpr_use(w)[1]:
                his.pop(r, None)
        if pending:
            his.clear()
    return out


def abs_index(orig: "Original", table: "Table") -> dict:
    """address -> [sites, set of function starts, writer starts] over every function the
    table sizes: who else touches an absolute global. Built once per image."""
    cache = getattr(orig, "_abs_index", None)
    if cache is not None:
        return cache
    idx = {}
    for fva, (_n, size) in sorted(table.by_va.items()):
        if not size or size > 0x10000:
            continue
        ws = orig.words(fva, size // 4)
        if not ws:
            continue
        for _off, a, kind in abs_refs(ws, fva):
            e = idx.setdefault(a, [0, set(), [], set()])
            e[0] += 1
            e[1].add(fva)
            e[3].add(kind)
            if kind == "store" and fva not in e[2]:
                e[2].append(fva)
    orig._abs_index = idx
    return idx


def gp_index(orig: "Original", table: "Table", gp: int) -> dict:
    """$gp-relative sites, in abs_index's shape: address -> [sites, functions, writers, kinds]."""
    cache = getattr(orig, "_gp_index", None)
    if cache is not None:
        return cache
    idx = {}
    for fva, (_n, size) in sorted(table.by_va.items()):
        if not size or size > 0x10000:
            continue
        for w in orig.words(fva, size // 4) or []:
            op = w >> 26
            if ((w >> 21) & 31) == 28 and (op >= 0x20 or op == 9):
                a = (gp + s16(w)) & 0xFFFFFFFF
                kind = "addr" if op == 9 else ("store" if op in STORE_OPS else "load")
                e = idx.setdefault(a, [0, set(), [], set()])
                e[0] += 1
                e[1].add(fva)
                e[3].add(kind + " $gp")
                if kind == "store" and fva not in e[2]:
                    e[2].append(fva)
    orig._gp_index = idx
    return idx


def abs_xref(orig: "Original", table: "Table", addr: int) -> str:
    e = abs_index(orig, table).get(addr)
    if not e:
        return ""
    sites, funcs, writers = e[0], e[1], e[2]
    wtxt = ", ".join(table.name_at(a) or f"func_{a:08X}" for a in writers[:3]) + (" ..." if len(writers) > 3 else "")
    return f" ({sites} sites in {len(funcs)} functions" + (f"; stored to by {wtxt}" if writers else "; no store through a lui/lo pair: an indexed or pointer store is not counted") + ")"


def card(orig: Original, table: Table, gp, name: str, va: int, size: int, contract: "dict | None" = None) -> str:
    ws = orig.words(va, size // 4) or []
    callees, gpdata, strings = collections.Counter(), collections.Counter(), []
    his = {}
    for i, w in enumerate(ws):
        op = w >> 26
        if op == 3:
            t = ((va + i * 4) & 0xF0000000) | ((w & 0x03FFFFFF) << 2)
            callees[table.name_at(t) or f"func_{t:08X}"] += 1
        elif op == 2:
            t = ((va + i * 4) & 0xF0000000) | ((w & 0x03FFFFFF) << 2)
            if not (va <= t < va + size):                  # a jump out of the function is a tail call
                callees[(table.name_at(t) or f"func_{t:08X}") + " (tail call)"] += 1
        elif gp and ((w >> 21) & 31) == 28 and op >= 0x20:
            gpdata[(gp + s16(w)) & 0xFFFFFFFF] += 1
        if op == 15:
            his[(w >> 16) & 31] = (w & 0xFFFF) << 16
        elif op in (9, 0x0D) and ((w >> 21) & 31) in his:
            a = (his[(w >> 21) & 31] + (s16(w) if op == 9 else w & 0xFFFF)) & 0xFFFFFFFF
            b = orig.read(a, 48)
            if b and 4 <= len(b.split(b"\0")[0]) and all(32 <= c < 127 or c in (9, 10) for c in b.split(b"\0")[0]):
                strings.append(f'{a:#x} "{b.split(chr(0).encode())[0].decode()[:40]}"')
    frame = next((-s16(w) for w in ws[:4] if (w & 0xFFFF0000) == 0x27BD0000 and s16(w) < 0), 0)
    saves = [f"{ {0x3F: 'sd', 0x1F: 'sq', 0x2B: 'sw'}[w >> 26]} ${(w >> 16) & 31}" for w in ws[:12] if (w >> 26) in (0x3F, 0x1F, 0x2B) and ((w >> 21) & 31) == 29]
    lines = [f"# {name}", f"address {va:#x}, {size} bytes ({size // 4} instructions) in {orig.name}"
             + ("" if va % 16 == 0 else "  NOT on a 16-byte boundary: CodeWarrior aligns functions to 16; this may be "
                "ee-gcc library code (newlib, libgcc, the SDK), which this lane cannot match: check the neighbours' names"),
             f"frame {frame} bytes; saves: {', '.join(saves) or 'none'}",
             "callees: " + (", ".join(f"{k} x{v}" if v > 1 else k for k, v in callees.most_common(16)) or "none (leaf)")]
    read, untouched = argument_use(ws)
    fread = float_args_read(ws)
    lines.append("argument registers read: " + (", ".join(read + fread) or "none")
                 + ("" if not callees else "; not written before the first call: " + (", ".join(untouched or []) or "none")
                    + " (a callee may take those as they came in: read the callee, the bytes cannot tell)"))
    if gpdata:
        lines.append("gp data (an address without a name is yours to name from its use):")
        for a, _n in gpdata.most_common(6):
            inside = None if table.name_at(a) else table.containing(a, 0x40)
            lines.append(f"  {table.name_at(a) or (f'{a:#x} = {inside}' if inside else '%#x unnamed' % a)}{gp_xref(orig, table, gp, a)}")
    else:
        lines.append("gp data: none")
    absd = collections.OrderedDict()
    strset = {int(x.split()[0], 16) for x in strings}
    for _off, a, kind in abs_refs(ws, va):
        if a in strset or table.size_at(a) and table.name_at(a) in callees:
            continue
        absd.setdefault(a, set()).add(kind)
    if absd:
        lines.append("absolute data (lui/lo pairs; an address without a name is yours to name from its use):")
        for a, kinds in list(absd.items())[:6]:
            nm = table.name_at(a)
            inside = None if nm else table.containing(a)
            others = "" if nm else (", ".join(f"{n} in {f}" for n, f in proposed_names(a, name)[:3]) or "none yet")
            label = nm or (f"{a:#x} = {inside}" if inside else f"{a:#x} unnamed")
            lines.append(f"  {label} [{'/'.join(sorted(kinds))}]{abs_xref(orig, table, a)}"
                         + (f"; proposed in other sandboxes: {others}" if others else "")
                         + ("  (a member of that object: reuse its declaration; '?' = its extent is not known, check with `data`)" if inside else ""))
        lines.append("  (small data is 8 bytes or less: an object the original reaches through lui/lo is larger, so declare it "
                     "as a member of a bigger struct or an unsized array, never a lone scalar; a lone one compiles $gp-relative)")
    if strings:
        lines.append("strings: " + "; ".join(strings[:6]))
    lines.append("float use: " + ("yes" if any((w >> 26) in (0x11, 0x31, 0x39) for w in ws) else "no")
                 + "; switch: " + ("jr through a register" if any((w & 0xFC1FFFFF) == 8 and ((w >> 21) & 31) != 31 for w in ws) else "no")
                 + "; 128-bit lq/sq: " + ("yes" if any((w >> 26) in (0x1E, 0x1F) and ((w >> 21) & 31) != 29 for w in ws) else "no"))
    hand = [what for what, hit in (("trapping add/addi/sub", any((w >> 26) == 8 or ((w >> 26) == 0 and (w & 0x3F) in (0x20, 0x22) and w) for w in ws)),
                                   ("MMI", any((w >> 26) == 0x1C and (w & 0x3F) in (0x08, 0x09, 0x28, 0x29) for w in ws)),
                                   ("COP2", any((w >> 26) in (0x12, 0x36, 0x3E) for w in ws))) if hit]
    if hand:
        lines.append("hand-written assembly markers: " + ", ".join(hand) + " (not C: report and stop)")
    if contract is not None:
        lines.append(f"contract: {contract_id(contract)}")
        lines.append(CONTRACT_NOTE)
    return "\n".join(lines)[:2048] + "\n"


def cmd_init(args) -> int:
    try:
        orig, table, gp, contract = setup(args)
    except (OSError, ValueError, KeyError) as e:
        print(e, file=sys.stderr)
        return 2
    va = table.value(args.name)
    if va is None:
        print(json.dumps(dict(refused=True, reason=f"the symbol table has no address for {args.name}")))
        return 3
    size = table.size_at(va)
    if not size:
        print(json.dumps(dict(refused=True, reason=f"the symbol table has no size for {args.name} at {va:#x}: "
                              "a function without an end cannot be judged (find_functions.py --csv)")))
        return 3
    if not (Path(contract["tools"]) / "mwccps2.exe").is_file():
        print(json.dumps(dict(refused=True, reason=f"no compiler at {contract['tools']}")))
        return 3
    the_card = card(orig, table, gp, args.name, va, size, contract)
    if "hand-written assembly markers:" in the_card and not args.force:
        marks = the_card.split("hand-written assembly markers:")[1].split("(")[0].strip()
        print(json.dumps(dict(refused=True, verdict="HAND_ASM", reason=f"the original has hand-written assembly markers ({marks}): "
                              "not C; record HAND_ASM (init --force opens a sandbox anyway)")))
        return 3
    sandbox = Path(args.sandbox).expanduser() if args.sandbox else SANDBOXES / args.name
    if (sandbox / "budget.json").exists():
        print(json.dumps(dict(refused=True, reason=f"{sandbox} already holds a sandbox; a relaunch takes a fresh --sandbox")))
        return 3
    sandbox.mkdir(parents=True, exist_ok=True)
    src = sandbox / f"{args.name}.c"
    src.write_text(Path(args.seed).read_text() if args.seed else
                   f"/* {args.name}: {va:#x}, {size} bytes. Write the function here; declarations above it. */\n")
    (sandbox / "card.md").write_text(the_card)
    budget = dict(function=args.name, va=va, size=size, forms_max=args.forms, no_progress_stop=args.no_progress_stop or NO_PROGRESS_DEFAULT,
                  author=args.author, source=src.name, image=str(Path(args.image).resolve()), image_sha256=sha256_file(args.image),
                  base=getattr(args, "base", None), gp=gp, symbols=[str(Path(p).resolve()) for p in args.symbols or []],
                  addresses=str(Path(args.addresses).resolve()) if args.addresses else None, binary=args.binary,
                  contract=contract, contract_id=contract_id(contract), created=time.strftime("%Y-%m-%d %H:%M:%S"), forms=[], attempts=[])
    (sandbox / "budget.json").write_text(json.dumps(budget, indent=1))
    print(json.dumps(dict(sandbox=str(sandbox), function=args.name, va=f"{va:#x}", size=size, forms_max=args.forms,
                          source=str(src), card=str(sandbox / "card.md"), compiler=budget["contract_id"])))
    return 0


def sandbox_setup(sandbox: Path):
    budget = json.loads((sandbox / "budget.json").read_text())
    ns = argparse.Namespace(image=budget["image"], base=budget.get("base"), symbols=budget.get("symbols"), addresses=budget.get("addresses"),
                            gp=budget.get("gp"), binary=budget.get("binary"), target=None, contract=None, tools=None, flags=None,
                            prefix=None, as_of=None, pragma=None, include=None, no_prefix=False)
    os.environ.pop("DECOMP_TARGET", None)
    orig, table, gp, _c = setup(ns)
    return budget, orig, table, gp, budget["contract"]


def judge_sandbox(sandbox: Path):
    budget, orig, table, gp, contract = sandbox_setup(sandbox)
    with tempfile.TemporaryDirectory(prefix="cw-form-") as td:
        r = judge_file(sandbox / budget["source"], orig, table, gp, contract, Path(td), budget["function"])
    if r.get("verdict") in ("NOT_COMPILED", "TOOLING"):
        return budget, dict(name=budget["function"], va=budget["va"], verdict=r["verdict"], diff_words=None, detail=r["compiler_output"][:1200])
    mine = [f for f in r["functions"] if f["name"] == budget["function"]]
    if not mine:
        return budget, dict(name=budget["function"], va=budget["va"], verdict="NOT_COMPILED", diff_words=None,
                            detail=f"the object defines no function named {budget['function']}")
    return budget, mine[0]


def dedupe_harvest(h) -> list:
    """[(name, "0xVA")] once each: a name with several masked fields is harvested once per field."""
    out = []
    for n, a, *_t in h or []:
        pair = [n, f"{a:#x}" if isinstance(a, int) else a]
        if pair not in out:
            out.append(pair)
    return out


def proposed_names(addr: int, skip: str = "") -> list:
    """Names other sandboxes under CW_SANDBOXES gave ADDR (their last good form's harvest):
    parallel workers see one another's choices before they invent a second name."""
    found = []
    for b in SANDBOXES.glob("*/budget.json") if SANDBOXES.is_dir() else []:
        try:
            bud = json.loads(b.read_text())
        except (OSError, ValueError):
            continue
        if bud.get("function") == skip:
            continue
        for f in reversed(bud.get("forms") or []):
            if f.get("harvest"):
                for n, a in f["harvest"]:
                    if int(a, 16) == addr and (n, bud["function"]) not in found:
                        found.append((n, bud["function"]))
                break
    return found


def cmd_form(args) -> int:
    sandbox = Path(args.sandbox).expanduser()
    hypothesis = " ".join(args.hypothesis).strip()
    if not hypothesis:
        sys.exit("state the one changed hypothesis this form tests")
    budget = json.loads((sandbox / "budget.json").read_text())
    if len(budget["forms"]) >= budget["forms_max"]:
        print(f"FORM CEILING ({budget['forms_max']}) reached: stop, report your best form and next hypothesis")
        return 2
    stop_after = int(budget.get("no_progress_stop") or NO_PROGRESS_DEFAULT)
    p = progress_state(budget["forms"])
    if p["forms_without_progress"] >= stop_after:
        print(f"NO PROGRESS ({p['forms_without_progress']} forms): stop and report the best form (form {p['best_form']}, diff_words={p['best_diff_words']}; `best --form {p['best_form']}` restores it, plain `best` takes the latest tied form)")
        return 2
    src0 = sandbox / budget["source"]
    if src0.is_file() and src0.read_text().startswith(f"/* {budget['function']}: ") and "Write the function here" in src0.read_text() \
            and not re.search(r"\b" + re.escape(budget["function"]) + r"\s*\(", src0.read_text()):
        print(f"UNWRITTEN: {src0} is still init's placeholder; write the function first (no form charged)")
        return 1
    budget, res = judge_sandbox(sandbox)
    if res["verdict"] == "TOOLING":
        print("TOOLING: " + res["detail"])
        return 3
    src = sandbox / budget["source"]
    record = dict(n=len(budget["attempts"]) + 1, hypothesis=hypothesis, verdict=res["verdict"], diff_words=res.get("diff_words"),
                  masked=res.get("masked"), source_sha256=sha256_file(src), cheats=[c["rule"] for c in res.get("cheats") or []],
                  harvest=dedupe_harvest(res.get("harvest")), time=time.strftime("%H:%M:%S"))
    same = [f["n"] for f in budget["forms"] if f.get("source_sha256") == record["source_sha256"]]
    budget["attempts"].append(record)
    budget["forms"].append(record)
    forms = sandbox / "forms"
    forms.mkdir(exist_ok=True)
    shutil.copyfile(src, forms / f"{record['n']:02d}.c")
    rows = "\n".join(render_rows(res, budget["va"], full=True))
    (forms / f"{record['n']:02d}.diff").write_text(f"# form {record['n']} {res['verdict']} {budget['contract_id']} diff_words={res.get('diff_words')}\n"
                                                    f"# {hypothesis}\n{res.get('detail', '')}\n{rows}\n")
    (sandbox / "budget.json").write_text(json.dumps(budget, indent=1))
    print(f"FORM {len(budget['forms'])}/{budget['forms_max']}: {res['verdict']}   {budget['function']} at {budget['va']:#x}   compiler={budget['contract_id']}")
    print(f"diff_words={res['diff_words'] if res.get('diff_words') is not None else '-'}" + (f"   source identical to form {same[0]}: a wasted form" if same else ""))
    print_function(res, args.full)
    if res["verdict"] in GOOD:
        return 0
    p = progress_state(budget["forms"])
    if p["forms_without_progress"] >= stop_after:
        print(f"NO PROGRESS ({p['forms_without_progress']} forms): stop and report the best form (form {p['best_form']}, diff_words={p['best_diff_words']}; `best --form {p['best_form']}` restores it, plain `best` takes the latest tied form)")
        return 2
    return 0


def cmd_verdict(args) -> int:
    sandbox = Path(args.sandbox).expanduser()
    if not (sandbox / "budget.json").is_file():
        print(f"NO_SANDBOX {sandbox}: init did not open one (a refusal such as HAND_ASM is the verdict; init printed it)")
        return 3
    budget = json.loads((sandbox / "budget.json").read_text())
    last = budget["forms"][-1] if budget.get("forms") else None
    src = sandbox / budget["source"]
    if last and src.is_file() and last.get("source_sha256") == sha256_file(src) and "harvest" in last and not args.full:
        # the source is the last judged form: its verdict stands; nothing to recompile
        p = progress_state(budget["forms"])
        if args.line:
            print(f"{last['verdict']} tier={ {'IDENTICAL': 'A', 'IDENTICAL-MASKED': 'B'}.get(last['verdict'], '-')} diff_words={last.get('diff_words')} "
                  f"forms={len(budget['forms'])}/{budget['forms_max']} {budget['function']}")
        else:
            print(json.dumps(dict(function=budget["function"], va=f"{budget['va']:#x}", verdict=last["verdict"],
                                  tier={"IDENTICAL": "A", "IDENTICAL-MASKED": "B"}.get(last["verdict"]), compiler=budget["contract_id"],
                                  diff_words=last.get("diff_words"), harvest=last.get("harvest"), cheats=last.get("cheats"),
                                  best_form=p["best_form"], forms_without_progress=p["forms_without_progress"],
                                  trend=[dict(form=f["n"], verdict=f["verdict"], diff_words=f.get("diff_words"), hypothesis=f.get("hypothesis"))
                                         for f in budget["forms"]],
                                  forms=len(budget["forms"]), forms_max=budget["forms_max"], author=budget.get("author"), cached=True,
                                  detail=[f"rows: {sandbox / 'forms' / ('%02d.diff' % last['n'])}"]), indent=1))
        return 0 if last["verdict"] in GOOD else 1
    budget, res = judge_sandbox(sandbox)
    if args.line:
        print(f"{res['verdict']} tier={ {'IDENTICAL': 'A', 'IDENTICAL-MASKED': 'B'}.get(res['verdict'], '-')} diff_words={res.get('diff_words')} "
              f"forms={len(budget['forms'])}/{budget['forms_max']} {budget['function']}")
        return 0 if res["verdict"] in GOOD else 1
    p = progress_state(budget["forms"])
    rows = render_rows(res, budget["va"], full=args.full) if res["verdict"] not in GOOD else []
    print(json.dumps(dict(function=budget["function"], va=f"{budget['va']:#x}", verdict=res["verdict"], tier={"IDENTICAL": "A", "IDENTICAL-MASKED": "B"}.get(res["verdict"]),
                          compiler=budget["contract_id"], diff_words=res.get("diff_words"), size=dict(ours=res.get("size_ours"), original=budget["size"]),
                          resolved=res.get("resolved"), masked=res.get("masked_names"), harvest=dedupe_harvest(res.get("harvest")),
                          cheats=res.get("cheats") or [], best_form=p["best_form"], forms_without_progress=p["forms_without_progress"],
                          trend=[dict(form=f["n"], verdict=f["verdict"], diff_words=f.get("diff_words"), hypothesis=f.get("hypothesis"))
                                 for f in budget["forms"]],
                          forms=len(budget["forms"]), forms_max=budget["forms_max"], author=budget.get("author"),
                          detail=[res.get("detail", "")] + (rows if args.full else rows[:12])), indent=1))
    return 0 if res["verdict"] in GOOD else 1


def cmd_best(args) -> int:
    sandbox = Path(args.sandbox).expanduser()
    budget = json.loads((sandbox / "budget.json").read_text())
    judged = [f for f in budget["forms"] if f.get("diff_words") is not None and f.get("verdict") != "CHEAT"]
    if args.form:
        pick = next((f for f in budget["forms"] if f["n"] == args.form), None)
        if not pick:
            print(f"no form {args.form}")
            return 1
    elif not judged:
        print("no judged form yet")
        return 1
    else:   # lowest diff; on a tie the latest, which carries the later (usually better-named) spelling
        pick = min(reversed(judged), key=lambda f: f["diff_words"])
    shutil.copyfile(sandbox / "forms" / f"{pick['n']:02d}.c", sandbox / budget["source"])
    print(f"restored form {pick['n']} (diff_words={pick.get('diff_words')}) into {sandbox / budget['source']}")
    return 0


def cmd_data(args) -> int:
    """Every absolute address the image's functions touch within SPAN bytes of ADDR: where a
    struct really starts (the address-taken `addiu` sites are its base candidates), which
    members exist, and who reads and writes each. A harvest names the first member a function
    touched; this is how to tell whether a lower base is in use elsewhere."""
    try:
        orig, table, gp, _c = setup(args)
    except (OSError, ValueError, KeyError) as e:
        print(e, file=sys.stderr)
        return 2
    addr = int(args.addr, 0)
    idx = dict(abs_index(orig, table))
    if gp:                                             # $gp sites too: small data has neighbours as well
        for a, e in gp_index(orig, table, gp).items():
            if a in idx:
                idx[a] = [idx[a][0] + e[0], idx[a][1] | e[1], idx[a][2] + e[2], idx[a][3] | e[3]]
            else:
                idx[a] = e
    near = sorted(a for a in idx if addr - args.span <= a <= addr + args.span)
    # a jump table or byte array taken at every byte by one function is one row, not N
    collapsed, k = [], 0
    while k < len(near):
        j = k
        while (j + 1 < len(near) and near[j + 1] == near[j] + 1 and idx[near[j + 1]][3] == {"addr"}
               and idx[near[j + 1]][1] == idx[near[k]][1]):
            j += 1
        collapsed.append((near[k], j - k + 1))
        k = j + 1
    if not near:
        print(f"no lui/lo or $gp site within {args.span:#x} of {addr:#x}")
        return 1
    print(f"absolute data within {args.span:#x} of {addr:#x} ([addr] = address taken: a base or array candidate)")
    for a, run in collapsed:
        sites, funcs, writers, kinds = idx[a]
        nm = table.name_at(a) or (", ".join(f"{n}?" for n, _f in proposed_names(a)[:2]) or "")
        if run > 1:
            nm = (nm + " " if nm else "") + f"(and every byte to {a + run - 1:#x}: a byte table or jump table)"
        fl = ", ".join(table.name_at(f) or f"func_{f:08X}" for f in sorted(funcs)[:args.funcs])
        print(f"  {a:#x} {'+%#x' % (a - addr) if a >= addr else '-%#x' % (addr - a):>8} [{'/'.join(sorted(kinds))}] "
              f"{sites:4} sites {len(funcs):3} functions {nm}  {fl}{' ...' if len(funcs) > args.funcs else ''}")
    return 0


def cmd_segments(args) -> int:
    """Coverage per segment of a segment map (decomp-target `segment_map`, default
    config/segment-map.json beside the manifest) against the ledger, and the unmatched
    functions of one segment ranked easiest first (from a triage json)."""
    tpath = Path(args.target or os.environ.get("DECOMP_TARGET") or "").expanduser()
    if not tpath.is_file():
        print("segments needs a decomp-target manifest (--target or DECOMP_TARGET)", file=sys.stderr)
        return 2
    target, root = json.loads(tpath.read_text()), tpath.parent
    rel = lambda q: (lambda r: r if r.is_absolute() else root / r)(Path(os.path.expandvars(str(q))).expanduser())
    smap = rel(target.get("segment_map", "config/segment-map.json"))
    segs = json.loads(smap.read_text())["segments"]
    funcs = []
    for r in csv.DictReader(rel(target["symbols"]).read_text().splitlines()):
        if r.get("type") == "FUNC" and r["va"]:
            funcs.append((int(r["va"], 16), r["name"], int(r["size"] or 0)))
    funcs.sort()
    matched = {}
    lp = rel(target.get("ledger", "matched.tsv"))
    if lp.is_file():
        for line in lp.read_text().splitlines():
            if line and not line.startswith("#"):
                q = line.split("\t")
                matched[int(q[1], 16)] = q[4]
    tri = {}
    tp = args.triage or target.get("triage")
    if tp and rel(tp).is_file():
        for f in json.loads(rel(tp).read_text()).get("functions", []):
            tri[int(f["va"], 16)] = f
    order = dict(trivial=0, easy=1, medium=2, hard=3, cop2=4, huge=5)
    import bisect
    vas = [f[0] for f in funcs]
    rows = []
    for sg in segs:
        if args.unit and sg["unit"] != args.unit:
            continue
        if args.domain and sg.get("domain") != args.domain:
            continue
        if not args.all and not sg.get("in_scope"):
            continue
        lo, hi = int(sg["start"], 16), int(sg["end"], 16)
        mine = funcs[bisect.bisect_left(vas, lo):bisect.bisect_left(vas, hi)] if sg["unit"] == "main" else []
        done = [f for f in mine if f[0] in matched]
        rows.append((sg, mine, done))
    if args.id:
        hit = [r for r in rows if r[0]["id"] in (args.id, f"main/{args.id}")]
        if not hit:
            print(f"no in-scope segment {args.id} (use --all for donor/asm segments)", file=sys.stderr)
            return 2
        sg, mine, done = hit[0]
        print(f"{sg['id']}  {sg.get('domain', '?')}  {sg['name']}  {sg['start']}-{sg['end']}  lane {sg.get('lane')}  "
              f"boundary {sg.get('boundary_confidence')}  matched {len(done)}/{len(mine)}")
        print(f"  name: {sg.get('name_basis', '')}")
        print(f"  boundary: {sg.get('boundary_basis', '')}")
        srcs = sorted({matched[f[0]] for f in done})
        if srcs:
            print(f"  matched functions live in: {', '.join(srcs)}")
        left = [f for f in mine if f[0] not in matched]
        left.sort(key=lambda f: (order.get((tri.get(f[0]) or {}).get("cls"), 9), (tri.get(f[0]) or {}).get("score", 0), f[0]))
        for va, name, size in left[: args.limit]:
            t = tri.get(va) or {}
            print(f"  {name}  {size:5d}  {t.get('cls', '?'):8} branches {t.get('branch_count', '?'):>3}  calls {t.get('jal_count', '?'):>3}"
                  + ("  hand-asm?" if "hand_asm" in (t.get("flags") or []) else ""))
        if len(left) > args.limit:
            print(f"  ... {len(left) - args.limit} more (--limit)")
        return 0
    tot_f = tot_d = tot_b = tot_db = 0
    print(f"{'segment':22} {'domain':12} {'conf':6} {'matched':>9} {'bytes':>15}  name")
    for sg, mine, done in rows:
        b, db = sum(f[2] for f in mine), sum(f[2] for f in done)
        tot_f, tot_d, tot_b, tot_db = tot_f + len(mine), tot_d + len(done), tot_b + b, tot_db + db
        if args.min_left is not None and len(mine) - len(done) < args.min_left:
            continue
        n = len(mine) if mine else sg.get("function_count", 0)
        print(f"{sg['id']:22} {str(sg.get('domain', '')):12} {str(sg.get('boundary_confidence', '')):6} "
              f"{len(done):4d}/{n:<4d} {db:7d}/{b:<7d}  {sg['name']}")
    print(f"total: {tot_d}/{tot_f} functions, {tot_db}/{tot_b} bytes ({100 * tot_db / max(tot_b, 1):.1f}%) in {len(rows)} segments")
    if args.write_tus:
        target["tus"] = [dict(id=sg["id"], unit=sg["unit"], start=sg["start"], end=sg["end"], lane=sg.get("lane"),
                              path=f"src/{sg['unit']}/{sg['id'].split('/')[-1]}_{re.sub(r'[^A-Za-z0-9]+', '_', sg['name']).strip('_')}.c")
                         for sg, _m, _d in rows]
        tpath.write_text(json.dumps(target, indent=1) + "\n")
        print(f"wrote {len(target['tus'])} tus into {tpath}")
    return 0


def cmd_disasm(args) -> int:
    try:
        orig, table, gp, _c = setup(args)
    except (OSError, ValueError, KeyError) as e:
        print(e, file=sys.stderr)
        return 2
    va = table.value(args.name)
    if va is None and re.fullmatch(r"0x[0-9A-Fa-f]+", args.name):
        va = int(args.name, 16)
    if va is None:
        print(f"no address for {args.name}", file=sys.stderr)
        return 1
    size = table.size_at(va) or 0x100
    lo, hi = 0, None
    if args.range:
        a, b = args.range.split(":")
        lo, hi = int(a, 0), int(b, 0)
    print(card(orig, table, gp, args.name, va, size), end="")
    print("\n".join(named_listing(orig, table, gp, va, size, lo, hi)))
    return 0


# ------------------------------------------------------------------ self-test


def _obj(functions, extra_syms=(), data=b"", data_name=".data") -> bytes:
    """A relocatable ELF shaped like mwccps2's: one .text per function with a .rel.text,
    a .data section, a symtab. functions: [(name, [words], [(offset, type, symbol name)])]."""
    names = [b"", b".symtab", b".strtab", b".shstrtab", data_name.encode()]
    syms = [("", 0, 0, 0, 0, 0)]                                         # name, value, size, type, bind, shndx
    sec_blobs = [b"", None, None, None, data]
    sec_meta = [(0, 0, 0, 0), (2, 0, 2, 0), (3, 0, 0, 0), (3, 0, 0, 0), (1, 3, 0, 0)]      # type, flags, link, info
    for nm, size, shndx in [(n, s, sx) for (n, s, sx) in extra_syms if sx == "data"]:
        syms.append((nm, 0, size, STT_OBJECT, 0, 4))
    reloc_todo = []
    for fname, words, rels in functions:
        idx = len(names)
        names += [b".text", b".rel.text"]
        sec_blobs += [struct.pack(E + f"{len(words)}I", *words), None]
        sec_meta += [(1, 6, 0, 0), (SHT_REL, 0, 1, idx)]
        syms.append((fname, 0, len(words) * 4, STT_FUNC, 1, idx))
        reloc_todo.append((idx + 1, rels))
    for nm, size, shndx in [(n, s, sx) for (n, s, sx) in extra_syms if sx == "undef"]:
        syms.append((nm, 0, size, 0, 1, 0))
    index = {s[0]: i for i, s in enumerate(syms)}
    for sec, rels in reloc_todo:
        sec_blobs[sec] = b"".join(struct.pack(E + "II", off, (index[sym] << 8) | typ) for off, typ, sym in rels)
    strtab = b"\0" + b"\0".join(s[0].encode() for s in syms[1:]) + b"\0"
    pos, offs = 1, {"": 0}
    for s in syms[1:]:
        offs[s[0]] = pos
        pos += len(s[0]) + 1
    sec_blobs[1] = b"".join(struct.pack(E + "IIIBBH", offs[n], v, sz, (b << 4) | t, 0, sx) for n, v, sz, t, b, sx in syms)
    sec_blobs[2] = strtab
    shstr = b"\0".join(names) + b"\0"
    sec_blobs[3] = shstr
    nameoff, pos = [], 0
    for n in names:
        nameoff.append(pos)
        pos += len(n) + 1
    body, where = bytearray(b"\0" * 0x40), []
    for blob in sec_blobs:
        where.append((len(body), len(blob)))
        body += blob + b"\0" * (-len(blob) % 4)
    shoff = len(body)
    for i in range(len(names)):
        typ, flags, link, info = sec_meta[i]
        body += struct.pack(E + "10I", nameoff[i], typ, flags, 0, where[i][0], where[i][1], link, info, 4, 16 if typ == 2 else 8 if typ == SHT_REL else 0)
    hdr = b"\x7fELF\x01\x01\x01" + b"\0" * 9 + struct.pack(E + "HHIIIIIHHHHHH", 1, 8, 1, 0, 0, shoff, 0, 52, 0, 0, 40, len(names), 3)
    return hdr + bytes(body[len(hdr):])


def self_test() -> int:
    checks = {}
    base, gp = 0x100000, 0x108000
    JAL = lambda t: 0x0C000000 | (t >> 2)                                 # noqa: E731
    # the original: f at 0x100040 calls g (0x100100), loads a string at 0x100200, a gp global at gp-0x7FF0
    f_orig = [0x27BDFFE0, 0xFFBF0010, 0x3C040010, JAL(0x100100), 0x24840200, 0x8F828010, 0xDFBF0010, 0x03E00008, 0x27BD0020]
    image = bytearray(0x400)
    struct.pack_into(E + "9I", image, 0x40, *f_orig)
    image[0x200:0x206] = b"hello\0"
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        (td / "img.bin").write_bytes(bytes(image))
        orig = Original(td / "img.bin", base)
        f_obj = [0x27BDFFE0, 0xFFBF0010, 0x3C040000, 0x0C000000, 0x24840000, 0x8F820000, 0xDFBF0010, 0x03E00008, 0x27BD0020]
        rels = [(0x08, R_HI16, "@1"), (0x0C, R_26, "g"), (0x10, R_LO16, "@1"), (0x14, R_GPREL16, "gCount")]
        extra = [("@1", 6, "data"), ("g", 0, "undef"), ("gCount", 4, "undef")]
        o = Obj(_obj([("f", f_obj, rels)], extra, b"hello\0\0\0"))
        fn = o.functions()[0]
        checks["object"] = fn["name"] == "f" and fn["size"] == 36 and len(o.relocs[fn["shndx"]]) == 4
        t = Table()
        t.add("f", 0x100040, 36)
        r = judge_function(o, fn, orig, t, gp, 0x100040)
        checks["masked"] = r["verdict"] == "IDENTICAL-MASKED" and r["masked_names"] == ["g", "gCount"] and r["resolved"] == 2 \
            and ("g", 0x100100, "R_MIPS_26") in r["harvest"] and ("gCount", 0x100010, "GPREL16") in r["harvest"] \
            and any("content-verified at 0x100200" in n for n in r["notes"])
        t.add("g", 0x100100, 0)
        t.add("gCount", 0x100010, 0)
        r = judge_function(o, fn, orig, t, gp, 0x100040)
        checks["tier-a"] = r["verdict"] == "IDENTICAL" and r["resolved"] == 4 and not r["masked"]
        t2 = Table()
        t2.add("f", 0x100040, 36)
        t2.add("g", 0x100104, 0)                                          # the wrong callee: a resolved field must differ
        r = judge_function(o, fn, orig, t2, gp, 0x100040)
        checks["wrong-callee"] = r["verdict"] == "IMMEDIATE" and r["diff_index"] == [3]
        o2 = Obj(_obj([("f", f_obj, rels)], extra, b"HELLO\0\0\0"))       # another string: content check fails
        r = judge_function(o2, o2.functions()[0], orig, t, gp, 0x100040)
        checks["wrong-string"] = r["verdict"] not in GOOD and any("does not hold" in n for n in r["notes"])
        swapped = list(f_obj)
        swapped[0], swapped[1] = swapped[1], swapped[0]
        o3 = Obj(_obj([("f", swapped, rels)], extra, b"hello\0\0\0"))
        r = judge_function(o3, o3.functions()[0], orig, t, gp, 0x100040)
        checks["reorder"] = r["verdict"] == "REORDER" and r["diff_words"] == 2
        regs = list(f_obj)
        regs[5] = 0x8F830000                                              # lw v1 instead of v0
        o4 = Obj(_obj([("f", regs, rels)], extra, b"hello\0\0\0"))
        checks["registers"] = judge_function(o4, o4.functions()[0], orig, t, gp, 0x100040)["verdict"] == "REGISTERS"
        short = f_obj[:7] + [0x03E00008, 0x27BD0020][:1]
        o5 = Obj(_obj([("f", short, rels)], extra, b"hello\0\0\0"))
        r = judge_function(o5, o5.functions()[0], orig, t, gp, 0x100040)
        checks["size-diff"] = r["verdict"] == "SIZE_DIFF" and "32 B vs 36 B" in r["detail"]
        tp = Table()
        tp.add("f", 0x100040, 40)                                         # an estimate that counted one word of padding
        tp.add("g", 0x100100, 0)
        tp.add("gCount", 0x100010, 0)
        checks["padding-ok"] = judge_function(o, fn, orig, tp, gp, 0x100040)["verdict"] == "IDENTICAL"
        ta = Table()
        checks["auto-names"] = ta.value("func_00144400") == 0x144400 and ta.value("D_0044E0F0") == 0x44E0F0 and ta.value("strlen") is None
        tc = Table()
        tc.add("x", 0x10)
        checks["one-address-per-name"] = not tc.add("x", 0x20) and tc.conflicts == [("x", 0x10, 0x20, "table")]
        (td / "syms.txt").write_text("f,0x100040,36\nstrlen = 0x00240F88; // type:func size:0x40\n")
        tl = Table()
        tl.load(td / "syms.txt")
        checks["table-forms"] = tl.value("f") == 0x100040 and tl.size_at(0x240F88) == 0x40
        checks["annotations"] = annotations("/* @addr gCount 0x100010 */ int x; // @addr sLocal 0x446108") == {"gCount": 0x100010, "sLocal": 0x446108}
        addr = td / "addresses.csv"
        added, conflicts = harvest_into(addr, [dict(name="f", verdict="IDENTICAL-MASKED",
                                                    harvest=[("g", 0x100100, "R_MIPS_26"), ("gCount", 0x100010, "GPREL16")])], Table())
        again, conflicts2 = harvest_into(addr, [dict(name="h", verdict="IDENTICAL-MASKED", harvest=[("g", 0x100104, "R_MIPS_26")])], Table())
        checks["harvest"] = len(added) == 2 and not conflicts and not again and conflicts2 == [("g", [0x100100, 0x100104], "h")]
        src = "int f(int *p) { return *(int *)((char *)p + 0x10); }\n#pragma divbyzerocheck on\nasm void k(void) { nop }\n"
        rules = {c["rule"] for c in lint(src, "f")}
        checks["lint"] = "pragma" in rules and ("offset-cast" in rules or len(rules) >= 1) and "asm-function" in {c["rule"] for c in lint(src, "k")}
        checks["lint-clean"] = lint("struct T { int a; int b; };\nint f(struct T *t) { return t->b; }\n", "f") == []
        forms = [dict(n=1, verdict="DIFFERENT", diff_words=9), dict(n=2, verdict="REORDER", diff_words=4),
                 dict(n=3, verdict="REORDER", diff_words=4), dict(n=4, verdict="CHEAT", diff_words=0), dict(n=5, verdict="REGISTERS", diff_words=6)]
        p = progress_state(forms)
        checks["progress"] = p == dict(best_form=2, best_diff_words=4, forms_without_progress=2)
        checks["classify"] = classify([1, 2], [2, 1])[0] == "REORDER" and classify([0x8C820004], [0x8C820008])[0] == "IMMEDIATE" \
            and classify([0x00851021], [0x00000000])[0] == "DIFFERENT"
        checks["rows"] = any(line.lstrip().startswith("!") for line in render_rows(judge_function(o4, o4.functions()[0], orig, t, gp, 0x100040), 0x100040))
        c = card(orig, t, gp, "f", 0x100040, 36)
        checks["card"] = "callees: g" in c and "gCount (1 sites in 1 functions; never written" in c and '"hello"' in c \
            and len(c) <= 2048 and "128-bit lq/sq: no" in c
        tu = Table()
        tu.add("f", 0x100040, 36)
        cu = card(orig, tu, gp, "f", 0x100040, 36)
        checks["card-unnamed-global"] = "0x100010 unnamed" in cu and "D_00100010" not in cu
        # f(a0): reads a0 into s0 before the call; g(): a0, a1 untouched at the call
        checks["argument-use"] = argument_use([0x27BDFFE0, 0xFFBF0010, 0x0080802D, 0x0C000000, 0x00000000, 0x03E00008, 0]) == (["$a0"], ["$a0", "$a1", "$a2", "$a3"]) \
            and argument_use([0x24040001, 0x0C000000, 0x00A0282D, 0x03E00008, 0]) == (["$a1"], ["$a2", "$a3"])
        checks["branch-target"] = branch_target("beqz $s0, . + 4 + (0xC << 2)", 0x100014, 0x100000) == "beqz $s0, +0x48" \
            and branch_target("bnez $a0, . + 4 + (-0x7 << 2)", 0x100020) == "bnez $a0, 0x100008"
        c2 = card(orig, t, gp, "f", 0x100040, 36, dict(tools="/nowhere/3.04", flags="-O4,p", pragmas=[]))
        checks["card-contract"] = "long 64" in c2 and "u_long128" in c2 and "contract: mwccps2 3.04 (missing) -O4,p" in c2
    # absolute data: lui v1,0x53; addiu v1,v1,-0x1448 -> 0x52ebb8 taken; lui a0,0x45; sw t0,0x10(a0) -> store
    aw = [0x3C030053, 0x2463EBB8, 0x3C040045, 0xAC880010, 0x03E00008, 0x00000000]
    checks["abs-refs"] = abs_refs(aw) == [(4, 0x52EBB8, "addr"), (12, 0x450010, "store")]
    # func_001C2CD0: a lui/ori float constant is not data; the store in jr's delay slot is
    fw = [0x3C010054, 0x3C033FC9, 0xAC20DEE0, 0x24040001, 0x3C010054, 0x34630FDB, 0xAC24DEDC, 0x3C010054,
          0x03E00008, 0xAC23DED8]
    tt = Table()
    tt.add("gState", 0x4E5B80)
    tt.add("gSized", 0x500000, 0x10)
    tt.add("func_00100000", 0x100000, 0x40)
    checks["containing"] = (tt.containing(0x4E5B8C) == "gState+0xc?" and tt.containing(0x500004) == "gSized+0x4"
                            and tt.containing(0x500010) is None and tt.containing(0x100010) is None
                            and tt.containing(0x4E5B80) is None)
    checks["dedupe-harvest"] = dedupe_harvest([("g", 0x10, "a"), ("g", 0x10, "b")]) == [["g", "0x10"]]
    checks["float-args"] = float_args_read([0xE48C0000, 0x46006006, 0x03E00008, 0x00000000]) == ["$f12"]   # swc1 $f12; mov.s
    checks["abs-refs-delay-const"] = [a for _o, a, _k in abs_refs(fw)] == [0x53DEE0, 0x53DEDC, 0x53DED8]
    ok = all(checks.values())
    print(json.dumps(dict(self_test="ok" if ok else "fail", checks=checks)))
    return 0 if ok else 1


# ----------------------------------------------------------------------- main


def common(p, contract=True):
    p.add_argument("--target", help="decomp-target/1 manifest (default DECOMP_TARGET): image, symbols, addresses, contract")
    p.add_argument("--unit", help="unit of the target (default: its first)")
    p.add_argument("--image", type=Path, help="the original: ELF, MWo overlay record, or a flat image with --base")
    p.add_argument("--base", type=lambda x: int(x, 0), help="load address of a flat image")
    p.add_argument("--symbols", type=Path, action="append", help="symbols.csv, splat lines, or name,0xVA,size lines (repeatable)")
    p.add_argument("--binary", help="rows of a symbols.csv to use (default: the image's file name)")
    p.add_argument("--addresses", type=Path, help="per-game address file (name,0xVA): read, and extended by harvesting")
    p.add_argument("--gp", type=lambda x: int(x, 0), help="_gp when neither the table nor the ELF gives it (an overlay)")
    if contract:
        p.add_argument("--contract", type=Path, help="JSON with tools, flags, prefix, pragmas, as_of, include")
        p.add_argument("--prefix", help="prefix header (default: PS2_Support/PREFIX_PS2.h of the tools)")
        p.add_argument("--no-prefix", action="store_true")
        p.add_argument("--pragma", action="append", help='a pragma for every function, e.g. "divbyzerocheck on" (repeatable)')
        p.add_argument("--as-of", help="YYYY-MM-DD for cw_run.py's clock (default $CW_AS_OF)")
        p.add_argument("-I", dest="include", action="append", help="include directory (repeatable)")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")
    c = sub.add_parser("check")
    common(c)
    c.add_argument("--tools", help="directory with mwccps2.exe (default $CW_TOOLS or ~/cwps2/3.04)")
    c.add_argument("--flags", help='compiler options (default "-O4,p")')
    c.add_argument("--function", help="judge only this function")
    c.add_argument("--no-lint", action="store_true", help="bytes only: for calibration sources that use auto names (never in the loop)")
    c.add_argument("--ledger", type=Path, help="write Tier-A rows here (ledger.py's columns)")
    c.add_argument("--json", type=Path)
    c.add_argument("--work", help="keep the build directory here")
    c.add_argument("--full", action="store_true", help="print every row of a differing function")
    c.add_argument("sources", nargs="+")
    s = sub.add_parser("sweep")
    common(s)
    s.add_argument("--tools", action="append", help="a release directory (repeatable)")
    s.add_argument("--flags", action="append", help=f"a flag set (repeatable; default {' | '.join(DEFAULT_SWEEP)})")
    s.add_argument("--json", type=Path)
    s.add_argument("sources", nargs="+")
    i = sub.add_parser("init")
    common(i)
    i.add_argument("--tools")
    i.add_argument("--flags")
    i.add_argument("--forms", type=int, default=30)
    i.add_argument("--no-progress-stop", type=int)
    i.add_argument("--author")
    i.add_argument("--sandbox")
    i.add_argument("--seed", help="a C file to start from (an earlier sandbox's best form)")
    i.add_argument("--force", action="store_true", help="open a sandbox even when the card flags hand-written assembly")
    i.add_argument("name")
    for name in ("form", "verdict", "best"):
        q = sub.add_parser(name)
        q.add_argument("sandbox")
        if name == "form":
            q.add_argument("hypothesis", nargs="+")
        if name != "best":
            q.add_argument("--full", action="store_true")
        if name == "verdict":
            q.add_argument("--line", action="store_true", help="one line: VERDICT tier diff_words forms/max NAME")
        if name == "best":
            q.add_argument("--form", type=int, help="restore this form instead of the lowest-diff one")
    d = sub.add_parser("disasm")
    common(d, contract=False)
    d.add_argument("--range", help="START:END, byte offsets from the function's first instruction (0x10:0x40)")
    d.add_argument("name")
    dd = sub.add_parser("data")
    common(dd, contract=False)
    dd.add_argument("--span", type=lambda v: int(v, 0), default=0x40, help="bytes either side (default 0x40)")
    dd.add_argument("--funcs", type=int, default=4, help="functions listed per address")
    dd.add_argument("addr")
    sg = sub.add_parser("segments", help="coverage per segment; with an id, that segment's unmatched functions easiest first")
    sg.add_argument("--target")
    sg.add_argument("--unit")
    sg.add_argument("--domain")
    sg.add_argument("--all", action="store_true", help="include out-of-scope (donor, asm) segments")
    sg.add_argument("--triage", help="triage json (default: the manifest's `triage`)")
    sg.add_argument("--limit", type=int, default=40)
    sg.add_argument("--min-left", type=int, help="list only segments with at least this many unmatched functions")
    sg.add_argument("--write-tus", action="store_true", help="write the listed segments into the manifest's tus")
    sg.add_argument("id", nargs="?")
    sub.add_parser("self-test")
    # `--flags -O4,p`: argparse reads a value that starts with a dash and holds no space as an
    # option; join it to its option so compiler flags can be written the natural way
    argv = list(sys.argv[1:] if argv is None else argv)
    joined, k = [], 0
    while k < len(argv):
        if argv[k] in ("--flags", "--pragma") and k + 1 < len(argv):
            joined.append(f"{argv[k]}={argv[k + 1]}")
            k += 2
        else:
            joined.append(argv[k])
            k += 1
    a = ap.parse_args(joined)
    if a.cmd == "self-test":
        return self_test()
    if a.cmd is None:
        ap.print_help()
        return 2
    return dict(check=cmd_check, sweep=cmd_sweep, init=cmd_init, form=cmd_form, verdict=cmd_verdict, best=cmd_best, disasm=cmd_disasm, data=cmd_data, segments=cmd_segments)[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
