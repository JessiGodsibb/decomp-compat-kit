#!/usr/bin/env python3
"""find_data_tables.py — find the sector and offset tables in a boot ELF and say which disc file each one indexes.

A game that packs its data into a few big files usually compiles their indexes into the
executable: one u32 per entry, the first 0, never decreasing, the last the file's length
(in 2048-byte sectors or in bytes) or the start of its last entry. A file-extraction pass
finds these to split the containers; a decomp wants the same tables because each one is a
named data anchor, and the code that indexes it is that container's loader. On Wild Arms 4
eleven such tables sit back to back in .data, and every one of them is read by exactly one
or two functions (`lui`/`addiu` of the table and of the table + 4, `t[i+1] - t[i]`).

This tool reads bytes only:

  * every run of non-decreasing u32 words that starts at 0, inside the ELF's loaded
    segments, at least --min entries long (leading zero padding is trimmed: the run starts
    at its last leading 0);
  * per run: VA, file offset, entry count, last value, how many entries are empty;
  * with sizes (an ISO 9660 image, a directory, or --size NAME=BYTES): the files whose
    sector count c fits the run (last == c or last == c - 1) or whose byte size equals
    the last value;
  * with --xref: the code that forms the run's address (`lui` + `addiu`/`ori`/load/store
    with the same base register, inside --text) -- the table's start, and the start + 4
    a `t[i+1] - t[i]` loader also forms;
  * with --magic TAG (repeatable): every 4-byte-aligned occurrence of that four-character
    tag in the loaded segments (an embedded sound bank such as `RXWS`), with its VA.

What it does not see: tables of u16 or of (offset, size) pairs, tables that do not start
at 0, and indexes built at run time. A run with no matching file is still reported; a
monotonic run is common in data (angle tables, cumulative counts), so the size match and
the code references are what make a run a container index.

Usage:
    find_data_tables.py SLUS_xxx.xx [--sizes GAME.iso | --sizes extracted_dir/] [--size NAME=BYTES ...]
                        [--xref] [--text 0x100000:0x2a20a8] [--min 16] [--magic RXWS] [--json out.json]
    find_data_tables.py --self-test

Exit status 0 for a completed scan, 2 on unreadable input.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import struct
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SECTOR = 2048
PT_LOAD = 1


def _tool(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_segments(d: bytes) -> list:
    """[(va, file_offset, filesz)] of the PT_LOAD segments that hold bytes."""
    if d[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    phoff, = struct.unpack_from("<I", d, 0x1C)
    phentsize, phnum = struct.unpack_from("<HH", d, 0x2A)
    segs = []
    for i in range(phnum):
        p_type, off, va, _pa, filesz, _memsz, _fl, _al = struct.unpack_from("<8I", d, phoff + i * phentsize)
        if p_type == PT_LOAD and filesz and off + filesz <= len(d):
            segs.append((va, off, filesz))
    return segs


def find_runs(d: bytes, segs: list, min_len: int = 16, max_value: int = 1 << 28) -> list:
    runs = []
    for va, off, size in segs:
        n = size // 4
        words = struct.unpack_from(f"<{n}I", d, off)
        i = 0
        while i < n:
            if words[i] != 0:
                i += 1
                continue
            j = i
            while j + 1 < n and words[j + 1] == 0:          # trim leading zero padding
                j += 1
            k = j
            while k + 1 < n and words[k] <= words[k + 1] <= max_value:
                k += 1
            count = k - j + 1
            t = words[j:k + 1]
            if count >= min_len and t[-1] > 0 and len(set(t)) * 2 >= count:
                empty = sum(1 for a, b in zip(t, t[1:]) if a == b)
                runs.append(dict(va=va + 4 * j, file_offset=off + 4 * j, entries=count, last=t[-1], empty=empty))
            i = k + 1
    return runs


def file_sizes(sizes_from, pairs) -> dict:
    out = {}
    if sizes_from:
        p = Path(sizes_from)
        if p.is_dir():
            for q in sorted(p.rglob("*")):
                if q.is_file():
                    out[str(q.relative_to(p))] = q.stat().st_size
        else:
            with open(p, "rb") as fh:
                for lo, hi, name in _tool("find_symbols").iso_files(fh):
                    out[name] = hi - lo
    for s in pairs or []:
        name, _, n = s.partition("=")
        out[name] = int(n, 0)
    return out


def match_sizes(runs: list, sizes: dict) -> None:
    for r in runs:
        hits = []
        for name, size in sizes.items():
            c = -(-size // SECTOR)
            if r["last"] in (c, c - 1):
                hits.append(dict(file=name, unit="sector", sectors=c, last_is="end" if r["last"] == c else "last entry start"))
            elif r["last"] == size:
                hits.append(dict(file=name, unit="byte", bytes=size, last_is="end"))
        r["matches"] = hits


def find_xrefs(d: bytes, segs: list, text: tuple, targets: set) -> dict:
    """{target VA: [instruction VA, ...]} for lui/low-half pairs that form a target."""
    lo, hi = text
    out = {t: [] for t in targets}
    for va, off, size in segs:
        a, b = max(lo, va), min(hi, va + size)
        regs = {}
        for pc in range(a - a % 4, b, 4):
            w, = struct.unpack_from("<I", d, off + pc - va)
            op, rs, rt, imm = w >> 26, (w >> 21) & 31, (w >> 16) & 31, w & 0xFFFF
            if w == 0x03E00008:                               # jr $ra: a new function soon
                regs = {}
                continue
            if op == 0x0F:
                regs[rt] = imm << 16
                continue
            if rs in regs and op in (0x09, 0x0D, 0x20, 0x21, 0x23, 0x24, 0x25, 0x28, 0x29, 0x2B, 0x37, 0x3F, 0x1E, 0x1F):
                v = regs[rs] | imm if op == 0x0D else (regs[rs] + (imm - 0x10000 if imm & 0x8000 else imm)) & 0xFFFFFFFF
                if v in out:
                    out[v].append(pc)
            if op not in (0x28, 0x29, 0x2B, 0x3F, 0x1F, 0x01, 0x02, 0x03, 0x04, 0x05, 0x00):
                regs.pop(rt, None)                            # rt written by an immediate op or load
            elif op == 0x00:
                regs.pop((w >> 11) & 31, None)                # rd of a register op
    return out


def find_magic(d: bytes, segs: list, tags: list) -> list:
    hits = []
    for tag in tags:
        t = tag.encode("latin1")[:4]
        for va, off, size in segs:
            i = d.find(t, off, off + size)
            while i >= 0:
                if (i - off) % 4 == 0:
                    sz, = struct.unpack_from("<I", d, i + 4) if i + 8 <= len(d) else (0,)
                    hits.append(dict(tag=tag, va=va + i - off, file_offset=i, size_word=sz))
                i = d.find(t, i + 1, off + size)
    return hits


def analyse(elf: Path, sizes_from=None, size_pairs=None, xref=False, text=None, min_len=16, magic=()) -> dict:
    d = elf.read_bytes()
    segs = load_segments(d)
    runs = find_runs(d, segs, min_len)
    sizes = file_sizes(sizes_from, size_pairs)
    if sizes:
        match_sizes(runs, sizes)
    if xref:
        text = text or (segs[0][0], segs[0][0] + segs[0][2])
        targets = {r["va"] for r in runs} | {r["va"] + 4 for r in runs}
        refs = find_xrefs(d, segs, text, targets)
        for r in runs:
            r["refs"] = sorted(refs[r["va"]])
            r["refs_plus4"] = sorted(refs[r["va"] + 4])
    return dict(elf=str(elf), segments=len(segs), files=len(sizes), runs=runs, magic=find_magic(d, segs, list(magic)))


def render(rep: dict, only_matched=False) -> str:
    out = [f"{rep['elf']}: {len(rep['runs'])} monotonic u32 run(s) starting at 0"
           + (f", sizes of {rep['files']} file(s)" if rep["files"] else "")]
    for r in rep["runs"]:
        m = r.get("matches")
        if only_matched and not m:
            continue
        line = f"  VA {r['va']:#010x} file {r['file_offset']:#08x}  {r['entries']:6d} entries  last {r['last']:>9d}  empty {r['empty']}"
        if m:
            line += "  -> " + ", ".join(f"{h['file']} ({h['unit']}s, last = {h['last_is']})" for h in m)
        elif m is not None:
            line += "  -> no file fits"
        out.append(line)
        if "refs" in r:
            fmt = lambda xs: " ".join(f"{x:#x}" for x in xs[:8]) + (" ..." if len(xs) > 8 else "") or "-"
            out.append(f"      code forms t: {fmt(r['refs'])}   t+4: {fmt(r['refs_plus4'])}")
    for h in rep["magic"]:
        out.append(f"  magic {h['tag']!r} at VA {h['va']:#010x} (file {h['file_offset']:#x}), next word {h['size_word']:#x}")
    return "\n".join(out)


# ---------------------------------------------------------------- self-test

def _elf(text: bytes, data: bytes, base=0x100000) -> bytes:
    hdr = bytearray(b"\x7fELF\x01\x01\x01" + b"\0" * 9)
    hdr += struct.pack("<HHIIIIIHHHHHH", 2, 8, 1, base, 52, 0, 0, 52, 32, 1, 40, 0, 0)
    off = 0x100
    body = text + data
    ph = struct.pack("<8I", PT_LOAD, off, base, base, len(body), len(body), 7, 16)
    return bytes(hdr) + ph + b"\0" * (off - len(hdr) - len(ph)) + body


def self_test() -> int:
    checks = {}
    base = 0x100000
    t_a = [0, 3, 3, 10, 20, 31] + list(range(40, 40 + 30))          # 36 entries, last 69 = sectors - 1
    t_b = [0, 0x800, 0x1000] + [0x1000 + 0x100 * i for i in range(1, 20)]  # byte offsets, last 0x2300
    junk = [7, 1, 9, 2] * 8
    text_len = 0x40
    data = b"\0" * 16 + struct.pack(f"<{len(t_a)}I", *t_a) + struct.pack(f"<{len(t_b)}I", *t_b) + struct.pack(f"<{len(junk)}I", *junk) + b"RXWS" + struct.pack("<I", 0x123)
    va_a = base + text_len + 16
    hi_a, lo_a = (va_a + 0x8000) >> 16, va_a & 0xFFFF
    lo4 = (va_a + 4) & 0xFFFF
    code = [
        (0x0F << 26) | (3 << 16) | hi_a,                              # lui  v1, %hi(t)
        (0x0F << 26) | (2 << 16) | hi_a,                              # lui  v0, %hi(t)
        (0x09 << 26) | (3 << 21) | (3 << 16) | lo_a,                  # addiu v1, v1, %lo(t)
        (0x09 << 26) | (2 << 21) | (2 << 16) | lo4,                   # addiu v0, v0, %lo(t+4)
        0x03E00008, 0,
    ]
    text = struct.pack(f"<{len(code)}I", *code)
    text += b"\0" * (text_len - len(text))
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        (td / "BOOT.ELF").write_bytes(_elf(text, data))
        (td / "disc").mkdir()
        (td / "disc" / "PACK.BIN").write_bytes(b"\0" * (70 * SECTOR - 5))   # 70 sectors
        (td / "disc" / "OTHER.BIN").write_bytes(b"\0" * 1000)
        rep = analyse(td / "BOOT.ELF", td / "disc", ["SMALL.DAT=0x2300"], xref=True, text=(base, base + text_len), magic=["RXWS"])
        runs = {r["va"]: r for r in rep["runs"]}
        checks["finds-both"] = len(rep["runs"]) == 2 and va_a in runs
        a = runs.get(va_a, {})
        checks["trims-padding"] = a.get("entries") == len(t_a) and a.get("file_offset") == 0x100 + text_len + 16
        checks["empty-entries"] = a.get("empty") == 1
        checks["sector-match"] = [h["file"] for h in a.get("matches", [])] == ["PACK.BIN"] and a["matches"][0]["last_is"] == "last entry start"
        b = runs.get(va_a + 4 * len(t_a), {})
        checks["back-to-back"] = b.get("entries") == len(t_b)
        checks["byte-match"] = [h["file"] for h in b.get("matches", [])] == ["SMALL.DAT"] and b["matches"][0]["unit"] == "byte"
        checks["xref"] = a.get("refs") == [base + 8] and a.get("refs_plus4") == [base + 12]
        checks["magic"] = len(rep["magic"]) == 1 and rep["magic"][0]["size_word"] == 0x123
        checks["junk-ignored"] = all(r["entries"] != len(junk) for r in rep["runs"])
        checks["render"] = "PACK.BIN (sectors, last = last entry start)" in render(rep)
        checks["min"] = len(analyse(td / "BOOT.ELF", min_len=40)["runs"]) == 0
    ok = all(checks.values())
    print(json.dumps(dict(self_test="ok" if ok else "fail", checks=checks)))
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("elf", nargs="?", type=Path)
    ap.add_argument("--sizes", help="ISO 9660 image or directory whose file sizes the runs are matched against")
    ap.add_argument("--size", action="append", metavar="NAME=BYTES", help="one more file size (repeatable)")
    ap.add_argument("--xref", action="store_true", help="list the code that forms each run's address")
    ap.add_argument("--text", help="code range for --xref, LO:HI (default: the first loaded segment)")
    ap.add_argument("--min", type=int, default=16, help="shortest run reported (default 16)")
    ap.add_argument("--magic", action="append", default=[], help="four-character tag to locate (repeatable), e.g. RXWS")
    ap.add_argument("--matched", action="store_true", help="print only runs that some file fits")
    ap.add_argument("--json", type=Path, help="write the report here")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    if not a.elf:
        ap.error("ELF is required (or --self-test)")
    text = tuple(int(x, 0) for x in a.text.split(":")) if a.text else None
    try:
        rep = analyse(a.elf, a.sizes, a.size, a.xref, text, a.min, a.magic)
    except (OSError, ValueError, struct.error) as e:
        print(f"find_data_tables: {e}", file=sys.stderr)
        return 2
    print(render(rep, a.matched))
    if a.json:
        a.json.write_text(json.dumps(rep, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
