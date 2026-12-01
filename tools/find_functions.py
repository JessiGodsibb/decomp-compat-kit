#!/usr/bin/env python3
"""find_functions.py — estimate the function table of a stripped PS2 EE image.

Every later stage of the kit wants `name, address, size` rows: triage sorts them, the
symbol transfer checks itself against them, a match needs to know where a function ends.
An unstripped game has them in `.symtab`; a stripped one (most retail discs) does not,
and before this tool the kit could only take them from another project's estimate. The
method is the one the Xenosaga II/III decomps bootstrap with, kept deliberately small:

  starts   every `jal` target inside the text (also from other images that call into this
           one: overlays, `--callers`); every data word that points into the text at a
           place where a function could begin; and, between those, whatever the sweep
           finds after a function's end;
  ends     a linear sweep from each start: the function ends at the first unconditional
           transfer (`jr $ra`, `j`, a backward `b`, `jr reg`) that no earlier branch of
           the function jumps past. Jump tables are read from the data (a run of three or
           more words pointing just past the `jr`), so a switch does not end its function
           at the first case;
  sizes    a function runs to the next start; a `j` whose target opens a stack frame is a
           sibling call and ends the function, and a jump table is as long as the bound
           check before its dispatch says (`sltiu idx,N`), so one function's table never
           runs on into the next one's.

Every start the sweep finds is kept, also one that nothing calls and that opens no frame:
merging those into the function before them looked safer and was measured worse (Xenosaga
I: 90.5 % of the real starts with merging, 99.4 % without, two false starts either way),
because GNU ld keeps unreferenced functions. `--merge-unreferenced` restores the merge for
an image whose linker dead-strips; such rows are marked `after-end` either way.

Per function it also reads the frame: how the callee-saved registers and the return
address are stored (`sq` = Metrowerks CodeWarrior or ProDG, `sd` at 8 bytes = ee-gcc
2.96/3.x, `sd` at 16 = the 1999 ee-gcc that built Sony's libraries), and from that a
link-map sketch: the address runs that one compiler built. In a CodeWarrior title the
ee-gcc runs are the Sony SDK, libc and middleware, the only part the kit's ee-gcc lanes
can judge; everything else needs the CodeWarrior lane (cw_verify.py).

This is an estimate and says so: every row carries how its start was found, and
`--truth` scores the method against a real symbol table (Xenosaga I: see docs/TOOLS.md).
Hand-written assembly, functions reached only through a register and literal data inside
the text are where it is wrong.

Usage:
  find_functions.py SLUS_xxx.xx [--callers OVERLAY ...] [--names transfer.tsv ...]
                    [--out funcs.txt] [--csv symbols.csv] [--splat names.txt] [--json report.json]
  find_functions.py OVERLAY.BIN --resident SLUS_xxx.xx        # an MWo record, or --base 0xVA for a flat image
  find_functions.py SLUS_204.69 --truth symbols.csv           # score the estimate against real symbols
  find_functions.py --self-test

--names takes transfer_symbols.py TSVs (unique, unambiguous, high/medium rows are used);
names the donors do not supply are `func_<ADDRESS>`. --out is the `name,0xVA,size` form
triage.py --funcs reads; --csv is the kit's symbols.csv (binary,name,va,size,type,bind,shndx)
for match_kit, verify and cw_verify. Exit 0 with a table, 1 when no code was found, 2 on bad input.
"""
from __future__ import annotations

import argparse
import bisect
import collections
import csv
import json
import struct
import sys
from pathlib import Path

E = "<"
JR_RA = 0x03E00008
SP, RA = 29, 31
CALLEE = frozenset(range(16, 24)) | {30}
STORE = {0x3F: "sd", 0x1F: "sq", 0x2B: "sw"}
STYLE_LABEL = {"cw": "sq saves (CodeWarrior / ProDG)", "gcc8": "sd saves, 8-byte stride (ee-gcc 2.96 / 3.x)",
               "gcc16": "sd saves, 16-byte stride (ee-gcc 2.9-991111: Sony libraries)"}
MAX_FUNC = 0x20000                 # a branch further than this is not inside one function


def op(w):
    return w >> 26


def simm(w):
    v = w & 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def is_branch(w) -> bool:
    o = w >> 26
    if o in (4, 5, 6, 7, 20, 21, 22, 23):
        return True
    if o == 1:
        return ((w >> 16) & 31) in (0, 1, 2, 3, 16, 17, 18, 19)
    return o in (0x10, 0x11, 0x12) and ((w >> 21) & 31) == 8


# -------------------------------------------------------------------- image


class Image:
    """The loaded bytes of one code image, where its text lies, and its name."""

    def __init__(self, path: Path, base=None, text_end=None):
        d = path.read_bytes()
        self.name, self.kind = path.name, "raw"
        self.segments = []                      # (va, bytes) file-backed
        self.text = None                        # (lo, hi)
        self.gp = None
        if d[:3] == b"MWo" and len(d) >= 0x40:
            _oid, load, text, _data = struct.unpack_from(E + "4I", d, 4)
            self.kind = "mwo"
            self.segments.append((load, d))
            self.text = (load + 0x40, load + 0x40 + text)
        elif d[:4] == b"\x7fELF":
            self.kind = "elf"
            phoff, shoff = struct.unpack_from(E + "II", d, 0x1C)
            phent, phnum, shent, shnum, shstrndx = struct.unpack_from(E + "HHHHH", d, 0x2A)
            for k in range(phnum):
                typ, off, va, _pa, filesz, _memsz, flags = struct.unpack_from(E + "7I", d, phoff + k * phent)
                if typ == 1 and filesz:
                    self.segments.append((va, d[off:off + filesz]))
            exe = []
            if shoff and shnum and shoff + shnum * shent <= len(d):
                secs = [struct.unpack_from(E + "10I", d, shoff + i * shent) for i in range(shnum)]
                tab = secs[shstrndx][4] if shstrndx < shnum else 0
                for s in secs:
                    b = tab + s[0]
                    nm = d[b:d.find(b"\0", b)].decode("latin1") if tab else ""
                    if nm == ".reginfo" and s[5] >= 24:
                        self.gp = struct.unpack_from(E + "I", d, s[4] + 20)[0]
                    if nm == ".text" and s[1] == 1:       # not .vutext: VU microcode is not EE code, and it
                        exe.append((s[3], s[3] + s[5]))   # can lie megabytes away with the data in between
            if exe:                             # named sections: trust them
                self.text = (min(a for a, _ in exe), max(b for _, b in exe))
        else:
            if base is None:
                raise ValueError(f"{path.name}: not an ELF or MWo record; give --base")
            self.segments.append((base, d))
        if not self.segments:
            raise ValueError(f"{path.name}: no file-backed segment")
        self.segments.sort()
        if self.text is None:
            self.text = self._detect_text()
        if text_end:
            self.text = (self.text[0], text_end)
        self.lo = self.segments[0][0]
        self.hi = max(va + len(b) for va, b in self.segments)

    def _detect_text(self):
        """No section names (the Metrowerks linker strips them; a flat image has none): the
        text is the leading run of the first segment where `jr $ra` is dense. Measured per
        16 KB window; the end is the last `jr $ra` of the last dense window."""
        va, blob = self.segments[0]
        n = len(blob) // 4
        words = struct.unpack_from(E + f"{n}I", blob, 0)
        win, last_dense, misses = 0x1000, -1, 0
        for k in range(0, n, win):
            dense = sum(1 for w in words[k:k + win] if w == JR_RA) >= 4
            if dense:
                last_dense, misses = k, 0
            else:
                misses += 1
                if last_dense >= 0 and misses >= 4:
                    break
        if last_dense < 0:
            return (va, va + n * 4)
        end = min(n, last_dense + win)
        i = max((j for j in range(last_dense, end) if words[j] == JR_RA), default=end - 2)
        return (va, va + (i + 2) * 4)

    def word(self, va):
        for sva, blob in self.segments:
            if sva <= va < sva + len(blob) - 3:
                return struct.unpack_from(E + "I", blob, va - sva)[0]
        return None

    def words(self, lo, hi):
        for sva, blob in self.segments:
            if sva <= lo and hi <= sva + len(blob):
                return struct.unpack_from(E + f"{(hi - lo) // 4}I", blob, lo - sva)
        raise ValueError(f"{lo:#x}..{hi:#x} is not inside one segment")

    def data_words(self):
        """(va, word) for every 4-byte position outside the text."""
        for sva, blob in self.segments:
            n = len(blob) // 4
            ws = struct.unpack_from(E + f"{n}I", blob, 0)
            for i, w in enumerate(ws):
                va = sva + i * 4
                if not (self.text[0] <= va < self.text[1]):
                    yield va, w


def jal_targets(words, lo, hi) -> collections.Counter:
    c = collections.Counter()
    for w in words:
        if (w >> 26) == 3:
            t = (w & 0x3FFFFFF) << 2
            if lo <= t < hi:
                c[t] += 1
    return c


# ---------------------------------------------------------------- estimation


def jump_table(img: Image, words, i, start_va, lo):
    """Targets of the jump table a `jr reg` at word index I reads, or []. The table address
    is one of the lui+lo values formed in the preceding instructions; it is accepted only
    when it holds three or more text pointers that lie after the `jr` and inside this
    function's reach (case labels follow their dispatch; a pointer to the function's own
    start, or to an earlier function, is neighbouring data, not a table entry)."""
    jr_va = lo + i * 4
    his, imms, count = set(), [], None
    for k in range(max(0, i - 20), i):
        w = words[k]
        o = w >> 26
        if o == 15:
            his.add((w & 0xFFFF) << 16)
        elif o in (9, 0x23):
            imms.append(simm(w))
        elif o == 0x0D:
            imms.append(w & 0xFFFF)
        elif o == 0x0B and 2 <= (w & 0xFFFF) <= 4096:      # sltiu idx,N: the dispatch's bound check
            count = w & 0xFFFF
    best = []
    for h in his:
        for im in imms:
            c = h + im
            if c & 3 or (img.text[0] <= c < img.text[1]):
                continue
            tg = []
            while True:
                w = img.word(c + 4 * len(tg))
                if w is None or w & 3 or not (jr_va < w < start_va + MAX_FUNC) or not (lo <= w < img.text[1]):
                    break
                tg.append(w)
                if len(tg) >= (count or 4096):          # without a bound check the run of pointers decides
                    break
            if len(tg) >= 3 and len(tg) > len(best):
                best = tg
    return best


def frame(words) -> dict:
    """How the first instructions of a function open its frame."""
    size, saves = 0, {}
    n = min(len(words), 28)
    stop = n
    for k in range(n):
        w = words[k]
        o = w >> 26
        if not size and (w & 0xFFFF0000) == 0x27BD0000 and simm(w) < 0:
            size = -simm(w)
            continue
        if k < stop and size and ((w >> 21) & 31) == SP and o in STORE:
            rt = (w >> 16) & 31
            if (rt in CALLEE or rt == RA) and rt not in saves:
                saves[rt] = (STORE[o], simm(w))
        if k >= stop:
            break
        if is_branch(w) or o in (2, 3) or (o == 0 and (w & 0x3F) in (8, 9)):
            stop = k + 2                        # the delay slot may still hold a save
    ra = saves.get(RA, (None,))[0]
    callee = sorted({v[0] for r, v in saves.items() if r != RA})
    offs = sorted(v[1] for r, v in saves.items() if r != RA or len(saves) > 1)
    stride = min((b - a for a, b in zip(offs, offs[1:])), default=0)
    if not size:
        style = "noframe"
    elif "sq" in callee or ra == "sq":
        style = "cw"
    elif callee == ["sd"]:
        style = "gcc8" if stride == 8 else ("gcc16" if stride >= 16 else "sd")
    elif not callee and ra:
        style = "ra-only"
    elif "sw" in callee or ra == "sw":
        style = "sw"
    else:
        style = "frame"
    return dict(frame=size, ra=ra, callee=callee, stride=stride, style=style)


def estimate(img: Image, callers=(), merge_unreferenced=False) -> list:
    """[dict(va, size, how, switch, frame..., jal, external)] in address order."""
    lo, hi = img.text
    lo += (-lo) & 3
    n = (hi - lo) // 4
    words = img.words(lo, lo + n * 4)
    calls = jal_targets(words, lo, hi)
    external = collections.Counter()
    for other in callers:
        olo, ohi = other.text
        olo += (-olo) & 3
        external.update(jal_targets(other.words(olo, olo + ((ohi - olo) // 4) * 4), lo, hi))
    known = sorted(set(calls) | set(external))
    known_set = set(known)
    dptr = collections.Counter()
    for _va, w in img.data_words():
        if lo <= w < hi and not w & 3:
            dptr[w] += 1
    for other in callers:
        for _va, blob in other.segments:
            m = len(blob) // 4
            for w in struct.unpack_from(E + f"{m}I", blob, 0):
                if lo <= w < hi and not w & 3:
                    dptr[w] += 1

    frags, i = [], 0
    table_targets = set()
    while i < n:
        while i < n and words[i] == 0:
            i += 1
        if i >= n:
            break
        s, start = i, lo + i * 4
        k = bisect.bisect_right(known, start)
        limit = known[k] if k < len(known) else hi          # the next called address ends this chunk
        maxt, switch = start, False
        while i < n:
            a = lo + i * 4
            if a >= limit:
                break
            w = words[i]
            o = w >> 26
            term = False
            if is_branch(w):
                t = a + 4 + simm(w) * 4
                if maxt < t < limit:
                    maxt = t
                term = (w & 0xFFFF0000) == 0x10000000 and t <= a          # b backwards
            elif o == 2:
                t = (a & 0xF0000000) | ((w & 0x3FFFFFF) << 2)
                tw = words[(t - lo) // 4] if lo <= t < hi else 0
                opens_frame = (tw & 0xFFFF8000) == 0x27BD8000              # addiu sp,sp,-N: a function starts there
                if a < t < limit and t - a < 0x2000 and t > maxt and not opens_frame:
                    maxt = t                                              # a forward `j` inside the function
                term = True
            elif w == JR_RA:
                term = True
            elif o == 0 and (w & 0x3F) == 8:
                tg = [t for t in jump_table(img, words, i, start, lo) if t < limit]
                if tg:
                    switch = True
                    table_targets.update(tg)
                    maxt = max(maxt, max(tg))
                term = True
            if term and maxt <= a + 4:
                i += 2
                break
            i += 1
        frags.append([start, (min(i, n) - s) * 4, switch])

    out = []
    for start, size, switch in frags:
        f = frame(words[(start - lo) // 4:(start - lo + size) // 4])
        referenced = start in known_set or (start in dptr and start not in table_targets)
        if merge_unreferenced and out and not referenced and not f["frame"] and start != (img.text[0] + ((-img.text[0]) & 3)):
            prev = out[-1]
            prev["size"] = start + size - prev["va"]
            prev["switch"] = prev["switch"] or switch
            continue
        how = ("jal" if start in calls else "external-jal" if start in external
               else "data-pointer" if referenced else "frame-after-end" if f["frame"]
               else "first" if not out else "after-end")
        out.append(dict(va=start, size=size, how=how, switch=switch, jal=calls.get(start, 0),
                        external=external.get(start, 0), **f))
    return out


def regions(funcs: list, min_run=4) -> list:
    """Address runs built by one compiler, read from the frames. Leaf and ra-only functions
    take the colour of the run they lie in; a run of fewer than MIN_RUN framed functions
    between two runs of one colour is absorbed (an inlined helper, a hand-written routine)."""
    runs = []
    for f in funcs:
        c = f["style"] if f["style"] in STYLE_LABEL else None
        if c is None:
            if runs:
                runs[-1]["end"] = f["va"] + f["size"]
                runs[-1]["other"] += 1
                runs[-1]["bytes"] += f["size"]
            continue
        if not runs or runs[-1]["style"] != c:
            runs.append(dict(style=c, start=f["va"], end=f["va"] + f["size"], framed=0, other=0, bytes=0))
        runs[-1]["framed"] += 1
        runs[-1]["end"] = f["va"] + f["size"]
        runs[-1]["bytes"] += f["size"]
    changed = True
    while changed:
        changed = False
        for i in range(1, len(runs) - 1):
            a, b, c = runs[i - 1], runs[i], runs[i + 1]
            if b["framed"] < min_run and a["style"] == c["style"]:
                a.update(end=c["end"], framed=a["framed"] + c["framed"], other=a["other"] + b["framed"] + b["other"] + c["other"],
                         bytes=a["bytes"] + b["bytes"] + c["bytes"])
                del runs[i:i + 2]
                changed = True
                break
    return runs


def region_of(runs: list, va: int):
    for r in runs:
        if r["start"] <= va < r["end"]:
            return r["style"]
    return None


# -------------------------------------------------------------------- names


def read_transfer(path: Path) -> dict:
    """{acceptor va: (name, size, confidence)} from a transfer_symbols.py TSV: single-hit,
    unambiguous, high or medium rows; auto names carry no information and are skipped."""
    out = {}
    with open(path) as fh:
        for r in csv.DictReader(fh, delimiter="\t"):
            vas = r["acceptor_vas"].split(",")
            if len(vas) != 1 or r.get("ambiguous") or r["confidence"] == "low":
                continue
            out[int(vas[0], 16)] = (r["name"], int(r["size"]), r["confidence"])
    return out


def is_auto_name(name: str) -> bool:
    return name.startswith(("func_", "FUN_", "sub_", "fn_"))


def apply_names(funcs: list, tables: list) -> dict:
    """Names onto the rows; returns the control: of the donor-sized functions the transfers
    placed, how many starts and sizes the estimate agrees with (auto-named donors count:
    their address and size are as good as a named one's)."""
    by_va = {f["va"]: f for f in funcs}
    placed, start_ok, size_ok, named = {}, 0, 0, 0
    for label, table in tables:
        for va, (name, size, conf) in table.items():
            placed.setdefault(va, size)
            f = by_va.get(va)
            if f is not None and not f.get("name") and not is_auto_name(name):
                f.update(name=name, name_source=label, name_confidence=conf)
                named += 1
    for va, size in placed.items():
        f = by_va.get(va)
        if f is not None:
            start_ok += 1
            size_ok += f["size"] == size
    return dict(donor_functions=len(placed), start_agrees=start_ok, start_and_size_agree=size_ok, named=named)


def score(funcs: list, truth_csv: Path, binary: str, lo: int, hi: int) -> dict:
    truth = {}
    with open(truth_csv) as fh:
        for r in csv.DictReader(fh):
            if r["binary"] == binary and r["type"] == "FUNC":
                va, size = int(r["va"], 16), int(r["size"])
                if lo <= va < hi and size:
                    truth.setdefault(va, size)
    est = {f["va"]: f["size"] for f in funcs}
    hit = [va for va in truth if va in est]
    exact = [va for va in hit if est[va] == truth[va] or (est[va] > truth[va] and est[va] - truth[va] <= 12)]
    extra = [va for va in est if va not in truth]
    missed = sorted(va for va in truth if va not in est)
    return dict(truth=len(truth), estimated=len(est), starts_found=len(hit), recall=round(len(hit) / max(1, len(truth)), 4),
                precision=round(len(hit) / max(1, len(est)), 4), size_agrees=len(exact),
                extra_starts=len(extra), missed_sample=[f"{v:#x}" for v in missed[:12]],
                extra_sample=[f"{v:#x}" for v in sorted(extra)[:12]])


# ------------------------------------------------------------------- output


def name_of(f) -> str:
    return f.get("name") or f"func_{f['va']:08X}"


def render(img: Image, funcs: list, runs: list, control=None, truth=None) -> str:
    how = collections.Counter(f["how"] for f in funcs)
    lines = [f"{img.name}: {img.kind}, text {img.text[0]:#x}..{img.text[1]:#x} ({img.text[1] - img.text[0]} bytes)"
             + (f", _gp {img.gp:#x}" if img.gp else ""),
             f"  {len(funcs)} functions estimated, {sum(f['size'] for f in funcs)} bytes covered, "
             f"{sum(1 for f in funcs if f['switch'])} with a jump table",
             "  starts: " + ", ".join(f"{k} {v}" for k, v in how.most_common())]
    styles = collections.Counter(f["style"] for f in funcs)
    lines.append("  frames: " + ", ".join(f"{k} {v}" for k, v in styles.most_common()))
    ra = collections.Counter(f["ra"] for f in funcs if f["style"] == "cw" and f["ra"])
    if ra:
        lines.append(f"  return address in sq-saving frames: {dict(ra)}")
    if len({r["style"] for r in runs}) > 1 or runs:
        lines.append("  link-map sketch (runs of one save style):")
        for r in runs:
            lines.append(f"    {r['start']:#010x}-{r['end']:#010x}  {STYLE_LABEL[r['style']]:58} "
                         f"{r['framed']:5} framed {r['other']:5} other {r['bytes']:8} B")
        tot = collections.Counter()
        for r in runs:
            tot[r["style"]] += r["bytes"]
        lines.append("    by bytes: " + ", ".join(f"{STYLE_LABEL[k].split(' (')[0]} {v}" for k, v in tot.most_common()))
    if control:
        lines.append(f"  control against {control['donor_functions']} donor-sized functions (--names): start agrees "
                     f"{control['start_agrees']}, start and size {control['start_and_size_agree']}; {control['named']} named")
    if truth:
        lines.append(f"  against {truth['truth']} real FUNC symbols: {truth['starts_found']} starts found (recall "
                     f"{truth['recall']:.1%}, precision {truth['precision']:.1%}), size agrees for {truth['size_agrees']}, "
                     f"{truth['extra_starts']} estimated starts are not symbols")
    return "\n".join(lines)


def write_outputs(args, img: Image, funcs: list, runs: list, report: dict):
    if args.out:
        Path(args.out).write_text("".join(f"{name_of(f)},{f['va']:#x},{f['size']}\n" for f in funcs))
    if args.csv:
        with open(args.csv, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(("binary", "name", "va", "size", "type", "bind", "shndx"))
            if img.gp:
                w.writerow((args.binary or img.name, "_gp", f"{img.gp:#x}", 0, "NOTYPE", "GLOBAL", 1))
            for f in funcs:
                w.writerow((args.binary or img.name, name_of(f), f"{f['va']:#x}", f["size"], "FUNC", "GLOBAL", 1))
    if args.splat:
        Path(args.splat).write_text("".join(f"{name_of(f)} = {f['va']:#010X}; // type:func size:{f['size']:#x}\n".replace("0X", "0x")
                                            for f in funcs))
    if args.json:
        report = dict(report, functions=[dict(f, name=name_of(f), region=region_of(runs, f["va"])) for f in funcs])
        Path(args.json).write_text(json.dumps(report, indent=1))


# ---------------------------------------------------------------- self-test


def _w(*ws):
    return list(ws)


def self_test() -> int:
    import tempfile
    checks = {}
    base = 0x100000
    J = lambda t: 0x08000000 | (t >> 2)          # noqa: E731
    JAL = lambda t: 0x0C000000 | (t >> 2)        # noqa: E731
    # f0 @0: a CodeWarrior frame (sd ra, sq s0), calls f1 and f3
    f0 = _w(0x27BDFFE0, 0xFFBF0010, 0x7FB00000, JAL(base + 0x30), 0, JAL(base + 0xA0), 0, 0xDFBF0010, 0x7BB00000, JR_RA, 0x27BD0020, 0)
    # f1 @0x30: leaf with an early return a branch jumps past
    f1 = _w(0x10800003, 0, JR_RA, 0x24020001, 0x24020002, JR_RA, 0)
    # pad to 0x50; f2 @0x50: referenced only by a data pointer, no frame, has a jump table at data
    pad = _w(0)
    f2 = _w(0x3C010010, 0x00240821, 0x8C221000, 0x00400008, 0, 0x24020001, JR_RA, 0, 0x24020002, JR_RA, 0, 0x24020003, JR_RA, 0)
    # f3 @0x88.. placed at 0xA0: ee-gcc frame sd/8 with s0,s1,ra, tail-calls f1 with j
    f3 = _w(0x27BDFFE0, 0xFFB00000, 0xFFB10008, 0xFFBF0010, 0xDFB00000, 0xDFB10008, 0xDFBF0010, J(base + 0x30), 0x27BD0020)
    # f4: unreferenced, opens a frame right after f3's end (found by the sweep)
    f4 = _w(0x27BDFFF0, 0xFFBF0000, 0xDFBF0000, JR_RA, 0x27BD0010)
    code = f0 + f1
    code += [0] * ((0x50 - len(code) * 4) // 4) + f2
    code += [0] * ((0xA0 - len(code) * 4) // 4) + f3 + f4
    text_len = len(code) * 4
    # data at 0x1000: the jump table of f2 (three case labels), then a pointer to f2
    table = [base + 0x64, base + 0x70, base + 0x7C]
    blob = struct.pack(E + f"{len(code)}I", *code).ljust(0x1000, b"\0") + struct.pack(E + "4I", *table, base + 0x50)
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "flat.bin"
        p.write_bytes(blob)
        img = Image(p, base=base, text_end=base + text_len)
        fs = estimate(img)
        by = {f["va"] - base: f for f in fs}
        checks["starts"] = sorted(by) == [0, 0x30, 0x50, 0xA0, 0xC4]
        checks["early-return"] = by[0x30]["size"] == 0x1C
        checks["jump-table"] = by[0x50]["switch"] and by[0x50]["size"] == 0x38 and by[0x50]["how"] == "data-pointer"
        checks["tail-call-ends"] = by[0xA0]["size"] == 0x24 and by[0xA0]["style"] == "gcc8"
        checks["frame-after-end"] = by[0xC4]["how"] == "frame-after-end" and by[0xC4]["style"] == "ra-only"
        # an unreferenced, frameless routine after a function's end is kept (and marked), or merged on request
        tail = Path(td) / "tail.bin"
        tail.write_bytes(struct.pack(E + "7I", JAL(base + 0x1000), 0, JR_RA, 0, 0x24020005, JR_RA, 0))
        timg = Image(tail, base=base, text_end=base + 0x1C)
        checks["after-end-kept"] = [(f["va"] - base, f["how"]) for f in estimate(timg)] == [(0, "first"), (0x10, "after-end")] \
            and len(estimate(timg, merge_unreferenced=True)) == 1
        checks["cw-frame"] = by[0]["style"] == "cw" and by[0]["ra"] == "sd" and by[0]["frame"] == 0x20
        runs = regions(fs, min_run=1)
        checks["regions"] = [r["style"] for r in runs] == ["cw", "gcc8"] and region_of(runs, base + 0x50) == "cw"
        tsv = Path(td) / "t.tsv"
        tsv.write_text("name\tdonor_va\tsize\tacceptor_vas\tidentical\ttotal\tconfidence\tambiguous\n"
                       f"strcpy\t0x1\t28\t{base + 0x30:#x}\t6\t6\thigh\t\n"
                       f"func_00000002\t0x2\t36\t{base + 0xA0:#x}\t9\t9\thigh\t\n"
                       f"twice\t0x3\t8\t{base:#x},{base + 0xC4:#x}\t2\t2\thigh\t\n")
        control = apply_names(fs, [("donor", read_transfer(tsv))])
        checks["names"] = by[0x30].get("name") == "strcpy" and "name" not in by[0xA0] and control == dict(
            donor_functions=2, start_agrees=2, start_and_size_agree=2, named=1)
        truth = Path(td) / "sym.csv"
        truth.write_text("binary,name,va,size,type,bind,shndx\n" + "".join(
            f"flat.bin,f{k},{base + k:#x},{by[k]['size']},FUNC,GLOBAL,1\n" for k in (0, 0x30, 0x50, 0xA0)) + f"flat.bin,gone,{base + 0x200:#x},8,FUNC,GLOBAL,1\n")
        sc = score(fs, truth, "flat.bin", base, base + 0x1000)
        checks["score"] = sc["truth"] == 5 and sc["starts_found"] == 4 and sc["size_agrees"] == 4 and sc["extra_starts"] == 1
        # an overlay calling into the image makes an otherwise unreferenced address a start
        ov = Path(td) / "ov.bin"
        ov.write_bytes(b"MWo3" + struct.pack(E + "7I", 1, 0x6E0000, 8, 0, 0, 0x6E0048, 0x6E0048) + b"o.bin".ljust(32, b"\0")
                       + struct.pack(E + "2I", JAL(base + 0x1C), 0))
        ovi = Image(ov)
        checks["mwo-image"] = ovi.kind == "mwo" and ovi.text == (0x6E0040, 0x6E0048)
        fs2 = estimate(img, callers=[ovi])
        checks["external-caller"] = any(f["va"] == base + 0x1C and f["how"] == "external-jal" for f in fs2)
        checks["render"] = "link-map sketch" in render(img, fs, runs, control, sc)
    ok = all(checks.values())
    print(json.dumps(dict(self_test="ok" if ok else "fail", checks=checks)))
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", nargs="?", type=Path, help="ELF, MWo overlay record, or a flat image with --base")
    ap.add_argument("--base", type=lambda x: int(x, 0), help="load address of a flat image")
    ap.add_argument("--text-end", type=lambda x: int(x, 0), help="end of the code (default: section names, else detected)")
    ap.add_argument("--callers", nargs="*", type=Path, default=[], help="other images whose calls land in this one (overlays)")
    ap.add_argument("--resident", type=Path, help="for an overlay: the root program, whose calls and pointers into it count")
    ap.add_argument("--names", nargs="*", type=Path, default=[], help="transfer_symbols.py TSVs: names, and a control")
    ap.add_argument("--truth", type=Path, help="a symbols.csv with real FUNC rows: score the estimate")
    ap.add_argument("--binary", help="binary column for --csv / --truth (default: the file name)")
    ap.add_argument("--out", help="write name,0xVA,size lines (triage.py --funcs)")
    ap.add_argument("--csv", help="write the kit's symbols.csv form")
    ap.add_argument("--splat", help="write splat symbol_addrs lines")
    ap.add_argument("--json", help="write the full report with one record per function")
    ap.add_argument("--min-run", type=int, default=4, help="framed functions a link-map run needs (default 4)")
    ap.add_argument("--merge-unreferenced", action="store_true",
                    help="append a start that nothing references and that opens no frame to the function before it")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    if a.image is None:
        ap.error("IMAGE is required (or --self-test)")
    try:
        img = Image(a.image, a.base, a.text_end)
        callers = [Image(p) for p in a.callers] + ([Image(a.resident)] if a.resident else [])
        funcs = estimate(img, callers, a.merge_unreferenced)
    except (OSError, ValueError, struct.error) as e:
        print(e, file=sys.stderr)
        return 2
    if not funcs:
        print(f"{a.image.name}: no function found in {img.text[0]:#x}..{img.text[1]:#x}", file=sys.stderr)
        return 1
    runs = regions(funcs, a.min_run)
    control = apply_names(funcs, [(p.stem, read_transfer(p)) for p in a.names]) if a.names else None
    truth = score(funcs, a.truth, a.binary or a.image.name, *img.text) if a.truth else None
    report = dict(image=img.name, kind=img.kind, text=[img.text[0], img.text[1]], gp=img.gp, functions_estimated=len(funcs),
                  starts=dict(collections.Counter(f["how"] for f in funcs)),
                  frames=dict(collections.Counter(f["style"] for f in funcs)), regions=runs, control=control, truth=truth)
    write_outputs(a, img, funcs, runs, report)
    print(render(img, funcs, runs, control, truth))
    return 0


if __name__ == "__main__":
    sys.exit(main())
