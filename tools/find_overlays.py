#!/usr/bin/env python3
"""find_overlays.py — find every Metrowerks overlay record on a disc, wherever it is stored.

A CodeWarrior title keeps part of its code outside the boot executable, as `MWo` records
(docs/CODEWARRIOR.md §2). Silent Hill 2 ships each record as a file of its own; Wild Arms 4
ships 306 of them packed into four data files at fixed slot strides, where no directory
entry names them. Looking only at files that *are* a record finds nothing there. This tool
reads the bytes instead:

  * every `MWo1`..`MWo3` header at any 4-byte-aligned offset of a disc image, a file or a
    directory tree, kept only when its fields are coherent (sizes that fit the container,
    a printable name, a 4-byte-aligned load address, static-init pointers inside the
    overlay's own address range);
  * per record: container and offset, id, name, load address, text/data/bss sizes, the
    number of static initialisers (0 = a C overlay), a content hash, and which records
    are byte-identical copies of an earlier one (slot padding);
  * per load address: how many ids share it, their id range, the slot stride in the
    container, the largest footprint (what the window must hold);
  * with --elf BOOT: the root program's empty PT_LOAD segments against the records. On
    both CodeWarrior titles measured the linker writes one empty segment per overlay in
    id order, so *program header index == overlay id*: the report says for how many
    records the address and the memory size (header + text + data + bss) agree, which
    ids were linked but are not on the disc, and which records have no slot;
  * with --carve DIR: each distinct record as DIR/<load address>/<name>, plus index.tsv.

What it does not see: records inside compressed archives (extract them first), and
images with 2352-byte raw sectors. A clean report is not proof that a title has no
overlays: ee-gcc titles ship overlays as ELF files (fingerprint_elf.py reads those).

Usage:
    find_overlays.py GAME.iso [--elf SLUS_xxx.xx] [--carve out/overlays] [--json report.json]
    find_overlays.py extracted_dir/ --elf extracted_dir/SLUS_xxx.xx
    find_overlays.py --self-test

Exit status 0 for a completed scan (the report says what was found), 2 on unreadable input.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import json
import mmap
import struct
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
HEADER = 0x40
MAX_PART = 64 << 20            # no overlay section is near this; bounds a chance hit
PT_LOAD = 1


def _tool(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def parse_record(buf, off: int, limit: int):
    """The record at OFF when its fields are coherent, else None. LIMIT is the end of the
    container (a file's last byte, or the image's)."""
    if off + HEADER > limit or buf[off:off + 3] != b"MWo" or not (0x31 <= buf[off + 3] <= 0x33):
        return None
    version = buf[off + 3] - 0x30
    oid, load, text, data, w5, w6, w7 = struct.unpack_from("<7I", buf, off + 4)
    raw_name = bytes(buf[off + 0x20:off + 0x40]).split(b"\0", 1)[0]
    if not raw_name or any(c < 0x20 or c > 0x7E for c in raw_name):
        return None
    if load & 3 or text & 3 or text > MAX_PART or data > MAX_PART or not (text or data):
        return None
    size = HEADER + text + data
    if off + size > limit:
        return None
    if version >= 3:
        bss, si, sie = w5, w6, w7
        if bss > MAX_PART or not (load <= si <= sie <= load + size + bss + 0x100000):
            return None
        inits = (sie - si) // 4
    else:                                   # v1/v2: StaticInit, bssSize (R5), entry point
        bss, si, sie = (w6 if w6 <= MAX_PART else 0), w5, None
        if w5 and not (load <= w5 <= load + size + bss):
            return None
        inits = 1 if w5 else 0
    return dict(version=version, id=oid, name=raw_name.decode("ascii"), load=load, text=text, data=data, bss=bss,
                static_init=si, static_init_end=sie, initializers=inits, size=size)


def scan_buffer(buf, start: int, end: int, container: str, base: int = 0) -> list:
    """Every coherent record of buf[start:end]; offsets are reported relative to BASE."""
    out, pos = [], start
    while True:
        pos = buf.find(b"MWo", pos, end)
        if pos < 0:
            break
        if not (pos - base) & 3:
            r = parse_record(buf, pos, end)
            if r:
                r.update(container=container, offset=pos - base,
                         sha256=hashlib.sha256(buf[pos:pos + r["size"]]).hexdigest(), _abs=pos)
                out.append(r)
        pos += 3
    return out


def scan_path(path: Path) -> tuple:
    """(records, containers scanned, kind). A disc image is read through its ISO 9660
    directory so each record is named by the file it lies in; bytes outside every listed
    file are scanned too."""
    records = []
    if path.is_dir():
        files = sorted(p for p in path.rglob("*") if p.is_file())
        for p in files:
            if p.stat().st_size < HEADER:
                continue
            with open(p, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as m:
                records += scan_buffer(m, 0, len(m), str(p.relative_to(path)))
        return records, len(files), "directory"
    if path.stat().st_size < HEADER:
        return [], 1, "file"
    with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as m:
        files = _tool("find_symbols").iso_files(fh)
        if not files:
            return scan_buffer(m, 0, len(m), path.name), 1, "file"
        covered = 0
        for lo, hi, name in files:
            hi = min(hi, len(m))
            records += scan_buffer(m, lo, hi, name, base=lo)
            covered = max(covered, hi)
        gaps, prev = [], 0
        for lo, hi, _name in files:
            if lo > prev:
                gaps.append((prev, lo))
            prev = max(prev, hi)
        gaps.append((prev, len(m)))
        for lo, hi in gaps:
            records += scan_buffer(m, lo, hi, "(outside every listed file)")
        return records, len(files), "iso9660"


def mark_copies(records: list) -> None:
    """A record whose bytes equal an earlier record of the same id is a copy (containers
    pad unused slots with a neighbour). Two different bodies under one id are reported."""
    first = {}
    for r in records:
        key = (r["load"], r["id"])
        if key not in first:
            first[key] = r
            r["copy_of"] = None
        else:
            r["copy_of"] = first[key]["offset"] if first[key]["sha256"] == r["sha256"] else None
            r["conflict"] = first[key]["sha256"] != r["sha256"]


def groups_of(records: list) -> list:
    by = collections.OrderedDict()
    for r in records:
        by.setdefault(r["load"], []).append(r)
    out = []
    for load, rs in by.items():
        ids = sorted({r["id"] for r in rs})
        strides = collections.Counter()
        last = {}
        for r in rs:
            if r["container"] in last:
                strides[r["offset"] - last[r["container"]]] += 1
            last[r["container"]] = r["offset"]
        unique = [r for r in rs if r.get("copy_of") is None]
        out.append(dict(load=load, records=len(rs), ids=len(ids), id_min=ids[0], id_max=ids[-1],
                        distinct_bodies=len({r["sha256"][:16] + str(r["id"]) for r in unique}),
                        containers=sorted({r["container"] for r in rs}),
                        slot_stride=strides.most_common(1)[0][0] if strides else None,
                        text_total=sum(r["text"] for r in unique), data_total=sum(r["data"] for r in unique),
                        footprint_max=max(r["size"] + r["bss"] for r in rs),
                        cxx=sum(1 for r in unique if r["initializers"])))
    return out


def read_phdrs(data: bytes) -> list:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("not an ELF")
    phoff, = struct.unpack_from("<I", data, 0x1C)
    ent, num = struct.unpack_from("<HH", data, 0x2A)
    out = []
    for k in range(num):
        typ, off, va, _pa, filesz, memsz = struct.unpack_from("<6I", data, phoff + k * ent)
        out.append(dict(index=k, type=typ, va=va, filesz=filesz, memsz=memsz))
    return out


def cross_check(records: list, phdrs: list) -> dict:
    """Program header index == overlay id: test it, never assume it."""
    slots = [p for p in phdrs if p["type"] == PT_LOAD and not p["filesz"]]
    by_id = {}
    for r in records:
        by_id.setdefault(r["id"], r)
    addr_ok = size_ok = 0
    disagree = []
    for oid, r in sorted(by_id.items()):
        p = phdrs[oid] if 0 <= oid < len(phdrs) else None
        if p is None or p["type"] != PT_LOAD or p["filesz"]:
            disagree.append(dict(id=oid, name=r["name"], why="no empty PT_LOAD at program header index = id"))
            continue
        a = p["va"] == r["load"]
        s = p["memsz"] == r["size"] + r["bss"]
        addr_ok += a
        size_ok += a and s
        if not (a and s):
            disagree.append(dict(id=oid, name=r["name"], why=f"slot {p['va']:#x}+{p['memsz']:#x}, record "
                                 f"{r['load']:#x}+{r['size'] + r['bss']:#x}"))
    missing = [dict(id=p["index"], va=p["va"], memsz=p["memsz"]) for p in slots
               if p["index"] not in by_id and p["memsz"]]
    return dict(program_headers=len(phdrs), empty_segments=len(slots), record_ids=len(by_id),
                address_agrees=addr_ok, address_and_size_agree=size_ok,
                rule_holds=(size_ok == len(by_id)) if by_id else None,     # None: nothing to test it on
                disagreements=disagree[:40], slots_without_record=missing)


def carve(records: list, source: Path, kind: str, dest: Path) -> int:
    dest.mkdir(parents=True, exist_ok=True)
    rows, written, taken = [], 0, {}

    def body(r):
        if kind == "directory":
            with open(source / r["container"], "rb") as fh:
                fh.seek(r["offset"])
                return fh.read(r["size"])
        with open(source, "rb") as fh:
            fh.seek(r["_abs"])
            return fh.read(r["size"])

    for r in records:
        if r.get("copy_of") is not None:
            continue
        sub = dest / f"{r['load']:08x}"
        name = r["name"]
        if taken.get((sub, name), r["sha256"]) != r["sha256"]:      # one name, two bodies: keep both
            name = f"{Path(name).stem}.id{r['id']}{Path(name).suffix}"
        taken[(sub, name)] = r["sha256"]
        sub.mkdir(exist_ok=True)
        (sub / name).write_bytes(body(r))
        written += 1
        rows.append(f"{r['id']}\t{r['name']}\t{r['load']:#x}\t{r['text']:#x}\t{r['data']:#x}\t{r['bss']:#x}\t"
                    f"{r['initializers']}\t{r['container']}\t{r['offset']:#x}\t{sub.name}/{name}\t{r['sha256']}")
    (dest / "index.tsv").write_text("id\tname\tload\ttext\tdata\tbss\tinitializers\tcontainer\toffset\tfile\tsha256\n"
                                    + "\n".join(rows) + "\n")
    return written


def analyse(path: Path, elf: Path | None = None, carve_to: Path | None = None) -> dict:
    records, containers, kind = scan_path(path)
    mark_copies(records)
    rep = dict(input=path.name, kind=kind, containers_scanned=containers, records=len(records),
               distinct=sum(1 for r in records if r.get("copy_of") is None),
               conflicts=[dict(id=r["id"], name=r["name"], container=r["container"], offset=r["offset"])
                          for r in records if r.get("conflict")],
               groups=groups_of(records))
    if elf:
        rep["elf"] = dict(file=elf.name, **cross_check(records, read_phdrs(elf.read_bytes())))
    if carve_to:
        rep["carved"] = carve(records, path, kind, carve_to)
        rep["carved_to"] = carve_to.name
    rep["rows"] = [{k: v for k, v in r.items() if not k.startswith("_")} for r in records]
    return rep


def render(rep: dict, verbose=False) -> str:
    lines = [f"{rep['input']}: {rep['kind']}, {rep['containers_scanned']} file(s) scanned, {rep['records']} overlay "
             f"record(s), {rep['distinct']} distinct"]
    for g in rep["groups"]:
        stride = f", slots every {g['slot_stride']:#x}" if g["slot_stride"] else ""
        lines.append(f"  load {g['load']:#010x}: {g['records']} records, ids {g['id_min']}..{g['id_max']} ({g['ids']} ids), "
                     f"text {g['text_total']:#x} data {g['data_total']:#x}, largest footprint {g['footprint_max']:#x}"
                     f"{stride}, {'C++ (static initialisers in %d)' % g['cxx'] if g['cxx'] else 'C (no static initialisers)'}")
        lines.append("      in " + ", ".join(g["containers"][:6]) + (" ..." if len(g["containers"]) > 6 else ""))
    for c in rep["conflicts"]:
        lines.append(f"  CONFLICT: id {c['id']} '{c['name']}' has two different bodies ({c['container']}+{c['offset']:#x})")
    e = rep.get("elf")
    if e and not e["record_ids"]:
        lines.append(f"  {e['file']}: {e['program_headers']} program headers, {e['empty_segments']} empty PT_LOAD (overlay slots) "
                     "and no record in this input: the records are somewhere else (scan the disc image, or the "
                     "directory that holds the overlay files)")
    elif e:
        lines.append(f"  {e['file']}: {e['program_headers']} program headers, {e['empty_segments']} empty PT_LOAD; "
                     f"program header index == overlay id for {e['address_and_size_agree']} of {e['record_ids']} ids "
                     f"(address agrees {e['address_agrees']})" + ("" if e["rule_holds"] else "  -- the rule does NOT hold here"))
        if e["slots_without_record"]:
            ids = ", ".join(str(s["id"]) for s in e["slots_without_record"][:24])
            lines.append(f"      linked but not on the disc: {len(e['slots_without_record'])} id(s): {ids}")
        for d in e["disagreements"][:8]:
            lines.append(f"      id {d['id']} '{d['name']}': {d['why']}")
    if rep.get("carved") is not None:
        lines.append(f"  carved {rep['carved']} distinct record(s) into {rep['carved_to']}/<load address>/, index.tsv beside them")
    if verbose:
        for r in rep["rows"]:
            dup = "" if r.get("copy_of") is None else f"  = copy of +{r['copy_of']:#x}"
            lines.append(f"    {r['container']}+{r['offset']:#x}  id {r['id']:4}  {r['name']:16} load {r['load']:#x} "
                         f"text {r['text']:#x} data {r['data']:#x} bss {r['bss']:#x}{dup}")
    if not rep["records"]:
        lines.append("  no Metrowerks overlay record found (an ee-gcc title ships overlays as ELF files instead)")
    return "\n".join(lines)


# ---------------------------------------------------------------- self-test


def _record(version, oid, load, text: bytes, data: bytes, bss, name, inits=0) -> bytes:
    end = load + HEADER + len(text) + len(data)
    if version >= 3:
        words = (oid, load, len(text), len(data), bss, end, end + 4 * inits)
    else:
        words = (oid, load, len(text), len(data), 0, bss, 0)
    return b"MWo" + bytes([0x30 + version]) + struct.pack("<7I", *words) + name.encode().ljust(32, b"\0") + text + data


def _elf(slots) -> bytes:
    ph = struct.pack("<8I", PT_LOAD, 0x1000, 0x100000, 0x100000, 0x40, 0x80, 7, 16)
    ph += b"".join(struct.pack("<8I", PT_LOAD, 0, va, va, 0, memsz, 7, 16) for va, memsz in slots)
    hdr = bytearray(b"\x7fELF\x01\x01\x01" + b"\0" * 9)
    hdr += struct.pack("<HHIIIIIHHHHHH", 2, 8, 1, 0x100008, 52, 0, 0, 52, 32, 1 + len(slots), 40, 0, 0)
    return bytes(hdr) + ph + b"\0" * 0x40


def self_test() -> int:
    checks = {}
    code = struct.pack("<4I", 0x27BDFFE0, 0x7FB00000, 0x03E00008, 0x27BD0020)
    a = _record(3, 1, 0x6E0000, code, b"\x11" * 16, 0x80, "d01.bin")
    b = _record(3, 2, 0x6E0000, code * 2, b"", 0, "d02.bin")
    c = _record(3, 3, 0x1AD0000, code, b"\x22" * 8, 0, "batlo000.bin", inits=2)
    slot = 0x100

    def padded(x):
        return x + b"\0" * (slot - len(x))

    junk = b"MWo3" + b"\xff" * 60                         # a chance hit: absurd sizes, no printable name
    blob = padded(a) + padded(b) + padded(b) + junk + b"\0" * (slot - len(junk)) + padded(c) + b"xMWo3" + b"\0" * 80
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        (td / "disc").mkdir()
        (td / "disc" / "PACK.BIN").write_bytes(blob)
        (td / "disc" / "SMALL").write_bytes(b"MWo")
        elf = _elf([(0x6E0000, HEADER + 16 + 16 + 0x80), (0x6E0000, HEADER + 32), (0x1AD0000, HEADER + 24), (0x6E0000, 0x100)])
        (td / "disc" / "BOOT.ELF").write_bytes(elf)
        rep = analyse(td / "disc", td / "disc" / "BOOT.ELF", td / "out")
        checks["count"] = rep["records"] == 4 and rep["distinct"] == 3
        checks["rejects-junk"] = all(r["name"].endswith(".bin") for r in rep["rows"])
        checks["copy"] = [r.get("copy_of") for r in rep["rows"]] == [None, None, slot, None]
        g = {x["load"]: x for x in rep["groups"]}
        checks["groups"] = g[0x6E0000]["ids"] == 2 and g[0x6E0000]["slot_stride"] == slot and g[0x1AD0000]["cxx"] == 1 \
            and g[0x6E0000]["footprint_max"] == HEADER + 32 + 0x80
        e = rep["elf"]
        checks["phdr-index-is-id"] = e["rule_holds"] and e["address_and_size_agree"] == 3 \
            and [s["id"] for s in e["slots_without_record"]] == [4]
        checks["carve"] = rep["carved"] == 3 and (td / "out" / "006e0000" / "d01.bin").read_bytes() == a \
            and (td / "out" / "index.tsv").read_text().count("\n") == 4
        checks["render"] = "program header index == overlay id for 3 of 3" in render(rep) and "linked but not on the disc: 1" in render(rep)
        bad = _elf([(0x6E0000, 0x999), (0x6E0000, HEADER + 32), (0x1AD0000, HEADER + 24)])
        (td / "bad.elf").write_bytes(bad)
        e2 = analyse(td / "disc", td / "bad.elf")["elf"]
        checks["rule-can-fail"] = not e2["rule_holds"] and e2["address_agrees"] == 3 and e2["address_and_size_agree"] == 2
        (td / "one.bin").write_bytes(_record(1, 1, 0x80030000, code, b"", 0x30, "Overlay1.bin"))
        r1 = analyse(td / "one.bin")
        checks["v1-file"] = r1["kind"] == "file" and r1["rows"][0]["version"] == 1 and r1["rows"][0]["bss"] == 0x30
        checks["none"] = "no Metrowerks overlay record" in render(analyse(td / "bad.elf"))
        (td / "empty").mkdir()
        (td / "empty" / "x.dat").write_bytes(b"\0" * 128)
        rn = analyse(td / "empty", td / "disc" / "BOOT.ELF")
        checks["slots-but-no-records"] = rn["elf"]["rule_holds"] is None and "the records are somewhere else" in render(rn) \
            and "does NOT hold" not in render(rn)
    ok = all(checks.values())
    print(json.dumps(dict(self_test="ok" if ok else "fail", checks=checks)))
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input", nargs="?", type=Path, help="a disc image, one file, or a directory of extracted files")
    ap.add_argument("--elf", type=Path, help="the boot executable: cross-check its empty PT_LOAD segments")
    ap.add_argument("--carve", type=Path, metavar="DIR", help="write each distinct record under DIR/<load address>/")
    ap.add_argument("--json", type=Path, help="write the full report (every record) here")
    ap.add_argument("-v", "--verbose", action="store_true", help="list every record")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    if a.input is None:
        ap.error("INPUT is required (or --self-test)")
    try:
        rep = analyse(a.input, a.elf, a.carve)
    except (OSError, ValueError) as e:
        print(e, file=sys.stderr)
        return 2
    if a.json:
        a.json.write_text(json.dumps(rep, indent=1))
    print(render(rep, a.verbose))
    return 0


if __name__ == "__main__":
    sys.exit(main())
