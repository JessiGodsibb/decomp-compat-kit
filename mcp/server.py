#!/usr/bin/env python3
"""ps2decomp: the PS2-Decomp Compatibility Kit as an MCP server.

Every tool shells out to the kit's own scripts (tools/*.py) with this interpreter,
so a verdict reached through this server is the same verdict the command line
gives, and the rules the kit enforces (anti-cheat lint, the no-progress stop, the
UNVERIFIABLE stop, the 2 KB card) stay on the server side where a model cannot
argue with them. Nothing here reads a game binary into a tool result: tools return
analyses, verdicts and diffs.

Configuration is environment only (the 2026-07-28 protocol deprecates roots; paths
never come from the model):

  DECOMP_TARGET       a decomp-target/1 manifest (docs/TOOLS.md "Targets"): a tree without the
                      xsg-i-decomp layout; supplies the upstream root, originals, binary,
                      symbols and toolchains, each still overridable by its own variable
  DECOMP_SYMBOLS      the symbol table CSV (default: the target's, else the kit's Xenosaga I table)
  DECOMP_UPSTREAM     the decomp checkout (xsg-i-decomp layout)
  DECOMP_GAME_DIR     folder holding the original executables
  DECOMP_BINARY       the original's file name (default SLUS_204.69)
  DECOMP_UNIT         the upstream unit (default main)
  DECOMP_RESIDENT     the always-loaded image an overlay calls into (default SLUS_204.69)
  EE_ROOTFS           the i386 rootfs with the stock ee-gcc 2.96 under opt/ee
  DECOMP_TOOLCHAINS   the decomp's pinned (contract) toolchains, optional
  DECOMP_MANIFEST_DIR a directory holding the private config/tu-build.json + config/tu/ outside
                      the upstream tree (optional; the public overlays.compile.json otherwise)
  DECOMP_SANDBOXES    where match sandboxes live (default ~/.cache/decomp-match)
  DECOMP_JOBS         where background job logs live (default ~/.cache/decomp-jobs)

Run:  .venv/bin/python mcp/server.py            (stdio)
      claude mcp add ps2decomp -e DECOMP_UPSTREAM=... -- .venv/bin/python mcp/server.py

doctor also reports the configured original's compiler family (fingerprint_elf.py): the kit compiles
with ee-gcc only, so on a Metrowerks CodeWarrior or SN ProDG original match_init refuses functions
with sq-saving prologues up front and every verify carries a warning (docs/CODEWARRIOR.md).

Tools, by pipeline stage: doctor | identify_fingerprint, identify_unwrap, identify_overlays,
identify_data_tables | name_estimate_functions | target_segments |
name_lookup, name_transfer_symbols | triage_function, triage_unit |
probe_toolchain_start | verify_tu, verify_unit_start | job_status |
match_init, match_card, match_disasm, match_source, match_write_function,
match_edit, match_check, match_verdict, match_best, match_patch, match_list |
cw_init, cw_disasm, cw_write, cw_check, cw_verdict, cw_best, cw_data,
cw_verify_file, cw_sweep_start.
Resources: kit://docs/{playbook|toolchain-differences|corpus|codewarrior|sdk-archive|tools|mcp|history|games|readme|bringup|cw-playbook},
kit://docs/games/{game} (one title's page; unknown names list the pages),
kit://sandbox/{function}/card, kit://sandbox/{function}/budget.
Prompt: match_one_function.

Long-running work (a whole-unit verification, the toolchain probe) returns a job
handle at once and is polled with job_status: the protocol's tasks extension is
not in the Python SDK yet, and a handle passed as an ordinary argument is what the
stateless 2026-07-28 revision asks for anyway.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from mcp.server import MCPServer
from mcp.types import ToolAnnotations

KIT = Path(__file__).resolve().parents[1]
TOOLS = KIT / "tools"
PYTHON = sys.executable
SANDBOXES = Path(os.environ.get("DECOMP_SANDBOXES", Path.home() / ".cache" / "decomp-match")).expanduser()
JOBS_DIR = Path(os.environ.get("DECOMP_JOBS", Path.home() / ".cache" / "decomp-jobs")).expanduser()
UPSTREAM = Path(os.environ["DECOMP_UPSTREAM"]).expanduser() if os.environ.get("DECOMP_UPSTREAM") else None
GAME = Path(os.environ.get("DECOMP_GAME_DIR", ".")).expanduser()
BINARY = os.environ.get("DECOMP_BINARY", "SLUS_204.69")
UNIT = os.environ.get("DECOMP_UNIT", "main")
ROOTFS = Path(os.environ.get("EE_ROOTFS", Path.home() / "ee-rootfs")).expanduser()
SYMBOLS = Path(os.environ["DECOMP_SYMBOLS"]).expanduser() if os.environ.get("DECOMP_SYMBOLS") else KIT / "symbols" / "symbols.csv"
CW_SANDBOXES = Path(os.environ.get("CW_SANDBOXES", Path.home() / ".cache" / "decomp-match-cw")).expanduser()


def _load_target():
    """The decomp-target/1 manifest named by DECOMP_TARGET (verify_decomp.Target), or None."""
    if not os.environ.get("DECOMP_TARGET"):
        return None
    spec = importlib.util.spec_from_file_location("verify_decomp", TOOLS / "verify_decomp.py")
    vd = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vd)
    return vd.Target(os.environ["DECOMP_TARGET"])


TARGET = _load_target()
if TARGET is not None:
    UPSTREAM = UPSTREAM or TARGET.root
    if not os.environ.get("DECOMP_GAME_DIR"):
        GAME = TARGET.game_dir
    if not os.environ.get("DECOMP_BINARY") and UNIT in TARGET.units:
        BINARY = TARGET.units[UNIT]["binary"]
    if not os.environ.get("DECOMP_SYMBOLS") and TARGET.symbols:
        SYMBOLS = TARGET.symbols


def unit_binary(unit: str) -> Path:
    """The original a unit is verified against: DECOMP_BINARY names the configured unit's; any
    other unit of a target takes its own (an overlay TU is never compared with the resident image)."""
    if TARGET is not None and unit in TARGET.units and (not os.environ.get("DECOMP_BINARY") or unit != UNIT):
        return (GAME if os.environ.get("DECOMP_GAME_DIR") else TARGET.game_dir) / TARGET.units[unit]["binary"]
    return GAME / BINARY


def tree_args() -> list[str]:
    """How verify_decomp.py is pointed at the configured tree: --target or --upstream."""
    return ["--target", str(TARGET.path)] if TARGET is not None else ["--upstream", str(UPSTREAM)]
DOCKER_IMAGE = os.environ.get("DECOMP_IMAGE", "debian:bookworm-slim")   # verify_decomp.py --image: passed to every verify run and to the probe
TEXT_LIMIT = 12000            # characters of tool stdout returned before truncation
DOCS = {"playbook": "MATCHING-PLAYBOOK.md", "toolchain-differences": "TOOLCHAIN-DIFFERENCES.md",
        "corpus": "CORPUS.md", "codewarrior": "CODEWARRIOR.md", "sdk-archive": "SDK-ARCHIVE.md",
        "tools": "TOOLS.md", "mcp": "MCP.md", "history": "HISTORY.md", "games": "games/README.md",
        "readme": "../README.md", "bringup": "BRINGUP.md", "cw-playbook": "CODEWARRIOR-PLAYBOOK.md"}

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)
LOCAL_WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)

server = MCPServer(
    "ps2decomp",
    title="PS2-Decomp Compatibility Kit",
    version="0.1.0",
    instructions=(
        "Tools for PS2 matching decompilation. The matching loop: match_init (one sandbox per "
        "function) -> match_card / match_disasm (evidence) -> match_write_function (your C) -> "
        "match_check with one changed hypothesis per call -> repeat until MATCH, a NO PROGRESS or "
        "ceiling stop, or an UNVERIFIABLE stop -> match_verdict -> match_patch. The tool decides "
        "exactness; never claim a match the check did not print. Read kit://docs/playbook once. The match_* "
        "and verify_* tools compile with SCE ee-gcc: on a CodeWarrior or ProDG original (doctor reports the "
        "family) they serve only the ee-gcc minority (Sony SDK, libc, middleware), and match_init refuses "
        "CodeWarrior-built functions. Those go through the CodeWarrior lane, the same loop with mwccps2: "
        "cw_init -> cw_disasm -> cw_write -> cw_check (one hypothesis per call) -> cw_verdict; "
        "kit://docs/codewarrior and kit://docs/cw-playbook. A new, stripped game starts with "
        "identify_fingerprint, identify_overlays and name_estimate_functions (kit://docs/bringup); "
        "identify_data_tables finds the container indexes compiled into the executable, whose readers are the "
        "file layer's loaders. What is known per title is kit://docs/games/<game>. When the target has a segment map, give each "
        "worker one segment (target_segments with the segment id is its work list), integrate names after every "
        "wave, treat a masked match as a lead until the names have addresses, and report a function whose code "
        "reads like another compiler than its segment's as a boundary finding (kit://docs/bringup, "
        "kit://docs/cw-playbook 'Running waves')."),
)


# ---------------------------------------------------------------- plumbing

def env():
    e = dict(os.environ)
    e.setdefault("DECOMP_SANDBOXES", str(SANDBOXES))
    e.setdefault("CW_SANDBOXES", str(CW_SANDBOXES))
    return e


def cw_contract() -> dict | None:
    """The CodeWarrior contract of the configured target (a contract with kind mwccps2), or None."""
    if TARGET is None:
        return None
    c = (TARGET.contracts or {}).get(TARGET.default_contract) or {}
    if c.get("kind") == "mwccps2":
        return c
    return next((x for x in (TARGET.contracts or {}).values() if x.get("kind") == "mwccps2"), None)


def run(tool: str, args: list[str], timeout: int = 600) -> dict[str, Any]:
    """Run one kit tool with this interpreter; return rc, stdout, stderr (bounded)."""
    cmd = [PYTHON, "-B", str(TOOLS / tool)] + [str(a) for a in args]
    try:
        done = subprocess.run(cmd, cwd=str(KIT), env=env(), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return dict(rc=124, stdout="", stderr=f"timed out after {timeout} s", command=shlex.join(cmd))
    out, err = done.stdout, done.stderr
    truncated = len(out) > TEXT_LIMIT
    # `stdout` is what a client is shown (bounded); `_out` is the whole text, for the parsers
    # of this module only. Parsing the bounded copy turned a 29 KB fingerprint report (a
    # CodeWarrior root program with 286 program headers) into `report: null` with rc 0.
    return dict(rc=done.returncode, stdout=out[:TEXT_LIMIT], stderr=err[-3000:], truncated=truncated,
                command=shlex.join(cmd), _out=out)


def parsed(r: dict):
    """The JSON a tool printed, read from its whole output, never from the bounded copy."""
    return parse_json_tail(r.get("_out") or r["stdout"])


def parse_json_tail(text: str):
    """The last JSON object a tool printed, if any."""
    for line in reversed(text.strip().splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except ValueError:
                continue
    try:
        return json.loads(text)
    except ValueError:
        return None


# ------------------------------------------------------- compiler family of the original

_FAMILY_CACHE: dict[str, dict] = {}
NOT_EE_GCC = ("metrowerks", "sn", "ambiguous")


def binary_family(path: Path | None = None) -> dict[str, Any]:
    """Which compiler family the configured original fingerprints as, cached per file identity.
    The kit's compilers are ee-gcc; a Metrowerks or ProDG original (docs/CODEWARRIOR.md) bounds
    what any match or verify here can prove."""
    p = path or (GAME / BINARY)
    try:
        st = p.stat()
    except OSError:
        return dict(family="unknown", compiler=None, confidence=None, startup=None, reason=f"{p} is not readable")
    key = f"{p}:{st.st_size}:{int(st.st_mtime)}"
    if key not in _FAMILY_CACHE:
        r = run("fingerprint_elf.py", [str(p), "--json"], timeout=300)
        rep = parsed(r) or {}
        v = rep.get("verdict") or {}
        comp = v.get("compiler") or ""
        family = ("metrowerks" if comp.startswith("Metrowerks") else "sn" if comp.startswith("SN")
                  else "ambiguous" if "ProDG or Metrowerks" in comp else "ee-gcc" if "ee-gcc" in comp else "unknown")
        _FAMILY_CACHE[key] = dict(family=family, compiler=comp or None, confidence=v.get("confidence"),
                                  startup=(rep.get("startup") or {}).get("kind"))
    return _FAMILY_CACHE[key]


def family_warning(fam: dict) -> str | None:
    if fam.get("family") in NOT_EE_GCC:
        return (f"{BINARY} fingerprints as {fam['compiler']} [{fam['confidence']}]. This kit compiles with SCE ee-gcc "
                "only, so a byte-match is possible for the ee-gcc minority alone (Sony SDK and middleware objects, "
                "sd-saving prologues); a function whose prologue saves with sq at a 16-byte stride is CodeWarrior/"
                "ProDG code that no form can reproduce here. Read kit://docs/codewarrior.")
    return None


SAVE_RE = re.compile(r"^\s*(?:[0-9a-f]{8}:\s+[0-9a-f]{8}\s+)?(sq|sd|sw)\s+\$\w+,\s*-?0x[0-9A-Fa-f]+\(\$sp\)")


def prologue_style(function: str) -> dict[str, Any]:
    """The save style of the original's prologue (sq / sd / sw against $sp in its first 24
    instructions), from match_kit's disassembly; needs no sandbox. One `sq` save decides:
    CodeWarrior for PS2 R3.0 and later keeps $ra with `sd` beside `sq` callee saves, so the
    commonest small CodeWarrior frame (`sd ra; sq s0`) counts one of each and the majority
    rule let it through as ee-gcc (Wild Arms 4). `callee_sd` says whether the frame shows
    an ee-gcc save at all: a leaf or an ra-only frame names no compiler."""
    r = run("match_kit.py", ["disasm", function, "--range", "0:96", "--brief"], timeout=300)
    if r["rc"]:
        return dict(style=None, counts={}, error=r["stderr"][-300:] or r["stdout"][-300:])
    counts: dict[str, int] = {}
    callee_sd = 0
    for line in r["stdout"].splitlines():
        m = SAVE_RE.match(line)
        if m:
            counts[m.group(1)] = counts.get(m.group(1), 0) + 1
            if m.group(1) == "sd" and not re.search(r"\$(ra|31)\b", line):
                callee_sd += 1
    style = "sq" if counts.get("sq") else (max(counts, key=counts.get) if counts else None)
    return dict(style=style, counts=counts, callee_sd=callee_sd)


_REGIONS_CACHE: dict[str, list] = {}


def link_map_regions(path: Path | None = None) -> list:
    """The address runs one compiler built, from find_functions.py's frames, cached per file
    identity: in a CodeWarrior binary the ee-gcc runs are the Sony SDK, libc and middleware."""
    p = path or (GAME / BINARY)
    try:
        st = p.stat()
    except OSError:
        return []
    key = f"{p}:{st.st_size}:{int(st.st_mtime)}"
    if key not in _REGIONS_CACHE:
        fd, tmp = tempfile.mkstemp(prefix="ps2mcp-regions-", suffix=".json")
        os.close(fd)
        try:
            r = run("find_functions.py", [str(p), "--json", tmp], timeout=300)
            _REGIONS_CACHE[key] = (json.loads(Path(tmp).read_text()).get("regions") or []) if r["rc"] == 0 else []
        except (OSError, ValueError):
            _REGIONS_CACHE[key] = []
        finally:
            Path(tmp).unlink(missing_ok=True)
    return _REGIONS_CACHE[key]


def region_style(va: int | None) -> str | None:
    if va is None:
        return None
    for run_ in link_map_regions():
        if run_["start"] <= va < run_["end"]:
            return run_["style"]
    return None


def function_va(function: str) -> int | None:
    if re.fullmatch(r"0x[0-9A-Fa-f]+", function):
        return int(function, 16)
    try:
        import csv
        with open(SYMBOLS) as fh:
            for row in csv.DictReader(fh):
                if row["name"] == function and row["binary"] == BINARY:
                    return int(row["va"], 16)
    except (OSError, KeyError, ValueError):
        pass
    m = re.fullmatch(r"(?:func|FUN|sub)_([0-9A-Fa-f]{6,8})", function)
    return int(m.group(1), 16) if m else None


def codewarrior_built(function: str) -> dict | None:
    """Why FUNCTION is CodeWarrior/ProDG code no ee-gcc form can reproduce, or None. The frame
    decides when it shows a save; a frame that names no compiler (a leaf, `sd ra` alone) is
    judged by the link-map run its address lies in."""
    pro = prologue_style(function)
    if pro.get("style") == "sq":
        return dict(prologue=pro, why="the original saves a register with sq")
    if not pro.get("callee_sd"):
        region = region_style(function_va(function))
        if region == "cw":
            return dict(prologue=pro, region=region,
                        why="its frame names no compiler and its address lies in a run of sq-saving (CodeWarrior) functions")
    return None


def sandbox_path(function_or_path: str) -> Path:
    p = Path(function_or_path).expanduser()
    if p.is_absolute():
        return p
    return SANDBOXES / function_or_path


def budget_of(sandbox: Path) -> dict:
    return json.loads((sandbox / "budget.json").read_text())


def match_kit_module():
    spec = importlib.util.spec_from_file_location("match_kit", TOOLS / "match_kit.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def toolchains_dir() -> Path | None:
    """DECOMP_TOOLCHAINS, else <upstream>/.work/toolchains: the same rule as verify_decomp.py."""
    tc = os.environ.get("DECOMP_TOOLCHAINS") or (str(TARGET.toolchains) if TARGET is not None and TARGET.toolchains
                                                 else str(UPSTREAM / ".work" / "toolchains") if UPSTREAM else None)
    return Path(tc).expanduser() if tc else None


_PROBED: dict[tuple[str, str], bool] = {}     # (resolved path, image) -> True: successes only, per process


def docker_sees(path: Path, test: str, timeout: int = 180) -> dict[str, Any]:
    """Mount PATH read-only into the kit's box (the same `-v` bind and `--platform linux/386`
    verify_decomp.py uses, so the probe sees what the build sees) and run the shell TEST
    there. A directory that exists on the host can still be empty inside the box: on the
    first machine colima shared /Users but not the separate volume mounted at ~/kosmos,
    and the contract cc1 then failed with "cannot open shared object file" (rc 127) on
    every TU. `kind` tells a failed probe ("unshared") from docker itself failing
    ("docker": no daemon, no image after the pull timeout). Successes are cached for the
    process: the mount topology does not change under a running server, and a probe is
    a container start (seconds; the first one may also pull the image)."""
    key = (str(path.resolve()), DOCKER_IMAGE)
    if _PROBED.get(key):
        return dict(ok=True, cached=True)
    cmd = ["docker", "run", "--rm", "--platform", "linux/386", "-v", f"{path.resolve()}:/probe:ro",
           DOCKER_IMAGE, "/bin/sh", "-c", test]
    try:
        d = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return dict(ok=False, kind="docker", error="docker: command not found")
    except subprocess.TimeoutExpired:
        return dict(ok=False, kind="docker", error=f"docker probe exceeded {timeout} s (a first run pulls {DOCKER_IMAGE}; "
                                                    "run `docker pull --platform linux/386 " + DOCKER_IMAGE + "` and retry)")
    if d.returncode == 0:
        _PROBED[key] = True
        return dict(ok=True)
    err = d.stderr.strip()[-300:]
    if err and "docker" in err.lower() and "daemon" in err.lower():
        return dict(ok=False, kind="docker", error=err)
    return dict(ok=False, kind="unshared", error=err or f"`{test}` failed inside the box")


def contract_probe() -> str:
    """The shell test a usable toolchains mount passes: the kit-default pair verify_decomp.py
    prefers (its CONTRACT_CC1/CONTRACT_AS), or else any pinned `<name>/bin/cc1` for a decomp
    whose contract comes from config/toolchain-identity.json."""
    try:
        spec = importlib.util.spec_from_file_location("verify_decomp", TOOLS / "verify_decomp.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        pair = f"( test -r /probe/{shlex.quote(mod.CONTRACT_CC1)} && test -r /probe/{shlex.quote(mod.CONTRACT_AS)} ) || "
    except Exception:
        pair = ""
    return pair + "ls /probe/*/bin/cc1 >/dev/null 2>&1"


def contract_blocker() -> str | None:
    """None when a contract build can run; otherwise why it cannot, so verify_* and match_init
    refuse up front instead of reporting every TU as BUILD FAILED."""
    tc = toolchains_dir()
    if not tc or not tc.is_dir():
        return f"no toolchains directory ({tc}): set DECOMP_TOOLCHAINS to the decomp's pinned toolchains"
    seen = docker_sees(tc, contract_probe())
    if seen["ok"]:
        return None
    if seen.get("kind") == "docker":
        return f"docker cannot run the kit's box: {seen['error']}"
    return (f"{tc} holds no pinned cc1 visible inside the docker box ({seen['error']}): the directory is not "
            "shared with docker (on macOS/colima only /Users is, not a separate volume mounted under it); "
            "point DECOMP_TOOLCHAINS at a copy on the shared disk")


# ---------------------------------------------------------------- doctor

@server.tool(annotations=READ_ONLY, description="Report the server's configuration and whether each dependency "
             "(upstream checkout, originals, symbol table, stock rootfs, contract toolchains, docker, rabbitizer) "
             "is in place. Call first when any other tool fails with a tooling error.")
def doctor() -> dict[str, Any]:
    checks = {}
    if TARGET is not None:
        tus = sum(len(TARGET.tus(u)) for u in TARGET.units)
        cw = cw_contract()
        checks["target"] = dict(path=str(TARGET.path), name=TARGET.name, units=sorted(TARGET.units), tus=tus,
                                contracts=sorted(TARGET.contracts), ok=tus > 0 or cw is not None)
        if cw is not None:
            tools = Path(os.path.expandvars(str(cw.get("tools", "")))).expanduser()
            which = parsed(run("cw_run.py", ["--which"], timeout=60)) or {}
            checks["codewarrior"] = dict(contract=TARGET.default_contract, tools=str(tools), flags=cw.get("flags"),
                                         pragmas=cw.get("pragmas") or [], compiler_present=(tools / "mwccps2.exe").is_file(),
                                         runner=which.get("runner"), runner_why=which.get("why"),
                                         ok=(tools / "mwccps2.exe").is_file() and bool(which.get("ok")),
                                         sandboxes=str(CW_SANDBOXES))
    checks["upstream"] = dict(path=str(UPSTREAM), ok=bool(UPSTREAM and (UPSTREAM / "config" / "tu-build.json").is_file()
                                                           or (UPSTREAM and (UPSTREAM / "config" / "objects").is_dir())
                                                           or TARGET is not None))
    checks["game_dir"] = dict(path=str(GAME), binary=BINARY, ok=(GAME / BINARY).is_file())
    checks["unit"] = UNIT
    checks["symbols"] = dict(path=str(SYMBOLS), ok=SYMBOLS.is_file())
    checks["rootfs"] = dict(path=str(ROOTFS), ok=(ROOTFS / "lib" / "ld-linux.so.2").is_file()
                            and (ROOTFS / "opt" / "ee" / "bin" / "ee-as").is_file())
    mdir = Path(os.environ["DECOMP_MANIFEST_DIR"]).expanduser() if os.environ.get("DECOMP_MANIFEST_DIR") else UPSTREAM
    manifest = (mdir / "config" / "tu-build.json" if mdir else None) if TARGET is None else TARGET.path
    public = UPSTREAM / "config" / "objects" / "overlays.compile.json" if UPSTREAM else None
    has_private, has_public = bool(manifest and manifest.is_file()), bool(public and public.is_file())
    checks["manifest"] = dict(private=str(manifest), private_ok=has_private, public=str(public), public_ok=has_public,
                              ok=has_private or has_public or TARGET is not None,
                              note=("TU discovery uses the target manifest (DECOMP_TARGET)" if TARGET is not None
                                    else "TU discovery uses the private manifest (config/tu-build.json + config/tu/<unit>/)" if has_private
                                    else "TU discovery uses the upstream's public config/objects/overlays.compile.json" if has_public
                                    else "no TU manifest: neither config/tu-build.json (DECOMP_MANIFEST_DIR) nor config/objects/overlays.compile.json"))
    if has_private and TARGET is None and not os.environ.get("DECOMP_MANIFEST_DIR") and UPSTREAM and (UPSTREAM / ".git").exists():
        checks["manifest"]["warning"] = ("config/tu-build.json sits inside a git checkout: the upstream's own configure "
                                         "reads it as the provider contract and refuses on a cc1 mismatch (data_carve); "
                                         "keep the manifest outside and point DECOMP_MANIFEST_DIR at it")
    tc = toolchains_dir()
    checks["toolchains"] = dict(path=str(tc) if tc else None, ok=bool(tc and tc.is_dir()))
    if tc and tc.is_dir() and UPSTREAM and TARGET is None:
        try:
            spec = importlib.util.spec_from_file_location("verify_decomp", TOOLS / "verify_decomp.py")
            vd = importlib.util.module_from_spec(spec); spec.loader.exec_module(vd)
            pin = vd.upstream_cc1_pin(UPSTREAM)
            pair = vd.resolve_contract(tc, UPSTREAM)
            sha = hashlib.sha256(Path(pair["cc1_path"]).read_bytes()).hexdigest() if pair else None
            checks["contract"] = dict(pair=pair["contract"] if pair else None, cc1=str(pair["cc1_path"]) if pair else None,
                                      upstream_pin=pin, current=(sha == pin) if (pin and sha) else None)
            if pin and not (pair and sha == pin):
                checks["contract"]["note"] = ("the upstream pins a cc1 this toolchains directory does not hold: reproduce it "
                                              "from config/toolchain-identity.json (KOS-MOS: kit/toolchain/fetch_compilers.py "
                                              f"--root {tc}); until then contract verdicts use the older pair and can differ "
                                              "by a few words on functions the newer patches change")
        except Exception as e:
            checks["contract"] = dict(error=str(e)[-200:])
    if tc and tc.is_dir() and TARGET is not None:
        # a target names its tools per contract: each pair must be there, and when the tree pins
        # a cc1 (config/toolchain-identity.json tools.<name>.files.cc1) the one found must be that one
        try:
            pins = {str(t.get("dir")) + "/cc1": (t.get("files") or {}).get("cc1") for t in
                    (json.loads((UPSTREAM / "config" / "toolchain-identity.json").read_text()).get("tools") or {}).values()
                    if isinstance(t, dict) and t.get("dir")}
        except (OSError, ValueError, AttributeError):
            pins = {}
        rows = {}
        for name, c in TARGET.contracts.items():
            if c.get("kind") == "mwccps2":            # judged by cw_verify.py, reported under `codewarrior`
                continue
            cc1, ee_as = tc / c["cc1"], tc / c["as"]
            sha = hashlib.sha256(cc1.read_bytes()).hexdigest() if cc1.is_file() else None
            pin = pins.get(c["cc1"])
            rows[name] = dict(cc1=c["cc1"], ee_as=c["as"], as_flags=c.get("as_flags"), present=bool(sha) and ee_as.is_file(),
                              upstream_pin=pin, current=(sha == pin) if (pin and sha) else None)
        checks["contract"] = dict(ok=all(r["present"] and r["current"] is not False for r in rows.values()), contracts=rows)
    if checks["game_dir"]["ok"]:
        fam = binary_family()
        checks["binary_compiler"] = dict(ok=True, **fam)
        if (w := family_warning(fam)):
            checks["binary_compiler"]["note"] = w
    try:
        d = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=20)
        checks["docker"] = dict(ok=d.returncode == 0, version=d.stdout.strip() or d.stderr.strip()[-200:])
    except (OSError, subprocess.TimeoutExpired) as e:
        checks["docker"] = dict(ok=False, error=str(e))
    if checks["toolchains"]["ok"] and checks["docker"]["ok"]:
        # The host-side is_dir() is not enough: the box must see the pinned cc1 through the mount.
        seen = docker_sees(tc, contract_probe())
        checks["toolchains"]["visible_in_docker"] = seen["ok"]
        if not seen["ok"]:
            checks["toolchains"]["ok"] = False
            checks["toolchains"]["error"] = seen["error"]
            checks["toolchains"]["note"] = ("contract builds would fail on every TU; point DECOMP_TOOLCHAINS at a "
                                            "directory docker shares (on macOS/colima: under /Users, not a separate volume)")
    try:
        import rabbitizer  # noqa: F401
        checks["rabbitizer"] = dict(ok=True)
    except ImportError:
        checks["rabbitizer"] = dict(ok=False, note="pip install rabbitizer==1.16.2 into the kit venv; match_init refuses without it")
    checks["sandboxes"] = str(SANDBOXES)
    checks["python"] = PYTHON
    ok = all(v.get("ok", True) if isinstance(v, dict) else True for v in checks.values())
    return dict(ok=ok, checks=checks)


# ---------------------------------------------------------------- identify

@server.tool(annotations=READ_ONLY, description="Which compiler built a PS2 code image (ELF, MWo3 overlay, or an "
             "unwrapped .image with its sidecar): vendor strings, container tells, prologue census, idioms, SDK banners. "
             "Returns the tool's JSON report.")
def identify_fingerprint(path: str, base: str | None = None, verbose: bool = False) -> dict[str, Any]:
    args = [path, "--json"] + (["--base", base] if base else []) + (["-v"] if verbose else [])
    r = run("fingerprint_elf.py", args, timeout=300)
    report = parsed(r)
    out = dict(report=report, rc=r["rc"], stderr=r["stderr"])
    if report is None:                      # never a silent null: say that the tool printed no JSON
        out["error"] = "fingerprint_elf.py printed no JSON report"
        out["text"] = r["stdout"][-1500:]
    return out


@server.tool(annotations=LOCAL_WRITE, description="Describe (or unwrap into out_dir) a code image that is not a plain "
             "ELF: a zlib-stub boot ELF, a Metrowerks MWo3 overlay, or a plain ELF flattened. With out_dir it writes "
             "<name>.image and <name>.json there.")
def identify_unwrap(path: str, out_dir: str | None = None, base: str | None = None) -> dict[str, Any]:
    args = [path] + (["--out", out_dir] if out_dir else ["--describe"]) + (["--base", base] if base else [])
    r = run("unwrap_image.py", args, timeout=300)
    result = parsed(r)
    if isinstance(result, dict) and len(result.get("segments") or []) > 24:
        # an overlay root lists one empty segment per overlay: keep the file-backed ones and say how many were dropped
        segs = result["segments"]
        kept = [x for x in segs if str(x.get("filesz", x.get("size", "0x1"))) not in ("0x0", "0", 0)]
        result = dict(result, segments=kept, segments_omitted=len(segs) - len(kept),
                      note="empty segments omitted: identify_overlays maps them to the overlay records on the disc")
    return dict(result=result or r["stdout"], rc=r["rc"], stderr=r["stderr"])


@server.tool(annotations=LOCAL_WRITE, description="Find every Metrowerks overlay record (MWo1..MWo3) on a disc image, "
             "in one file or in a directory tree, also when records are packed inside data files that no directory "
             "entry names. With elf (the boot executable) it tests the rule program-header index == overlay id and "
             "lists ids that were linked but are not on the disc; with carve_dir it writes each distinct record there.")
def identify_overlays(path: str, elf: str | None = None, carve_dir: str | None = None) -> dict[str, Any]:
    fd, tmp = tempfile.mkstemp(prefix="ps2mcp-overlays-", suffix=".json")
    os.close(fd)
    try:
        args = [path, "--json", tmp] + (["--elf", elf] if elf else []) + (["--carve", carve_dir] if carve_dir else [])
        r = run("find_overlays.py", args, timeout=900)
        try:
            rep = json.loads(Path(tmp).read_text())
        except (OSError, ValueError):
            return dict(error="find_overlays.py wrote no report", rc=r["rc"], stderr=r["stderr"][-800:], text=r["stdout"][-800:])
    finally:
        Path(tmp).unlink(missing_ok=True)
    rows = rep.pop("rows", [])
    rep["sample"] = [{k: v for k, v in x.items() if k != "sha256"} for x in rows[:12]]
    return dict(report=rep, text=r["stdout"], rc=r["rc"])


@server.tool(annotations=READ_ONLY, description="Find the container indexes compiled into a boot ELF: runs of "
             "non-decreasing u32 words starting at 0, matched against the file sizes of an ISO 9660 image or a "
             "directory (sizes), with the code that forms each table's address (xref; text is LO:HI of the code "
             "range) and every aligned four-character tag given in magic (the magic of a data format embedded in the executable, such as a sound bank header). A "
             "matched table's referencing functions are that container's loaders. Returns matched runs; unmatched "
             "ones only as a count unless include_unmatched.")
def identify_data_tables(elf: str, sizes: str | None = None, xref: bool = True, text: str | None = None,
                         magic: list[str] | None = None, min_entries: int = 16,
                         include_unmatched: bool = False) -> dict[str, Any]:
    fd, tmp = tempfile.mkstemp(prefix="ps2mcp-tables-", suffix=".json")
    os.close(fd)
    try:
        args = [elf, "--json", tmp, "--min", str(min_entries)] + (["--sizes", sizes] if sizes else []) \
            + (["--xref"] if xref else []) + (["--text", text] if text else [])
        for m in magic or []:
            args += ["--magic", m]
        r = run("find_data_tables.py", args, timeout=300)
        try:
            rep = json.loads(Path(tmp).read_text())
        except (OSError, ValueError):
            return dict(error="find_data_tables.py wrote no report", rc=r["rc"], stderr=r["stderr"][-800:], text=r["stdout"][-800:])
    finally:
        Path(tmp).unlink(missing_ok=True)

    def hexed(run_):
        out = dict(run_)
        for k in ("va", "file_offset"):
            if isinstance(out.get(k), int):
                out[k] = hex(out[k])
        for k in ("refs", "refs_plus4"):
            out[k] = [hex(x) if isinstance(x, int) else x for x in out.get(k) or []]
        return out

    runs = rep.get("runs") or []
    matched = [hexed(x) for x in runs if x.get("matches")]
    out = dict(elf=rep.get("elf"), files=rep.get("files"), runs_total=len(runs), matched=matched,
               unmatched=len(runs) - len(matched),
               magic=[hexed(x) if isinstance(x, dict) else x for x in rep.get("magic") or []], rc=r["rc"])
    if include_unmatched:
        out["unmatched_runs"] = [hexed(x) for x in runs if not x.get("matches")][:60]
    if not sizes:
        out["note"] = "no sizes given: no run can be matched to a file; pass the ISO or the extracted directory"
    return out


# ---------------------------------------------------------------- name

@server.tool(annotations=LOCAL_WRITE, description="Estimate the function table of a stripped EE image (ELF, MWo overlay, "
             "or flat with base): starts from jal targets, data pointers and the sweep, ends from the control flow, "
             "plus the link-map sketch (address runs by save style: which compiler built what). Writes out_csv in the "
             "kit's symbols.csv form (for triage, match and cw tools) and returns the summary, never the rows. names "
             "are transfer TSVs (name_transfer_symbols): they name functions and score the estimate.")
def name_estimate_functions(image: str, out_csv: str | None = None, out_funcs: str | None = None,
                            callers: list[str] | None = None, names: list[str] | None = None,
                            truth_csv: str | None = None, base: str | None = None) -> dict[str, Any]:
    fd, tmp = tempfile.mkstemp(prefix="ps2mcp-functions-", suffix=".json")
    os.close(fd)
    try:
        args = [image, "--json", tmp]
        for flag, val in (("--csv", out_csv), ("--out", out_funcs), ("--truth", truth_csv), ("--base", base)):
            if val:
                args += [flag, val]
        if callers:
            args += ["--callers"] + list(callers)
        if names:
            args += ["--names"] + list(names)
        r = run("find_functions.py", args, timeout=900)
        try:
            rep = json.loads(Path(tmp).read_text())
        except (OSError, ValueError):
            return dict(error="find_functions.py wrote no report", rc=r["rc"], stderr=r["stderr"][-800:], text=r["stdout"][-800:])
    finally:
        Path(tmp).unlink(missing_ok=True)
    rep.pop("functions", None)
    return dict(report=rep, text=r["stdout"], rc=r["rc"], csv=out_csv, funcs=out_funcs)

@server.tool(annotations=READ_ONLY, description="Look a name or address up in the kit's symbol table: a substring "
             "of a name (case-insensitive) or a hex address (the covering symbol). Returns up to `limit` rows "
             "(binary, name, va, size, type, bind).")
def name_lookup(query: str, binary: str | None = None, limit: int = 40) -> dict[str, Any]:
    import csv
    rows = list(csv.DictReader(open(SYMBOLS)))
    want = (binary or "").strip()
    out = []
    if re.fullmatch(r"0x[0-9a-fA-F]+", query.strip()):
        va = int(query, 16)
        for r in rows:
            if want and r["binary"] != want:
                continue
            start, size = int(r["va"], 16), int(r["size"] or 0)
            if start == va or (size and start <= va < start + size):
                out.append(dict(binary=r["binary"], name=r["name"], va=r["va"], size=size, type=r["type"], bind=r["bind"],
                                offset=va - start))
    else:
        q = query.lower()
        for r in rows:
            if want and r["binary"] != want:
                continue
            if q in r["name"].lower():
                out.append(dict(binary=r["binary"], name=r["name"], va=r["va"], size=int(r["size"] or 0),
                                type=r["type"], bind=r["bind"]))
    return dict(count=len(out), rows=out[:limit], truncated=len(out) > limit)


@server.tool(annotations=LOCAL_WRITE, description="Name a stripped binary's functions from an unstripped donor by "
             "masked body matching (same compiler era => verbatim SDK/CRT/engine objects). Writes a TSV (and an "
             "optional splat symbol file) and returns the summary and the first rows.")
def name_transfer_symbols(donor: str, donor_symbols: str, acceptor: str, out_tsv: str, donor_binary: str | None = None,
                          splat_out: str | None = None, mask: str = "loose", min_size: int = 64,
                          acceptor_base: str | None = None, compare: str | None = None) -> dict[str, Any]:
    args = ["--donor", donor, "--donor-symbols", donor_symbols, "--acceptor", acceptor, "-o", out_tsv, "--mask", mask,
            "--min-size", min_size]
    if donor_binary:
        args += ["--donor-binary", donor_binary]
    if splat_out:
        args += ["--splat", splat_out]
    if acceptor_base:
        args += ["--acceptor-base", acceptor_base]
    if compare:
        args += ["--compare", compare]
    r = run("transfer_symbols.py", args, timeout=900)
    head = ""
    try:
        head = "".join(open(out_tsv).readlines()[:30])
    except OSError:
        pass
    return dict(summary=r["stdout"], rc=r["rc"], stderr=r["stderr"], tsv=out_tsv, head=head)


# ---------------------------------------------------------------- triage

@server.tool(annotations=READ_ONLY, description="Shape and difficulty of one function of the configured original "
             "(by name or 0x address): class trivial/easy/medium/hard/cop2/huge, score, callees, switch tables, "
             "COP2, lq/sq, the -G0/-G8 witness, frame and saved registers.")
def triage_function(name_or_va: str, binary: str | None = None) -> dict[str, Any]:
    b = binary or BINARY
    sel = ["--va", name_or_va] if name_or_va.lower().startswith("0x") else ["--name", name_or_va]
    data, r = triage_json(["--binary", b] + sel, b, timeout=300)
    funcs = (data or {}).get("functions") or []
    return dict(result=funcs[0] if len(funcs) == 1 else None, report=data, rc=r["rc"], stderr=r["stderr"])


def triage_json(args: list[str], binary: str, timeout: int) -> tuple[dict | None, dict]:
    """Run triage.py with `--json` into a temp file and return (its report, the run). triage.py
    takes a file path there (`-` once wrote a file named `-` into the kit root), and the TSV on
    stdout is capped at TEXT_LIMIT (the OV01 table is 58 KB), so the file is the only complete
    source of rows."""
    with tempfile.NamedTemporaryFile(prefix="triage-", suffix=".json", delete=False) as fh:
        out = Path(fh.name)
    try:
        r = run("triage.py", ["--elf", str(GAME / binary), "--symbols", str(SYMBOLS)] + args + ["--json", str(out)],
                timeout=timeout)
        try:
            data = json.loads(out.read_text())
        except (OSError, ValueError):
            data = None
    finally:
        out.unlink(missing_ok=True)
    return data, r


CLASS_ORDER = ("trivial", "easy", "medium", "hard", "cop2", "huge")


def triage_row(r: dict) -> dict:
    """The TSV columns of triage.py (tsv_row), from a JSON record."""
    return dict(name=r.get("name"), va=r.get("va"), size=r.get("size"), **{"class": r.get("cls")}, score=r.get("score"),
                instr=r.get("instruction_count"), callees=r.get("callee_count"), switch=len(r.get("switch_jumps") or []),
                cop2=r.get("cop2_count"), quad=r.get("quad_count"), g_hint=r.get("g_hint"), flags=",".join(r.get("flags") or []))


@server.tool(annotations=READ_ONLY, description="Triage every function of a binary and return the easiest `limit` "
             "rows (optionally restricted to classes, e.g. 'trivial,easy') plus the class histogram.")
def triage_unit(binary: str | None = None, classes: str | None = None, limit: int = 40) -> dict[str, Any]:
    b = binary or BINARY
    # `--summary` prints the class histogram INSTEAD of the rows, and the TSV on stdout is capped
    # at TEXT_LIMIT, so the rows come from the JSON report and the histogram is built from them.
    data, r = triage_json(["--binary", b], b, timeout=600)
    records = (data or {}).get("functions") or []
    keep = {c.strip() for c in classes.split(",")} if classes else None
    histogram: dict[str, int] = {}
    for rec in records:
        histogram[rec.get("cls")] = histogram.get(rec.get("cls"), 0) + 1
    rows = [triage_row(rec) for rec in sorted(records, key=lambda rec: (rec.get("score", 0), rec.get("size", 0)))
            if keep is None or rec.get("cls") in keep]
    order = [k for k in CLASS_ORDER if k in histogram] + sorted(k for k in histogram if k not in CLASS_ORDER)
    return dict(binary=b, rows=rows[:limit], total_rows=len(rows), histogram=histogram,
                outside_image=len((data or {}).get("skipped") or []),
                summary=f"functions: {len(records)} triaged; class: " + " ".join(f"{k}={histogram[k]}" for k in order),
                rc=r["rc"], stderr=r["stderr"])


# ---------------------------------------------------------------- lint

@server.tool(annotations=READ_ONLY, description="Static maintainer checks on one TU source of the configured upstream "
             "(path relative to it, e.g. src/ov01/calc.c): prototypes placed after their definition, #defines and "
             "prototypes nothing else in the TU names, goto statements, raw `& 0x..` masks, lines over `max_line`, and under "
             "`review` the maintainer's standing review points (tools/review_checks.py: func_ placeholders, ov01 names "
             "the symbol files already give, prototypes/types a header declares, one tag with two shapes, view casts, "
             "int fields holding pointers, double casts, `x -= a < b`, __inline__, __builtin_mem*, pointers before their "
             "object, libc-named locals, role-less fields/types). With "
             "`base` (a path to the same file from the base tree) only what the current file ADDS is reported. The gate "
             "decides bytes; this lists what a human reviewer would flag.")
def lint_tu(path: str, base: str | None = None, max_line: int = 120) -> dict[str, Any]:
    if not UPSTREAM:
        return dict(error="DECOMP_UPSTREAM is not configured")
    src = (UPSTREAM / path) if not Path(path).is_absolute() else Path(path)
    if not src.is_file():
        return dict(error=f"no such file {src}")
    text = src.read_text(errors="replace")
    header = src.with_suffix(".h")
    texts = text + ("\n" + header.read_text(errors="replace") if header.is_file() else "")
    base_text = Path(base).read_text(errors="replace") if base and Path(base).is_file() else ""
    base_lines = set(base_text.splitlines())
    lines = [l for l in text.splitlines() if l not in base_lines] if base_text else text.splitlines()
    out = dict(path=str(src), compared_to_base=bool(base_text), late_protos=[], unused=[], gotos=[], masks=[], long_lines=[])
    for l in lines:
        s = l.strip()
        if len(l) > max_line:
            out["long_lines"].append(s[:80] + "...")
        if re.search(r"\bgoto\b", l) and not s.startswith(("*", "/*", "//")):
            out["gotos"].append(s)
        for mask in re.findall(r"&\s*(0x[0-9A-Fa-f]+)", l):
            if not base_text or mask.lower() not in base_text.lower():
                out["masks"].append(f"{mask} in `{s[:70]}`")
        d = re.match(r"\s*#define\s+(\w+)", l)
        p = re.match(r"\s*(?:extern\s+)?(?:static\s+)?[A-Za-z_][\w \*]*?\b(\w+)\s*\([^;{]*\)\s*;", l)
        name = d.group(1) if d else (p.group(1) if p else None)
        if not name or name.startswith("__builtin"):
            continue
        if len(re.findall(r"\b" + re.escape(name) + r"\b", texts)) <= 1:
            out["unused"].append(name)
        if p:
            at = text.find(s)
            defn = re.search(r"^[A-Za-z_][\w \*]*?\b" + re.escape(name) + r"\s*\([^;{]*\)\s*\{", text, re.M)
            if defn and at > defn.start():
                out["late_protos"].append(name)
    for k in ("late_protos", "unused", "gotos", "masks", "long_lines"):
        out[k] = sorted(set(out[k]))
    try:
        sys.path.insert(0, str(TOOLS))
        import review_checks
        index = review_checks.TreeIndex(UPSTREAM)
        rel = str(src.relative_to(UPSTREAM)) if src.is_relative_to(UPSTREAM) else str(src)
        now = review_checks.findings(text, rel, index)
        before = review_checks.findings(base_text, rel, index) if base_text else {k: set() for k in now}
        stable = lambda item: re.sub(r"^line \d+: ", "", item)
        out["review"] = {k: sorted(i for i in v if stable(i) not in {stable(b) for b in before[k]}) for k, v in now.items()}
        out["review"] = {k: v for k, v in out["review"].items() if v}
    except Exception as exc:  # the classic checks above stay useful without the tree index
        out["review_error"] = repr(exc)
    return out


# ---------------------------------------------------------------- jobs (long-running)

def start_job(kind: str, tool: str, args: list[str]) -> dict[str, Any]:
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    job_id = f"{kind}-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    log = JOBS_DIR / f"{job_id}.log"
    cmd = [PYTHON, "-B", str(TOOLS / tool)] + [str(a) for a in args]
    with open(log, "w") as fh:
        proc = subprocess.Popen(cmd, cwd=str(KIT), env=env(), stdout=fh, stderr=subprocess.STDOUT)
    (JOBS_DIR / f"{job_id}.json").write_text(json.dumps(dict(job_id=job_id, pid=proc.pid, command=shlex.join(cmd),
                                                              started=time.time(), log=str(log))))
    return dict(job_id=job_id, pid=proc.pid, log=str(log), note="poll with job_status(job_id)")


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


@server.tool(annotations=READ_ONLY, description="Status of a background job started by verify_unit_start or "
             "probe_toolchain_start: running/finished, elapsed seconds, the last `tail` lines of its log, and the "
             "JSON report path when the job wrote one.")
def job_status(job_id: str, tail: int = 25) -> dict[str, Any]:
    meta_path = JOBS_DIR / f"{job_id}.json"
    if not meta_path.is_file():
        return dict(error=f"no such job {job_id}")
    meta = json.loads(meta_path.read_text())
    log = Path(meta["log"])
    lines = log.read_text(errors="replace").splitlines() if log.is_file() else []
    running = pid_alive(meta["pid"])
    out = dict(job_id=job_id, running=running, elapsed_s=round(time.time() - meta["started"]),
               log_tail=lines[-tail:], report=meta.get("report"))
    if not running and meta.get("report") and Path(meta["report"]).is_file():
        try:
            rep = json.loads(Path(meta["report"]).read_text())
            out["totals"] = rep.get("totals")
            out["rows"] = rep.get("rows")
            out["mismatches"] = (rep.get("mismatches") or [])[:40]
        except ValueError:
            pass
    return out


@server.tool(annotations=LOCAL_WRITE, description="Start a whole-unit verification of the configured upstream in the "
             "background (minutes): every in-scope C TU compiled with the stock or contract toolchain and compared per "
             "function. Returns a job handle for job_status. baseline is an earlier report whose matches must not regress.")
def verify_unit_start(compiler: str = "stock", unit: str | None = None, baseline: str | None = None) -> dict[str, Any]:
    if not UPSTREAM:
        return dict(error="DECOMP_UPSTREAM is not configured")
    if compiler == "contract" and (why := contract_blocker()):
        return dict(error=why)
    u = unit or UNIT
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    report = JOBS_DIR / f"verify-{u}-{compiler}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    binary = unit_binary(u)
    args = tree_args() + ["--unit", u, "--symbols", str(SYMBOLS), "--binary", str(binary),
            "--compiler", compiler, "--rootfs", str(ROOTFS), "--work", str(Path.home() / ".cache" / "decomp-verify-mcp"),
            "--docker-timeout", "1800", "--image", DOCKER_IMAGE, "--out", str(report)]
    if baseline:
        args += ["--baseline", baseline]
    job = start_job("verify", "verify_decomp.py", args)
    meta_path = JOBS_DIR / f"{job['job_id']}.json"
    meta = json.loads(meta_path.read_text()); meta["report"] = str(report); meta_path.write_text(json.dumps(meta))
    job["report"] = str(report)
    if (w := family_warning(binary_family())):
        job["warning"] = w
    return job


@server.tool(annotations=LOCAL_WRITE, description="Verify one translation unit of the configured upstream now "
             "(tens of seconds): per-function classes match/hazard-nop/reorder/mixed/immediate/delay-slot/size-diff/"
             "unexplained under the stock or contract toolchain.")
def verify_tu(tu: str, compiler: str = "stock") -> dict[str, Any]:
    if not UPSTREAM:
        return dict(error="DECOMP_UPSTREAM is not configured")
    if compiler == "contract" and (why := contract_blocker()):
        return dict(error=why)
    unit = tu.split("/")[0] if "/" in tu else UNIT
    report = JOBS_DIR / f"verify-{tu.replace('/', '__')}-{compiler}.json"
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    binary = unit_binary(unit)
    r = run("verify_decomp.py", tree_args() + ["--unit", unit, "--tu", tu, "--symbols", str(SYMBOLS),
                                 "--binary", str(binary), "--compiler", compiler, "--rootfs", str(ROOTFS),
                                 "--work", str(Path.home() / ".cache" / "decomp-verify-mcp"), "--image", DOCKER_IMAGE,
                                 "--out", str(report), "-v"],
            timeout=900)
    rep = None
    if report.is_file():
        try:
            rep = json.loads(report.read_text())
        except ValueError:
            rep = None
    out = dict(rc=r["rc"], text=r["stdout"], stderr=r["stderr"],
               per_tu=(rep or {}).get("per_tu"), mismatches=(rep or {}).get("mismatches"), warnings=(rep or {}).get("warnings"))
    if (w := family_warning(binary_family())):
        out["warning"] = w
    return out


@server.tool(annotations=LOCAL_WRITE, description="Start the toolchain behaviour probe in the background (about a "
             "minute): what the configured cc1 + ee-as do on literal rounding, loop padding, hazard nops, move/break/"
             "la/jump-table encodings, vsqrt and small data, against what retail did. Defaults to the stock rootfs pair; "
             "pass cc1/as paths (as the probe tool takes them) and toolchains to probe a patched pair.")
def probe_toolchain_start(cc1: str | None = None, ee_as: str | None = None, toolchains: str | None = None,
                          cc1_flags: str | None = None, as_flags: str | None = None) -> dict[str, Any]:
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    report = JOBS_DIR / f"probe-{time.strftime('%Y%m%d-%H%M%S')}.json"
    args = ["--rootfs", str(ROOTFS), "--json", str(report)]
    if cc1:
        args += ["--cc1", cc1]
    if ee_as:
        args += ["--as", ee_as]
    if toolchains:
        args += ["--toolchains", toolchains]
    if cc1_flags:
        args += ["--cc1-flags", cc1_flags]
    if as_flags:
        args += ["--as-flags", as_flags]
    job = start_job("probe", "probe_toolchain.py", args)
    meta_path = JOBS_DIR / f"{job['job_id']}.json"
    meta = json.loads(meta_path.read_text()); meta["report"] = str(report); meta_path.write_text(json.dumps(meta))
    job["report"] = str(report)
    return job


# ---------------------------------------------------------------- match

@server.tool(annotations=LOCAL_WRITE, description="Open a private sandbox for one function of the configured unit: "
             "copies the upstream sources, records the budget (forms ceiling, compiler, author), writes the evidence "
             "card, and refuses (UNVERIFIABLE) when the original refers to an address the verifier cannot resolve. "
             "Returns the sandbox path to pass to the other match_* tools, or the refusal.")
def match_init(function: str, forms: int = 30, compiler: str | None = None, author: str | None = None,
               no_progress_stop: int | None = None) -> dict[str, Any]:
    args = ["init", function, "--forms", forms]
    # match_kit picks the contract compiler whenever the pinned toolchains resolve, so an omitted
    # compiler is probed exactly when the kit would build with them.
    effective = compiler or match_kit_module().default_compiler()
    if effective == "contract" and (why := contract_blocker()):
        return dict(error=why, hint="pass compiler='stock' to match against the stock rootfs pair instead")
    fam = binary_family()
    warning = family_warning(fam)
    if warning:
        cw = codewarrior_built(function)
        if cw:
            return dict(refused=True, rc=3, compiler_family=fam, prologue=cw["prologue"], region=cw.get("region"),
                        stopped="init refused: " + cw["why"] + " (CodeWarrior/ProDG prologue) in a binary that "
                                "fingerprints as " + fam["family"] + "; no ee-gcc form can match it, so no sandbox was "
                                "opened. The CodeWarrior lane judges it: cw_init",
                        reasons=[warning])
    if compiler:
        args += ["--compiler", compiler]
    if author:
        args += ["--author", author]
    if no_progress_stop:
        args += ["--no-progress-stop", no_progress_stop]
    r = run("match_kit.py", args, timeout=900)
    data = parsed(r) or {}
    data.update(rc=r["rc"], stderr=r["stderr"][-1500:] if r["rc"] else "")
    if r["rc"] == 3:
        data.setdefault("stopped", "init refused: see `refused` and `reasons`; more C cannot change this")
    if warning:
        data["compiler_family"] = fam
        data["warning"] = warning
    return data


@server.tool(annotations=READ_ONLY, description="The <= 2 KB evidence card of a function: identity, callers and "
             "callees, argument registers read, member offsets per base register, strings, floats, COP2 flag, "
             "prototypes of matched siblings, declarations found. Read this before the first form; it replaces "
             "reading source files whole.")
def match_card(function: str) -> dict[str, Any]:
    r = run("match_kit.py", ["card", function], timeout=600)
    return dict(card=r["stdout"], rc=r["rc"], stderr=r["stderr"] if r["rc"] else "")


@server.tool(annotations=READ_ONLY, description="The original function's disassembly with call targets and globals "
             "named from the symbol table. range is START:END (offsets or addresses, half-open); brief drops the "
             "address and raw-word columns.")
def match_disasm(function: str, range: str | None = None, brief: bool = True) -> dict[str, Any]:
    args = ["disasm", function] + (["--range", range] if range else []) + (["--brief"] if brief else [])
    r = run("match_kit.py", args, timeout=600)
    return dict(disasm=r["stdout"], rc=r["rc"], stderr=r["stderr"] if r["rc"] else "")


class NoSandbox(Exception):
    pass


def _source_file(sandbox: Path):
    if not (sandbox / "budget.json").is_file():
        raise NoSandbox(f"no sandbox at {sandbox} (match_init first; match_list shows the existing ones)")
    b = budget_of(sandbox)
    return sandbox / "upstream" / b["path"], b


@server.tool(annotations=READ_ONLY, description="The function's current text in the sandbox source (its C body, or "
             "the INCLUDE_ASM stub it still is), the file's include/typedef prelude, and the source path.")
def match_source(sandbox: str, prelude_lines: int = 40) -> dict[str, Any]:
    sb = sandbox_path(sandbox)
    try:
        path, b = _source_file(sb)
    except NoSandbox as e:
        return dict(error=str(e))
    text = path.read_text(errors="replace")
    mk = match_kit_module()
    name = b["function"]
    body = mk.function_text(text, name)
    stub = re.search(r'^INCLUDE_ASM\("[^"]*",\s*' + re.escape(name) + r'\);\s*$', text, re.M)
    return dict(function=name, path=str(path), relative=b["path"], defined=body is not None,
                function_text=body, include_asm_line=stub.group(0) if stub else None,
                prelude="\n".join(text.splitlines()[:prelude_lines]), lines=text.count("\n") + 1)


def unique_anchor(lines: list[str], text: str, from_end: bool, limit: int = 6) -> str:
    """The shortest run of LINES at the stub's side (the last ones when from_end, else the
    first) that occurs exactly once in TEXT: usually the neighbouring INCLUDE_ASM line or a
    signature, so an edit elsewhere in the file (a typedef, an include) leaves it valid."""
    for n in range(1, min(limit, len(lines)) + 1):
        candidate = "\n".join(lines[-n:] if from_end else lines[:n])
        if candidate.strip() and text.count(candidate) == 1:
            return candidate
    return ""


@server.tool(annotations=LOCAL_WRITE, description="Write your C for the sandbox's function: replaces its INCLUDE_ASM "
             "stub (or its current body) with `c_text`; `declarations` (externs, typedefs) are inserted just before "
             "the function. This is the only edit the loop needs; then call match_check.")
def match_write_function(sandbox: str, c_text: str, declarations: str = "") -> dict[str, Any]:
    sb = sandbox_path(sandbox)
    try:
        path, b = _source_file(sb)
    except NoSandbox as e:
        return dict(error=str(e))
    text = path.read_text(errors="replace")
    name = b["function"]
    mk = match_kit_module()
    block = (declarations.rstrip() + "\n\n" if declarations.strip() else "") + c_text.strip() + "\n"
    # A rewrite replaces everything the stub replacement inserted (declarations, leading comment,
    # body), or every call leaves another copy of the externs and the comment above the function
    # (three copies after three forms on the first run). The inserted region is bracketed by the
    # file's own lines around the stub, recorded at the first write: they belong to the base TU, so
    # they survive a hand edit inside the block and a match_best restore, which a memo of the
    # block's text does not (roundtable, 2026-10-31).
    memo = sb / "mcp-write-anchors.json"
    try:
        anchors = json.loads(memo.read_text())
    except (OSError, ValueError):
        anchors = {}
    stub = re.search(r'^INCLUDE_ASM\("[^"]*",\s*' + re.escape(name) + r'\);[ \t]*\n?', text, re.M)
    warning = None
    if stub:
        anchors = dict(before=unique_anchor(text[:stub.start()].rstrip("\n").split("\n"), text, from_end=True),
                       after=unique_anchor(text[stub.end():].lstrip("\n").split("\n"), text, from_end=False))
        if not (anchors["before"] and anchors["after"]):
            anchors = {}
            warning = "the lines around the stub are not unique in the file: a rewrite will replace the body only"
        new = text[:stub.start()] + block + text[stub.end():]
        how = "replaced INCLUDE_ASM stub"
    else:
        start = end = -1
        if anchors.get("before") and anchors.get("after") and text.count(anchors["before"]) == 1 \
                and text.count(anchors["after"]) == 1:
            start = text.index(anchors["before"]) + len(anchors["before"])
            end = text.index(anchors["after"])
        if 0 <= start < end:
            region = text[start:end]                      # keep the blank lines the first write left around the block
            lead = region[:len(region) - len(region.lstrip("\n"))]
            trail = region[len(region.rstrip("\n")):]
            new = text[:start] + lead + block.rstrip("\n") + trail + text[end:]
            how = "replaced the previous write (declarations, comment and body)"
        else:
            body = mk.function_text(text, name)
            if body is None or body not in text:
                return dict(error=f"{name}: neither an INCLUDE_ASM stub nor a definition found in {b['path']}")
            new = text.replace(body + "\n", block, 1) if body + "\n" in text else text.replace(body, block.rstrip("\n"), 1)
            how = "replaced existing definition"
            warning = ("the lines recorded around the stub were not found once each (edited?): only the body was "
                       "replaced, declarations written earlier stay above it")
    path.write_text(new)
    if anchors:
        memo.write_text(json.dumps(anchors))
    out = dict(ok=True, how=how, path=str(path), function=name, bytes=len(new))
    if warning:
        out["warning"] = warning
    return out


@server.tool(annotations=LOCAL_WRITE, description="Exact single-occurrence text replacement in the sandbox source "
             "(for a declaration, a typedef, or a struct field in the TU-local header when `header` is true). "
             "Refuses when `old` is absent or ambiguous.")
def match_edit(sandbox: str, old: str, new: str, header: bool = False) -> dict[str, Any]:
    sb = sandbox_path(sandbox)
    try:
        path, b = _source_file(sb)
    except NoSandbox as e:
        return dict(error=str(e))
    if header:
        path = path.with_suffix(".h")
        if not path.is_file():
            return dict(error=f"no TU-local header at {path}")
    text = path.read_text(errors="replace")
    n = text.count(old)
    if n != 1:
        return dict(error=f"`old` occurs {n} times in {path.name}; it must occur exactly once")
    path.write_text(text.replace(old, new, 1))
    return dict(ok=True, path=str(path))


@server.tool(annotations=LOCAL_WRITE, description="Compile the sandbox TU and judge the function: charges one form. "
             "`hypothesis` is the one thing this form changes. Returns the verdict line (MATCH, REORDER, HAZARD-NOP, "
             "MIXED, IMMEDIATE, UNEXPLAINED, SIZE_DIFF, UNDECLARED, NOT_COMPILED, CHEAT, UNVERIFIABLE), diff_words, "
             "the differing instruction rows with context, and the stop state (exit 2 ceiling/no progress, 3 "
             "UNVERIFIABLE stop, 4 REGRESSION).")
def match_check(sandbox: str, hypothesis: str, full: bool = False, compiler: str | None = None) -> dict[str, Any]:
    sb = sandbox_path(sandbox)
    args = ["check", str(sb), hypothesis] + (["--full"] if full else []) + (["--compiler", compiler] if compiler else [])
    r = run("match_kit.py", args, timeout=900)
    lines = r["stdout"].splitlines()
    state = {0: "judged", 2: "STOP: form ceiling or no progress", 3: "STOP: UNVERIFIABLE (tooling)", 4: "REGRESSION"}.get(r["rc"], f"rc {r['rc']}")
    verdict = next((l for l in lines if l.startswith(("FORM", "NO PROGRESS", "FORM CEILING", "UNVERIFIABLE", "TOOLING"))), lines[0] if lines else "")
    return dict(verdict_line=verdict, state=state, rc=r["rc"], output=r["stdout"], stderr=r["stderr"][-1500:] if r["rc"] not in (0, 2, 3, 4) else "")


@server.tool(annotations=READ_ONLY, description="The machine verdict of a sandbox (JSON): verdict, compiler, "
             "tu_matches vs baseline, diff_words, best_form, forms_without_progress, regression, scope changes. "
             "Charges nothing; `full` prints every diff row.")
def match_verdict(sandbox: str, full: bool = False) -> dict[str, Any]:
    sb = sandbox_path(sandbox)
    r = run("match_kit.py", ["verdict", str(sb)] + (["--full"] if full else []), timeout=900)
    return dict(verdict=parsed(r), rc=r["rc"], text=r["stdout"] if full else "", stderr=r["stderr"][-800:] if r["rc"] not in (0, 1) else "")


@server.tool(annotations=LOCAL_WRITE, description="Restore the best form (lowest diff_words, never a CHEAT or "
             "REGRESSION form) into the sandbox source.")
def match_best(sandbox: str) -> dict[str, Any]:
    r = run("match_kit.py", ["best", str(sandbox_path(sandbox))], timeout=120)
    return dict(output=r["stdout"], rc=r["rc"], stderr=r["stderr"][-800:] if r["rc"] else "")


@server.tool(annotations=READ_ONLY, description="Unified diff of the function block (and the TU-local header when "
             "it changed) against the copy init saved; `against` splices it into a newer copy of the same file.")
def match_patch(sandbox: str, against: str | None = None) -> dict[str, Any]:
    args = ["patch", str(sandbox_path(sandbox))] + (["--against", against] if against else [])
    r = run("match_kit.py", args, timeout=120)
    return dict(patch=r["stdout"], rc=r["rc"], stderr=r["stderr"][-800:] if r["rc"] else "")


@server.tool(annotations=READ_ONLY, description="List the sandboxes under DECOMP_SANDBOXES with their function, "
             "forms used, and last verdict.")
def match_list() -> dict[str, Any]:
    out = []
    if SANDBOXES.is_dir():
        for d in sorted(SANDBOXES.iterdir()):
            bj = d / "budget.json"
            if bj.is_file():
                try:
                    b = json.loads(bj.read_text())
                    last = b["forms"][-1] if b.get("forms") else None
                    out.append(dict(sandbox=str(d), function=b.get("function"), tu=b.get("tu"),
                                    forms=f"{len(b.get('forms', []))}/{b.get('forms_max')}",
                                    compiler=b.get("compiler"), last_verdict=last and last.get("verdict"),
                                    last_diff_words=last and last.get("diff_words")))
                except (ValueError, KeyError):
                    out.append(dict(sandbox=str(d), error="unreadable budget.json"))
    return dict(sandboxes=out)


# ------------------------------------------------- the CodeWarrior lane (cw_verify.py)

NO_CW = ("no CodeWarrior contract is configured: point DECOMP_TARGET at a decomp-target/1 manifest whose contract has "
         "\"kind\": \"mwccps2\" (tools, flags, pragmas, as_of), its units and its symbols (docs/TOOLS.md, cw_verify.py)")


def cw_run_tool(args: list, timeout: int = 900) -> dict[str, Any]:
    if cw_contract() is None:
        return dict(rc=2, stdout="", stderr=NO_CW, _out="")
    return run("cw_verify.py", args, timeout=timeout)


def cw_sandbox(function_or_path: str) -> Path:
    p = Path(function_or_path).expanduser()
    return p if p.is_absolute() else CW_SANDBOXES / function_or_path


@server.tool(annotations=LOCAL_WRITE, description="CodeWarrior lane: open a private sandbox for one function of a "
             "Metrowerks-built original (budget, compile contract, evidence card). Refused when the symbol table has "
             "no address or no size for the name. Returns the sandbox path for the other cw_* tools.")
def cw_init(function: str, forms: int = 30, author: str | None = None, seed: str | None = None,
            unit: str | None = None) -> dict[str, Any]:
    args = ["init", function, "--target", str(TARGET.path) if TARGET else "", "--forms", forms]
    for flag, val in (("--author", author), ("--seed", seed), ("--unit", unit)):
        if val:
            args += [flag, val]
    r = cw_run_tool(args)
    data = parsed(r) or {}
    data.update(rc=r["rc"], stderr=r["stderr"][-1200:] if r["rc"] else "")
    if data.get("sandbox") and Path(data["sandbox"], "card.md").is_file():
        data["card"] = Path(data["sandbox"], "card.md").read_text()
    return data


@server.tool(annotations=READ_ONLY, description="CodeWarrior lane: the evidence card and the original's disassembly of "
             "one function, calls and $gp data named. range is START:END byte offsets inside the function.")
def cw_disasm(function: str, range: str | None = None, unit: str | None = None) -> dict[str, Any]:
    args = ["disasm", function, "--target", str(TARGET.path) if TARGET else ""] + (["--range", range] if range else []) \
        + (["--unit", unit] if unit else [])
    r = cw_run_tool(args, timeout=120)
    return dict(text=r["stdout"], truncated=r.get("truncated", False), rc=r["rc"], stderr=r["stderr"][-600:] if r["rc"] else "")


@server.tool(annotations=LOCAL_WRITE, description="CodeWarrior lane: replace the sandbox's one source file with your C "
             "(declarations first, then the function). Charges nothing; cw_check judges it.")
def cw_write(sandbox: str, c_text: str) -> dict[str, Any]:
    sb = cw_sandbox(sandbox)
    try:
        budget = json.loads((sb / "budget.json").read_text())
    except (OSError, ValueError):
        return dict(error=f"{sb} is not a cw sandbox (no budget.json); open one with cw_init")
    if not re.search(r"\b" + re.escape(budget["function"]) + r"\s*\(", c_text):
        return dict(error=f"the text does not define {budget['function']}")
    (sb / budget["source"]).write_text(c_text if c_text.endswith("\n") else c_text + "\n")
    return dict(written=str(sb / budget["source"]), bytes=len(c_text), function=budget["function"])


@server.tool(annotations=LOCAL_WRITE, description="CodeWarrior lane: compile the sandbox source with the contract's "
             "mwccps2 and judge the function against the original: charges one form. hypothesis is the ONE thing this "
             "form changes. IDENTICAL = every word equal and every relocation resolved; IDENTICAL-MASKED = equal with "
             "fields masked (names the table lacks: a lead); CHEAT = a rule is broken. `stopped` is set at the ceiling "
             "or NO PROGRESS: do not call again.")
def cw_check(sandbox: str, hypothesis: str, full: bool = False) -> dict[str, Any]:
    sb = cw_sandbox(sandbox)
    if not (sb / "budget.json").is_file():
        return dict(error=f"{sb} is not a cw sandbox (no budget.json); open one with cw_init")
    r = run("cw_verify.py", ["form", str(sb), hypothesis] + (["--full"] if full else []), timeout=900)
    lines = r["stdout"].splitlines()
    out = dict(rc=r["rc"], verdict_line=lines[0] if lines else "", text=r["stdout"], stderr=r["stderr"][-800:] if r["rc"] not in (0, 2) else "")
    if r["rc"] == 2:
        out["stopped"] = "form ceiling or NO PROGRESS: call cw_best, then report your best form and next hypothesis"
    elif r["rc"] == 3:
        out["stopped"] = "tooling failure (no runner or compiler): not a C problem; report it"
    return out


@server.tool(annotations=READ_ONLY, description="CodeWarrior lane: the machine verdict of a sandbox (JSON): verdict, "
             "tier (A resolved, B masked), compiler, diff_words, masked names, harvested addresses, cheats, best_form. "
             "Charges nothing.")
def cw_verdict(sandbox: str, full: bool = False) -> dict[str, Any]:
    sb = cw_sandbox(sandbox)
    if not (sb / "budget.json").is_file():
        return dict(error=f"{sb} is not a cw sandbox (no budget.json)")
    r = run("cw_verify.py", ["verdict", str(sb)] + (["--full"] if full else []), timeout=900)
    return dict(verdict=parsed(r), rc=r["rc"], stderr=r["stderr"][-800:] if r["rc"] not in (0, 1) else "")


@server.tool(annotations=LOCAL_WRITE, description="CodeWarrior lane: restore the lowest-diff form into the sandbox source "
             "(on a tie the latest such form), or form N when given.")
def cw_best(sandbox: str, form: int | None = None) -> dict[str, Any]:
    r = run("cw_verify.py", ["best", str(cw_sandbox(sandbox))] + (["--form", str(form)] if form else []), timeout=60)
    return dict(text=r["stdout"].strip(), rc=r["rc"])


@server.tool(annotations=READ_ONLY, description="CodeWarrior lane: every absolute (lui/lo) address the image's functions "
             "touch within span bytes of addr, with access kinds, site and function counts, names already given and "
             "names proposed in other sandboxes. [addr] rows are address-taken: the real base of a struct or array. Use it "
             "before naming a global the card lists as unnamed.")
def cw_data(addr: str, span: str = "0x40", unit: str | None = None) -> dict[str, Any]:
    args = ["data", addr, "--span", span, "--target", str(TARGET.path) if TARGET else ""] + (["--unit", unit] if unit else [])
    r = cw_run_tool(args, timeout=120)
    return dict(text=r["stdout"], rc=r["rc"], stderr=r["stderr"][-600:] if r["rc"] not in (0, 1) else "")


@server.tool(annotations=READ_ONLY, description="Segments of the target (the manifest's segment_map: an object map, "
             "inferred for a stripped title) against its ledger, in any lane. Without segment: coverage per in-scope segment (matched/total functions "
             "and bytes). With segment (an id from the map): its evidence, the files holding its matched functions, and its "
             "unmatched functions easiest first: the work list for a worker that owns the segment. domain filters, "
             "min_left hides segments with fewer unmatched functions, include_out_of_scope lists donor and asm "
             "segments too. Read-only: writing tus into the manifest stays a CLI step (cw_verify.py segments --write-tus).")
def target_segments(segment: str | None = None, unit: str | None = None, domain: str | None = None,
                min_left: int | None = None, limit: int = 60, include_out_of_scope: bool = False) -> dict[str, Any]:
    if TARGET is None:
        return dict(error="no target manifest: point DECOMP_TARGET at a decomp-target/1 manifest with a segment_map")
    args = ["segments", "--target", str(TARGET.path), "--limit", str(limit)]
    for flag, val in (("--unit", unit), ("--domain", domain), ("--min-left", min_left)):
        if val is not None:
            args += [flag, str(val)]
    if include_out_of_scope:
        args.append("--all")
    if segment:
        args.append(segment)
    r = run("cw_verify.py", args, timeout=120)
    out = dict(text=r["stdout"], truncated=r.get("truncated", False), rc=r["rc"],
               stderr=r["stderr"][-600:] if r["rc"] else "")
    if out["truncated"]:                    # never lose the totals behind the display cap
        full = (r.get("_out") or "").splitlines()
        totals = [ln for ln in full if ln.startswith("total:")]
        shown = len(r["stdout"].splitlines())
        out.update(totals=totals[-1] if totals else None, rows_total=len(full), rows_shown=shown,
                   note="list cut at the display cap: narrow it with domain, unit or min_left, or ask for one segment")
    return out


@server.tool(annotations=LOCAL_WRITE, description="CodeWarrior lane: judge every function a C file defines against the "
             "configured original with the target's mwccps2 contract (no sandbox, no budget: for a finished file or a "
             "calibration source). Addresses the original encodes for unknown names are harvested into the target's "
             "address file, where one name has one address.")
def cw_verify_file(path: str, unit: str | None = None, full: bool = False) -> dict[str, Any]:
    args = ["check", "--target", str(TARGET.path) if TARGET else ""] + (["--unit", unit] if unit else []) \
        + (["--full"] if full else []) + [path]
    r = cw_run_tool(args)
    return dict(text=r["stdout"], truncated=r.get("truncated", False), rc=r["rc"], stderr=r["stderr"][-800:] if r["rc"] == 2 else "")


@server.tool(annotations=LOCAL_WRITE, description="CodeWarrior lane: start a contract sweep in the background: the given "
             "C files under every release directory x flag set, to find which mwccps2 and options reproduce a seed "
             "set. Each compile takes up to a minute; poll with job_status.")
def cw_sweep_start(sources: list[str], tools: list[str] | None = None, flags: list[str] | None = None) -> dict[str, Any]:
    if cw_contract() is None:
        return dict(error=NO_CW)
    args = ["sweep", "--target", str(TARGET.path)]
    for t in tools or []:
        args += ["--tools", t]
    for f in flags or []:
        args += [f"--flags={f}"]
    return start_job("cwsweep", "cw_verify.py", args + list(sources))


# ---------------------------------------------------------------- resources and prompt

@server.resource("kit://docs/{name}", name="kit docs", mime_type="text/markdown",
                 description="Kit documents: playbook, toolchain-differences, corpus, codewarrior, sdk-archive, tools, mcp, history, games, readme, bringup, cw-playbook")
def doc_resource(name: str) -> str:
    rel = DOCS.get(name)
    if not rel:
        return f"unknown document {name!r}; one of {sorted(DOCS)}"
    return (KIT / "docs" / rel).resolve().read_text()


@server.resource("kit://docs/games/{game}", name="game page", mime_type="text/markdown",
                 description="One title's page under docs/games: what the binary is, what built it, what was "
                             "measured, what is open. An unknown name returns the list of pages.")
def game_resource(game: str) -> str:
    pages = sorted(p.stem for p in (KIT / "docs" / "games").glob("*.md") if p.stem != "README")
    if game.endswith(".md"):
        game = game[:-3]
    if game not in pages:
        return f"unknown game page {game!r}; one of {pages}"
    return (KIT / "docs" / "games" / f"{game}.md").read_text()


@server.resource("kit://sandbox/{function}/card", name="sandbox card", mime_type="text/markdown",
                 description="The evidence card written at match_init")
def card_resource(function: str) -> str:
    p = SANDBOXES / function / "card.md"
    return p.read_text() if p.is_file() else f"no card for {function} under {SANDBOXES}"


@server.resource("kit://sandbox/{function}/budget", name="sandbox budget", mime_type="application/json",
                 description="The budget and form history of a sandbox (read-only: never edit it)")
def budget_resource(function: str) -> str:
    p = SANDBOXES / function / "budget.json"
    return p.read_text() if p.is_file() else json.dumps(dict(error=f"no sandbox for {function}"))


@server.prompt(name="match_one_function", description="The stock-lane worker brief for matching one function")
def match_one_function(function: str, ceiling: int = 15) -> str:
    return f"""Match the function `{function}` to byte-identical, readable C.

Rules (the tool decides exactness; a verdict you did not get from match_check is not evidence):
1. match_init("{function}", forms={ceiling}) -> note the sandbox path. If it is refused (UNVERIFIABLE), stop and report the reasons.
2. Read match_card and match_disasm (brief). Do not read whole source files; match_source gives you the prelude and the stub.
3. Write the C with match_write_function; add externs/typedefs through `declarations` or match_edit.
4. match_check(sandbox, "<the one thing this form changes>"). Read the verdict line and the differing rows.
   - MATCH: call match_verdict and match_patch; report the fields, the closing hypothesis and the function verbatim.
   - CHEAT: a rule is broken (asm/.word, base+offset pointers, raw address casts, placeholder names, goto, do-while(0), register-pinning locals). Fix the source.
   - REORDER / HAZARD-NOP / MIXED / IMMEDIATE: statement or declaration order, a temporary's lifetime, signedness, literal width. Try store order before a structural rewrite.
   - UNEXPLAINED / SIZE_DIFF: control-flow shape, loop form, a missed call, wrong types or prototype.
   - UNDECLARED: you named something the binary never had; use the name the disassembly shows.
   - NOT_COMPILED: read the compiler error before the next check.
   - REGRESSION: another function in the TU stopped matching; undo that edit.
   - STOP (ceiling, NO PROGRESS, UNVERIFIABLE): match_best, then report the best remaining diff rows and your next hypothesis.
5. One changed hypothesis per check. A form whose bytes equal an earlier form's is wasted.
Report in at most 12 lines: verdict, compiler, tu_matches vs baseline, diff_words trend, the closing hypothesis or the next one, the function."""


if __name__ == "__main__":
    server.run("stdio")
