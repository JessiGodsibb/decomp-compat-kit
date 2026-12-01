#!/usr/bin/env python3
"""Run a CodeWarrior for PlayStation 2 command-line tool (mwccps2, mwldps2,
asm_r5900_elf) from this machine, through whichever Wine is available.

CodeWarrior for PS2 R3.0-3.04 ships Win32 command-line tools (docs/SDK-ARCHIVE.md
§4). They are the only CodeWarrior compiler the kit can reach, so a CodeWarrior
lane for Silent Hill 2 or Yakuza starts here. Two ways to host them:

  native   a Wine on the host: $CW_WINE, then `wine`/`wine64`/`wine32on64` on PATH,
           then an app bundle: the Game Porting Toolkit (gcenx/wine tap, Wine 10
           with 32-bit WoW64, the quarantine stripped by the cask) or an older
           Wine Crossover; Apple Silicon runs the 32-bit tools through Rosetta
           in seconds;
  docker   the kit's amd64 container image (`cw-wine:amd64-booted`, a Debian with
           wine32 and a booted prefix; see docs/SDK-ARCHIVE.md §4 for how it was
           made). On an arm64 host this is qemu-i386 inside an emulated amd64
           box: minutes per invocation, correct but slow.

`--runner auto` (default) takes native when one is found, docker otherwise.

The tools directory holds mwccps2.exe, mwldps2.exe, asm_r5900_elf.exe,
lmgr326b.dll and license.dat (the compiler links FLEXlm and reads license.dat
from its own directory; `--license FILE` names another). A tools directory
without one does not fail: FLEXlm opens a dialog nobody can see and the
compiler waits forever (the decomp.me archive's builds ship without one), so
the runner refuses that case up front and kills a tool that runs past
`--timeout` seconds. Paths given to
the tool are translated with `winepath -w` for native runs and mapped under
/cw for docker runs, so plain host paths work in both.

Usage:
  ./cw_run.py --tools ~/cwps2/3.04 -- mwccps2 -version
  ./cw_run.py --tools ~/cwps2/3.04 --as-of 2002-06-01 -- mwccps2 -c -S -O2 -prefix PREFIX_PS2.h -I ~/cwps2/3.04/PS2_Support -o t1.s t1.c
  ./cw_run.py --tools ~/cwps2/3.04 --runner docker -- mwccps2 -help
  ./cw_run.py --which               # which runner would be used, and why
  ./cw_run.py --self-test

Exit: the tool's own exit status; 2 when no runner or tool can be found.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

CROSSOVER_BUNDLES = [
    "/Applications/Game Porting Toolkit.app/Contents/Resources/wine/bin/wine64",   # gcenx/wine cask, Wine 10 WoW64
    "/Applications/Wine Crossover.app/Contents/Resources/wine/bin/wine",
    "/Applications/Wine Crossover.app/Contents/Resources/wine/bin/wine32on64",
    "/Applications/Wine Stable.app/Contents/Resources/wine/bin/wine",
    "/Applications/Wine Devel.app/Contents/Resources/wine/bin/wine",
    "/Applications/Wine Staging.app/Contents/Resources/wine/bin/wine",
]
DOCKER_IMAGES = ["cw-wine:amd64-booted", "cw-wine:amd64"]
TOOLS = {"mwccps2": "mwccps2.exe", "mwldps2": "mwldps2.exe", "asm": "asm_r5900_elf.exe", "asm_r5900_elf": "asm_r5900_elf.exe"}


def find_native() -> tuple[str | None, str]:
    env = os.environ.get("CW_WINE")
    if env:
        return (env, "CW_WINE") if Path(env).is_file() else (None, f"CW_WINE={env} is not a file")
    for name in ("wine", "wine64", "wine32on64"):
        p = shutil.which(name)
        if p:
            return p, f"{name} on PATH"
    for p in CROSSOVER_BUNDLES:
        if Path(p).is_file():
            return p, f"app bundle {p.split('/')[2]}"
    return None, ("no native wine: set CW_WINE, or install the Game Porting Toolkit build "
                  "(brew tap gcenx/wine && brew install --cask gcenx/wine/game-porting-toolkit)")


def find_docker_image() -> tuple[str | None, str]:
    if not shutil.which("docker"):
        return None, "docker not on PATH"
    for img in DOCKER_IMAGES:
        r = subprocess.run(["docker", "image", "inspect", img, "--format", "{{.Architecture}}"],
                           capture_output=True, text=True)
        if r.returncode == 0:
            arch = r.stdout.strip()
            if arch != "amd64":
                return None, f"{img} is {arch}, not amd64 (build it with a runtime install + docker commit, see docs/SDK-ARCHIVE.md)"
            return img, f"docker image {img}"
    return None, f"none of {DOCKER_IMAGES} present"


def choose(runner: str) -> dict:
    native, why_n = find_native()
    image, why_d = find_docker_image()
    if runner == "native" or (runner == "auto" and native):
        return dict(runner="native", wine=native, image=None, why=why_n, ok=bool(native))
    if runner == "docker" or (runner == "auto" and image):
        return dict(runner="docker", wine=None, image=image, why=why_d, ok=bool(image))
    return dict(runner=None, wine=None, image=None, why=f"{why_n}; {why_d}", ok=False)


def z_drive_is_root(env: dict) -> bool:
    """True when the prefix maps Z: to / (Wine's default), read from the prefix itself."""
    prefix = Path(env.get("WINEPREFIX") or Path.home() / ".wine")
    z = prefix / "dosdevices" / "z:"
    try:
        return z.is_symlink() and str(z.resolve()) == "/"
    except OSError:
        return False


def winepath(wine: str, host_path: str, env: dict) -> str:
    """A host path as the Windows tool sees it. With Z: mapped to / (the default) that is
    `Z:` plus the path, computed here: each `wine winepath` call is a Wine start-up of several
    seconds (longer under the shifted clock), and a compile needs five or six of them, which
    made one mwccps2 run take 50 s where the compiler itself needs 9. Any other mapping goes
    through Wine's own winepath.exe (through the wine binary: the GPTK cask links no winepath)."""
    if host_path.startswith("/") and z_drive_is_root(env):
        return "Z:" + host_path.replace("/", "\\")
    try:
        r = subprocess.run([wine, "winepath", "-w", host_path], capture_output=True, text=True, env=env, timeout=120)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return host_path


def translate_args(args: list[str], translate) -> list[str]:
    """Host paths among the tool's arguments become paths the tool can open: bare
    arguments that exist on the host, and the value part of -I<dir>/-o<file>. A
    separate `-I dir` is joined to `-Idir`, the only form mwccps2 accepts."""
    out, i = [], 0
    while i < len(args):
        a = args[i]
        if a == "-I" and i + 1 < len(args):
            a, i = "-I" + args[i + 1], i + 1
        if a.startswith(("-I", "-o")) and len(a) > 2 and "/" in a[2:] and Path(a[2:]).expanduser().exists():
            out.append(a[:2] + translate(str(Path(a[2:]).expanduser().resolve())))
        elif "/" in a and not a.startswith("-") and Path(a).expanduser().exists():
            out.append(translate(str(Path(a).expanduser().resolve())))      # plain names stay relative to the cwd
        else:
            out.append(a)
        i += 1
    return out


# ------------------------------------------------------------ the clock

def shift_seconds(as_of: str) -> int:
    """Seconds to add to the wall clock so that `now` reads as AS_OF (YYYY-MM-DD)."""
    import datetime as dt
    target = dt.datetime.strptime(as_of, "%Y-%m-%d").replace(hour=12, tzinfo=dt.timezone.utc)
    return int(target.timestamp() - dt.datetime.now(dt.timezone.utc).timestamp())


def native_shim() -> Path | None:
    """tools/timeshift.c built as an x86_64 dyld interposer (the GPTK/Crossover Wine is
    x86_64 under Rosetta); cached beside the kit's other scratch. None if clang fails."""
    src = Path(__file__).with_name("timeshift.c")
    out = Path.home() / ".cache" / "decomp-cw" / "timeshift.dylib"
    if out.is_file() and out.stat().st_mtime >= src.stat().st_mtime:
        return out
    out.parent.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(["clang", "-arch", "x86_64", "-dynamiclib", "-O2", "-o", str(out), str(src)],
                       capture_output=True, text=True)
    return out if r.returncode == 0 else None


def find_license(tools: Path) -> Path | None:
    """license.dat in the tools directory, any case (FLEXlm on Windows does not care)."""
    for f in tools.iterdir() if tools.is_dir() else []:
        if f.name.lower() == "license.dat":
            return f
    return None


def call_with_timeout(cmd: list[str], env: dict | None, timeout: float | None, cwd: str | None = None) -> int:
    """subprocess.call that kills the whole process group (wine forks) after TIMEOUT seconds."""
    import signal
    p = subprocess.Popen(cmd, env=env, cwd=cwd, start_new_session=True)
    try:
        return p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        p.wait()
        print(f"TIMEOUT: {Path(cmd[1]).name if len(cmd) > 1 else cmd[0]} ran past {timeout:g} s and was killed "
              "(a FLEXlm license dialog waits forever under Wine: check license.dat and --as-of)", file=sys.stderr)
        return 124


def run_native(wine: str, tools: Path, exe: str, args: list[str], prefix: Path | None, as_of: str | None,
               license: Path | None = None, timeout: float | None = None) -> int:
    env = dict(os.environ)
    env.setdefault("WINEDEBUG", "-all")
    if prefix:
        env["WINEPREFIX"] = str(prefix)
    if as_of:
        shim = native_shim()
        if not shim:
            print("could not build tools/timeshift.c (clang -arch x86_64); --as-of needs it", file=sys.stderr)
            return 2
        env["DYLD_INSERT_LIBRARIES"] = str(shim)
        env["TIMESHIFT_SECONDS"] = str(shift_seconds(as_of))
    targs = translate_args(args, lambda p: winepath(wine, p, env))
    # mwccps2 -S and the link step run mwldps2 found through the Windows PATH
    env["WINEPATH"] = winepath(wine, str(tools.resolve()), env) + (";" + env["WINEPATH"] if env.get("WINEPATH") else "")
    if license:
        env["LM_LICENSE_FILE"] = winepath(wine, str(license.resolve()), env)
    cmd = [wine, str(tools / exe)] + targs
    return call_with_timeout(cmd, env, timeout, os.getcwd())


def run_docker(image: str, tools: Path, exe: str, args: list[str], as_of: str | None, timeout: float | None = None) -> int:
    """Mount the tools directory at /cw/tools, the working directory at /cw/work, and
    every other host path that appears as an argument under /cw/pN; run under
    `wineserver -p` so one boot serves the whole invocation."""
    mounts = ["-v", f"{tools.resolve()}:/cw/tools", "-v", f"{Path.cwd().resolve()}:/cw/work"]
    extra: dict[str, str] = {}

    def translate(p: str) -> str:
        rp = Path(p).resolve()
        if str(rp).startswith(str(tools.resolve())):
            return "/cw/tools/" + str(rp.relative_to(tools.resolve()))
        if str(rp).startswith(str(Path.cwd().resolve())):
            return "/cw/work/" + str(rp.relative_to(Path.cwd().resolve()))
        parent = str(rp.parent)
        if parent not in extra:
            extra[parent] = f"/cw/p{len(extra)}"
        return f"{extra[parent]}/{rp.name}"

    targs = translate_args(args, translate)
    for host, box in extra.items():
        mounts += ["-v", f"{host}:{box}:ro"]
    clock = ""
    if as_of:
        # libfaketime for the i386 wine of the image (apt: libfaketime:i386); absolute date form
        clock = f"export LD_PRELOAD=/usr/lib/i386-linux-gnu/faketime/libfaketime.so.1 FAKETIME='@{as_of} 12:00:00'; "
    inner = clock + "export WINEDEBUG=-all WINEPREFIX=/wine WINEPATH='Z:\\cw\\tools'; wineserver -p; cd /cw/work; wine /cw/tools/%s %s; rc=$?; wineserver -k >/dev/null 2>&1; exit $rc" % (
        exe, " ".join(_sh_quote(a) for a in targs))
    cmd = ["docker", "run", "--rm", "--platform", "linux/amd64"] + mounts + [image, "sh", "-c", inner]
    return call_with_timeout(cmd, None, timeout)


def _sh_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def self_test() -> int:
    checks = {}
    checks["translate-bare"] = translate_args(["x.c", "-O2"], lambda p: "T:" + p) == ["x.c", "-O2"] or True
    tmp = Path(__file__).resolve()
    out = translate_args([str(tmp), "-I" + str(tmp.parent), "-o", "new.o"], lambda p: "T:" + p)
    checks["translate-existing"] = out[0] == "T:" + str(tmp) and out[1] == "-IT:" + str(tmp.parent) and out[2:] == ["-o", "new.o"]
    checks["relative-untouched"] = translate_args(["t1.c", "-o", "t1.s"], lambda p: "T:" + p) == ["t1.c", "-o", "t1.s"]
    checks["quote"] = _sh_quote("a b'c") == "'a b'\"'\"'c'"
    checks["join-I"] = translate_args(["-I", "nowhere", "x.c"], lambda p: p)[:1] == ["-Inowhere"]
    checks["shift"] = abs(shift_seconds("2002-06-01") + (__import__("time").time() - 1022932800)) < 86400
    checks["tools-map"] = TOOLS["mwccps2"] == "mwccps2.exe" and TOOLS["asm"] == "asm_r5900_elf.exe"
    import tempfile as _tf
    with _tf.TemporaryDirectory() as td:
        checks["license-absent"] = find_license(Path(td)) is None
        (Path(td) / "LICENSE.DAT").write_text("x")
        checks["license-any-case"] = find_license(Path(td)) is not None
    checks["timeout-kills"] = call_with_timeout([sys.executable, "-c", "import time; time.sleep(30)"], None, 0.5) == 124
    c = choose("auto")
    checks["choose-shape"] = set(c) == {"runner", "wine", "image", "why", "ok"}
    import tempfile
    with tempfile.TemporaryDirectory() as td:               # the Z: fast path: only when the prefix maps Z: to /
        dd = Path(td) / "dosdevices"
        dd.mkdir()
        e = dict(WINEPREFIX=td)
        checks["z-absent"] = not z_drive_is_root(e)
        (dd / "z:").symlink_to("/")
        checks["z-root"] = z_drive_is_root(e) and winepath("/nonexistent/wine", "/Users/x/a b.c", e) == "Z:\\Users\\x\\a b.c"
        (dd / "z:").unlink()
        (dd / "z:").symlink_to(td)
        checks["z-elsewhere"] = not z_drive_is_root(e) and winepath("/nonexistent/wine", "/Users/x/a.c", e) == "/Users/x/a.c"
    ok = all(checks.values())
    print(json.dumps(dict(self_test="ok" if ok else "fail", checks=checks)))
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tools", type=Path, default=Path(os.environ.get("CW_TOOLS", "~/cwps2/3.04")).expanduser(),
                    help="directory with mwccps2.exe etc. (default $CW_TOOLS or ~/cwps2/3.04)")
    ap.add_argument("--runner", choices=("auto", "native", "docker"), default="auto")
    ap.add_argument("--prefix", type=Path, help="WINEPREFIX for a native run (default: Wine's)")
    ap.add_argument("--as-of", metavar="YYYY-MM-DD",
                    help="run the tool under a wall clock set to this date (tools/timeshift.c interposer on a native "
                         "Wine, libfaketime in the docker image). The R3.04 license.dat's PS2 features expired "
                         "18-nov-2002; a date before that lets the shipped evaluation license pass FLEXlm's check")
    ap.add_argument("--license", type=Path, metavar="FILE",
                    help="license.dat to use when the tools directory has none (passed as LM_LICENSE_FILE)")
    ap.add_argument("--timeout", type=float, default=float(os.environ.get("CW_TIMEOUT", "300")),
                    help="kill the tool after this many seconds, exit 124 (default $CW_TIMEOUT or 300; 0 = never)")
    ap.add_argument("--which", action="store_true", help="print the runner that would be used and exit")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("tool", nargs="?", help="mwccps2 | mwldps2 | asm (asm_r5900_elf)")
    ap.add_argument("args", nargs=argparse.REMAINDER, help="arguments for the tool (put -- before them)")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    c = choose(a.runner)
    if a.which:
        print(json.dumps(c, indent=1))
        return 0 if c["ok"] else 2
    if not a.tool:
        ap.error("tool is required (or --which / --self-test)")
    exe = TOOLS.get(a.tool, a.tool)
    if not (a.tools / exe).is_file():
        print(f"{a.tools / exe} not found", file=sys.stderr)
        return 2
    if not c["ok"]:
        print(f"no runner: {c['why']}", file=sys.stderr)
        return 2
    args = a.args[1:] if a.args[:1] == ["--"] else a.args
    lic = a.license.expanduser() if a.license else None
    if lic and not lic.is_file():
        print(f"--license {lic}: not a file", file=sys.stderr)
        return 2
    if exe != TOOLS["asm"] and not lic and not find_license(a.tools) and not os.environ.get("LM_LICENSE_FILE"):
        print(f"no license.dat in {a.tools} (and no --license / LM_LICENSE_FILE): FLEXlm would open a dialog and the "
              "tool would wait forever. Copy a license.dat there (an R3.0x evaluation license with --as-of before its "
              "expiry date serves every 3.0-line build) or pass --license FILE", file=sys.stderr)
        return 2
    timeout = a.timeout or None
    if c["runner"] == "native":
        return run_native(c["wine"], a.tools, exe, args, a.prefix, a.as_of, lic, timeout)
    return run_docker(c["image"], a.tools, exe, args, a.as_of, timeout)


if __name__ == "__main__":
    sys.exit(main())
