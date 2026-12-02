#!/usr/bin/env python3
"""No-docker tests for mcp/server.py: the rewrite round trip of match_write_function (the
duplicated-declarations bug of the first run and the two ways the roundtable showed a text
memo breaking), the contract pre-check with docker mocked, and triage_unit from the JSON
report. Run: .venv/bin/python -I mcp/test_server.py"""
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
os.environ.setdefault("DECOMP_UPSTREAM", str(HERE.parent))          # any directory: the tests never build
os.environ["DECOMP_SANDBOXES"] = tempfile.mkdtemp(prefix="ps2mcp-test-")
spec = importlib.util.spec_from_file_location("ps2decomp_server", HERE / "server.py")
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)

SOURCE = """#include "common.h"

INCLUDE_ASM("asm/nonmatchings/ov01/x", before1);

INCLUDE_ASM("asm/nonmatchings/ov01/x", target);

INCLUDE_ASM("asm/nonmatchings/ov01/x", after1);

int other(void)
{
    return 1;
}
"""


def make_sandbox(name="target"):
    sb = Path(tempfile.mkdtemp(prefix="sb-", dir=os.environ["DECOMP_SANDBOXES"])) / name
    (sb / "upstream" / "src" / "ov01").mkdir(parents=True)
    (sb / "upstream" / "src" / "ov01" / "x.c").write_text(SOURCE)
    (sb / "budget.json").write_text(json.dumps(dict(function=name, path="src/ov01/x.c", tu="ov01/tu000", forms=[], forms_max=3)))
    return sb


class WriteRoundTrip(unittest.TestCase):
    def setUp(self):
        self.sb = make_sandbox()
        self.src = self.sb / "upstream" / "src" / "ov01" / "x.c"

    def write(self, n, declarations="extern int probeDecl;"):
        return server.match_write_function(str(self.sb), f"/* probe comment {n} */\nint target(void)\n{{\n    return {n};\n}}",
                                           declarations)

    def assert_single(self, n):
        text = self.src.read_text()
        self.assertEqual(text.count("extern int probeDecl;"), 1, text)
        self.assertEqual(text.count("probe comment"), 1, text)
        self.assertEqual(text.count("int target(void)"), 1, text)
        self.assertIn(f"return {n};", text)
        self.assertEqual(text.count("before1"), 1)
        self.assertEqual(text.count("after1"), 1)
        self.assertEqual(text.count("INCLUDE_ASM"), 2)

    def test_three_writes_keep_one_copy(self):
        self.assertEqual(self.write(1)["how"], "replaced INCLUDE_ASM stub")
        self.assert_single(1)
        self.assertEqual(self.write(2)["how"], "replaced the previous write (declarations, comment and body)")
        self.assert_single(2)
        self.write(3, declarations="")
        text = self.src.read_text()
        self.assertEqual(text.count("extern int probeDecl;"), 0)
        self.assertIn("return 3;", text)

    def test_hand_edit_inside_block_survives_nothing_but_no_duplicates(self):
        self.write(1)
        self.src.write_text(self.src.read_text().replace("return 1;", "return  1 ;  /* edited by hand */"))
        self.write(2)
        self.assert_single(2)

    def test_match_best_restore_then_write(self):
        self.write(1)
        form1 = self.src.read_text()
        self.write(2)
        self.src.write_text(form1)                 # what match_best does: an older form back on disk
        self.write(3)
        self.assert_single(3)

    def test_edit_elsewhere_keeps_anchors(self):
        self.write(1)
        server.match_edit(str(self.sb), "return 1;\n}\n\nINCLUDE_ASM", "return 1;\n}\n\nINCLUDE_ASM")  # no-op edit path
        self.src.write_text(self.src.read_text().replace('#include "common.h"', '#include "common.h"\n#include "extra.h"'))
        self.write(2)
        self.assert_single(2)

    def test_rewrite_keeps_layout(self):
        self.write(1)
        form1 = self.src.read_text()
        self.write(2)
        self.write(1)
        self.assertEqual(self.src.read_text(), form1)

    def test_anchor_lost_falls_back_with_warning(self):
        self.write(1)
        self.src.write_text(self.src.read_text().replace("after1", "after1_renamed"))
        out = self.write(2)
        self.assertEqual(out["how"], "replaced existing definition")
        self.assertIn("warning", out)


class ContractProbe(unittest.TestCase):
    def setUp(self):
        server._PROBED.clear()
        self.tc = Path(tempfile.mkdtemp(prefix="tc-"))
        self.env = mock.patch.dict(os.environ, {"DECOMP_TOOLCHAINS": str(self.tc)})
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def test_unshared_volume_is_named(self):
        with mock.patch.object(server.subprocess, "run", return_value=subprocess.CompletedProcess([], 2, "", "")) as run:
            why = server.contract_blocker()
        self.assertIn("not shared with docker", why)
        self.assertIn("DECOMP_TOOLCHAINS", why)
        self.assertEqual(run.call_count, 1)
        self.assertIn("--platform", run.call_args[0][0])

    def test_timeout_is_not_blamed_on_sharing(self):
        def boom(*a, **k):
            raise subprocess.TimeoutExpired(a[0], 1)
        with mock.patch.object(server.subprocess, "run", side_effect=boom):
            why = server.contract_blocker()
        self.assertIn("docker cannot run", why)
        self.assertNotIn("not shared", why)

    def test_success_is_cached_per_process(self):
        with mock.patch.object(server.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
            self.assertIsNone(server.contract_blocker())
            self.assertIsNone(server.contract_blocker())
        self.assertEqual(run.call_count, 1)

    def test_failure_is_not_cached(self):
        with mock.patch.object(server.subprocess, "run", return_value=subprocess.CompletedProcess([], 2, "", "")) as run:
            server.contract_blocker()
            server.contract_blocker()
        self.assertEqual(run.call_count, 2)

    def test_missing_directory(self):
        with mock.patch.dict(os.environ, {"DECOMP_TOOLCHAINS": str(self.tc / "nope")}):
            self.assertIn("no toolchains directory", server.contract_blocker())


class TriageFromJson(unittest.TestCase):
    RECORDS = [dict(name="a", va="0x1", size=8, cls="trivial", score=0, instruction_count=2, callee_count=0,
                    switch_jumps=[], cop2_count=0, quad_count=0, g_hint="?", flags=["leaf"]),
               dict(name="b", va="0x2", size=400, cls="hard", score=90, instruction_count=100, callee_count=3,
                    switch_jumps=[1], cop2_count=0, quad_count=2, g_hint="-G0", flags=[]),
               dict(name="c", va="0x3", size=40, cls="easy", score=20, instruction_count=10, callee_count=1,
                    switch_jumps=[], cop2_count=0, quad_count=0, g_hint="?", flags=[])]

    def fake_run(self, tool, args, timeout=600):
        out = Path(args[args.index("--json") + 1])
        out.write_text(json.dumps(dict(elf="X", functions=self.RECORDS, skipped=["z"])))
        return dict(rc=0, stdout="x" * 20000, stderr="", truncated=True, command="triage")

    def test_rows_histogram_and_order(self):
        with mock.patch.object(server, "run", side_effect=self.fake_run):
            out = server.triage_unit(binary="X")
        self.assertEqual(out["histogram"], {"trivial": 1, "hard": 1, "easy": 1})
        self.assertEqual([r["name"] for r in out["rows"]], ["a", "c", "b"])
        self.assertEqual(out["rows"][1]["class"], "easy")
        self.assertEqual(out["rows"][2]["switch"], 1)
        self.assertEqual(out["outside_image"], 1)
        self.assertIn("trivial=1 easy=1 hard=1", out["summary"])
        with mock.patch.object(server, "run", side_effect=self.fake_run):
            out = server.triage_unit(binary="X", classes="easy")
        self.assertEqual(out["total_rows"], 1)

    def test_function_record(self):
        with mock.patch.object(server, "run", side_effect=lambda tool, args, timeout=300: self.fake_run(tool, args)):
            with mock.patch.object(self, "RECORDS", self.RECORDS[:1]):
                out = server.triage_function("a", binary="X")
        self.assertEqual(out["result"]["name"], "a")
        self.assertFalse(list(HERE.parent.glob("-")), "triage must not write a file named '-' into the kit root")


class LintTu(unittest.TestCase):
    def test_late_proto_unused_goto_mask(self):
        d = Path(tempfile.mkdtemp(prefix="lint-")); src = d / "x.c"
        src.write_text("#define UNUSED_ONE 1\n#define USED_ONE 2\nint f(void)\n{\n    int v = USED_ONE & 0x40;\n    goto out;\nout:\n    return v;\n}\nint f(void);\n")
        base = d / "base.c"; base.write_text("int f(void)\n{\n    return 0;\n}\n")
        with mock.patch.object(server, "UPSTREAM", d):
            out = server.lint_tu("x.c", base=str(base))
        self.assertEqual(out["late_protos"], ["f"])
        self.assertEqual(out["unused"], ["UNUSED_ONE"])
        self.assertEqual(out["gotos"], ["goto out;"])
        self.assertEqual(len(out["masks"]), 1)
        with mock.patch.object(server, "UPSTREAM", d):
            self.assertIn("error", server.lint_tu("nope.c"))



class CompilerFamily(unittest.TestCase):
    """The CodeWarrior gate (docs/CODEWARRIOR.md): the family comes from fingerprint_elf.py's JSON,
    the prologue style from match_kit disasm, and match_init refuses sq-prologue functions in a
    Metrowerks/ProDG original without opening a sandbox."""

    MW = json.dumps(dict(verdict=dict(compiler="Metrowerks CodeWarrior for PS2 (MWCC)", confidence="high"),
                         startup=dict(kind="metrowerks-psstart")))
    GCC = json.dumps(dict(verdict=dict(compiler="SCE ee-gcc 2.96 (Cygnus/SCE R5900 GCC, 2.9x family)", confidence="high")))
    SQ_DIS = "# f @ 0x100000\naddiu       $sp, $sp, -0x40\nsq          $s0, 0x0($sp)\nsq          $s1, 0x10($sp)\nsq          $ra, 0x20($sp)\n"
    SD_DIS = "# g @ 0x100000\naddiu       $sp, $sp, -0x20\nsd          $s0, 0x0($sp)\nsd          $ra, 0x8($sp)\nlq          $v0, 0x10($sp)\n"

    def setUp(self):
        server._FAMILY_CACHE.clear()
        self.bin = Path(tempfile.mkdtemp(prefix="fam-")) / "SLUS_tst.00"
        self.bin.write_bytes(b"\x7fELF" + b"\0" * 60)

    def fake_run(self, outputs):
        def run(tool, args, timeout=600):
            key = tool if tool != "match_kit.py" else "match_kit.py " + args[0]
            out = outputs.get(key, "")
            return dict(rc=0 if out else 1, stdout=out, stderr="" if out else "no output", truncated=False, command=tool)
        return run

    def test_family_is_cached_per_file(self):
        with mock.patch.object(server, "run", side_effect=self.fake_run({"fingerprint_elf.py": self.MW})) as run:
            a = server.binary_family(self.bin)
            b = server.binary_family(self.bin)
        self.assertEqual(a["family"], "metrowerks")
        self.assertEqual(a["startup"], "metrowerks-psstart")
        self.assertIs(a, b)
        self.assertEqual(run.call_count, 1)
        self.assertIn("ee-gcc only", server.family_warning(a))

    def test_gcc_original_has_no_warning(self):
        with mock.patch.object(server, "run", side_effect=self.fake_run({"fingerprint_elf.py": self.GCC})):
            fam = server.binary_family(self.bin)
        self.assertEqual(fam["family"], "ee-gcc")
        self.assertIsNone(server.family_warning(fam))

    def test_ambiguous_census_warns(self):
        amb = json.dumps(dict(verdict=dict(compiler="sq/16-byte saves: SN ProDG or Metrowerks CodeWarrior (census cannot separate them)",
                                           confidence="medium")))
        with mock.patch.object(server, "run", side_effect=self.fake_run({"fingerprint_elf.py": amb})):
            self.assertEqual(server.binary_family(self.bin)["family"], "ambiguous")

    def test_prologue_style(self):
        with mock.patch.object(server, "run", side_effect=self.fake_run({"match_kit.py disasm": self.SQ_DIS})):
            self.assertEqual(server.prologue_style("f")["style"], "sq")
        with mock.patch.object(server, "run", side_effect=self.fake_run({"match_kit.py disasm": self.SD_DIS})):
            pro = server.prologue_style("g")
        self.assertEqual(pro["style"], "sd")
        self.assertEqual(pro["counts"], {"sd": 2})          # the lq is a load, not a save
        with mock.patch.object(server, "run", side_effect=self.fake_run({})):
            self.assertIsNone(server.prologue_style("h")["style"])

    def test_match_init_refuses_sq_in_codewarrior_binary(self):
        outputs = {"fingerprint_elf.py": self.MW, "match_kit.py disasm": self.SQ_DIS,
                   "match_kit.py init": json.dumps(dict(sandbox="/nowhere"))}
        with mock.patch.object(server, "GAME", self.bin.parent), mock.patch.object(server, "BINARY", self.bin.name), \
             mock.patch.object(server, "run", side_effect=self.fake_run(outputs)) as run, \
             mock.patch.object(server, "match_kit_module", return_value=mock.Mock(default_compiler=lambda: "stock")):
            out = server.match_init("f")
        self.assertTrue(out.get("refused"))
        self.assertEqual(out["rc"], 3)
        self.assertIn("sq", out["stopped"])
        self.assertNotIn("match_kit.py init", [c.args[0] + " " + c.args[1][0] for c in run.call_args_list])

    def test_match_init_warns_but_opens_sd_function(self):
        outputs = {"fingerprint_elf.py": self.MW, "match_kit.py disasm": self.SD_DIS,
                   "match_kit.py init": json.dumps(dict(sandbox="/nowhere"))}
        with mock.patch.object(server, "GAME", self.bin.parent), mock.patch.object(server, "BINARY", self.bin.name), \
             mock.patch.object(server, "run", side_effect=self.fake_run(outputs)), \
             mock.patch.object(server, "match_kit_module", return_value=mock.Mock(default_compiler=lambda: "stock")):
            out = server.match_init("g")
        self.assertFalse(out.get("refused"))
        self.assertEqual(out["sandbox"], "/nowhere")
        self.assertIn("ee-gcc only", out["warning"])
        self.assertEqual(out["compiler_family"]["family"], "metrowerks")

    def test_gcc_original_opens_without_disasm(self):
        outputs = {"fingerprint_elf.py": self.GCC, "match_kit.py init": json.dumps(dict(sandbox="/nowhere"))}
        with mock.patch.object(server, "GAME", self.bin.parent), mock.patch.object(server, "BINARY", self.bin.name), \
             mock.patch.object(server, "run", side_effect=self.fake_run(outputs)) as run, \
             mock.patch.object(server, "match_kit_module", return_value=mock.Mock(default_compiler=lambda: "stock")):
            out = server.match_init("g")
        self.assertNotIn("warning", out)
        self.assertEqual([c.args[0] for c in run.call_args_list], ["fingerprint_elf.py", "match_kit.py"])

    def test_codewarrior_doc_is_served(self):
        text = server.doc_resource("codewarrior")
        self.assertIn("MWo", text)
        self.assertIn("overlayID", text)
        self.assertIn("991111-01", server.doc_resource("sdk-archive"))

def kit_tool(name):
    spec = importlib.util.spec_from_file_location("kit_" + name, HERE.parent / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class WildArmsLessons(unittest.TestCase):
    """What the first run on a CodeWarrior title with 284 overlays broke or lacked (docs/games/wild-arms-4.md):
    a JSON report longer than the display cap came back as null; the commonest CodeWarrior frame
    (`sd ra; sq s0`) passed the ee-gcc gate; overlay records packed inside data files, a function
    table for a stripped image and a CodeWarrior judge had no tool."""

    R30_DIS = "# f @ 0x100000\naddiu       $sp, $sp, -0x20\nsd          $ra, 0x10($sp)\nsq          $s0, 0x0($sp)\n"
    RA_ONLY = "# g @ 0x100000\naddiu       $sp, $sp, -0x10\nsd          $ra, 0x0($sp)\njal         func_100100\n"
    GCC_DIS = "# h @ 0x100000\naddiu       $sp, $sp, -0x20\nsd          $s0, 0x0($sp)\nsd          $ra, 0x8($sp)\n"

    def fake_run(self, outputs):
        def run(tool, args, timeout=600):
            key = tool if tool != "match_kit.py" else "match_kit.py " + args[0]
            out = outputs.get(key, "")
            return dict(rc=0 if out else 1, stdout=out, stderr="" if out else "no output", truncated=False, command=tool)
        return run

    def test_json_longer_than_the_display_cap_still_parses(self):
        big = json.dumps(dict(verdict=dict(compiler="x"), filler="y" * (server.TEXT_LIMIT + 500)))
        r = dict(rc=0, stdout=big[:server.TEXT_LIMIT], stderr="", truncated=True, _out=big)
        self.assertIsNone(server.parse_json_tail(r["stdout"]))          # the old read: a silent null
        self.assertEqual(server.parsed(r)["verdict"]["compiler"], "x")

    def test_fingerprint_of_an_overlay_root_is_not_null(self):
        fp = kit_tool("fingerprint_elf")
        root = bytearray(fp.build_elf(fp.SQ_PROLOGUE * 3, comment=b"MW MIPS C Compiler (2.4.1.01)\0"))
        import struct
        extra = b"".join(struct.pack("<8I", 1, 0, 0x6E0000, 0, 0, 0x100 + 0x80 * k, 7, 16) for k in range(300))
        phoff = len(root)
        root += bytes(root[52:84]) + extra
        struct.pack_into("<I", root, 0x1C, phoff)
        struct.pack_into("<H", root, 0x2C, 301)
        path = Path(tempfile.mkdtemp(prefix="root-")) / "SLUS_tst.01"
        path.write_bytes(bytes(root))
        out = server.identify_fingerprint(str(path))
        self.assertIsNotNone(out["report"])
        self.assertEqual(out["report"]["elf"]["empty_segments"][0]["count"], 300)
        self.assertTrue(out["report"]["verdict"]["compiler"].startswith("Metrowerks"))

    def test_a_missing_report_is_an_error_not_a_null(self):
        with mock.patch.object(server, "run", return_value=dict(rc=0, stdout="not json", stderr="", truncated=False, _out="not json")):
            out = server.identify_fingerprint("/nowhere")
        self.assertIsNone(out["report"])
        self.assertIn("no JSON", out["error"])

    def test_one_sq_save_is_a_codewarrior_frame(self):
        with mock.patch.object(server, "run", side_effect=self.fake_run({"match_kit.py disasm": self.R30_DIS})):
            pro = server.prologue_style("f")
            self.assertEqual(pro["style"], "sq")                       # the majority rule said sd (1 sd, 1 sq)
            self.assertIn("sq", server.codewarrior_built("f")["why"])

    def test_a_frame_that_names_no_compiler_is_judged_by_its_region(self):
        with mock.patch.object(server, "run", side_effect=self.fake_run({"match_kit.py disasm": self.RA_ONLY})):
            with mock.patch.object(server, "region_style", return_value="cw"):
                self.assertEqual(server.codewarrior_built("func_00100000")["region"], "cw")
            with mock.patch.object(server, "region_style", return_value="gcc16"):
                self.assertIsNone(server.codewarrior_built("func_00100000"))
            with mock.patch.object(server, "region_style", return_value=None):
                self.assertIsNone(server.codewarrior_built("func_00100000"))
        with mock.patch.object(server, "run", side_effect=self.fake_run({"match_kit.py disasm": self.GCC_DIS})), \
             mock.patch.object(server, "region_style", return_value="cw"):
            self.assertIsNone(server.codewarrior_built("h"))               # sd callee saves: an ee-gcc frame wherever it lies

    def test_function_va(self):
        self.assertEqual(server.function_va("func_00144400"), 0x144400)
        self.assertEqual(server.function_va("0x21d880"), 0x21D880)

    def test_identify_overlays_reads_packed_records(self):
        fo = kit_tool("find_overlays")
        code = b"\xe0\xff\xbd\x27" * 4
        blob = fo._record(3, 1, 0x6E0000, code, b"", 0, "d01.bin").ljust(0x100, b"\0") \
            + fo._record(3, 2, 0x6E0000, code * 2, b"", 0x40, "d02.bin").ljust(0x100, b"\0")
        d = Path(tempfile.mkdtemp(prefix="ovl-"))
        (d / "PACK.BIN").write_bytes(blob)
        (d / "BOOT.ELF").write_bytes(fo._elf([(0x6E0000, 0x40 + 16), (0x6E0000, 0x40 + 32 + 0x40), (0x6E0000, 0x100)]))
        out = server.identify_overlays(str(d), elf=str(d / "BOOT.ELF"), carve_dir=str(d / "out"))
        rep = out["report"]
        self.assertEqual((rep["records"], rep["distinct"]), (2, 2))
        self.assertTrue(rep["elf"]["rule_holds"])
        self.assertEqual([x["id"] for x in rep["elf"]["slots_without_record"]], [3])
        self.assertTrue((d / "out" / "006e0000" / "d02.bin").is_file())
        self.assertNotIn("rows", rep)

    def test_name_estimate_functions_writes_a_table(self):
        import struct
        jal = lambda t: 0x0C000000 | (t >> 2)                             # noqa: E731
        words = [0x27BDFFE0, 0xFFBF0010, 0x7FB00000, jal(0x100030), 0, 0xDFBF0010, 0x7BB00000, 0x03E00008, 0x27BD0020, 0, 0, 0,
                 0x03E00008, 0x24020001]
        d = Path(tempfile.mkdtemp(prefix="fn-"))
        (d / "flat.bin").write_bytes(struct.pack(f"<{len(words)}I", *words))
        out = server.name_estimate_functions(str(d / "flat.bin"), out_csv=str(d / "sym.csv"), base="0x100000")
        self.assertEqual(out["report"]["functions_estimated"], 2)
        self.assertNotIn("functions", out["report"])
        rows = (d / "sym.csv").read_text().splitlines()
        self.assertIn("flat.bin,func_00100030,0x100030,8,FUNC,GLOBAL,1", rows)

    def test_cw_tools_need_a_codewarrior_contract(self):
        with mock.patch.object(server, "TARGET", None):
            self.assertIn("mwccps2", server.cw_init("f")["stderr"])
            self.assertIn("mwccps2", server.cw_sweep_start(["x.c"])["error"])
        self.assertIn("not a cw sandbox", server.cw_check("/nowhere/sandbox", "h")["error"])
        self.assertIn("not a cw sandbox", server.cw_write("/nowhere/sandbox", "int f(void) { return 0; }")["error"])

    def test_cw_write_replaces_the_sandbox_source(self):
        sb = Path(tempfile.mkdtemp(prefix="cwsb-"))
        (sb / "budget.json").write_text(json.dumps(dict(function="f", source="f.c", forms=[], forms_max=3)))
        self.assertIn("does not define", server.cw_write(str(sb), "int g(void) { return 0; }")["error"])
        self.assertEqual(server.cw_write(str(sb), "int f(void) { return 0; }")["function"], "f")
        self.assertEqual((sb / "f.c").read_text(), "int f(void) { return 0; }\n")

    def test_codewarrior_contract_of_a_target(self):
        vd = kit_tool("verify_decomp")
        d = Path(tempfile.mkdtemp(prefix="tgt-"))
        (d / "t.json").write_text(json.dumps(dict(schema="decomp-target/1", name="t", game_dir=".", units=dict(main=dict(binary="X")),
                                                  contracts=dict(cw=dict(kind="mwccps2", tools="~/cwps2/3.04", flags="-O4,p")),
                                                  default_contract="cw", tus=[])))
        target = vd.Target(d / "t.json")
        self.assertIsNone(target.contract("cw"))                           # never handed to the ee-gcc build
        with mock.patch.object(server, "TARGET", target):
            self.assertEqual(server.cw_contract()["flags"], "-O4,p")

    def test_new_docs_are_served(self):
        self.assertIn("find_overlays.py", server.doc_resource("bringup"))
        self.assertIn("mwccps2", server.doc_resource("cw-playbook"))

    def test_game_pages_are_served(self):
        self.assertIn("SLUS_212.92", server.game_resource("wild-arms-4"))
        self.assertIn("SLUS_212.92", server.game_resource("wild-arms-4.md"))
        self.assertIn("unknown game page", server.game_resource("../README"))
        self.assertIn("wild-arms-4", server.game_resource("nope"))

    def test_instructions_carry_the_wave_rules(self):
        text = server.server.instructions if hasattr(server.server, "instructions") else ""
        if text:
            self.assertIn("target_segments", text)
            self.assertIn("identify_data_tables", text)

    def test_identify_data_tables_finds_a_sector_table(self):
        fp = kit_tool("fingerprint_elf")
        table = b"".join(struct.pack("<I", v) for v in (0, 2, 2, 5, 9, 14, 20, 27, 35, 44, 54, 65, 77, 90, 104, 119, 135, 152))
        elf = bytearray(fp.build_elf(fp.SQ_PROLOGUE * 2 + b"\0" * 16 + table, comment=b"x\0"))
        d = Path(tempfile.mkdtemp(prefix="dt-"))
        (d / "BOOT.ELF").write_bytes(bytes(elf))
        disc = d / "disc"
        disc.mkdir()
        (disc / "PACK.BIN").write_bytes(b"\0" * (153 * 2048))
        out = server.identify_data_tables(str(d / "BOOT.ELF"), sizes=str(disc), xref=False, magic=["RXWS"])
        self.assertEqual(out["rc"], 0, out)
        self.assertEqual(len(out["matched"]), 1, out)
        self.assertTrue(out["matched"][0]["va"].startswith("0x"))
        self.assertIn("PACK.BIN", json.dumps(out["matched"][0]["matches"]))
        self.assertIn("note", server.identify_data_tables(str(d / "BOOT.ELF"), xref=False))

    def test_target_segments_reads_the_map(self):
        vd = kit_tool("verify_decomp")
        d = Path(tempfile.mkdtemp(prefix="seg-"))
        (d / "segment-map.json").write_text(json.dumps(dict(segments=[
            dict(id="main/seg001", unit="main", start="0x100000", end="0x100100", name="boot", domain="boot",
                 in_scope=True, lane="cw", boundary_confidence="high", function_count=2)])))
        (d / "symbols.csv").write_text("binary,name,va,size,type,bind\nX,func_00100000,0x100000,64,FUNC,GLOBAL\n"
                                       "X,func_00100040,0x100040,192,FUNC,GLOBAL\n")
        (d / "matched.tsv").write_text("# unit\taddr\tfunction\tbytes\tsource\tlane\tverified\n"
                                       "main\t0x100000\tfunc_00100000\t64\ta.c\tcw\t2026-12-01\n")
        (d / "t.json").write_text(json.dumps(dict(schema="decomp-target/1", name="t", game_dir=".",
                                                  units=dict(main=dict(binary="X")), symbols="symbols.csv",
                                                  segment_map="segment-map.json", ledger="matched.tsv", tus=[])))
        with mock.patch.object(server, "TARGET", None):
            self.assertIn("error", server.target_segments())
        with mock.patch.object(server, "TARGET", vd.Target(d / "t.json")):
            out = server.target_segments()
            self.assertEqual(out["rc"], 0, out)
            self.assertIn("main/seg001", out["text"])
            one = server.target_segments("seg001")
            self.assertEqual(one["rc"], 0, one)
            self.assertIn("func_00100040", one["text"])
            with mock.patch.object(server, "TEXT_LIMIT", 40):
                cut = server.target_segments()
            self.assertTrue(cut["truncated"])
            self.assertTrue(cut["totals"].startswith("total: 1/2 functions"), cut)


class SandboxImage(unittest.TestCase):
    """DECOMP_IMAGE reaches the verifier from the sandbox tools too (issue #2): match_init and
    match_check build through match_kit.judge, not through the server's own verify argv."""

    def argv_with(self, image):
        spec = importlib.util.spec_from_file_location("match_kit_image", HERE.parent / "tools" / "match_kit.py")
        mk = importlib.util.module_from_spec(spec)
        with mock.patch.dict(os.environ):
            os.environ.pop("DECOMP_IMAGE", None)
            if image:
                os.environ["DECOMP_IMAGE"] = image
            spec.loader.exec_module(mk)
        tooling_failure = subprocess.CompletedProcess([], 2, "", "stopped by the test")
        with mock.patch.object(mk, "binary", return_value=Path("/nowhere/original")), \
             mock.patch.object(mk.subprocess, "run", return_value=tooling_failure) as run:
            result = mk.judge(Path(tempfile.mkdtemp(prefix="sb-")), dict(tu="main/tu000"), compiler="stock")
        self.assertEqual(result["verdict"], "UNVERIFIABLE")
        return run.call_args.args[0]

    def test_image_is_passed(self):
        argv = self.argv_with("debian:trixie-slim")
        self.assertEqual(argv[argv.index("--image") + 1], "debian:trixie-slim")

    def test_unset_keeps_the_verifier_default(self):
        self.assertNotIn("--image", self.argv_with(None))


if __name__ == "__main__":
    unittest.main(verbosity=1)
