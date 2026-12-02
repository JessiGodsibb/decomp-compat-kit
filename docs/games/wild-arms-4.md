# Wild Arms 4 (SLUS_212.92, 2005/2006, Media.Vision)

The third CodeWarrior title in the corpus and the first one the kit met with
no preparation: no decomp, no symbols, no sibling build. It is the title the
bring-up pipeline (`../BRINGUP.md`), the overlay finder, the function
estimator and the judged CodeWarrior lane were built on, and the first
CodeWarrior title with functions reproduced byte for byte.

## The binaries

| file | what it is |
|---|---|
| `SLUS_212.92` | boot ELF, 3,453,712 bytes, SHA-256 `b03b256e…49d0`; `.symtab` present and empty; 286 program headers, of which 285 are empty PT_LOAD overlay slots; text `0x100000`-`0x2a20a8`, file-backed to `0x446100`, bss to `0x563c80`, `_gp` `0x44dff0` |
| `STG/STGEVTP.BIN` | 45 `MWo3` records at `0x20000` slots: stage event programs (`d01`, `r01`, `t01`, `s01`, `e99`, `w01` …), ids 2-47, load `0x6e0000` |
| `BTL/BTLOVR.BIN` | 195 records at `0x20000` slots (168 distinct): battle overlays `batloNNN.bin`, ids 48-220, load `0x1ad0000` |
| `BTL/BTLDMEP.BIN` | 65 records at `0x10000` slots (64 distinct, 8 distinct bodies): `batldNNN.bin`, ids 221-284, load `0x1af0000` |
| `STG/STGEVTD.BIN` + `0x81d800` | one record, `dmyovr.bin`, id 1, load `0x1fa0000`, 0xc0 bytes of text |
| `MODULES/*.IRX` | ten IOP modules; nine Sony (`mcman` 2.38, `sio2man` 3.01, `Sound_Device_Library` 3.03 …) and `RXSNDDRV.IRX` ("Sound driver version 1.00"), the studio's own; none carries symbols |

278 distinct overlays, 578,176 bytes of overlay text, every static-initialiser
table empty (C overlays). Ids 27, 52, 124 and 141-143 have a slot in the boot
ELF and no record on the disc. The whole disc holds 27 ELF headers and no
named symbol (`find_symbols.py`).

## What built it: Metrowerks CodeWarrior for PS2 3.0, build 38 (2003-03-07)

Fingerprint: `.comment` `MW MIPS C Compiler (2.4.1.01)` / `PlayStation2`; 2,146
prologues, `sq` saves in 1,295; `div.s` unpadded in 908 of 970; the return
address saved with `sd` in 1,708 of 1,709 `sq`-saving frames (R3.0 or later;
Silent Hill 2 has `sq` in 2,099 of 2,099); SDK 3.0.0 banners for libcdvd,
libdbc, libdma, libgraph, libipu, libkernl, libmc, libpad2, libscf and libvu0;
the register-clearing `crt0` of that SDK.

**Contract** (`cw30b38-O4p` in the manifest): `mwccps2` 3.0 build 38 from the
decomp.me compiler archive (`mwcps2-3.0b38-030307`), `-O4,p -fl
divbyzerocheck`, R3.04's `PREFIX_PS2.h`, `--as-of 2002-06-01` with R3.04's
evaluation `license.dat` copied beside it. 342 functions `IDENTICAL` with
every relocation resolved (ledger `matched.tsv`, re-verified 2026-12-01): the
sixteen seeds, both loops among them, 116 from the second wave, 116 from the
third and 94 from the fourth (below).

How it was found. R3.04 (build 22) reproduced fourteen straight-line seeds and
neither loop: it fills a delay slot the original leaves empty (`0x20B220`) and
emits `sltu; xori; beqz` where the original has `nop; nop; bnez`
(`0x153390`). The 2026-11-30 sweep of eleven releases over the sixteen project
functions and ten loop variants, one prefix header for all:

| release | project functions identical | loop variants identical |
|---|---:|---:|
| R3.04 (3.0 build 22) | 14 | 0 |
| **3.0 b38 (2003-03-07)** | **16** | 2 |
| 3.0 b50, b52 (2003-05, -07) | 16 | 2 |
| 3.0.1 b44-b87 (2003) | 11 | 1 |
| 3.0.1 b119, b145 (2004-05) | 10 | 1 |
| 3.0.3 (2002-07-16), `-O4,p` | 10 of 13 compiled | 2 |

The 3.0.1 line loses `0x187AE0`, `0x1EE500`, `0x1DEC20`, `0x234FC0` (and
`0x205F00` from b119); 3.0.3 has no `-fl` option. b38, b50 and b52 are not
separated by anything judged so far (b50/b52 differ from b38 only on loop
variants that match none of them): b38 is the contract because it is the
earliest of the three, which fits the census (5 branch-likely instructions in
331,707 words, no `madda.s`). `-O2` matches none; R3.0 and R3.01 call a helper
for float-to-int where the game has `cvt.w.s`.

## Layout (measured with `find_functions.py`)

5,245 functions estimated; of 431 whose address and size a Xenosaga donor
supplies, 411 starts and 405 sizes agree. The table is the save-style
measurement; the segment map (below) corrected three of its labels:
`0x126918`-`0x13e880` is the studio's RX middleware (727 functions), not
libm/libgcc, which end at `0x126918`; `0x2244b0` is the SDPR2 middleware; and
text ends at `0x2a0780`, so the last row is mostly data.

| address run | save style | framed | bytes | what it is |
|---|---|---:|---:|---|
| `0x1002c8`-`0x11e71c` | `sd`/16 | 286 | 122,840 | Sony SDK 3.0.0 (libgraph, libkernl, libcdvd, libpad2, libmc …) |
| `0x11e720`-`0x13e878` | `sd`/8 | 335 | 129,684 | libm, libgcc soft-float |
| `0x13e880`-`0x1429d4` | `sq` | 27 | 16,328 | CodeWarrior |
| `0x1429d8`-`0x144314` | `sd`/16 | 26 | 6,404 | ee-gcc, unnamed |
| `0x144320`-`0x2244ac` | `sq` | 1,239 | 903,528 | game |
| `0x2244b0`-`0x22d5cc` | `sd`/8 | 81 | 36,940 | ee-gcc, unnamed (middleware) |
| `0x22d5d0`-`0x23bcfc` | `sq` | 144 | 57,572 | game |
| `0x23bd00`-`0x243354` | `sd`/8 | 50 | 30,092 | newlib libc |
| `0x243360`-`0x299828` | `sq` | 349 | 349,400 | game |
| `0x299828`-`0x2a20a8` | `sd`/16 | 6 | 34,804 | large COP2 routines |

CodeWarrior 1,326,828 bytes (3,452 functions), ee-gcc 360,764 (1,793). In the
CodeWarrior runs functions sit on 16-byte boundaries (3,446 of 3,452), loop
heads on 8 (2,003 of 2,009), 531 functions use `$gp`; the ee-gcc runs use none
(`-G0` libraries). Triage of the CodeWarrior runs: 312 trivial, 962 easy,
1,259 medium, 647 hard, 167 cop2, 105 huge; 240 carry hand-assembly markers.

The main program never calls an overlay directly: its data holds 947 words
that point into the three overlay windows, and 326 of its functions are
called from overlays (6,512 call sites), 50 of them from nowhere else. There
is no `_overlay_group_addresses` table; the game loads records with its own
file layer (`rxfile` strings).

## Names

No symbols anywhere. Transfers placed 214 names of SDK, libc and libgcc
functions, almost all from Xenosaga I's table.
Xenosaga III, which links the same SDK 3.0.0, body-matches 415 functions but
names few (its own table is mostly estimates): an unstripped SDK 3.0 donor
would name roughly two hundred more. Strings name the studio's middleware
(`rxfile`, `rxsndstr`, `$RX_SCE_LIBRARY_VERSION:4`) and a project path
(`af4.cd/sys/sys.bin`).

## The second wave (2026-11-30)

120 straight-line functions from the 411 easy and trivial ones in the
CodeWarrior runs (every third, by address), ten `cw-matcher` workers of twelve
at a ceiling of 12 forms: 115 identical, 3 hand-written assembly
(`0x155310`, `0x155330` trapping `add`; `0x1FA9E0` `pextlw`), 2 open
(`0x1FA6E0`: both loads before both stores, which the plain copy does not
give; `0x27FCB0`: `$v0`/`$v1` choice over 18 spellings). One integration
agent gave every object one name and one struct (`src/wa4_globals.h`; the
workers had named `0x446108` five ways and the block at `0x4E5B80` four), an
independent reviewer raised 22 naming issues (8 must-fix: unrelated types
merged, one header defined twice with its members swapped, single-letter
parameters), and all 116 (one extra static helper) stayed identical through
the fixes. Sources `src/wave2_*.c`, one file per 0x20000 of address space;
88 names in `symbols/wa4-addresses.csv`.

The third wave took the next 120 with the improved card: 116 identical
at 1.16 forms per match (wave 2: 1.45) and 89 % on the first form (65 %),
none lost to small data; `init` refused two hand-written ones, one was newlib
`bcopy` (`0x23BCA8`, off the 16-byte grid; the card now says so) and one GS
packer stayed open (`0x27FC70`). Integration merged both waves into
`src/main_<range>.c` (one file per 0x20000), rebased four names a harvest had
planted at a member (`sRecordTable`, `gStateWork`, `gAngleState`,
`gGsContext`), merged objects the 8-byte small-data rule says cannot be
separate, fixed three callee prototypes, and found that three
`IDENTICAL-MASKED` worker results were wrong once their names had addresses
(a member offset hidden by masking: `form` now warns when one name harvests
at two addresses). 142 names in the address file.

Most lost forms in the second wave were one rule: CodeWarrior's small data is 8 bytes, so a
global the original reaches through `lui` is never a lone scalar. The card
now says so, lists absolute data (it listed only `$gp` data), and shows
names other sandboxes gave the same address.

## The fourth wave and the segment map (2026-12-01)

**Segment map.** No symbols and no section headers, so object boundaries were
inferred from five angles (data-order link constraints, call-graph locality,
library identification, overlay structure, strings), merged, and attacked by
two critics (35 findings, 8 must-fix applied), with Xenosaga's `tu-build.json`
as the shape model. Result (`decomp/config/segment-map.json`, named by the
manifest's `segment_map`): 440 segments, 162 in main (112 game CodeWarrior, 30
RX/SDPR2 middleware in ee-gcc, 17 donor libraries, 3 asm/blob) and 277 overlay
units, one per record. Of the 112 game boundaries 22 are high confidence, 42
medium, 48 low; median segment 26 functions. Inferred sections:
`.data 0x2a0780-0x2e7680`, `.rodata` to `0x446000`, `.sdata`/`.sbss` to
`0x446600`, `.bss` to `0x563c80`. The map is a hypothesis that matching
settles: a function that matches only with a `static` helper or a file-local
global puts two functions in one segment.

**Fourth wave**, the first with one segment per worker (engine_core
seg045-053 and movie seg159, work lists from `cw_verify.py segments SEG`):
94 of 105 identical, mediums included, most in one or two forms; 342 Tier A
and 176 names in the address file. Open: 4 hand-written (`0x1523F0`,
`0x155280`, `0x155310`, `0x155330`: trapping `add`, MMI) and 7 near misses
(`0x153D70`, `0x153DF0` size by 5 words; `0x15C660` registers; `0x154C80` a
23-word reorder; `0x15C3B0` needs a `sync`; `0x15C8F8` and `0x15C9B8` look like
ee-gcc code, so seg052 probably splits at `0x15C8F8`).

## What the kit learned here

- **Records are not files.** 306 overlay records sit inside four data files;
  `find_overlays.py` reads bytes and tests the rule that the program-header
  index is the overlay id (278 of 278).
- **A stripped game needs its own function table**, and merging unreferenced
  starts made the estimate worse: Xenosaga I's real symbols score it at
  99.4 % of starts with 2 false ones (`find_functions.py`).
- **The `$ra` save dates the compiler** (`fingerprint_elf.py`), and **one `sq`
  save decides a frame**: the MCP gate's majority rule let `sd ra; sq s0`
  through as ee-gcc code.
- **SDK banners are padded to eight characters**: the fingerprint showed four
  of ten.
- **A report must not come back empty**: a 29 KB fingerprint (286 program
  headers) parsed as `null` behind the MCP server's display cap.
- **A CodeWarrior title can be judged**: `cw_verify.py` compiles with
  `mwccps2`, resolves relocations, harvests addresses under a one-name,
  one-address rule, and runs the same stop rules as the ee-gcc loop.
- **What the judge cannot see**: an argument that is passed through untouched.
  `0x1DEC20` is `IDENTICAL` with its parameter and without it; the prototype
  comes from reading the callee, and the evidence card now says which argument
  registers are in that position.
- **The placeholder-name rule flagged ordinary words** (`speed`, `space`,
  `variant`, `unknown`) in both lanes; a trial worker found it by reading the
  pattern before it cost anyone a form.
- **The runner spent 40 of 50 seconds starting Wine to translate paths**;
  `cw_run.py` now computes them when `Z:` maps to `/`.
- **A segment is a better work unit than a function list.** One worker per
  segment kept names and structs consistent inside the file and took mediums
  at almost the easy rate (94 of 105, against 116 of 120 easy-only); the
  integrator still has to unify names across workers.
- **A near miss can be a boundary finding**: two functions in a CodeWarrior
  segment that resist every form and read like ee-gcc output are evidence the
  segment ends before them, not a matching failure. Feed it back to the map.
- **Long workflows die with the machine**: sleep killed the integrator once.
  Reset `src/` and resume the workflow (worker results come from its cache)
  rather than rerunning the wave.
- **`nop; nop` before `div.s` is not only SCE gcc**: the 64 battle-demo
  overlays have `sq` prologues and 252 of 315 `div.s` padded that way. R3.04
  does not emit it at `-O0`, `-O2` or `-O4`. Unexplained.

## Running the kit on it

```sh
tools/fingerprint_elf.py SLUS_212.92 -v
tools/find_overlays.py "Wild Arms 4 (USA).iso" --elf SLUS_212.92 --carve out/overlays
tools/find_functions.py SLUS_212.92 --callers out/overlays/*/*.bin --names xs1_to_wa4.tsv --csv wa4-symbols.csv
tools/triage.py --elf SLUS_212.92 --funcs funcs.txt --summary
tools/cw_verify.py sweep --target decomp-target.json --tools ~/cwps2/3.04 \
    --tools ~/cwps2/decompme/mwcps2-3.0b38-030307 --flags "-O4,p -fl divbyzerocheck" seed.c
tools/cw_verify.py check --target decomp-target.json src/file.c        # harvests into the address file
```

A target manifest with a `"kind": "mwccps2"` contract serves it to the MCP
server and the agents (`../TOOLS.md`, "The CodeWarrior lane").

## Open

- b38 against b50/b52: a function that separates them.
- An ee-gcc contract for the RX/SDPR2 middleware (gcc release and `-G`: the RX
  glue uses `-G` above 0), so the 30 in-scope middleware segments can be judged.
- Segment tooling the plan asks for (`segments --write-tus` already writes the
  map into the manifest's `tus`): a per-segment gate that requires every
  function in the range to be present and judged, `init --segment` sandboxes
  holding the segment's matched functions and statics, and a template-copy
  detector (seg106-109 and seg118-122 look copied).
- Overlays: per-record function tables, deduplicated by masked hash (1,318
  functions, 795 distinct after masking), then a first matched overlay
  function.
- An unstripped SDK 3.0.0 donor for the Sony runs.
- Overlays: function tables per record (their entry points are the pointers in
  the main program's data) and a first matched overlay function.
- A link gate. Tier A per function is where this lane stops; nothing here is
  "done" in the sense of a whole-file hash.
- The padded `div.s` of the battle-demo overlays.

## Data the file kit found (2026-11-30)

The file-extraction kit (`WildArms4PythonExtractor`, `docs/FORMATS.md`) split the
containers using tables it found in the boot ELF. Cross-checked against the code with
`tools/find_data_tables.py` and rabbitizer; VA = file offset + 0xFDC00. Proposed names
and evidence: `decomp/symbols/proposed-from-filekit.csv` (not merged yet).

**The file table.** `sFileTable` at `0x2a6ab0` (file `0x1a8eb0`): 84 rows of
`{s16 dir, s16 ext, u16 flag, char *name}` (12 bytes) ended by `dir == -1` at
`0x2a6ea0`: 25 containers then 59 movies. `dir` indexes `sFileDirNames` (`0x2a6a10`:
`/sys/ /stg/ /btl/ /bgm/ /stg1/ /btl1/ /bgm1/ /pss/ /pss1/`), `ext` indexes
`sFileExtNames` (`0x2a6a70`: `;1 .exe .bin .dat .pss .ovr`). `FileSysInit` (`0x144440`)
walks it and, for every row whose flag is set, builds the path and stores the file
size (`func_00128F78`: open, lseek to end, close) in `gFileRecords[i]` (`0x534460`,
16 bytes each, `+4` size, `+8` row). `FileMakePath` (`0x144320`) builds
`<prefix><dir><name><ext>`, the prefix `""` or `"af4.cd"` by bit `0x40` of the byte at
`0x446004` (disc against the development tree). Four `$gp` words point into the
records: `0x4461d8` → [0] sys, `0x4461d4` → [1] (the /stg/ group, the existing
`gCurrentFile`), `0x4461d0` → [16] (the /btl/ group), `0x4461cc` → [24] wa4bgm,
`0x4461c8` → [25] first movie. Loaders name a container as group base + 0x10 × k.

**The read queue.** `FileQueueRead(record, byteOffset, byteSize, dest)` (`0x144550`)
fills one of 64 requests of 0x44 bytes at `0x5268d0` (ring index `0x4461b0`), with the
path in the request; the per-container loaders inline the same fill.

**The sector tables and their loaders.** Every table is read in one pattern:
`lui`/`addiu` of `t` and of `t + 4`, `(t[i+1] - t[i]) << 11` bytes at `t[i] << 11`.

| VA | file | entries | container | loader(s) |
|---|---|---:|---|---|
| `0x2c0510` | `0x1c2910` | 6,646 | VOICE | `0x144c70`, `0x144da0` (pool variant), `0x201b90` |
| `0x2c6ce8` | `0x1c90e8` | 373 | KARVOICE | `0x144ef0`, `0x145030` |
| `0x2c72bc` | `0x1c96bc` | 151 | STGSE | `0x1448b0` |
| `0x2c7518` | `0x1c9918` | 271 | BTLSE | `0x144610` |
| `0x2c7954` | `0x1c9d54` | 984 | STGMAP | `0x15d930`, `0x15d9c0` (size only; `sFileSectors` already) |
| `0x2c88b4` | `0x1cacb4` | 46 | STGEVTD | `0x15d770` (with the STGEVTP overlay slot, id << 17) |
| `0x2c896c` | `0x1cad6c` | 848 | **STGBAB** | `0x144ae0` |
| `0x2e5cc0` | `0x1e80c0` | 92 | BTLCHR | `0x19fb80` (entry 0), `0x1a1420` |
| `0x2e5e30` | `0x1e8230` | 1,261 | BTLMON | `0x1a2ac0` |
| `0x2e71e4` | `0x1e95e4` | 195 | BTLODT | `0x1a35b0` (with the BTLOVR slot → `0x1ad0000`) |
| `0x2e74f0` | `0x1e98f0` | 65 | BTLDMED | `0x19fd10` (with the BTLDMEP slot → `0x1af0000`) |

The record a loader passes confirms each pairing (STGBAB's loader passes record 10,
`stgbab`). The STGBAB table is new: the file kit keeps STGBAB whole for want of one.
Overlay containers (STGEVTP, BTLOVR, BTLDMEP) have no table: their loaders compute
`id << 17` or `id << 16`, the fixed slot strides `find_overlays.py` measured.

**The music index.** `sBgmBank` at `0x440b10` (file `0x342f10`), an `RXWS` bank with
no BODY (99 songs, `m03`..`m84`). Its only reference is `0x13fa40`, which initialises
the RX sound middleware, registers the bank (`func_001356D8(0, &sBgmBank)` →
`0x4461c4`) and opens `/bgm/wa4bgm.dat` (or `af4.cd/bgm/af4bgm.dat`) as its stream.

**Where FORMATS.md and the code disagree.** FORMATS.md gives the table as
`{name, area word, flag}` at "memory 0x2a6ea0 (file 0x1a8ea0)". File `0x1a8ea0` is VA
`0x2a6aa0`; VA `0x2a6ea0` is the terminator and the start of the name strings. The rows
start at `0x2a6ab0` and the name is the *last* field, so each "area word" in the kit's
reading belongs to the next name: sys `0x00020000` (/sys/, .bin), fldchr..status
`0x00020001` (/stg/), exfile..btldmed and voice `0x00020002` (/btl/), wa4bgm
`0x00030003` (/bgm/, .dat), movies `0x00040007` (/pss/, .pss): the low half is the
directory, the high half the extension, both matching the disc. The flag means "find
this file at start-up": zero for sys, batch, stgobj, stgout, btlkar, grdvoice, exfile
and wa4bgm; fldvoice is flagged although it is not on the disc.

**Proven in the running game (PCSX2 2.9, over PINE).** The ELF tables are the
live ones: the file kit rebuilt STGMAP, moved it to the end of the disc and
rewrote its sector table at file `0x1c9d54`, and the game loaded the patched
map 442 from the new place. Recoloured terrain textures showed on the title
screen; a replaced voice (1000) and a new music index were found in RAM. The
u32 at `0x44612c` points to the loaded map's CMP (a current-map pointer worth a
name). PINE lessons for anyone checking RAM this way: one client at a time;
continuous polling or one 32 MB read during play kills the socket while the
game runs on, so read 1 MB chunks on fresh connections and poll every few
seconds.

**Formats that type the code.** What the file kit decoded (its
`docs/FORMATS.md`), listed by the code that must read it; each is a struct a
segment can declare instead of guessing from register traffic:

| data | layout the code reads | where the reader should be |
|---|---|---|
| offset-table archive (most container entries) | header of 0x20, 0x200 or 0x800 bytes of u32 member offsets, the first equal to the header size; members 16-byte aligned | every loader after the sector read |
| empty slots | a copy of an earlier header with its first bytes overwritten by `a\r\n`; the game never reads them | |
| `CMP 1.00` collision (map slot 1) | `u16` vertices, `u16` n, `u32` triangles, `u32` tree nodes, two pointers at `+0x14` filled in at run time; `{f32 x,y,z,1}` vertices; 0x30-byte triangles (normal, three vertex and three edge indices, `u16` surface: low byte 1 floor, 4 wall, 8 ceiling); then a tree | field_map; the current-map pointer `0x44612c` points at one |
| texture banks | header `0x20`, palette table, pixel table, count; 16-byte entries with format (0 8-bit indexed, 4 4-bit, 1 32-bit), width, height; indexed pixels pre-swizzled to upload as PSMCT32 | the GS upload code (field_gfx) |
| map scene (slot 0) | an archive of about 60 nodes; meshes as VIF packets (`STCYCL 4,1`, V4-8 count, V3-32 positions, V4-16, V4-8 colours, V3-16 normals) | the VIF/DMA packet builders, COP2 routines |
| `RXWS` bank | chunks `FORM` (0x1c-byte clip records: volume, pan, channels, rate, offset, size, loop), `FTXT` names, `BODY` PS-ADPCM | RX sound middleware (seg021-035) |
| `XVAB` bank | `HEAD`, `TGIF`/`TGPG`/`TGSP` tones (SPU pitch, ADSR, sample offset), `SEIF`/`SEGP`/`SERQ`/`SESQ` sequences, `VELT`/`PANT`/`LFOT` curves | `rxsnd_xvab_bank` (seg023) |
| `WA4BGM.DAT` | 99 songs of stereo PS-ADPCM interleaved every 16 bytes, indexed by `sBgmBank` | `rxsnd_bgm`, `rxsndstr_*` |
| event scripts (STGEVTD) | built to run at a fixed address near `0x600000` (the first words are pointers there); a message is opcode `06`, ASCII text with control bytes (`11` new line, `12 10` page, `13 N` choice, `1b NN` colour, `1c` speaker, `1e NNNN` portrait), NUL | the script interpreter and the STGEVTP overlays at `0x6e0000` |
| executable strings | 2,326 item, skill and battle-message strings from file `0x1a44a8` | menu, battle_core |
| `SYS.BIN` | starts with four load addresses near `0x1e00100` | boot_main |
| `MWo3` records | 0x40-byte header: magic, id, load address, text/data/bss sizes, static-initialiser range, 32-byte name | `find_overlays.py`, the game's own overlay loader |

### What the kit learns from a file-extraction pass

- **A file kit's tables are the decomp's best data anchors.** A container index is
  read by its loader and nothing else, so naming the table names the loader; here 11
  tables gave the 16 functions that read them, the queue and the file records in an afternoon, with
  evidence a reviewer can check (the record each loader passes).
- **Find them by bytes, confirm them by code.** A run of non-decreasing u32 words that
  starts at 0 and ends at the container's sector count (or one less) is a sector
  table; 11 of the 41 such runs in this ELF fit a disc file, and all 11 are formed by
  `lui`/`addiu` pairs of `t` and `t + 4`. Size matching found one table (STGBAB) the
  file kit had missed.
- **Embedded banks are data too**: a sound-bank magic in `.data` (`RXWS` here) marks
  a header the sound init passes by address.
- **Convert offsets once, in one place**: the file kit's notes mix file offsets and
  VAs by 0x400 in one sentence. Write both, and state the segment formula.
- `tools/find_data_tables.py` does the byte half: monotonic runs in the loaded
  segments, matched against an ISO's or a directory's file sizes, the code that forms
  each run's address (`--xref`), and four-character tags (`--magic RXWS`). On this ELF
  (0.3 s) it lists the 11 tables above with their loaders and both `RXWS` hits.

```sh
tools/find_data_tables.py SLUS_212.92 --sizes "Wild Arms 4 (USA).iso" --xref \
    --text 0x100000:0x2a20a8 --magic RXWS --matched
```
