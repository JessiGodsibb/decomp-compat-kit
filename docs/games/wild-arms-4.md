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
evaluation `license.dat` copied beside it. 248 functions `IDENTICAL` with
every relocation resolved (ledger `matched.tsv`, 2026-11-30): the sixteen
seeds, both loops among them, 116 from the second wave and 116 from the third
(below).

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
supplies, 411 starts and 405 sizes agree.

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
- An unstripped SDK 3.0.0 donor for the Sony runs.
- Overlays: function tables per record (their entry points are the pointers in
  the main program's data) and a first matched overlay function.
- A link gate. Tier A per function is where this lane stops; nothing here is
  "done" in the sense of a whole-file hash.
- The padded `div.s` of the battle-demo overlays.
