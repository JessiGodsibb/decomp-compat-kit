# Bringing up a new PS2 game

What has to be known before the first matched function, in the order that
avoids rework, with the tool for each step. It is distilled from three
sources: how the Xenosaga I, II and III decomps were bootstrapped (read from
their trees), what public PS2 matching decomps pin and warn about (a survey of
some twenty projects, 2026-11-28; their claims are leads here until the kit
measures them), and the first run of this pipeline on a title nobody had
prepared: Wild Arms 4, a stripped CodeWarrior game with 284 overlays
(`games/wild-arms-4.md`). Every number below is from that run unless it says
otherwise.

The status words are the kit's: **measured** (a tool printed it), **lead** (the
reading the evidence favours), **proven** (a compile reproduced the bytes).
Nothing moves from lead to proven without a compile.

## 0. Before anything: fix the originals

Extract the boot executable, `SYSTEM.CNF`, the IOP modules and every file that
could hold code; record size and SHA-256 of each. The Xenosaga trees pin them in
`config/originals.json` and refuse to build against anything else. A disc image
is untrusted input: extract into an empty directory and keep tools elsewhere.

## 1. Identify the compiler: `fingerprint_elf.py`

```sh
tools/fingerprint_elf.py SLUS_xxx.xx -v
```

Read the verdict's reasons in the tool's own order: vendor string, container,
census, idioms, SDK banners. Three tells were added by Wild Arms 4:

- **How `sq`-saving frames keep `$ra`.** `sd ra` beside `sq` callee saves is
  CodeWarrior for PS2 R3.0 or later; `sq ra` is an earlier CodeWarrior (or
  ProDG). Measured: Wild Arms 4 `sd` in 1,708 of 1,709 such frames, Silent
  Hill 2 `sq` in 2,099 of 2,099.
- **Empty PT_LOAD segments are overlay slots**: Wild Arms 4 has 285, Silent
  Hill 2 has 52. They are reported grouped by address.
- **All ten SDK banners**, not four: the library name is padded to eight
  characters (`PsIIlibmc   3000`).

A vendor string dates a title to a product, not to a build. Public projects
report that the `2.4.1.01` string survives in executables linked years after
the compiler that first wrote it; treat the build as unknown until §7.

## 2. Look for names everywhere: `find_symbols.py`

```sh
tools/find_symbols.py GAME.iso
```

One pass over the whole image: every ELF header at any offset, with what its
tables carry. A sibling build with symbols (a demo, a prototype, another
region) is the best donor there is; an unstripped IOP module is the usual
consolation. Wild Arms 4: 27 ELF headers, none with a named symbol.

## 3. Find the code that is not in the boot executable: `find_overlays.py`

```sh
tools/find_overlays.py GAME.iso --elf SLUS_xxx.xx --carve out/overlays
```

An ee-gcc title ships overlays as ELF files (`fingerprint_elf.py` reads them).
A CodeWarrior title ships `MWo` records, and not necessarily one per file:
Wild Arms 4 packs 306 records into four data files at fixed slot strides.
The tool reads bytes, not directory entries, and tests one rule instead of
assuming it: *program header index == overlay id* (the root program reserves
one empty segment per overlay, in id order). It held for 278 of 278 ids, with
address and memory size (header + text + data + bss) both agreeing; six ids
were linked but are not on the disc. A project that keys overlay code by load
address alone will collide: 173 battle overlays share one address.

How the root program reaches an overlay is worth one measurement: count `jal`
targets and data words that point into each window. Wild Arms 4's main program
never calls an overlay directly (one chance hit); its data holds 947 pointers
into the three windows. Function pointers in tables are the interface, so
overlay entry points come from the root's data.

## 4. Make a function table: `find_functions.py`

```sh
tools/find_functions.py SLUS_xxx.xx --callers out/overlays/*/*.bin \
    --names donor1.tsv donor2.tsv --csv symbols/game.csv --out funcs.txt
```

A stripped game has no `name, address, size` rows, and every later stage needs
them. The estimator takes starts from `jal` targets (also from overlays),
pointers in data and the sweep, and ends from the control flow. Scored against
the real symbol tables of Xenosaga I: main 4,499 of 4,526 starts (99.4 %) with
2 false starts and 4,491 sizes; the overlays 99.7 to 100 % of starts with 80 to
98 % precision (unreferenced fragments are the false starts there). On Wild Arms
4: 5,245 functions, and of 431 functions whose address and size a donor
supplies, 411 starts and 405 sizes agree.

The same pass prints the **link-map sketch**: address runs by save style. In a
CodeWarrior title that is the map of what each lane can judge:

| run | bytes | built by | lane |
|---|---|---|---|
| `sq` callee saves | 1,326,828 | CodeWarrior | `cw_verify.py` |
| `sd` at 8 bytes | 196,716 | ee-gcc 2.96 / 3.x (libc, libm, middleware) | `match_kit.py` |
| `sd` at 16 bytes | 164,048 | ee-gcc 2.9-991111 (Sony SDK) | `match_kit.py`, SDK donors |

Two more separators showed up there and are worth a look on any title:
function alignment (CodeWarrior 16 bytes in 3,446 of 3,452, the ee-gcc runs 8)
and loop-head alignment (8 bytes in 2,003 of 2,009 backward branches of the
CodeWarrior runs: the speed option, §7).

An estimate is recorded as one. The Xenosaga II/III trees mark theirs
`provenance: estimated`; this tool marks how each start was found (`jal`,
`external-jal`, `data-pointer`, `frame-after-end`, `after-end`) and the rows
with the weakest evidence are the last two.

## 5. Name what somebody already named: `transfer_symbols.py`, `sdk_donor.py`

```sh
tools/transfer_symbols.py --donor SLUS_A --donor-symbols A.csv --acceptor SLUS_xxx.xx -o a_to_game.tsv --mask strict
```

Any unstripped binary of the same SDK era names the SDK, libc and libgcc
minority, whatever compiled the game. Use every donor at hand and read the
overlap: Xenosaga I's table placed 202 names in Wild Arms 4; Xenosaga III,
which links the same SDK 3.0.0, body-matched 415 functions but named few of
them, because its own table is mostly estimates. A donor with real symbols and
the same SDK release is the one to look for. A transferred name is a lead and
a transferred size is a control for §4.

## 6. Sort the work: `triage.py`

```sh
tools/triage.py --elf SLUS_xxx.xx --funcs funcs.txt --summary
```

Class is a lead about effort. Cross it with §4's regions before planning: of
Wild Arms 4's 5,245 functions, 3,452 lie in CodeWarrior runs (312 trivial, 962
easy, 1,259 medium, 647 hard, 167 cop2, 105 huge) and 1,793 in ee-gcc runs.
Functions that carry hand-assembly markers (trapping `add`/`addi`, MMI such as
`pextlw`, COP2) are not C whatever their size: 240 of the 3,452.

## 7. Find the compile contract with a compiler, not with a census

The contract is what every function of a region shares: compiler build,
optimisation flags, options that change code. It is found by compiling a seed
set of small functions under every candidate and counting matches, and it is
recorded once, where no worker can bend it per function.

**ee-gcc.** `probe_toolchain.py` says what the pair you hold does; then
`verify_decomp.py --src` on a few hand-written functions under `-G0` and `-G8`.
The Xenosaga trees found per-file flags from the bytes (gp-relative access for
`-G`, loop padding, delay slots) and by compiling an earlier episode's C for
byte-identical homologues.

**CodeWarrior.** `cw_verify.py sweep`:

```sh
tools/cw_verify.py sweep --image SLUS_xxx.xx --symbols symbols/game.csv \
    --tools ~/cwps2/3.0 --tools ~/cwps2/3.04 \
    --flags -O2 --flags -O4 --flags "-O4,p" --flags "-O4,p -fl divbyzerocheck" seed.c
```

Wild Arms 4, thirteen seed functions, R3.04 (3.0 build 22): `-O2` 0 of 13 (delay
slots unfilled), `-O3`/`-O4` 10, `-O3,p`/`-O4,p` 11; the integer divide check
needs `-fl divbyzerocheck`; float-to-int separates R3.04 from R3.0 and R3.01.
The two that no setting closed are both loops, and the way they miss (a delay
slot the original leaves empty, two nops where this build emits two
instructions) says the game's compiler is a neighbouring build, not that the
C is wrong. Choose seeds on purpose: straight-line code ties across builds;
loops, switches, divides and float conversions separate them. Record a tie as
a tie.

Options seen in public CodeWarrior projects and worth a column in a sweep
(leads until a seed decides): `-O4,p` almost everywhere, `-sdatathreshold N`,
`-inline` variants, `-str readonly`, `-fl divbyzerocheck`, `-lang c++` with
`-Cpp_exceptions off`. More than one project found two compilers or two flag
sets inside one executable; sweep per region, not per game.

## 7a. Find object boundaries before the waves: a segment map

A stripped title has no section headers and no object list, and a matching
wave wants one: a file per object is where statics, file-local data and
consistent names live. On Wild Arms 4 boundaries were inferred from five
independent angles, merged, then attacked by two critics:

- **data-order link constraints**: each function's `.data`/`.rodata` use
  follows link order, so a jump backwards in data order is a boundary;
- **call-graph locality**: objects call mostly within themselves;
- **library identification**: donors, banners, save style (§4) mark the
  library runs outright;
- **overlay structure**: which main functions overlays call in;
- **strings**: source paths and subsystem words name domains.

The result (440 segments; 22 high, 42 medium, 48 low-confidence game
boundaries) also corrected the layout: a run the save style called libm was
the studio's middleware, and text ended earlier than the program header
said. Keep the map versioned and regenerable, name it in the manifest
(`segment_map`), and treat it as a hypothesis that matching settles
(`cw_verify.py segments` reads it; `../TOOLS.md`).

## 7b. Use the data before the code: container tables

A game that packs its data into a few big files compiles their indexes into
the executable, and each index is read by its loader and nothing else.
`find_data_tables.py` finds them by bytes and confirms them by code (the
`lui`/`addiu` pairs that form the table's address); on Wild Arms 4 eleven
tables named sixteen file-layer functions, the read queue and the file
records with evidence a reviewer can check. A file-extraction kit for the
same disc is the best partner a decomp has: its formats name the loaders, and
patching a disc and watching it load in an emulator proves which tables are
live.

## 8. Write the game down

Three files make the work repeatable: the page under `docs/games/` (what the
binary is, what built it, what was measured, what is open), a target manifest
(`decomp-target/1`: originals, symbol table, units, contracts; `docs/TOOLS.md`),
and the address file harvesting maintains (one name, one address). The
manifest is what the MCP server and the agents read; nothing in it is chosen
by a model.

## 9. What "matched" means, decided before the first match

Every project surveyed proves a match twice: per function with relocations
resolved, and by whole-file hash once a file links. The kit's lanes are the
first half. `IDENTICAL` (Tier A) is every word equal with every relocation
filled in from the table; `IDENTICAL-MASKED` is a lead. The second half is the
project's own link gate, and until one exists nothing is "done", only Tier A.

## Pitfalls collected on the way

- `sq` saves do not mean one compiler: CodeWarrior, and SN's GCC 2.95.3 builds
  too (a public Ratchet & Clank project pins one that spills with `sq`/`lq`).
- One executable mixes compilers and builds: the Sony SDK, libc and middleware
  are ee-gcc objects in every game, and a library can be older than the game.
- A frame that shows no callee save names no compiler (`sd ra` alone, or a
  leaf): judge it by the run it lies in, not by its prologue.
- A report that parses is not a report that is complete: the first MCP run
  here returned `null` for a fingerprint because the JSON was longer than a
  display cap. A tool that returns nothing must say so.
- A clean scan is not proof of absence: compressed archives hide ELF headers,
  overlay records and strings alike.
- Asserts embed `__LINE__` and a source path: line numbers can be code (a
  public Splashdown project's warning).
- The R5900 has no `ddiv`/`ddivu`: words that decode to them are data.
- File offsets and VAs differ by a segment's offset (`VA = file + 0xFDC00` on
  Wild Arms 4): notes that mix them by a few hundred bytes cost a day. Write
  both and the formula.
- Checking RAM in PCSX2 over PINE: one client at a time; continuous polling or
  one 32 MB read during play kills the socket while the game keeps running.
  Read 1 MB chunks on fresh connections.
- A download is a decision. Compilers and SDKs are not shipped with the kit and
  an agent does not fetch or run one on its own; it records the lead and the
  command, and the person decides.
