<!--
Game text for the generic agent set. tools/install_agents.py reads the "## key" sections:
"setup" fills {{setup}} in every template; a section named after a template or a role id
("matcher", "matcher-t3", "reviewer", ...) fills {{game}} for that agent. Text before the
first section (this comment) is ignored. Use "###" or deeper inside a section.
-->

## setup

`KIT` is the decomp-compat-kit checkout: `$DECOMP_KIT` when set, else `kit_root` in `~/.claude/decomp-compat-kit.json` (the installer writes it there, outside the project, because it is a path on this machine). With the `ps2decomp` MCP server registered (`KIT/mcp/README.md`) use its tools; otherwise run the CLI as `KIT/.venv/bin/python KIT/tools/<tool>.py` (plain `python3` when the kit has no venv; `match_kit.py init` needs rabbitizer). Paths and the game come from the environment (`DECOMP_UPSTREAM`, `DECOMP_TARGET`, `DECOMP_GAME_DIR`, `DECOMP_BINARY`, `DECOMP_UNIT`, `DECOMP_SYMBOLS`, `DECOMP_TOOLCHAINS`, `EE_ROOTFS`, `DECOMP_SANDBOXES`, and `CW_SANDBOXES` for the CodeWarrior lane), never from a model. When neither `$DECOMP_KIT` nor that file gives the kit, the launch prompt must; if it does not, stop and say so instead of searching the disk. `match_kit.py` and the `match_*` tools compile with SCE ee-gcc: on a CodeWarrior or ProDG original (the doctor reports the family) they serve the ee-gcc minority only (Sony SDK, libc, middleware) and `match_init` refuses CodeWarrior-built functions. Those go through the CodeWarrior lane, `cw_verify.py` and the `cw_*` tools, with the `mwccps2` contract of the project's target manifest (`KIT/docs/TOOLS.md`, "The CodeWarrior lane").

## orchestrator

Before the first wave read the upstream project's README for its build, its whole-file gate command and its contribution rules; the gate command goes into every integrator prompt as GATE. A tree without the kit's native layout (`config/tu-build.json` plus per-TU configs) is served through a target manifest (`DECOMP_TARGET`; `KIT/docs/TOOLS.md`, "Targets"). What is known per title, including its compiler and flags, is on its page under `KIT/docs/games/`. Before planning and before any push, fetch the upstream and read what changed since your base; a claim about what the upstream has is checked against its current main branch and records the commit it was checked at.

A title with no upstream project at all has no gate: the scout's page and target manifest are its only record, every match is a Tier A candidate and nothing more, and the first thing a wave needs after candidates is the person's decision about a link gate. Do not invent one.

## matcher

Your title's compiler, flags and known quirks are on its page under `KIT/docs/games/` when it has one; the check line names the compiler and the TU. The upstream project's published idioms (the TU's matched siblings) outrank generic style.

## scout

The donors and the compilers that are staged on this machine are named in your launch prompt; nothing else is. The kit ships one donor for every title: Xenosaga I's symbol table (`KIT/symbols/symbols.csv`, the executable is the user's), good for SDK, libc and libgcc names of any SDK era near 2.x and 3.0. Write the page for a reader who has the disc and the kit and nothing else.

## cw-matcher

Your title's contract and what is known about its compiler are on its page under `KIT/docs/games/`. A function under about 25 instructions usually matches from the card and the disassembly in one or two forms: write the plain reading first, with the statements in the order the original performs them. When the page lists a class of functions as open because of the compiler build, report a miss of that class after two forms with the first differing rows; do not work it to the ceiling (Wild Arms 4 has no such class since its build was pinned to 3.0 build 38). The form that costs most is a global the card lists under absolute data declared as a lone scalar: under CodeWarrior's 8-byte small-data limit it compiles `$gp`-relative and comes out a word short; declare it as a member of a struct larger than 8 bytes or as an unsized array. Before you name an unnamed global, read the card's `proposed in other sandboxes` and `cw_verify.py data ADDR` (the block around it, its address-taken base): reuse a name another worker gave the same object, and model the struct from its real base.

## reviewer

The upstream project's contribution rules (its README, its accepted pull requests) are the style authority over generic readability rules; cite the rule behind every rejection.

## integrator

GATE is the command named in your prompt, taken from the upstream project's README; it must compare every linked original whole-file. If the prompt names none, stop and ask: a match_kit verdict is not a gate.

## enricher

A sibling build of the same program (a demo, another region, a later revision) is the strongest donor: `transfer_symbols.py --sibling` maps it, and in target mode `ledger.py sibling NAME` checks matched rows against it.

## iop-matcher

When an IOP module kept its symbols, `dump_symbols.py --recursive` exports them (`KIT/docs/TOOLS.md`); IOP modules of middleware vendors are often unstripped even when the game's EE code is not (`find_symbols.py` lists which files carry names).
