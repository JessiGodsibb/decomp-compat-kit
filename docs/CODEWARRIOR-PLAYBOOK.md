# Matching playbook: Metrowerks CodeWarrior for PS2

The companion of `MATCHING-PLAYBOOK.md` (ee-gcc 2.96) for functions built by
`mwccps2`. Every idiom below was proved on Wild Arms 4 (`SLUS_212.92`) with
`cw_verify.py`, first under CodeWarrior for PS2 R3.04 (compiler 3.0 build 22)
and, since the 2026-11-30 release sweep, under 3.0 build 38 at `-O4,p -fl
divbyzerocheck` (the title's contract).
Each names the function that proved it. They are observations about that compiler
with those flags, not laws; another build or title starts from §2's sweep.

## 1. The loop

The rules are the ee-gcc playbook's, with `cw_verify.py` (or the MCP `cw_*`
tools) in place of `match_kit.py`:

- **The tool decides.** `cw_verify.py form SANDBOX "hypothesis"` compiles,
  relocates and compares; a variant nobody checked is not a form.
- **One changed hypothesis per form**, a form ceiling, a `NO PROGRESS` stop
  after four charged forms without a lower `diff_words`.
- **Two tiers.** `IDENTICAL`: every word equal and every relocation filled in
  from the symbol table, the address file or an `@addr` annotation.
  `IDENTICAL-MASKED`: equal with fields masked because a name has no address
  yet. The check prints what the original holds there (`harvest:
  gRandSeed=0x446260`); with an address file those are written down once and
  the next check is Tier A. One name has one address: a second function that
  needs the same name elsewhere is a `CONFLICT`, and one of the two names the
  wrong object. Name a global for what the evidence shows it is; a placeholder
  (`D_00446260`) matches and is reported as `CHEAT`.
- **The verdict names the next move.** `REORDER`: statement, declaration or
  operand order. `REGISTERS`: the order locals are declared in, or a
  parameter's type or width. `IMMEDIATE`: a struct member, a constant, a count.
  `SIZE_DIFF`: a loop form, a missing or extra operation, or an option of the
  contract. `DIFFERENT`: control flow.
- **The contract is not a worker's to change.** Flags and pragmas live in the
  target manifest. A `#pragma` beside a function, an `asm` function, an
  `__I_` intrinsic or `register` pinning is a `CHEAT` even when the bytes
  match. A function that only matches with another option is a finding about
  the contract: report it with the first differing row.
- **Byte identity is necessary, not sufficient, and here is one thing it
  cannot see.** A register a function does not write before a call reaches
  the callee as it came in. `void f(int id) { o = find(id); ... }` and
  `void f(void) { o = find(); ... }` are the same 22 words (`0x1DEC20`, judged
  both ways: `IDENTICAL` both times). The card lists the argument registers
  that are untouched at the first call; whether the callee takes them is read
  from the callee.
- **A check costs 1 to 5 seconds** with build 38 on an Apple-silicon Mac
  through Wine (R3.04 took about 13; 50 before the runner stopped launching
  Wine to translate paths).
  Several spellings of one function can share a compile: give each its own
  name and an `@addr NAME 0xVA` annotation with the same address, and judge
  them with `check --no-lint` outside the loop. That is calibration, never a
  way around a ceiling.

## 2. Reading the contract from the bytes

| what the original shows | what it says | proved on |
|---|---|---|
| delay slots filled, epilogue loads interleaved with the last statements | optimisation level 3 or 4 (instruction scheduling); `-O2` leaves the slots as nops and matched 0 of 13 | sweep |
| an `if`/`else` that stores one of two constants keeps both stores and a `b` | the speed option (`,p`); without it the same C differs in 5 of 8 words | `0x1EE500` |
| loop heads on 8-byte boundaries (2,003 of 2,009 backward branches) | the speed option | census |
| `bnez rt, +2; div; break 7` around a divide by a variable | `-fl divbyzerocheck`; without it the function is two words short | `0x205F00` |
| `cvt.w.s` + `mfc1` inline for a float-to-int cast | the 3.0 compiler (R3.04); R3.0 and R3.01 call a helper and differ in 29 of 29 words | `0x234260` |
| `sd ra` with `sq` callee saves, frames in multiples of 16, functions on 16-byte boundaries | CodeWarrior for PS2 R3.0 or later | census |
| a global read through `$gp`, another through `lui`/`addiu` | objects of 8 bytes or less declared on their own are small data (`$gp`); anything the original reaches through `lui` is bigger: declare it as a member of a larger struct or an unsized array, never a lone scalar (a lone `int`, pointer, `short[2]` or 8-byte struct all compiled `$gp`-relative, one word short) | `0x172D90`, `0x254C30`, `0x25D090`, `0x159BE0` |
| a `nop` before the instruction two branches meet at, putting it on an 8-byte boundary | the speed option aligns forward joins too, not only loop heads; it is not a missing statement | `0x1DEC20`, `0x234FC0` |

`-O3` and `-O4` tie on everything tried so far, and so do `-O3,p` and `-O4,p`.
Record a tie as a tie.

## 3. Codegen idioms (mwccps2 3.0, `-O4,p`)

Second-wave idioms (build 38, 120 functions)
- **A pointer read from a global, then two stores through it**: load the
  pointer into a local first. Written `g.cur->a = 0; g.cur->b = 0;` the
  compiler reloads the pointer after the first store (the store may alias it)
  (`0x1B6B20`). The same holds for a count read once and used as an index
  (`0x1575D0`).
- **A copy whose loads come before both stores** is not the plain
  `dst->a = src->a; dst->b = src->b;` (that interleaves, because `dst` may
  alias `src`): still open (`0x1FA6E0`).
- **`$v0` holding a pointer at `jr`** where nothing seems returned: the
  function returns it (`0x159BE0`).
- **Bitfields** are allocated from the low bit of an `unsigned char`
  (`andi 1` to read, `& -2` to clear) (`0x1EDC80`).
- **An argument register read after two calls without being saved**: the
  callees are `static` in the same file; defined non-static the compiler saves
  the register (`0x15EDB0`, one worker's observation).
- **An unused parameter that only holds a later one's register** is declared
  and named `unused`; it is not a placeholder (`0x26D1F0`, `0x26D250`).
- **`return f() == 0;` and `return !f();` differ**: the first is
  `xor`/`sltiu`, the second `sltu`/`xori` (`0x206680`, wave 3).
- **An array inside a global struct, indexed** (`g.rows[i].member`): the
  original keeps `addiu %lo(g)` and the member offset in the load
  (`lw 0x60($v0)`); a spelling that lets the compiler fold the member into the
  symbol's `%lo` is a different declaration (wave 3).
- **A 64-bit word built by OR-ing shifted fields**: operand order matched only
  with the shifted high half in its own `unsigned long` local (`0x156C90`,
  four forms). Two GS-register packers that tail-call a writer
  (`0x27FC70`, `0x27FCB0`) are still open at 12-13 words of register choice.
- **A wrong member offset can pass as IDENTICAL-MASKED**: the masked field
  hides it, and the only sign is a harvest that puts one name at two
  addresses. `form` now prints `AMBIGUOUS HARVEST` for it; such a function
  never reaches Tier A until the layout is fixed.
- **A harvest is base plus addend**: `gGameWork.context` (+4) harvests
  `gGameWork` at the block's start, so the struct route is safe. But a harvest
  names the first member *you* modelled: `cw_verify.py data ADDR` shows the
  address-taken (`[addr]`) sites nearby, which are the real base candidates.

Calls and saved values
- **A parameter that is needed after a call moves to `$s0` in the call's delay
  slot**; with two parameters the first goes down before the call and the
  second in the slot, in parameter order (`0x144400`).
- **A value read before a call and returned after it is loaded straight into
  `$s0` in the delay slot**: `v = p->member; g(p); return v;` (`0x21D880`).
- **Calls happen in source order.** `n = a(); return b() % n;` calls `a` first
  and keeps its result in `$s0` (`0x205F00`).
- **A call's result used as an index needs no local**: `h(table[f()])` gives
  `sll`, `lui`/`addiu`, `addu` and the load in the next call's delay slot
  (`0x254C30`).

Expressions
- **A ternary of two constants assigned once is a conditional move**:
  `g = flag ? A : B;` gives `lui; lui; movz` and one store (`0x172D90`). The
  same choice written as `if`/`else` keeps two stores (`0x1EE500`). The two
  spellings are different bytes; the original tells you which one it was.
- **A global written and then read is read again from memory**:
  `seed = seed * K + C; return (seed >> 16) & 0x7FFF;` stores and reloads
  (`0x187AE0`). A local copy would not reload.
- **Multiplication uses the three-operand `mult rd, rs, rt`**, and a 32-bit
  constant is `lui` + `ori` (`0x187AE0`).
- **Pointer plus an offset read through the same pointer**:
  `(char *)t + t[i]` is `sll`, `addu`, `lw`, `addu` with `t` kept in `$v0`
  (`0x15EC30`).

- **A global tested against a mask is loaded into `$a0`** even when the call
  that follows takes no argument: `if (flags & 0x80000000) f();` is `lw $a0`,
  `lui`, `and`, `beqz` (`0x234FC0`). The load is not an argument being set up.
- **Nested conditions match as written**: `if (o != 0 && o->state == 1) { if
  (!g(o->data->flag)) o->state = 10; }` gives the three branches to one join
  in that order (`0x1DEC20`).

Floats
- **Float parameters stored into a local array go down in source order**, the
  last one in the call's delay slot; a float constant that is only stored is
  an integer `lui` and `sw`, never an FPU register (`0x1875E0`).
- **A float-to-int cast is `cvt.w.s`, `mfc1`, and a nop before the store**;
  six in a row keep six nops (`0x234260`).

128-bit data
- **`lq`/`sq` pairs come from plain assignment of `unsigned __int128`**
  (`u_long128` in the prefix header): three vector copies were seven words and
  no assembly (`0x14C330`). Assembly is the reading only when the copy goes
  through `pextlw`, `pcpyld`, `ldl`/`ldr` or `sqc2`.
- **One 16-byte slot read as a quadword and as floats is a union** of
  `u_long128` and `float[4]`: a quad copy then a float written at `+0xC`,
  `slot.quad = 0` as `sq $zero`, a float member as `lwc1`/`swc1` (`0x1503A0`).
- **A 64-bit constant with a zero low half stored through an `unsigned long`
  member is `lui`, `ori`, `dsll32`, `sd`**; `long` is 64 bits in this contract
  (`0x1503A0`).
- **`return p + 1;` is hoisted** to the top of the function by the scheduler;
  an early `addiu $v0, $a0, N` is not an early statement (`0x1503A0`).

What is not C
- **Trapping arithmetic (`add`, `addi`, `sub`) is hand-written.** Compilers
  emit `addu`/`addiu`/`subu`. In Wild Arms 4's CodeWarrior runs 52 functions
  have it, 122 use MMI and 167 COP2: 240 functions in all (`0x21E630`,
  `0x1523F0`, `0x14C1D0`). Route them as assembly; do not spend forms on them.

## 4. Loops: what told the builds apart

Under R3.04 (build 22) two loop functions stayed open under every flag set:
a constant-count copy loop (`0x20B220`; build 22 fills a delay slot the
original leaves empty) and a bit-scan loop with an inner exit (`0x153390`;
build 22 emits `sltu; xori; beqz` where the original has `nop; nop; bnez`).
Straight-line code agreed. That pattern, all straight-line seeds and no
loops, is the signature of a neighbouring build. The sweep of the archived
3.0-line releases closed both under 3.0 build 38 with no change to the C
beyond the do-while form `0x20B220` needs (`do { *dst++ = *src++; i--; } while
(i > 0);`; a `for` unrolls completely under `,p`). Public projects reported
the same boundary (delay-slot filling changes between builds 22 and 38).

## 5. Leads from other projects (not measured here)

Read from public CodeWarrior-for-PS2 decomps on 2026-11-28; each is that
project's own claim.

- Flags seen: `-O4,p` in most; `-O3,p`, `-O1,p` for a library, `-O0,p` once;
  `-sdatathreshold 0`, `1` or `128`; `-inline auto`, `auto,deferred`,
  `bottomup`, `level=N`, `off`; `-str readonly`; `-enum min`;
  `-Cpp_exceptions off`; `-RTTI off`.
- Build tells: no branch-likely before 3.0.1 build 145; `madda.s` chains from
  3.0.1 build 87; a switch's base subtraction is `addi` before May 2003 and
  `addiu` after; delay-slot filling changes again between 3.0.1 builds 151
  and 198. Wild Arms 4's CodeWarrior runs have 5 branch-likely instructions in
  331,707 words and no `madda.s`, which fits an early 3.0-line build.
- `-inline deferred` emits functions in reverse definition order;
  `-inline auto` inlines at most 15 statements from the same file.
- Local declaration order assigns the callee-saved registers; a `bool` return
  adds `andi 0xff`.
- The `.comment` string `MW MIPS C Compiler (2.4.1.01)` does not identify a
  build.
- `mwccps2` runs in about 10 ms per compile under wibo on Linux; Wine is two
  orders slower. The decomp.me archive's builds ship without `license.dat`
  and hang on an invisible FLEXlm prompt; `cw_run.py` now refuses that case.
- **Sweep releases, not only flags.** `.comment` does not tell builds apart;
  loops do. On Wild Arms 4 R3.04 (build 22) matched every straight-line seed
  and no loop; 3.0 build 38 matched all of them, and the 3.0.1 line (builds
  44-145) lost three to five straight-line ones. 3.0.3 (2002-07) has no `-fl`
  option at all. A sweep uses one prefix header for every release and names
  files a release could not compile.

## 6. Running waves

What four waves on Wild Arms 4 settled about organising the work (the
orchestrator agent carries the same rules):

- **The shape that works**: ten workers in parallel, then one integrator, then
  an independent naming reviewer, then a fix pass, then the orchestrator lands
  the address file and reruns `check --ledger`. Integration is not optional:
  workers name one global several ways (`0x446108` five ways in wave 2), and
  only the integrator can merge them.
- **One segment per worker beats a function list.** Wave 4 gave each worker a
  segment (`cw_verify.py segments SEG` is the work list, easiest first):
  names and structs stay consistent inside the file, statics and file-local
  data are possible, and mediums matched at almost the easy rate (94 of 105).
- **`IDENTICAL-MASKED` is not final** until the names land: three wave-3
  results broke when their names got addresses (§3, the member offset).
- **A stubborn near miss can be a boundary finding.** Two functions inside a
  CodeWarrior segment that resist every form and read like ee-gcc output say
  the segment ends before them; feed that to the segment map instead of
  spending forms.
- **Long runs die with the machine.** A laptop that sleeps kills a running
  workflow; reset the working sources and resume the workflow so finished
  worker results come from its cache, instead of rerunning the wave.

## 7. Costs measured

| | |
|---|---|
| one check (compile, relocate, compare) | about 13 s under R3.04; 1-5 s under build 38 |
| a sweep cell (two files) | about 30 s |
| five seed functions, C written once from the disassembly | 0 of 5 at `-O2`; 5 of 5 once the contract was right (level 3 or 4, the divide check, the R3.04 compiler), with no change to the C |
| a second batch of eight | 6 of 8 on the first check; the two misses are §4 |
| fourth wave: one segment per worker (nine engine segments and one movie segment), mediums included | 94 of 105 identical, most in one or two forms; 4 hand-written assembly, 7 near misses (two probably ee-gcc, a boundary finding) |
| third wave: the next 120, with the improved card (absolute data, the small-data note, landed names) | 116 identical, 1.16 forms per match (wave 2: 1.45), 89 % on the first form (65 %), no form lost to small data; 2 hand-written assembly refused at `init`, 1 newlib function, 1 open |
| second wave: 120 straight-line functions, ten workers of twelve, ceiling 12 forms | 115 identical (33 Tier A at once, the rest Tier B on names), 3 hand-written assembly, 2 open; about 950 k tokens, 15 minutes wall clock; most lost forms were the small-data rule |
| three workers on the `cw-matcher` brief (general-purpose subagents, not the tiered models of `roles.json`), one function each: 13, 22 and 22 instructions | 3 of 3 on the first form; 71 k to 86 k tokens and 3 to 4 minutes per function, most of it reading the callees |
