# The games

One page per title the kit has been run on: what the binary is, what built it,
what the kit measured, which tools apply, and what is still open. Everything
on these pages is a measurement made with the kit's tools on a disc the author
owns; no game bytes, assets or decompiled code are reproduced. The one-table
summary is `../CORPUS.md`.

| Game | Serial | Year | Compiler | Status in the kit |
|---|---|---|---|---|
| [Xenosaga Episode I](xenosaga-1.md) | SLUS_204.69 | 2002 | SCE ee-gcc 2.96 | **reference target**: proven by byte-identical compiles; symbols shipped; the verify and match lanes were built on it |
| [Xenosaga Episode II](xenosaga-2.md) | SLUS_208.92 | 2004 | SCE ee-gcc 2.96 | **proven**: 141 functions Tier A with relocations applied (136 compiled from Xenosaga I's C); the target-manifest, ledger and port lanes were built on it |
| [Xenosaga Episode III](xenosaga-3.md) | SLUS_213.89 | 2006 | SCE ee-gcc 2.96 | **proven** on all four units (the upstream decomp verifies 1,129 of 1,135 recovered functions; seven more matched in OV04); three builds compared; `-G` and `-fno-strict-aliasing` measured per file |
| [Final Fantasy X](final-fantasy-x.md) | SLUS_203.12 | 2001 | SCE ee-gcc 2.9-ee-991111 family | fingerprint lead; Sony's own 2000 toolchain is now in hand and probed |
| [Metal Gear Solid 3](metal-gear-solid-3.md) | SLUS_209.15 | 2004 | SCE ee-gcc 3.x | fingerprint lead; boot ELF is a zlib stub, unwrapped byte-exact |
| [Silent Hill 2](silent-hill-2.md) | SLUS_202.28 | 2001 | Metrowerks CodeWarrior for PS2 | compiler identified; 54 overlay records read; CodeWarrior compiler now runs, no judged lane yet |
| [Yakuza](yakuza.md) | SLUS_213.48 | 2006 | Metrowerks CodeWarrior for PS2 | compiler identified; whole game is one overlay record behind a loader |
| [Wild Arms 4](wild-arms-4.md) | SLUS_212.92 | 2005 | Metrowerks CodeWarrior for PS2 3.0 build 38 | **proven**: 342 functions Tier A under `mwccps2` 3.0 build 38, `-O4,p -fl divbyzerocheck` (re-verified 2026-12-01); 440-segment map; 284 overlay ids mapped; container tables found with a file kit; the bring-up pipeline and the CodeWarrior lane were built on it |

Three compiler families, and the kit now judges two of them: SCE ee-gcc 2.96
(`verify_decomp.py`, `match_kit.py`) and CodeWarrior for PS2 (`cw_verify.py`,
first run on Wild Arms 4). The third is where the next work is: a
2.9-ee-991111-01 lane for the 1999-2001 titles now that Sony's own toolchain is
staged and probed (`../TOOLCHAIN-DIFFERENCES.md` §F). A title that is on no
page starts with `../BRINGUP.md`.

Legend for the status words used on each page: **proven** means a function or
object was compiled and found byte-identical to the retail bytes; **measured**
means a fingerprint, census or transfer the tools printed; **lead** means the
reading the evidence favours, not yet proven by a compile.
