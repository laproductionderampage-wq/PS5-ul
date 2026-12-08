# Cross-firmware notes: 14.22 vs 14.23

Both firmwares run the same WebKit fork family and the same CVE-2026-43720
canvas alias (21/21 cross-firm). Userland stages 0-3 are therefore shared
code with no branching.

Firmware diverges only at the kernel stage, and only after the JIT bridge
exists to fingerprint with.

## Sequenced, not pre-branched
Detection runs after stage 3 because the discriminators are syscalls.
Probing 473 or 547 before a syscall bridge exists is not possible, and
probing 455 is not possible on 14.23 without killing the loader.

## Per-firmware constraints
| item | 14.22 | 14.23 |
|---|---|---|
| 455 thr_new | safe | kills loader |
| 473 mincore | works | -1 |
| 547 query_mem_prot | struct | -1 |
| sysent 677-820 | unverified | all -1 |
| movPtrRax 0x660000 | unverified (past 45.4 MB audit) | verified |
| image | 102 MB, 45.4 audited | 130 MB dense |

## The 0x660000 finding
0x660000 is exactly 102 MB, the full 14.22 image size. The 14.22 audit
covered 45.4 MB (0x2D60000). So movPtrRax resolves on 14.22 but was never
audited there; popRdi (0x32896f) and popRsi (0x346733) are inside the
audited range and stay verified on both.

`stage4.validate()` emits a note for every unverified gadget. Do not treat
a clean resolve as a verified gadget on 14.22.
