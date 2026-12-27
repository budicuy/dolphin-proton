# Fase 0: Full Dead-Weight Audit, Pruning, Shell32 Shrink & Rust Replacement Plan

> **Branch:** `exp/phase0-dead-weight` (worktree `.worktrees/phase0-dead-weight`, base `f92ad4c`)
> **Spec:** `docs/superpowers/specs/2026-12-27-phase0-full-dead-weight-audit-design.md`

## Tasks
1. **Worktree Build Isolation, `TODO.md` Sync & Spec/Plan Commit**
   - Sync authoritative `TODO.md` from parent checkout; commit `TODO.md`, spec, and plan.
   - Symlink read-only non-Wine stages (`dxvk`, `vkd3d`, `nvapi`, `icu`, `gstreamer`, `shim`, `bridges`) and `toolchains`.
   - Clone `build/src/wine-cachyos` locally (`--no-hardlinks`) so `build-wine.sh` never mutates parent checkout.
2. **Zero-`ptrace` Static + Runtime Auditor (`scripts/audit-dist-usage.py`)**
   - TDD unit tests in `tests/test_audit_dist_usage.py` covering PE hard/delay/forwarder parsing, Linux `ctypes` `inotify(IN_OPEN)` rapid-open capture, `/proc` snapshot race tolerance, section-aware `wine.inf` scanning, and 3-bucket classification.
3. **Baseline 14-Game Audit & `docs/phase0-full-audit.md`**
   - Run `audit-dist-usage.py --run-e2e --e2e-duration 30` read-only against baseline `dist/dolphin-proton-0.3.0`.
   - Verify safety invariants (`.sys` services, `winebrowser.exe`, `stdole*.tlb`, conservative late-loading set, `actxprxy.dll`/`c_10000.nls`).
4. **Ember 2 `#![no_std]` Rust Rewrites (Conditional)**
   - Rewrite active Fase 0 candidates as minimal caller-specific Rust shims (`win32/dll/`, `win32/exe/`, or `unix/` with `DT_NEEDED: [libc.so.6]`); move large subsystems to Ember 3 with rationale.
5. **Permanent Ember 1 Pruning, `c7a7165` Fix, `wine.inf`/Share Sync & Isolated Wine `v10` Rebuild**
   - Implement `scripts/trim-wine-share.py` + `tests/test_trim_wine_share.py` (CRLF-preserving section-aware cleanup, dry-run, idempotency).
   - Validate all `WINE_DISABLED_MODULES` against `configure.ac`.
   - Remove `enable_riched20=no`, `enable_avifil32=no`, `enable_msftedit=no` from `scripts/build-wine.sh`; add verified Ember 1 disables; bump `STAMP_KEY` to `v10`.
   - Rebuild Wine, Rust workspace, Rust PE/Unixlib, and package with `DOLPHIN_PROTON_GENERATE_SEED=1`.
6. **Full Verification Suite, Size Delta, `TODO.md` Update & User Webview Handoff**
   - Run `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, Python unittests, `packaging_smoke.sh`, `proton doctor`, and 14-game E2E (`0 WARN, 0 FAIL`).
   - Record before/after metrics in `TODO.md` and `docs/phase0-full-audit.md`.
   - Stop before merging for user's interactive `wuwa`/`hsr` login webview verification and merge approval.
