# Rust Hardening and Verification Standards — Offutt

This document specifies the Rust memory-safety, supply-chain governance, and multi-tier verification standards applied across `TitanHold/Offutt` (`offutt-core`, `offutt-server`, `offutt-ctl`).

## 1. Strict `unsafe` Containment & Workspace Lints

- **Workspace-Wide `unsafe_code = "forbid"`:** `Offutt/Cargo.toml` defines `[workspace.lints.rust]` with `unsafe_code = "forbid"`, inherited by `offutt-core`, `offutt-server`, and `offutt-ctl` via `[lints] workspace = true` and reinforced by `#![forbid(unsafe_code)]` at every crate root.
- **Hardening Lint Baseline (`[workspace.lints]`):**
  - `[workspace.lints.rust]`: `unsafe_code = "forbid"`, `unsafe_op_in_unsafe_fn = "deny"`, `unused_must_use = "deny"`, and `unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }`.
  - `[workspace.lints.clippy]`: `undocumented_unsafe_blocks = "deny"`, `multiple_unsafe_ops_per_block = "deny"`, `ptr_as_ptr = "deny"`, `borrow_as_ptr = "deny"`, and `cast_possible_truncation = "warn"`.
- **Ecosystem Containment Principle:** Across TitanHold and GUAP workspaces, pure-logic, parser, server, and `iced` UI crates enforce `unsafe_code = "forbid"`, isolating unavoidable OS/FFI calls to dedicated leaf crates and adopting `google/zerocopy` (`FromBytes`, `IntoBytes`, `KnownLayout`, `Immutable`, `Unaligned`) for layout-checked binary parsing.

## 2. Supply-Chain Governance (`cargo-deny` & `cargo-vet`)

- **`cargo-deny`:** `deny.toml` audits all runtime and dev-dependency crates (`advisories`, `bans`, `licenses`, `sources`) via `cargo deny --locked check advisories bans licenses sources` in CI. New or updated dependency pins (such as `proptest = "1.12.0"`) require a GitHub Advisory precheck (`gh api "advisories?ecosystem=rust&affects=<crate>"`).
- **`cargo-vet`:** `supply-chain/{config.toml,audits.toml,imports.lock}` imports external audits from:
  - `google/rust-crate-audits`
  - Mozilla `supply-chain`
  - Bytecode Alliance `wasmtime`
  CI enforces `cargo vet check --locked` on every push and pull request.

## 3. Multi-Tier Verification Pyramid

1. **Deterministic Test Runner (`cargo-nextest`):** `.config/nextest.toml` configures zero-retry fail-closed execution across `offutt-core`, `offutt-server`, and `offutt-ctl` (`cargo nextest run --workspace --profile ci --locked`).
2. **Untrusted Parser & Version Property Suites (`proptest`):** `crates/offutt-core/tests/proptest_omaha.rs` verifies:
   - `omaha::parse_omaha_request` / `parse_omaha_request_with_limit` never panic on arbitrary XML/UTF-8, enforce `MAX_OMAHA_REQUEST_BYTES`, `MAX_XML_DEPTH`, and `MAX_OMAHA_APPS` caps, and reject `<!DOCTYPE` / `<!ENTITY` declarations case-insensitively.
   - `version::ReleaseVersion::parse` never panics, enforces a strict total order, and maintains trailing-zero invariance across equality, ordering, `canonical_key()`, and `Hash`.
3. **Mutation Testing (`cargo-mutants`):** `.config/mutants.toml` targets `version.rs`, `omaha.rs`, `catalog.rs`, and `enterprise.rs` in scheduled and manual Linux CI runs (`cargo mutants -p offutt-core --test-tool nextest --timeout 120 -- --locked`).
4. **Dynamic Undefined Behavior Checking (`Miri`):** Linux CI runs `MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test -p offutt-core --lib --locked` over pure-memory unit tests (clock/filesystem/RSA-4096-keygen tests are marked `#[cfg_attr(miri, ignore)]`).
5. **Bounded Model Checking (`Kani`):** `crates/offutt-core/src/version.rs` includes `#[cfg(kani)]` `#[kani::proof]` (`proof_downgrade_policy_total_order`) verifying fixed-bound segment reflexivity, antisymmetry, transitivity, and trailing-zero equality under `cargo kani -p offutt-core --locked`.
6. **Formal MIR Verification (`google/anneal`):** Zero-dependency TitanHold security kernels (`Tartarus`) pilot `google/anneal` Lean 4 MIR verification with Receipt Schema v3 inspection.

## 4. Cross-Ecosystem UI Security Posture

Across TitanHold / GUAP desktop applications, user interfaces standardize on pure-Rust software-rendered `iced` (`tiny-skia`) and retire `winsafe`/Win32 GUI crates (`guap-gui-win32`, `guap-win32`, `*-win32`) to remove Win32 COM/HWND/GDI `unsafe` attack surface.
