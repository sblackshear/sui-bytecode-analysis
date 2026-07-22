# CLAUDE.md — sui-bytecode-analysis

## Pre-commit checklist

Before creating any commit, always follow these steps in order:

1. **Check for unstaged changes.** Run `git status` and review what is staged vs unstaged. Commit related changes together, or stash unrelated work. If it's unclear what should be included, ask before proceeding.

2. **Clean up temporary artifacts.** Remove any debug `println!`/`eprintln!` statements, `dbg!()` calls, or other temporary logic added during development. Verify that comments still accurately describe the code after your changes — update or remove stale comments.

3. **Run `cargo fmt`.** Format all code before committing:
   ```
   cargo fmt
   ```

4. **Run tests and verify they pass.** Run the full test suite:
   ```
   cargo test
   ```
   All tests must pass. If snapshot tests need updating, review each change carefully — do not blindly run `cargo insta accept` or equivalent. If a snapshot diff doesn't make sense given your changes, investigate and fix the root cause rather than updating the snapshot.

## Pre-PR checklist

Before opening a pull request, complete everything in the pre-commit checklist above, then:

1. **Run the corpus validation on `mainnet_most_used`.** Execute a timed run to check for crashes and regressions:
   ```
   export SUI_PACKAGES_ROOT=/path/to/sui-packages/packages
   time cargo run --release --bin validate-corpus -- --dataset mainnet_most_used
   ```
   Confirm there are **zero crashes/panics** across all 1000 packages. Report the wall-clock time in the PR description or conversation.

2. **Check that we have documented any significant new features, consequential design decisions, or limitations.** These should go in the README.md, CLI help instructions, `docs/decisions.md`, `docs/limitations.md` or the `docs/` folder as appropriate. Feel free to ask if you're not sure about significance


*NEVER* push directly to `main`
