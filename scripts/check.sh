#!/usr/bin/env bash
# Build guard for norn-trace.
#   scripts/check.sh            all steps: fmt clippy test ui linux win app
#   scripts/check.sh STEP...    only the named steps
# The first red step aborts with a non-zero exit status.
set -euo pipefail
cd "$(dirname "$0")/.."
WIN_TARGET="x86_64-pc-windows-msvc"
export XWIN_ARCH="${XWIN_ARCH:-x86_64}"

need_clang_cl() {
    local llvm_bin="${FLYTT_LLVM_BIN:-$HOME/.local/share/flytt-llvm/env/bin}"
    if ! command -v clang-cl >/dev/null && [ -x "$llvm_bin/clang-cl" ]; then PATH="$llvm_bin:$PATH"; fi
    command -v clang-cl >/dev/null || { echo "ERROR: clang-cl missing (needed by ring for the Windows target)" >&2; return 1; }
}
have_browser() { [ "$(node -p 'parseInt(process.versions.node)' 2>/dev/null || echo 0)" -ge 22 ] && node crates/norn-app/ui-test/run.mjs --browser >/dev/null 2>&1; }
have_webview() { pkg-config --exists webkit2gtk-4.1 2>/dev/null; }

step_fmt() {
    cargo fmt --all -- --check
    if [ -f crates/norn-app/Cargo.toml ]; then cargo fmt --manifest-path crates/norn-app/Cargo.toml -- --check; fi
}
step_clippy() { cargo clippy --workspace --all-targets --locked -- -D warnings; }
step_test() { cargo test --workspace --locked; }
step_ui() {
    # The policy of the window (tauri.conf.json) drops style attributes in HTML
    # without a word in the window: use a class or element.style instead.
    local ui=crates/norn-app/ui
    if grep -nE "(^|[^.[:alnum:]_-])style=|setAttribute\(.style" "$ui/app.js" "$ui/index.html"; then
        echo "ERROR: style attribute in the HTML of the window, the policy drops it" >&2; return 1
    fi
    if have_browser; then
        node crates/norn-app/ui-test/run.mjs
    else
        echo "(no Node 22 or no Chrome: tests of the window frontend skipped)"
    fi
}
step_linux() {
    cargo build --release --locked -p norn-cli
    ls -l target/release/norn-trace
}
step_win() {
    need_clang_cl
    cargo xwin clippy --locked --target "$WIN_TARGET" --workspace --all-targets -- -D warnings
    cargo xwin build --release --locked --target "$WIN_TARGET" -p norn-cli
    ls -l "target/$WIN_TARGET/release/norn-trace.exe"
}
step_app() {
    if have_webview; then
        cargo clippy --locked --manifest-path crates/norn-app/Cargo.toml --all-targets -- -D warnings
        cargo test --locked --manifest-path crates/norn-app/Cargo.toml
    else
        echo "(no webkit2gtk-4.1: Linux check of the window skipped)"
    fi
    need_clang_cl
    cargo xwin clippy --locked --target "$WIN_TARGET" --manifest-path crates/norn-app/Cargo.toml -- -D warnings
    cargo xwin build --release --locked --target "$WIN_TARGET" --manifest-path crates/norn-app/Cargo.toml
    ls -l "crates/norn-app/target/$WIN_TARGET/release/norn-trace-app.exe"
}

STEPS=(fmt clippy test ui linux win)
[ -d crates/norn-app ] && [ -f crates/norn-app/Cargo.toml ] && STEPS+=(app)
if [ "$#" -gt 0 ]; then STEPS=("$@"); fi
for s in "${STEPS[@]}"; do
    echo "=== step $s"
    "step_$s"
done
echo "=== all green: ${STEPS[*]}"
