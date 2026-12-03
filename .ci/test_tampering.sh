#!/bin/sh

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
. "${SCRIPT_DIR}/common.sh"

setup_test_env

test_header "Tampering Tests"

cd "$TEST_DIR"

# A type section, a custom section and a data section
printf '\000asm\001\000\000\000\001\004\001\140\000\000\000\002\001a\013\001\000' > module.wasm

"$WASMSIGN2" keygen -k secret.key -K public.key >/dev/null 2>&1
"$WASMSIGN2" split -i module.wasm -o split.wasm -s "^none$" >/dev/null 2>&1
"$WASMSIGN2" sign -k secret.key -i split.wasm -o signed.wasm -S signature >/dev/null 2>&1

# Only keep the first section and its cutting point
head -c 52 split.wasm > truncated.wasm

assert_success "Accept the original module" \
    "$WASMSIGN2" verify_matrix -i split.wasm -S signature -K public.key

assert_failure "Reject a truncated module" \
    "$WASMSIGN2" verify_matrix -i truncated.wasm -S signature -K public.key

assert_success "Accept a truncated module for partial verification" \
    "$WASMSIGN2" verify_matrix -i truncated.wasm -S signature -K public.key -s "none"

print_summary
