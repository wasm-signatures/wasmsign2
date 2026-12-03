#!/bin/sh

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
. "${SCRIPT_DIR}/common.sh"

setup_test_env

test_header "SLH-DSA-SHA2-128s Tests"

cd "$TEST_DIR"

"$WASMSIGN2" keygen -k slh.sk -K slh.pk >/dev/null 2>&1
"$WASMSIGN2" keygen -a ed25519 -k ed25519.sk -K ed25519.pk >/dev/null 2>&1

assert_failure "Reject an unknown algorithm" \
    "$WASMSIGN2" keygen -a unknown -k unknown.sk -K unknown.pk

"$WASMSIGN2" sign -k slh.sk -i test.wasm -o slh.wasm >/dev/null 2>&1
"$WASMSIGN2" sign -k ed25519.sk -i slh.wasm -o signed.wasm >/dev/null 2>&1

assert_success "Verify the Ed25519 signature of a module signed with both algorithms" \
    "$WASMSIGN2" verify -i signed.wasm -K ed25519.pk

for signature in "SLH-DSA-SHA2-128s (7856 bytes)" "Ed25519 (64 bytes)"; do
    assert_output_contains "Show the $signature signature" "$signature" \
        "$WASMSIGN2" -v show -i signed.wasm
done

assert_output_contains "Explain that SLH-DSA keys are not OpenSSH keys" "without --ssh" \
    "$WASMSIGN2" verify -i signed.wasm -K slh.pk --ssh

if ! openssl genpkey -algorithm SLH-DSA-SHA2-128s -out openssl.pem 2>/dev/null; then
    skip "This version of OpenSSL doesn't support SLH-DSA"
    print_summary
    exit $?
fi

"$WASMSIGN2" sign -k slh.sk -i test.wasm -o unsigned.wasm -S signature >/dev/null 2>&1
tail -c 7856 signature > raw_signature
tail -c +9 test.wasm | openssl dgst -sha256 -binary > hash
{ printf 'wasmsig\001\001\001'; cat hash; } > message
openssl pkey -in openssl.pem -pubout -outform DER -out openssl.der
{ head -c 18 openssl.der; tail -c 32 slh.pk; } > slh.der

assert_success "Verify a signature with OpenSSL" \
    openssl pkeyutl -verify -pubin -keyform DER -inkey slh.der -in message -sigfile raw_signature

openssl pkeyutl -sign -inkey openssl.pem -in message -out openssl_raw_signature
{ printf '\002'; tail -c 32 openssl.der; } > openssl.pk

# Written by hand, so that the file format can't change by accident
{
    printf '\001\001\001\001\330\075\001'
    cat hash
    printf '\001\264\075\000\002\260\075'
    cat openssl_raw_signature
} > openssl_signature

assert_success "Verify a signature made by OpenSSL" \
    "$WASMSIGN2" verify -i test.wasm -S openssl_signature -K openssl.pk

print_summary
