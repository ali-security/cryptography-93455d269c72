#!/bin/bash
# seal: exploit-style regression checks for the OpenSSL CVE backports vendored
# in seal-openssl/, one per CVE. Point it at an OpenSSL 3.1.2 tree that has
# been configured and built in place (./config no-shared && make) and say
# what every check must report:
#
#   run.sh <openssl tree> fixed       the tree has all of seal-openssl/
#                                     applied (the OpenSSL the wheels ship)
#   run.sh <openssl tree> vulnerable  the pristine openssl-3.1.2 release with
#                                     only the test/ hunks of seal-openssl/
#                                     applied: proves each check reproduces
#                                     its CVE on the unpatched code
#
# Needs perl, gcc, powerpc64le-linux-gnu-gcc and qemu-ppc64le.
set -uo pipefail
export LC_ALL=C

if [ $# -ne 2 ] || { [ "$2" != fixed ] && [ "$2" != vulnerable ]; }; then
    echo "usage: $0 <built openssl tree> fixed|vulnerable" >&2
    exit 2
fi
TREE=$(cd "$1" && pwd)
EXPECT=$2
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
OPENSSL="$TREE/apps/openssl"
FAILED=0

# report <CVE> <FIXED|VULNERABLE|ERROR> <detail>
report() {
    echo "seal-exploit: $1: $2 - $3"
    case "$2" in
        FIXED) [ "$EXPECT" = fixed ] || FAILED=1 ;;
        VULNERABLE) [ "$EXPECT" = vulnerable ] || FAILED=1 ;;
        *) FAILED=1 ;;
    esac
}

# Win64 POLY1305 with AVX512-IFMA (poly1305_blocks_vpmadd52*) did not
# preserve the non-volatile xmm6-xmm15. The fix stops generating that code
# for the Win64 ABI. Hosted Windows runners are not guaranteed to have
# AVX512-IFMA, so check what the perlasm emits for Win64 (the mingw64
# flavour sets the same $win64 as the nasm build of the Windows wheels)
# against what it still emits for ELF.
cve_2023_4807() {
    local pl="$TREE/crypto/poly1305/asm/poly1305-x86_64.pl" win elf
    if ! CC=gcc perl "$pl" mingw64 "$WORK/poly1305-x86_64-win64.s" \
        || ! CC=gcc perl "$pl" elf "$WORK/poly1305-x86_64-elf.s"; then
        report CVE-2023-4807 ERROR "poly1305-x86_64.pl failed"
        return
    fi
    win=$(grep -c vpmadd52luq "$WORK/poly1305-x86_64-win64.s")
    elf=$(grep -c vpmadd52luq "$WORK/poly1305-x86_64-elf.s")
    if [ "$elf" -eq 0 ]; then
        report CVE-2023-4807 ERROR "no AVX512-IFMA code generated even for ELF"
    elif [ "$win" -eq 0 ]; then
        report CVE-2023-4807 FIXED "the Win64 build has no AVX512-IFMA POLY1305 path (ELF: $elf vpmadd52luq)"
    else
        report CVE-2023-4807 VULNERABLE "the Win64 build carries the xmm6-xmm15-clobbering AVX512-IFMA path ($win vpmadd52luq)"
    fi
}

# Key/IV length OSSL_PARAMs given to EVP_CipherInit_ex2() took effect after
# the key and IV were set. OpenSSL's own regression test for it ships with
# the fix: test_aes_gcm_ivlen_change_cve_2023_5363 in evp_extra_test.
cve_2023_5363() {
    local log="$WORK/test_evp_extra.log"
    if (cd "$TREE" && make test TESTS=test_evp_extra V=1) >"$log" 2>&1; then
        if grep -Eq '^ *ok [0-9]+ - test_aes_gcm_ivlen_change_cve_2023_5363' "$log"; then
            report CVE-2023-5363 FIXED "test_aes_gcm_ivlen_change_cve_2023_5363 passes"
        else
            report CVE-2023-5363 ERROR "test_aes_gcm_ivlen_change_cve_2023_5363 did not run"
        fi
    elif grep -Eq '^ *not ok [0-9]+ - test_aes_gcm_ivlen_change_cve_2023_5363' "$log"; then
        report CVE-2023-5363 VULNERABLE "test_aes_gcm_ivlen_change_cve_2023_5363 fails"
    else
        tail -n 60 "$log"
        report CVE-2023-5363 ERROR "test_evp_extra failed for another reason"
    fi
}

# X9.42 DH with an oversized p or q: dh_cve_2023_5678.c.
cve_2023_5678() {
    local rc
    if ! gcc -Wall -Wno-deprecated-declarations -I"$TREE/include" \
        -o "$WORK/dh_cve_2023_5678" "$HERE/dh_cve_2023_5678.c" \
        "$TREE/libcrypto.a" -lpthread -ldl; then
        report CVE-2023-5678 ERROR "dh_cve_2023_5678.c does not build"
        return
    fi
    timeout 600 "$WORK/dh_cve_2023_5678"
    rc=$?
    case $rc in
        0) report CVE-2023-5678 FIXED "oversized DH p/q rejected up front" ;;
        1) report CVE-2023-5678 VULNERABLE "oversized DH p/q processed" ;;
        *) report CVE-2023-5678 ERROR "dh_cve_2023_5678 exited $rc" ;;
    esac
}

# POWER8+ POLY1305 clobbered the non-volatile v20-v31:
# poly1305_ppc_vregs.c, run under qemu-ppc64le against the poly1305-ppc.s
# this tree's poly1305-ppc.pl generates.
cve_2023_6129() {
    local qemu rc
    qemu=$(command -v qemu-ppc64le || command -v qemu-ppc64le-static)
    if [ -z "$qemu" ]; then
        report CVE-2023-6129 ERROR "qemu-ppc64le not installed"
        return
    fi
    if ! perl "$TREE/crypto/poly1305/asm/poly1305-ppc.pl" linux64le "$WORK/poly1305-ppc.s" \
        || ! powerpc64le-linux-gnu-gcc -O1 -Wall -static -o "$WORK/poly1305_ppc_vregs" \
            "$HERE/poly1305_ppc_vregs.c" "$HERE/poly1305_ppc_vregs_call.S" "$WORK/poly1305-ppc.s"; then
        report CVE-2023-6129 ERROR "poly1305_ppc_vregs does not build"
        return
    fi
    timeout 300 "$qemu" "$WORK/poly1305_ppc_vregs"
    rc=$?
    case $rc in
        0) report CVE-2023-6129 FIXED "poly1305_blocks_vsx preserves v20-v31" ;;
        1) report CVE-2023-6129 VULNERABLE "poly1305_blocks_vsx clobbers v20-v31" ;;
        *) report CVE-2023-6129 ERROR "poly1305_ppc_vregs exited $rc" ;;
    esac
}

# EVP_PKEY_public_check() on a 17k-bit prime RSA modulus ran for minutes.
# rsapub_17k.pem is the key OpenSSL's fix added to test_pkey_check.
cve_2023_6237() {
    local pem="$TREE/test/recipes/91-test_pkey_check_data/rsapub_17k.pem"
    local out rc start secs
    start=$(date +%s)
    out=$(timeout 60 "$OPENSSL" pkey -pubin -pubcheck -noout -in "$pem" 2>&1)
    rc=$?
    secs=$(($(date +%s) - start))
    if [ $rc -eq 124 ]; then
        report CVE-2023-6237 VULNERABLE "the public key check was still running after ${secs}s"
    elif [ $rc -eq 1 ] && grep -qi 'modulus too large' <<<"$out"; then
        if [ $secs -le 10 ]; then
            report CVE-2023-6237 FIXED "rejected in ${secs}s: modulus too large"
        else
            report CVE-2023-6237 ERROR "rejected as too large, but only after ${secs}s"
        fi
    elif [ $rc -lt 124 ]; then
        echo "$out"
        report CVE-2023-6237 VULNERABLE "the 17k-bit modulus was checked in full (${secs}s, exit $rc) instead of being rejected"
    else
        echo "$out"
        report CVE-2023-6237 ERROR "openssl pkey exited $rc"
    fi
}

# PKCS#12 files with a NULL ContentInfo data field crashed with a NULL
# pointer dereference. bad{1,2,3}.p12 and the command lines are the ones
# OpenSSL's fix added to test_pkcs12, which expects a clean exit 1.
cve_2024_0727() {
    local d="$TREE/test/recipes/80-test_pkcs12_data" rc crashed=0 other=0 detail=""
    local args
    for args in "bad1.p12" "bad1.p12 -nomacver" "bad2.p12" "bad3.p12"; do
        # shellcheck disable=SC2086
        set -- $args
        timeout 60 "$OPENSSL" pkcs12 -in "$d/$1" -password pass: "${@:2}" >/dev/null 2>&1
        rc=$?
        detail="$detail $args: exit $rc;"
        if [ $rc -gt 128 ]; then
            crashed=1
        elif [ $rc -ne 1 ]; then
            other=1
        fi
    done
    if [ $crashed -eq 1 ]; then
        report CVE-2024-0727 VULNERABLE "openssl pkcs12 crashed:$detail"
    elif [ $other -eq 0 ]; then
        report CVE-2024-0727 FIXED "every bad PKCS#12 file rejected with exit 1:$detail"
    else
        report CVE-2024-0727 ERROR "unexpected exit status:$detail"
    fi
}

# X509_check_host() and X509_check_email() read an otherName subjectAltName
# (any otherName for a host check, a non-UTF8String SmtpUTF8Mailbox for an
# email check) as the dNSName/rfc822Name ASN1_STRING they compare against.
# On 64-bit the misread fields only ever yield "no match", but the confused
# path is still visible: it counts the otherName as a DNS/email SAN, so a
# certificate whose only SANs are such otherNames never falls back to its
# subject CN/emailAddress. The fix skips them and does fall back, as OpenSSL's
# own kdc-cert test_eai_data case expects.
cve_2024_6119() {
    local conf="$WORK/cve_2024_6119.cnf" pem="$WORK/cve_2024_6119.pem"
    local host_out email_out host_rc email_rc
    cat >"$conf" <<'EOF'
[req]
prompt = no
distinguished_name = dn
x509_extensions = ext
[dn]
CN = mx1.example.com
emailAddress = moe@example.com
[ext]
subjectAltName = otherName:1.3.6.1.5.2.2;UTF8:krbtgt, otherName:1.3.6.1.5.5.7.8.9;IA5:moe@example.com
EOF
    if ! "$OPENSSL" req -config "$conf" -x509 -new -noenc \
        -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
        -keyout "$WORK/cve_2024_6119.key" -out "$pem"; then
        report CVE-2024-6119 ERROR "cannot create the otherName-only certificate"
        return
    fi
    host_out=$("$OPENSSL" verify -no_check_time -CAfile "$pem" \
        -verify_hostname mx1.example.com "$pem" 2>&1)
    host_rc=$?
    email_out=$("$OPENSSL" verify -no_check_time -CAfile "$pem" \
        -verify_email moe@example.com "$pem" 2>&1)
    email_rc=$?
    if [ $host_rc -eq 0 ] && [ $email_rc -eq 0 ]; then
        report CVE-2024-6119 FIXED "otherName SANs skipped by the host and email checks (subject CN/emailAddress matched)"
    elif grep -q 'hostname mismatch' <<<"$host_out" \
        && grep -q 'email address mismatch' <<<"$email_out"; then
        report CVE-2024-6119 VULNERABLE "otherName SANs taken as dNSName/rfc822Name candidates (host and email checks failed)"
    else
        echo "$host_out"
        echo "$email_out"
        report CVE-2024-6119 ERROR "unexpected verify result: host exit $host_rc, email exit $email_rc"
    fi
}

# PKCS7_verify() freed the caller's indata BIO when the SignedData has an
# empty digestAlgorithms SET: pkcs7_cve_2026_45447.c.
cve_2026_45447() {
    local rc
    if ! gcc -Wall -Wno-deprecated-declarations -I"$TREE/include" \
        -o "$WORK/pkcs7_cve_2026_45447" "$HERE/pkcs7_cve_2026_45447.c" \
        "$TREE/libcrypto.a" -lpthread -ldl; then
        report CVE-2026-45447 ERROR "pkcs7_cve_2026_45447.c does not build"
        return
    fi
    timeout 300 "$WORK/pkcs7_cve_2026_45447"
    rc=$?
    case $rc in
        0) report CVE-2026-45447 FIXED "PKCS7_verify() leaves the caller's indata BIO alone" ;;
        1) report CVE-2026-45447 VULNERABLE "PKCS7_verify() frees the caller's indata BIO" ;;
        *) report CVE-2026-45447 ERROR "pkcs7_cve_2026_45447 exited $rc" ;;
    esac
}

cve_2023_4807
cve_2023_5363
cve_2023_5678
cve_2023_6129
cve_2023_6237
cve_2024_0727
cve_2024_6119
cve_2026_45447

if [ $FAILED -ne 0 ]; then
    echo "seal-exploit: FAILED: every check must report $(tr a-z A-Z <<<"$EXPECT") on this tree" >&2
    exit 1
fi
echo "seal-exploit: every check reports $(tr a-z A-Z <<<"$EXPECT")"
