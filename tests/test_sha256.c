/* test_sha256.c - SHA-256 known-answer tests (FIPS 180-4 / NIST vectors). */
#include "sha256.h"
#include <stdio.h>
#include <string.h>

static int failures = 0;

static void check(const char *name, const void *data, size_t len, const char *expect)
{
    char hex[65];
    sha256_buf_hex(data, len, hex);
    if (strcmp(hex, expect) != 0) {
        printf("FAIL  %s\n   got      %s\n   expected %s\n", name, hex, expect);
        failures++;
    } else {
        printf("PASS  %s\n", name);
    }
}

int main(void)
{
    char hex[65];
    uint8_t d[32];
    sha256_ctx c;
    static char million[1000000];
    size_t i;

    check("empty string", "", 0,
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check("\"abc\"", "abc", 3,
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    check("56-byte two-block message",
          "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56,
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    memset(million, 'a', sizeof million);
    check("one million 'a'", million, sizeof million,
          "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");

    /* boundary lengths around the 55/56/64-byte padding edges, hashed in one
     * go and then byte-by-byte; both must agree */
    for (i = 0; i <= 130; i++) {
        char a[65], b[65];
        size_t k;
        sha256_buf_hex(million, i, a);
        sha256_init(&c);
        for (k = 0; k < i; k++) sha256_update(&c, million + k, 1);
        sha256_final(&c, d);
        sha256_to_hex(d, b);
        if (strcmp(a, b) != 0) { printf("FAIL  incremental vs one-shot at len %zu\n", i); failures++; }
    }
    printf("PASS  incremental == one-shot for lengths 0..130 (if no FAIL above)\n");
    (void)hex;

    printf(failures ? "\n%d SHA-256 test(s) FAILED\n" : "\nAll SHA-256 tests passed\n", failures);
    return failures ? 1 : 0;
}
