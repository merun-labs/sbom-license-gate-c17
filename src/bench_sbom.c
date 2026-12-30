/* ABBA Paired Benchmark + L2 Adversarial & Fuzz Self-Test Harness for ZND-20 (ISO C17) */
#define _POSIX_C_SOURCE 200809L
#define _CRT_SECURE_NO_WARNINGS
#include "sbom_gate.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static uint64_t now_ns(void) {
    static LARGE_INTEGER freq;
    LARGE_INTEGER c;
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&c);
    return (uint64_t)((c.QuadPart * 1000000000ULL) / (uint64_t)freq.QuadPart);
}
static void pin_core2(void) { SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)(1ULL << 2)); }
#else
#include <time.h>
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static void pin_core2(void) {}
#endif

static const char *LINEAR_IDS[] = {
    "MIT","BSD-2-Clause","BSD-3-Clause","Apache-2.0","ISC","CC0-1.0","Zlib","BSL-1.0","Unlicense","CC-BY-4.0",
    "MPL-2.0","LGPL-2.1-only","LGPL-3.0-only",
    "GPL-2.0-only","GPL-2.0-or-later","GPL-3.0-only","GPL-3.0-or-later","AGPL-3.0-only","AGPL-3.0-or-later"
};
static const lic_risk_t LINEAR_RISKS[] = {
    LIC_PERMISSIVE,LIC_PERMISSIVE,LIC_PERMISSIVE,LIC_PERMISSIVE,LIC_PERMISSIVE,LIC_PERMISSIVE,LIC_PERMISSIVE,LIC_PERMISSIVE,LIC_PERMISSIVE,LIC_PERMISSIVE,
    LIC_WEAK_COPYLEFT,LIC_WEAK_COPYLEFT,LIC_WEAK_COPYLEFT,
    LIC_STRONG_COPYLEFT,LIC_STRONG_COPYLEFT,LIC_STRONG_COPYLEFT,LIC_STRONG_COPYLEFT,LIC_STRONG_COPYLEFT,LIC_STRONG_COPYLEFT
};

static lic_risk_t linear_lookup(const char *tok) {
    for (size_t i = 0; i < sizeof(LINEAR_IDS)/sizeof(LINEAR_IDS[0]); ++i) {
        if (strcmp(tok, LINEAR_IDS[i]) == 0) return LINEAR_RISKS[i];
    }
    return LIC_UNKNOWN_REJECT;
}

static lic_risk_t naive_gate_inventory(const uint8_t *buf, size_t len, uint32_t out_counts[4], uint64_t *out_h) {
    out_counts[0] = out_counts[1] = out_counts[2] = out_counts[3] = 0u;
    uint64_t h = 14695981039346656037ULL;
    lic_risk_t max_r = LIC_PERMISSIVE;
    size_t pos = 0;
    while (pos < len) {
        const uint8_t *nl = (const uint8_t *)memchr(buf + pos, '\n', len - pos);
        size_t llen = nl ? (size_t)(nl - (buf + pos)) : (len - pos);
        char *line = (char *)malloc(llen + 1u);
        memcpy(line, buf + pos, llen);
        line[llen] = '\0';
        char *tab = strchr(line, '\t');
        lic_risk_t r = LIC_UNKNOWN_REJECT;
        if (tab && tab[1] != '\0') {
            char *p = tab + 1;
            int have_or = 0, have_and = 0, expect = 1;
            lic_risk_t or_acc = LIC_UNKNOWN_REJECT, and_acc = LIC_PERMISSIVE;
            char *tok = strtok(p, " ");
            while (tok) {
                if (expect) {
                    lic_risk_t tr = linear_lookup(tok);
                    and_acc = have_and ? (and_acc > tr ? and_acc : tr) : tr;
                    have_and = 1; expect = 0;
                } else {
                    if (strcmp(tok, "AND") == 0) { expect = 1; }
                    else if (strcmp(tok, "OR") == 0) {
                        or_acc = have_or ? (or_acc < and_acc ? or_acc : and_acc) : and_acc;
                        have_or = 1; have_and = 0; and_acc = LIC_PERMISSIVE; expect = 1;
                    } else { expect = 1; break; }
                }
                tok = strtok(NULL, " ");
            }
            if (!expect && have_and) r = have_or ? (or_acc < and_acc ? or_acc : and_acc) : and_acc;
        }
        out_counts[(unsigned)r] += 1u;
        if (r > max_r) max_r = r;
        h ^= (uint64_t)r; h *= 1099511628211ULL;
        free(line);
        pos = nl ? (size_t)(nl - buf) + 1u : len;
    }
    *out_h = h;
    return max_r;
}

static uint8_t *build_synthetic_sbom(size_t n, size_t *out_len) {
    static const char *EXPRS[] = {
        "MIT",
        "Apache-2.0 OR MIT",
        "BSD-3-Clause AND Zlib",
        "MIT AND Apache-2.0",
        "ISC OR BSD-2-Clause",
        "MPL-2.0 OR MIT",
        "LGPL-3.0-only AND MIT",
        "GPL-3.0-only OR Apache-2.0",
        "BSD-2-Clause AND CC0-1.0",
        "Unlicense OR BSL-1.0",
        "MIT AND MPL-2.0",
        "GPL-2.0-only AND MIT"
    };
    size_t cap = n * 64u + 64u;
    uint8_t *buf = (uint8_t *)malloc(cap);
    size_t pos = 0;
    for (size_t i = 0; i < n; ++i) {
        const char *e = EXPRS[i % (sizeof(EXPRS)/sizeof(EXPRS[0]))];
        int w = snprintf((char *)(buf + pos), cap - pos, "dep_%05zu\t%s\n", i, e);
        pos += (size_t)w;
    }
    *out_len = pos;
    return buf;
}

static int run_adversarial_suite(void) {
    struct { const char *e; lic_risk_t exp; } cases[] = {
        {"MIT", LIC_PERMISSIVE},
        {"Apache-2.0 OR GPL-3.0-only", LIC_PERMISSIVE},
        {"Apache-2.0 AND GPL-3.0-only", LIC_STRONG_COPYLEFT},
        {"MIT OR GPL-3.0-only AND AGPL-3.0-only", LIC_PERMISSIVE},
        {"GPL-3.0-only AND MIT OR BSD-3-Clause", LIC_PERMISSIVE},
        {"(Apache-2.0 OR GPL-3.0-only) AND MIT", LIC_PERMISSIVE},
        {"GPL-3.0-only AND (MIT OR BSD-3-Clause)", LIC_STRONG_COPYLEFT},
        {"((((((((((((((((MIT))))))))))))))))", LIC_PERMISSIVE},   /* max depth 16 valid */
        {"(((((((((((((((((MIT)))))))))))))))))", LIC_UNKNOWN_REJECT}, /* depth 17 > 16 rejected */
        {"(MIT)OR(GPL-3.0-only)", LIC_UNKNOWN_REJECT},             /* ISO 5962 D.4 missing space after ')' */
        {"MIT OR(GPL-3.0-only)", LIC_UNKNOWN_REJECT},              /* ISO 5962 D.4 missing space before '(' */
        {"(MIT OR GPL-3.0-only", LIC_UNKNOWN_REJECT},
        {"MIT OR BSD-3-Clause)", LIC_UNKNOWN_REJECT},
        {"()", LIC_UNKNOWN_REJECT},
        {"", LIC_UNKNOWN_REJECT},
        {"MIT-like", LIC_UNKNOWN_REJECT},
        {"MIT AND", LIC_UNKNOWN_REJECT},
        {"OR MIT", LIC_UNKNOWN_REJECT},
        {"Proprietary-Custom", LIC_UNKNOWN_REJECT},
        {"LGPL-2.1-only OR MPL-2.0", LIC_WEAK_COPYLEFT},
        {"MIT AND UNKNOWN-1.0", LIC_UNKNOWN_REJECT},
        {"MIT WITH LLVM-exception", LIC_UNKNOWN_REJECT}
    };
    int pass = 0, total = (int)(sizeof(cases)/sizeof(cases[0]));
    for (int i = 0; i < total; ++i) {
        if (sbom_eval_spdx_expr((const uint8_t *)cases[i].e, strlen(cases[i].e)) == cases[i].exp) ++pass;
    }

    /* Fail-closed inventory tests: empty len=0, missing trailing LF, control char in name, CRLF */
    uint32_t cnt[4]; uint64_t fh = 0;
    int inv_ok = 0;
    if (sbom_gate_inventory((const uint8_t *)"", 0, cnt, &fh) == LIC_UNKNOWN_REJECT) ++inv_ok;
    if (sbom_gate_inventory((const uint8_t *)"pkg\tMIT", 7, cnt, &fh) == LIC_UNKNOWN_REJECT) ++inv_ok;
    if (sbom_gate_inventory((const uint8_t *)"pk\x01g\tMIT\n", 9, cnt, &fh) == LIC_UNKNOWN_REJECT) ++inv_ok;
    if (sbom_gate_inventory((const uint8_t *)"pkg\tMIT\r\n", 9, cnt, &fh) == LIC_UNKNOWN_REJECT) ++inv_ok;

    /* L2 10,000-case random malformed SPDX fuzzer */
    uint64_t rng = 0x5B0D2026ULL;
    uint8_t fbuf[64];
    int fuzz_ok = 0;
    for (int f = 0; f < 10000; ++f) {
        rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
        size_t flen = 1u + (size_t)((rng * 0x2545F4914F6CDD1DULL) % 48ULL);
        for (size_t j = 0; j < flen; ++j) {
            rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
            fbuf[j] = (uint8_t)(rng & 0x7Fu);
        }
        fbuf[0] = (uint8_t)'('; /* inject unbalanced/random token stream */
        fbuf[flen - 1u] = (uint8_t)'*';
        if (sbom_eval_spdx_expr(fbuf, flen) == LIC_UNKNOWN_REJECT) ++fuzz_ok;
    }
    printf("ADVERSARIAL_SPDX=%d/%d FAILCLOSED_INV=%d/4 FUZZ_L2=%d/10000\n", pass, total, inv_ok, fuzz_ok);
    return (pass == total && inv_ok == 4 && fuzz_ok == 10000);
}

int main(void) {
    pin_core2();
    if (!run_adversarial_suite()) return 1;
    const size_t N = 4000;
    const int REPS = 40;
    const int R = 15;
    size_t slen = 0;
    uint8_t *sbuf = build_synthetic_sbom(N, &slen);

    uint32_t c1[4], c2[4];
    uint64_t h1 = 0, h2 = 0;
    lic_risk_t r1 = sbom_gate_inventory(sbuf, slen, c1, &h1);
    lic_risk_t r2 = naive_gate_inventory(sbuf, slen, c2, &h2);
    if (r1 != r2 || h1 != h2 || memcmp(c1, c2, sizeof(c1)) != 0) {
        fprintf(stderr, "PARITY_FAIL r1=%d r2=%d h1=%llx h2=%llx\n", (int)r1, (int)r2,
                (unsigned long long)h1, (unsigned long long)h2);
        return 2;
    }
    printf("PARITY_OK entries=%zu bytes=%zu risk=%d counts=%u/%u/%u/%u fnv64=0x%016llx\n",
           N, slen, (int)r1, c1[0], c1[1], c1[2], c1[3], (unsigned long long)h1);

    volatile uint64_t sink = 0;
    for (int w = 0; w < 3; ++w) {
        uint32_t tc[4]; uint64_t th = 0;
        naive_gate_inventory(sbuf, slen, tc, &th); sink ^= th;
        sbom_gate_inventory(sbuf, slen, tc, &th); sink ^= th;
    }
    for (int r = 0; r < R; ++r) {
        uint64_t t0, t1, a1, b1, b2, a2;
        uint32_t tc[4]; uint64_t th = 0;
        t0 = now_ns(); for (int k = 0; k < REPS; ++k) { naive_gate_inventory(sbuf, slen, tc, &th); sink ^= th; } t1 = now_ns(); a1 = t1 - t0;
        t0 = now_ns(); for (int k = 0; k < REPS; ++k) { sbom_gate_inventory(sbuf, slen, tc, &th); sink ^= th; } t1 = now_ns(); b1 = t1 - t0;
        t0 = now_ns(); for (int k = 0; k < REPS; ++k) { sbom_gate_inventory(sbuf, slen, tc, &th); sink ^= th; } t1 = now_ns(); b2 = t1 - t0;
        t0 = now_ns(); for (int k = 0; k < REPS; ++k) { naive_gate_inventory(sbuf, slen, tc, &th); sink ^= th; } t1 = now_ns(); a2 = t1 - t0;
        double base_ns = (double)(a1 + a2) / (2.0 * (double)REPS * (double)N);
        double cand_ns = (double)(b1 + b2) / (2.0 * (double)REPS * (double)N);
        printf("ABBA r=%02d base_ns=%.2f cand_ns=%.2f ratio=%.4f\n", r + 1, base_ns, cand_ns, base_ns / cand_ns);
    }
    printf("SINK=0x%016llx\n", (unsigned long long)sink);
    free(sbuf);
    return 0;
}
