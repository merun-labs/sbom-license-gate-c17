/* Isolated Zero-FP, Division-Free, Zero-Malloc SPDX License Lattice Gate (ZND-20) */
#include "sbom_gate.h"

typedef struct {
    const char *id;
    uint8_t     len;
    uint8_t     risk;
} spdx_entry_t;

/* Canonical sorted SPDX table (exact match only, fail-closed against substrings like "MIT-like") */
static const spdx_entry_t SPDX_TABLE[] = {
    {"AGPL-3.0-only",   13, LIC_STRONG_COPYLEFT},
    {"AGPL-3.0-or-later",17,LIC_STRONG_COPYLEFT},
    {"Apache-2.0",      10, LIC_PERMISSIVE},
    {"BSD-2-Clause",    12, LIC_PERMISSIVE},
    {"BSD-3-Clause",    12, LIC_PERMISSIVE},
    {"BSL-1.0",          7, LIC_PERMISSIVE},
    {"CC-BY-4.0",        9, LIC_PERMISSIVE},
    {"CC0-1.0",          7, LIC_PERMISSIVE},
    {"GPL-2.0-only",    12, LIC_STRONG_COPYLEFT},
    {"GPL-2.0-or-later",16, LIC_STRONG_COPYLEFT},
    {"GPL-3.0-only",    12, LIC_STRONG_COPYLEFT},
    {"GPL-3.0-or-later",16, LIC_STRONG_COPYLEFT},
    {"ISC",              3, LIC_PERMISSIVE},
    {"LGPL-2.1-only",   13, LIC_WEAK_COPYLEFT},
    {"LGPL-3.0-only",   13, LIC_WEAK_COPYLEFT},
    {"MIT",              3, LIC_PERMISSIVE},
    {"MPL-2.0",          7, LIC_WEAK_COPYLEFT},
    {"Unlicense",        9, LIC_PERMISSIVE},
    {"Zlib",             4, LIC_PERMISSIVE}
};

static inline int cmp_bytes(const uint8_t *a, size_t alen, const char *b, size_t blen) {
    size_t m = alen < blen ? alen : blen;
    for (size_t i = 0; i < m; ++i) {
        if (a[i] != (uint8_t)b[i]) return (int)a[i] - (int)(uint8_t)b[i];
    }
    if (alen < blen) return -1;
    if (alen > blen) return 1;
    return 0;
}

lic_risk_t sbom_classify_token(const uint8_t *tok, size_t len) {
    if (!tok || len == 0 || len > 32) return LIC_UNKNOWN_REJECT;
    size_t lo = 0;
    size_t hi = sizeof(SPDX_TABLE) / sizeof(SPDX_TABLE[0]);
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1);
        int c = cmp_bytes(tok, len, SPDX_TABLE[mid].id, SPDX_TABLE[mid].len);
        if (c == 0) return (lic_risk_t)SPDX_TABLE[mid].risk;
        if (c < 0) hi = mid;
        else lo = mid + 1u;
    }
    return LIC_UNKNOWN_REJECT;
}

static inline lic_risk_t risk_and(lic_risk_t a, lic_risk_t b) {
    return a > b ? a : b;
}

static inline lic_risk_t risk_or(lic_risk_t a, lic_risk_t b) {
    return a < b ? a : b;
}

static inline int is_kw(const uint8_t *p, size_t len, const char *kw, size_t klen) {
    if (len != klen) return 0;
    for (size_t i = 0; i < klen; ++i) {
        if (p[i] != (uint8_t)kw[i]) return 0;
    }
    return 1;
}

/* Evaluates compound SPDX boolean expressions (including nested parentheses up to depth 16)
 * with strict ISO/IEC 5962 Annex D.4 precedence & whitespace delimiter rules: parentheses > AND > OR.
 * Any malformed token, glued operator/parenthesis, unbalanced parenthesis, control byte, or unknown ID fails closed.
 */
lic_risk_t sbom_eval_spdx_expr(const uint8_t *expr, size_t len) {
    if (!expr || len == 0 || len > 256) return LIC_UNKNOWN_REJECT;
    uint8_t st_have_or[16];
    uint8_t st_or[16];
    uint8_t st_have_and[16];
    uint8_t st_and[16];
    uint32_t depth = 0u;

    size_t pos = 0;
    int have_or = 0;
    lic_risk_t or_acc = LIC_UNKNOWN_REJECT;
    int have_and = 0;
    lic_risk_t and_acc = LIC_PERMISSIVE;
    int expect_atom = 1;

    while (pos < len) {
        while (pos < len && expr[pos] == (uint8_t)' ') ++pos;
        if (pos >= len) break;

        if (expr[pos] == (uint8_t)'(') {
            if (!expect_atom || depth >= 16u) return LIC_UNKNOWN_REJECT;
            st_have_or[depth]  = (uint8_t)have_or;
            st_or[depth]       = (uint8_t)or_acc;
            st_have_and[depth] = (uint8_t)have_and;
            st_and[depth]      = (uint8_t)and_acc;
            ++depth;
            have_or = 0;
            or_acc = LIC_UNKNOWN_REJECT;
            have_and = 0;
            and_acc = LIC_PERMISSIVE;
            expect_atom = 1;
            ++pos;
            continue;
        }
        if (expr[pos] == (uint8_t)')') {
            if (expect_atom || !have_and || depth == 0u) return LIC_UNKNOWN_REJECT;
            lic_risk_t sub = have_or ? risk_or(or_acc, and_acc) : and_acc;
            --depth;
            have_or  = (int)st_have_or[depth];
            or_acc   = (lic_risk_t)st_or[depth];
            have_and = (int)st_have_and[depth];
            and_acc  = (lic_risk_t)st_and[depth];
            and_acc  = have_and ? risk_and(and_acc, sub) : sub;
            have_and = 1;
            expect_atom = 0;
            ++pos;
            /* ISO/IEC 5962 Annex D.4: ')' cannot be glued directly to an operator or atom like "(MIT)OR..." */
            if (pos < len && expr[pos] != (uint8_t)' ' && expr[pos] != (uint8_t)')') {
                return LIC_UNKNOWN_REJECT;
            }
            continue;
        }

        size_t start = pos;
        while (pos < len && expr[pos] != (uint8_t)' ' && expr[pos] != (uint8_t)')') {
            if (expr[pos] < 0x20u || expr[pos] == 0x7Fu || expr[pos] == (uint8_t)'(') {
                return LIC_UNKNOWN_REJECT; /* forbid control chars and glued '(' like "OR(MIT)" or "MIT(Apache)" */
            }
            ++pos;
        }
        size_t tlen = pos - start;
        const uint8_t *tok = expr + start;

        if (expect_atom) {
            if (is_kw(tok, tlen, "AND", 3) || is_kw(tok, tlen, "OR", 2)) {
                return LIC_UNKNOWN_REJECT;
            }
            lic_risk_t r = sbom_classify_token(tok, tlen);
            and_acc = have_and ? risk_and(and_acc, r) : r;
            have_and = 1;
            expect_atom = 0;
        } else {
            /* ISO/IEC 5962 Annex D.4: binary operators AND / OR must be followed by space */
            if (pos >= len || expr[pos] != (uint8_t)' ') return LIC_UNKNOWN_REJECT;
            if (is_kw(tok, tlen, "AND", 3)) {
                expect_atom = 1;
            } else if (is_kw(tok, tlen, "OR", 2)) {
                or_acc = have_or ? risk_or(or_acc, and_acc) : and_acc;
                have_or = 1;
                have_and = 0;
                and_acc = LIC_PERMISSIVE;
                expect_atom = 1;
            } else {
                return LIC_UNKNOWN_REJECT;
            }
        }
    }
    if (depth != 0u || expect_atom || !have_and) return LIC_UNKNOWN_REJECT;
    return have_or ? risk_or(or_acc, and_acc) : and_acc;
}

lic_risk_t sbom_gate_inventory(
    const uint8_t *buf, size_t len,
    uint32_t out_counts[4],
    uint64_t *out_fnv64
) {
    if (!buf || !out_counts || !out_fnv64) return LIC_UNKNOWN_REJECT;
    out_counts[0] = out_counts[1] = out_counts[2] = out_counts[3] = 0u;
    if (len == 0u) return LIC_UNKNOWN_REJECT; /* fail-closed on empty/truncated 0-entry SBOM */
    uint64_t h = 14695981039346656037ULL;
    lic_risk_t max_r = LIC_PERMISSIVE;
    size_t pos = 0;
    while (pos < len) {
        size_t nl = pos;
        while (nl < len && buf[nl] != (uint8_t)'\n') {
            if (buf[nl] == (uint8_t)'\r') return LIC_UNKNOWN_REJECT;
            ++nl;
        }
        if (nl >= len) return LIC_UNKNOWN_REJECT; /* require canonical trailing LF on every row */
        size_t llen = nl - pos;
        if (llen == 0) return LIC_UNKNOWN_REJECT;
        /* Format: component_name<TAB>spdx_expression */
        size_t tab = pos;
        while (tab < nl && buf[tab] != (uint8_t)'\t') {
            if (buf[tab] < 0x20u || buf[tab] == 0x7Fu) return LIC_UNKNOWN_REJECT;
            ++tab;
        }
        if (tab == pos || tab >= nl - 1u) return LIC_UNKNOWN_REJECT;
        lic_risk_t r = sbom_eval_spdx_expr(buf + tab + 1u, nl - (tab + 1u));
        out_counts[(unsigned)r] += 1u;
        max_r = risk_and(max_r, r);
        h ^= (uint64_t)r;
        h *= 1099511628211ULL;
        pos = nl + 1u;
    }
    *out_fnv64 = h;
    return max_r;
}
