/* sbom-license-gate-c17 — Zero-Dependency Deterministic SPDX/EU CRA License Gate (ZND-20)
 * License: MIT | Author: R. Morbeck (Merun Labs, 2026)
 */
#ifndef SBOM_GATE_H
#define SBOM_GATE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    LIC_PERMISSIVE      = 0,
    LIC_WEAK_COPYLEFT   = 1,
    LIC_STRONG_COPYLEFT = 2,
    LIC_UNKNOWN_REJECT  = 3
} lic_risk_t;

/* Isolated Zero-FP, Division-Free, Zero-Malloc TU (src/sbom_gate_tu.c) */
lic_risk_t sbom_classify_token(const uint8_t *tok, size_t len);
lic_risk_t sbom_eval_spdx_expr(const uint8_t *expr, size_t len);
lic_risk_t sbom_gate_inventory(
    const uint8_t *buf, size_t len,
    uint32_t out_counts[4],
    uint64_t *out_fnv64
);

#ifdef __cplusplus
}
#endif
#endif
