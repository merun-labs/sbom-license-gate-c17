# Cryptographic Prior-Art Proofs — `ZND-20` (`sbom-license-gate-c17` · `v1.0.0`)

This directory archives definitive, independently verifiable prior-art certificates and OpenTimestamps (`.ots`) proofs anchored on the **Bitcoin Mainnet** via [RegistrarObra](https://registrarobra.com.br/verificar) (zero-upload local SHA-256 hashing; no private cadastral form is published here).

## Bitcoin Mainnet Anchor (Confirmed)

- **Bitcoin Block:** `#982298`
- **Block Hash:** `000000000000000000022df1d557ce00facacb2fe01afdfadacd0afff6e90100`
- **Block Timestamp:** `2026-12-30 11:33:57 UTC` (`30/12/2026 08:33:57 BRT`)
- **Bitcoin Transaction:** [`86451d580b653651f32e107a09c2c4e582c5c27047c7fba2513d1b61bbdc996a`](https://mempool.space/tx/86451d580b653651f32e107a09c2c4e582c5c27047c7fba2513d1b61bbdc996a)
- **Merkle Batch ID:** `fd9222f9-3a8d-418f-abfb-85c0a6b4e61a`
- **Declared Author / Entity:** `R. Morbeck` — `Merun Labs Ltda` (`ORCID 0009-0009-8291-4263`)

## Anchored Artifacts (`v1.0.0`)

| Artifact | Reference | Registration ID | SHA-256 (Original File) | Certificates | OTS Proof |
| :--- | :---: | :--- | :--- | :---: | :--- |
| `paper/ZND-20_Deterministic_SBOM_SPDX_License_Gate_C17_EN.pdf` | `REG-2026-1230-FDFA8829` | `fdfa8829-26bf-46c2-b645-3199d012d1e3` | `8620748c183e5642e0d32d15a21cd17fd4d43d0be7a11caa048923ae18e89bbc` | `paper-en/` (`8` langs) | `ots/prova-blockchain-arquivo-FDFA8829.ots` |
| `paper/ZND-20_Inventario_Licencas_SBOM_Deterministico_C17_PT-BR.pdf` | `REG-2026-1230-97FC8A4C` | `97fc8a4c-5058-4d5f-b530-b69eaae72620` | `0b77fa3aa18c39d3455e19ca5c6adbc63c9e1ca42394da65ef557a363e3935e8` | `paper-pt-br/` (`8` langs) | `ots/prova-blockchain-arquivo-97FC8A4C.ots` |
| `sbom-license-gate-c17_v1.0.0_2026-12-29_SOURCE_SNAPSHOT.txt` (canonical deterministic `v1.0.0` source manifest) | `REG-2026-1230-6AA36A51` | `6aa36a51-2c2b-4df8-8426-99e8f2a11ca8` | `9f5008716a0d2f8c774430452eb86281d2099ebca182a1878b67ec8114d6f0b6` | `source-v1.0.0/` (`en`) | `ots/prova-blockchain-arquivo-6AA36A51.ots` |

## Independent Verification (Zero Dependence on RegistrarObra)

Because future releases on `main` may revise the PDFs while these `.ots` proofs are permanently bound to the exact `v1.0.0` bytes, always extract the tagged `v1.0.0` PDF via `git show` before verifying with `ots`:

```bash
# Verify EN preprint (v1.0.0) against Bitcoin block #982298
git show v1.0.0:paper/ZND-20_Deterministic_SBOM_SPDX_License_Gate_C17_EN.pdf > /tmp/ZND-20_EN_v1.0.0.pdf
sha256sum /tmp/ZND-20_EN_v1.0.0.pdf
# Expected: 8620748c183e5642e0d32d15a21cd17fd4d43d0be7a11caa048923ae18e89bbc
ots verify -f /tmp/ZND-20_EN_v1.0.0.pdf proof/registrarobra/ots/prova-blockchain-arquivo-FDFA8829.ots

# Verify PT-BR preprint (v1.0.0) against Bitcoin block #982298
git show v1.0.0:paper/ZND-20_Inventario_Licencas_SBOM_Deterministico_C17_PT-BR.pdf > /tmp/ZND-20_PT-BR_v1.0.0.pdf
sha256sum /tmp/ZND-20_PT-BR_v1.0.0.pdf
# Expected: 0b77fa3aa18c39d3455e19ca5c6adbc63c9e1ca42394da65ef557a363e3935e8
ots verify -f /tmp/ZND-20_PT-BR_v1.0.0.pdf proof/registrarobra/ots/prova-blockchain-arquivo-97FC8A4C.ots
```

Alternatively, verify any SHA-256 directly on any public Bitcoin explorer (`mempool.space` / `blockstream.info`) or at `https://registrarobra.com.br/verificar`.
