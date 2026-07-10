# HFHE Challenge v2 — Independent Security Audit (Negative Result)

**Target:** `octra-labs/hfhe-challenge` (commit pin `071b0e909c119de815e284b347c4bd979cb59ef3` of `pvac_hfhe_cpp`)
**Files audited:** `pk.bin`, `secret.ct`, `params.json`, `manifest.json`, `source/hfhe_bounty_artifact.cpp`, `source/pvac_artifact_serialize.hpp`
**Result:** No exploitable vulnerability found. Private key / seed phrase **not recovered**.

This report documents a full audit performed against the live v2 bounty artifacts. It is published as a negative result / responsible-disclosure-style writeup, not a bounty claim.

---

## 1. Scheme summary

`pvac-hfhe-cpp` encodes each value `v` as a linear combination over a public generator basis `g^0..g^336` (g has order 337, a prime, in `F(2^127-1)`), multiplied by a per-layer secret scalar `R`:

```
Σ (edges in layer) = v · R
```

`R` is derived via `prf_R(pk, sk, seed) = r1 × r2 × r3`, each factor computed through:

```
sk.prf_k (256-bit secret, OS CSPRNG)
  → SHA-256 → AES-256-CTR keystream
  → LPN inner product (n=4096, t=16384, τ=1/8) against sk.lpn_s_bits
  → Toeplitz compression (16384 → 127 bits)
  → embedded as a field element
```

## 2. What was checked and ruled out

| Area | Finding |
|---|---|
| **v1 R_com oracle** (the bug that actually broke v1 — confirmed on-chain, wallet `oct6Y7jxx92V5nuUykotRqHj6xPz1JEiT3ZRswJ4Awvi9Zn` drained: balance 0, nonce 3) | Field `R_com` fully removed from v2's wire format (`pvac_artifact_serialize.hpp`); confirmed line-by-line diff against v1 source. |
| **"Raw zero" public leak** (unwrapped ciphertext reveals `v=0`) | Closed by mandatory 2-layer wrapping (`enc_fp_wrapped_depth`); verified `bundle_is_wrapped` holds for all 22 real ciphertexts. |
| **Pedersen commitment (`Layer.PC`, still published)** | Uses `rho` blinding derived from `sk.prf_k` via PRF — properly hiding, not exploitable the way v1's naive `R_com` hash was. |
| **Public homomorphic ops** (`ct_add`, `ct_mul`, `ct_square`, `ct_scale` — usable with `pk` only) | Mathematically proven (and empirically tested) to only ever produce further products/sums of already-known `v·R` terms; never isolates `v`. |
| **Native-source / recrypt subsystem** (`Rku`, `NatKey`, ~9000 lines across `recrypt_*.hpp`) | Not reachable: `hfhe_bounty_artifact.cpp` never references it; all 44 real base layers have `ztag != ru_ztag(...)` (not "native source"); independently reconfirmed via GitHub issue [octra-labs/pvac_hfhe_cpp#502](https://github.com/octra-labs/pvac_hfhe_cpp/issues/502) using a forged `NatKey` against every entry point — "zero plaintext field elements recovered". |
| **26 internal attack regressions** (`bounty_r2_attack.cpp`, `test_simd_attack.cpp`) | Compiled and executed live against the pinned commit: **26/26 PASS**. |
| **Structural/statistical audit of real ciphertext** (1829 edges, 44 base layers) | 0 exact-value duplicates, 0 small-integer ratios, 0 nonce collisions, idx histogram consistent with uniform (χ²=329.5, expected 336±26). |
| **`H` matrix independence claim** (a since-debunked "solution" thread claiming GF(2) row-reduction of `H` recovers the key) | Computed `rank(H)` on the real `pk.bin`: full rank (8192/8192), as expected. `H` is generated purely from `canon_tag`; `sk.prf_k`/`sk.lpn_s_bits` are independent CSPRNG draws with no functional relationship to `H`. `H` is only used to build `edge.s`, which `dec_values()` never reads. |
| **RNG source** | `BCryptGenRandom`/`getrandom` — proper OS CSPRNG, not weakened. |
| **Live infrastructure** (`wallet-gen`, `webcli`, on-chain RPC, `lite_node`, all `octra-labs` repos, `lambda0xE`'s personal repos) | No applicable oracle found. Target wallet `octC5eR9pLGKbpzTbDgHowkFt8HW7LZYb2gzehzxHamxuAZ` has `nonce=0` (never signed a transaction) — no signature material to attack either. |

## 3. Why this is believed to be a genuine dead end

Recovering `R` (and therefore the plaintext) reduces to inverting `SHA-256 → AES-256-CTR` without the key, since the LPN "public" rows used in step 3 are themselves generated from that same AES keystream — meaning there is no exposed LPN instance (public `(a_i, y_i)` samples) to run standard LPN-solving algorithms (BKW, ISD, LF1/LF2) against. There is no partial-information channel: every publicly derivable quantity is of the form `(random value) × R`, and no sequence of allowed public operations separates the two factors.

## 4. Scope note

Not all ~9000 lines of the `recrypt_*` subsystem were read line-by-line. This was a deliberate scoping decision, not an oversight: the include graph from the actual artifact-generation code path (`hfhe_bounty_artifact.cpp → enc_text/dec_text → encrypt.hpp/decrypt.hpp`) was traced exhaustively, and only one recrypt file (`recrypt_src_core.hpp`) is reachable from it — which was read in full and found inapplicable. This was independently corroborated by issue #502.

## 5. Reproduction

All findings in this report were verified by compiling `pvac_hfhe_cpp` at the pinned commit and executing it against the real published `pk.bin`/`secret.ct` (not synthetic test keys), using MinGW-w64 g++ 16.1.0 with AES-NI. Statistical/structural checks were cross-validated independently in both Python and C++.

---

*No funds, keys, or plaintext were recovered. This report is submitted in the interest of transparency, per the norms the challenge maintainers themselves have asked for in prior bounty rounds.*
