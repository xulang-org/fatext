# Proof 03 — Security Reductions for Scoped `bLSAG` over `ristretto255`

We prove Unforgeability, Signer Anonymity, Same-Scope Linkability, and Cross-Scope Unlinkability for `crypto/ring` over the prime-order group $\mathbb{G} = \text{ristretto255}$ ([RFC 9496](https://www.rfc-editor.org/info/rfc9496/)) of prime order $\ell = 2^{252} + 27742317777372353535851937790883648493$, extending [Liu-Wei-Wong LSAG](https://eprint.iacr.org/2004/027.pdf).

## 1. Elimination of Cofactor-8 Key-Image Malleability

On raw Curve25519/Ed25519 ($|\mathcal{E}| = 8\ell$), adding an 8-torsion point $T_8$ to a key image $I' = I + T_8$ yields 8 distinct byte encodings that satisfy naive verification unless every verifier computes $[\ell]I \stackrel{?}{=} \mathcal{O}$ (`253` extra point doublings), enabling rate-limit bypass and double-voting.

By operating exclusively in the quotient group $\mathbb{G} = \text{ristretto255}$:
- Every successful `decode_element` maps 1-to-1 onto a unique element of $\mathbb{G}$ of order dividing $\ell$.
- Since $\ell$ is prime, checking `I != identity()` is necessary and sufficient to guarantee $\text{ord}(I) = \ell$ in $O(1)$ time with **zero** torsion coset malleability.

## 2. Theorem 3.1 (Linkable Unforgeability — EUF-CMA)

**Statement**: Under the Discrete Logarithm (DL) assumption in $\mathbb{G}$ and modeling $H_{\text{idx}}$ ([RFC 9380](https://www.rfc-editor.org/info/rfc9380/) Elligator 2 double-map) and $H_s$ (`SHAKE256` mod $\ell$) as programmable random oracles, no PPT adversary $\mathcal{A}$ without any secret key in ring $\mathcal{R} = (PK_0, \dots, PK_{n-1})$ can produce a valid `Scoped bLSAG` signature, nor can an adversary controlling $k < n$ ring keys produce $k + 1$ valid signatures under the same `scope` with pairwise distinct key images $I_1, \dots, I_{k+1}$.

**Reduction Sketch (Forking Lemma)**:
1. Embed DL challenge $Y = [x^*]B$ into target ring public keys and program $H_{\text{idx}}(PK_i, \text{scope}) = [r_i]B$ with known $r_i \xleftarrow{\$} \mathbb{Z}_\ell^*$.
2. Signing oracle queries on corrupted/honest indices are simulated without $x^*$ by programming $H_s$ on randomly sampled $(c_i, s_i)$ (with $I = [r_\pi]PK_\pi = [x_\pi r_\pi]B$ computable directly from $PK_\pi$ and $r_\pi$!).
3. Rewinding $\mathcal{A}$ at the gap index $\pi$ of the closed challenge ring yields two transcripts sharing $(L_\pi, R_\pi)$ with $c_\pi \ne c'_\pi$ and $[s_\pi - s'_\pi]B = [c'_\pi - c_\pi]PK_\pi$, extracting $x_\pi = (s_\pi - s'_\pi)(c'_\pi - c_\pi)^{-1} \pmod \ell$.
4. For linkability: any valid ring closure enforces $\log_B(PK_\pi) = \log_{H_{\text{idx}}(PK_\pi, \text{scope})}(I)$ at the extracted index $\pi$. By duplicate-free ring validation (`validate_ring`), the $k$ corrupted members determine at most $k$ valid key images $\{[x_j]H_{\text{idx}}(PK_j, \text{scope})\}_{j=1}^k$, so a $(k+1)$-th distinct valid $I$ extracts the discrete log of an uncorrupted key. $\square$

## 3. Theorem 3.2 (Signer Anonymity & Cross-Scope Unlinkability under DDH)

**Statement**: Under the Decisional Diffie-Hellman (DDH) assumption in $\mathbb{G}$ and the Random Oracle Model:
1. Within a single `scope`, `(I, c_0, s_0, ..., s_{n-1})` reveals no information beyond $I = [x_\pi]H_{\text{idx}}(PK_\pi, \text{scope})$.
2. Across two distinct scopes $\text{scope}_1 \ne \text{scope}_2$, the tuple $(PK_\pi, I_1, I_2)$ where $I_b = [x_\pi]H_{\text{idx}}(PK_\pi, \text{scope}_b)$ is computationally indistinguishable from $(PK_\pi, U_1, U_2)$ for independent uniform $U_1, U_2 \xleftarrow{\$} \mathbb{G} \setminus \{\mathcal{O}\}$.

**Proof Sketch**:
Given DDH tuple $(B, A = [x]B, H = [y]B, Z)$ where $Z = [xy]B$ or uniform, set $PK_\pi = A$, program $H_{\text{idx}}(PK_\pi, \text{scope}^*) = H$, and set $I^* = Z$; simulate the zero-knowledge ring transcript via HVZK programming of $H_s$. Any distinguisher linking $(PK_\pi, \text{scope}_1)$ and $(PK_\pi, \text{scope}_2)$ distinguishes DDH tuples $(B, [x]B, [y_2]B, [xy_2]B)$ from random with identical advantage (up to Elligator 2 uniformity bias $< 2^{-252}$). $\square$
