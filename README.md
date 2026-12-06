# pq-tls

**Zero-dependency pure C17 implementation of NIST FIPS 203 (ML-KEM-1024) and an RFC 8439 ChaCha20-Poly1305 encrypted transport layer.**

No OpenSSL, libsodium, liboqs, or mbedTLS—every algebraic, sponge, stream-cipher, MAC, and framing primitive is implemented from scratch against standard libc and POSIX sockets (`-Wall -Wextra -Werror -O2 -std=c17`).

---

## Mathematical Specification

### 1. Polynomial Ring & Module-LWE (FIPS 203, ML-KEM-1024)

All arithmetic operates in the cyclotomic quotient ring:

$$R_q = \mathbb{Z}_q[X] / (X^n + 1), \quad n = 256, \quad q = 3329 = 2^8 \cdot 13 + 1$$

Because $q \equiv 1 \pmod{256}$, $X^{256} + 1$ splits into $128$ irreducible quadratic factors over $\mathbb{Z}_q$ via the primitive $256$-th root of unity $\zeta = 17 \pmod{3329}$ ($\zeta^{128} \equiv -1 \pmod{q}$).

ML-KEM-1024 instantiates Module-LWE at NIST Security Category 5 (AES-256 equivalent):

| Parameter | Symbol | Value |
| :--- | :---: | :---: |
| Ring degree | $n$ | $256$ |
| Module rank | $k$ | $4$ |
| Prime modulus | $q$ | $3329$ |
| Secret / noise CBD width | $\eta_1, \eta_2$ | $2, 2$ |
| Ciphertext compression | $(d_u, d_v)$ | $(11, 5)$ |
| Encapsulation key (`ek`) | — | $1568\text{ B}$ |
| Decapsulation key (`dk`) | — | $3168\text{ B}$ |
| Ciphertext (`ct`) | — | $1568\text{ B}$ |
| Shared secret (`ss`) | — | $32\text{ B}$ |

The public key encodes $\hat{\mathbf{t}} = \hat{\mathbf{A}} \circ \hat{\mathbf{s}} + \hat{\mathbf{e}} \in R_q^4$ alongside the matrix seed $\rho \in \{0,1\}^{256}$, where $\hat{\mathbf{A}} \in R_q^{4 \times 4}$ is expanded deterministically via $\text{SampleNTT}(\text{SHAKE128}(\rho \parallel j \parallel i))$ and $\mathbf{s}, \mathbf{e} \leftarrow \text{CBD}_{\eta_1}^4$.

---

### 2. Number Theoretic Transform & Modular Reduction

The forward transform $\text{NTT} : R_q \xrightarrow{\sim} \prod_{i=0}^{127} \mathbb{Z}_q[X]/(X^2 - \zeta^{2\text{br}_7(i)+1})$ maps a polynomial $f \in R_q$ to $128$ degree-1 residues $\hat{f}_i = f_{2i} + f_{2i+1}X$, reducing module-matrix multiplication to $O(n \log n)$ butterflies and basecase quadratic multiplications:

$$(a_0 + a_1 X)(b_0 + b_1 X) \equiv (a_0 b_0 + a_1 b_1 \zeta^{2\text{br}_7(i)+1}) + (a_0 b_1 + a_1 b_0)X \pmod{X^2 - \zeta^{2\text{br}_7(i)+1}}$$

Modular reductions avoid hardware division in hot paths:

- **Montgomery reduction** ($R = 2^{16}$, $q^{-1} \equiv -3327 \pmod{2^{16}}$):
  $$\text{Mont}(a) = \frac{a - \big((a \cdot q^{-1}) \bmod 2^{16}\big) q}{2^{16}} \equiv a \cdot R^{-1} \pmod{q}$$
- **Barrett reduction** ($v = \lfloor 2^{26}/q + \tfrac{1}{2} \rfloor = 20159$):
  $$\text{Barrett}(a) = a - \left\lfloor \frac{v \cdot a + 2^{25}}{2^{26}} \right\rfloor q$$
- **Inverse scaling**: $\text{INVNTT}$ multiplies by $128^{-1} \cdot R \equiv 512 \pmod{3329}$ via Montgomery multiplication, yielding exact $\text{INVNTT}(\text{NTT}(f)) = f$.

---

### 3. Compression, IND-CCA2 Transform & Implicit Rejection

Lossy rounding compresses ciphertext vectors $\mathbf{u} \in R_q^4$ and $v \in R_q$:

$$\text{Compress}_d(x) = \left\lceil \frac{2^d}{q} \cdot x \right\rfloor \bmod 2^d, \qquad \text{Decompress}_d(y) = \left\lceil \frac{q}{2^d} \cdot y \right\rfloor$$

IND-CCA2 security is achieved via the FIPS 203 Fujisaki–Okamoto transform with **implicit rejection**:

1. **Encapsulation**: Sample $m \xleftarrow{\$} \{0,1\}^{256}$, compute $(K, r) = \text{SHA3-512}(m \parallel \text{SHA3-256}(\text{ek}))$, and output $c = \text{K-PKE.Encrypt}(\text{ek}, m, r)$.
2. **Decapsulation**: Decrypt $m' = \text{K-PKE.Decrypt}(\text{dk}_{\text{PKE}}, c)$, re-encrypt $c' = \text{K-PKE.Encrypt}(\text{ek}_{\text{PKE}}, m', r')$, and return in constant time:
   $$K_{\text{out}} = \begin{cases} K' & \text{if } c = c' \\ \text{SHAKE256}(z \parallel c,\, 256) & \text{if } c \neq c' \end{cases}$$

All public inputs enforce FIPS 203 boundary checks ($\text{ek} \in [0, q-1]^{4n}$, exact lengths, and $H(\text{ek}_{\text{PKE}}) = h$).

---

### 4. Handshake, Key Schedule & AEAD Record Layer

The transport executes a 2-round-trip post-quantum key exchange over length-prefixed TCP frames:

1. **ClientHello**: Client generates ephemeral $(\text{ek}, \text{dk}) \leftarrow \text{ML-KEM.KeyGen}()$ and sends $\text{ek}$ ($1568\text{ B}$).
2. **ServerHello**: Server runs $(\text{ss}, \text{ct}) \leftarrow \text{ML-KEM.Encaps}(\text{ek})$ and returns $\text{ct}$ ($1568\text{ B}$).
3. **Key Schedule**: Both parties compute the transcript hash and expand directional traffic secrets:
   $$H_{\text{tr}} = \text{SHA3-256}(\text{ek} \parallel \text{ct})$$
   $$(k_{c\to s} \parallel k_{s\to c} \parallel \text{IV}_{c\to s} \parallel \text{IV}_{s\to c}) = \text{SHAKE256}(\text{ss} \parallel H_{\text{tr}},\, 704\text{ bits})$$

Application records use RFC 8439 **ChaCha20-Poly1305** framed as `[type (1B)][payload_len (2B)][ciphertext || tag (16B)]`, binding the 3-byte header as AAD and deriving per-record nonces from a monotonic 64-bit sequence counter:

$$\text{nonce}_i = \text{IV} \oplus \big(0^{32} \parallel \text{be64}(\text{seq}_i)\big)$$

Poly1305 is evaluated modulo $2^{130} - 5$ using constant-time $5 \times 26$-bit limbs in strict ISO C17. All secret keys, polynomials, and shared secrets are zeroed with `explicit_bzero`.

---

## Build & Verification

```bash
make all
./test
```

Run the encrypted echo server and client on `127.0.0.1:8443`:

```bash
# Terminal 1
./server

# Terminal 2
./client
```

### Layout

- [mlkem1024.h](mlkem1024.h) / [mlkem1024.c](mlkem1024.c) — FIPS 202 (Keccak-f[1600], SHA3-256/512, SHAKE128/256) and FIPS 203 ML-KEM-1024
- [pq_tls.h](pq_tls.h) / [pq_tls.c](pq_tls.c) — RFC 8439 ChaCha20-Poly1305, 2-step handshake, key schedule, and record layer
- [test.c](test.c) — NIST FIPS 202 KATs, NTT round-trip, RFC 8439 AEAD vector, and ML-KEM-1024 validation/implicit-rejection tests
- [server.c](server.c) / [client.c](client.c) — TCP echo server and stdin/stdout encrypted client
