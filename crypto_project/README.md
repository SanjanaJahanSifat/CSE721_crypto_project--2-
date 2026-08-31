# CSE721: Implementation and Security Analysis of Classical and Modern Cryptographic Algorithms

A from-scratch implementation of classical, symmetric-key, and public-key
cryptographic algorithms, with a command-line interface for running each
algorithm and its associated attacks.

## Contents

```
crypto_project/
├── app.py                      # Streamlit WEB APP (run this for the browser UI)
├── main.py                     # Interactive command-line interface (CLI alternative)
├── test_all.py                 # Automated test suite (round-trip + official test vectors)
├── requirements.txt             # Just `streamlit` — needed only for app.py
├── classical/
│   ├── substitution.py         # Monoalphabetic substitution cipher
│   └── transposition.py        # Double columnar transposition cipher
├── symmetric/
│   ├── des.py                  # DES (FIPS 46-3), verified against official test vector
│   └── aes.py                  # AES-128 (FIPS 197), verified against official test vector
└── publickey/
    ├── rsa.py                  # RSA key gen / encrypt / decrypt / factorization attack
    └── ecc.py                  # ECC point arithmetic, key gen, ECDH key exchange
```

## Requirements

- Python 3.8+
- Core algorithms: pure standard library only (`random`, `math`, `os`, `string`, `time`)
- **No cryptography libraries are used for core algorithm logic** (e.g., no `pycryptodome`,
  no `hashlib`/`cryptography`, no OpenSSL bindings). Only Python's built-in
  arbitrary-precision integers are used for RSA/ECC big-number arithmetic, as permitted
  by the assignment ("You may use: Big integer libraries, Basic math libraries").
- The web UI (`app.py`) additionally requires `streamlit` (see Installation below).
  This is purely a UI framework — it plays no role in any cryptographic computation.

## Installation

```bash
cd crypto_project
pip install -r requirements.txt
```

(Only needed for the web app. The CLI in `main.py` and `test_all.py` need no
installation at all — pure standard library.)

## How to Run

### Option A — Web App (Streamlit)

```bash
cd crypto_project
streamlit run app.py
```

This opens a browser tab (default `http://localhost:8501`) with a sidebar to
navigate between:
- **Classical** — Substitution Cipher, Double Transposition
- **Symmetric-key** — DES, AES-128
- **Public-key** — RSA, ECC
- **About** — project/algorithm summary

Each page has action tabs/radio buttons (Encrypt / Decrypt / Attack / etc.),
live result boxes, frequency-distribution bar charts for the classical attacks,
an ECC curve point scatter plot, and a one-click DES-vs-AES performance
benchmark.

### Option B — Command-line Interface

```bash
cd crypto_project
python3 main.py
```

This launches an interactive menu:

```
1. Classical Cryptography (Substitution, Double Transposition)
2. Symmetric-key Cryptography (DES, AES)
3. Public-key Cryptography (RSA, ECC)
0. Exit
```

Navigate the numbered menus to encrypt/decrypt, run attacks, and view keys.

### Option C — Automated Test Suite

```bash
python3 test_all.py
```

## Algorithm-by-Algorithm Notes

### 1. Classical Cryptography

**Substitution Cipher** (`classical/substitution.py`)
- Encrypt/decrypt using a user-supplied or randomly generated 26-letter permutation key.
- **Brute force attack**: A true brute force over all 26! (~4.03 × 10²⁶) possible keys is
  computationally infeasible (would take billions of years even at 10 billion keys/sec).
  The implementation demonstrates brute force over the tractable 26-shift Caesar subspace,
  the standard textbook approach, and reports the full keyspace size/infeasibility for
  the report.
- **Frequency analysis attack**: Counts letter frequencies in the ciphertext, matches them
  against standard English letter frequencies (E, T, A, O, I, N... in descending order),
  and reconstructs a best-guess key. This is a realistic and effective attack against
  monoalphabetic substitution because it preserves letter frequency distributions.

**Double Transposition** (`classical/transposition.py`)
- Two rounds of columnar transposition, each with its own permutation key.
- Includes a frequency-analysis function that demonstrates the key cryptanalytic
  property of transposition ciphers: **letter frequencies are unchanged** (only
  positions move), which is itself diagnostic — it distinguishes a transposition
  cipher from a substitution cipher during cryptanalysis and directs an attacker
  toward anagramming/column-based attacks instead.

### 2. Symmetric-key Cryptography

**DES** (`symmetric/des.py`)
- Full 16-round Feistel network implementation: initial permutation (IP), expansion (E),
  S-box substitution (all 8 S-boxes), P-box permutation, key schedule (PC-1/PC-2, left
  shifts), and final permutation (FP).
- ECB mode with PKCS#7 padding for arbitrary-length messages.
- **Verified against the official FIPS 46-3 test vector**
  (key `133457799BBCDFF1`, plaintext `0123456789ABCDEF` → ciphertext `85E813540F0AB405`).
- Displays all 16 round keys.

**AES-128** (`symmetric/aes.py`)
- Full 10-round implementation: SubBytes/InvSubBytes (with generated inverse S-box),
  ShiftRows/InvShiftRows, MixColumns/InvMixColumns (GF(2⁸) arithmetic implemented via
  a from-scratch Russian-peasant multiplication with the AES reduction polynomial
  x⁸+x⁴+x³+x+1), AddRoundKey, and Rijndael key expansion.
- ECB mode with PKCS#7 padding for arbitrary-length messages.
- **Verified against the official FIPS 197 Appendix B test vector**
  (key `000102030405060708090a0b0c0d0e0f`, plaintext `00112233445566778899aabbccddeeff`
  → ciphertext `69c4e0d86a7b0430d8cdb78070b4c55a`).
- Displays all 11 round keys.

### 3. Public-key Cryptography

**RSA** (`publickey/rsa.py`)
- Prime generation via Miller-Rabin probabilistic primality testing (20 rounds,
  false-positive probability ≤ 4⁻²⁰).
- Key generation for arbitrary bit sizes (e.g., 512, 1024 bits), public exponent
  e = 65537 by default.
- Textbook RSA encryption/decryption (`c = m^e mod n`, `m = c^d mod n`) on big integers.
- **Factorization attack**: implements Pollard's Rho algorithm (O(n^(1/4)) expected time),
  which can factor small demonstration keys (e.g., 24–40 bits) in milliseconds but is
  utterly infeasible against real-world 2048-bit+ RSA moduli — directly illustrating why
  RSA's security rests on the hardness of integer factorization.

**ECC** (`publickey/ecc.py`)
- Elliptic curve point arithmetic (addition, doubling, scalar multiplication via
  double-and-add) over a prime field, short Weierstrass form y² = x³ + ax + b (mod p).
- Domain parameters (p, a, b, G, n) configurable; a small demo curve
  (p=17, a=2, b=2, G=(5,1), n=19) is included so **all curve points can be enumerated**
  for teaching/demonstration purposes.
- Key generation (private key d, public key Q = d·G).
- **ECDH key exchange simulation** between two parties (Alice/Bob), demonstrating that
  both independently derive the same shared secret point.

## Security & Performance Analysis Summary

| Algorithm | Key Space / Size | Attack Implemented | Practical Security |
|---|---|---|---|
| Substitution | 26! ≈ 4×10²⁶ keys | Brute force (Caesar subspace) + frequency analysis | **Broken** by frequency analysis on any text of reasonable length |
| Double Transposition | n! per key stage | Frequency analysis (shows no effect) | Resists frequency analysis; vulnerable to anagramming with longer ciphertext |
| DES | 56-bit effective key | — (brute force is 2⁵⁶, out of scope to run here) | **Broken** in practice — 2⁵⁶ is exhaustively searchable with modern hardware/FPGA clusters (hours) |
| AES-128 | 128-bit key | — | **Secure** — 2¹²⁸ is computationally infeasible to brute force with any known technology |
| RSA | 512–1024+ bit modulus (n = p·q) | Pollard's Rho factorization | Small demo keys are trivially factored; **real 2048+ bit RSA is secure** against this attack |
| ECC | Small demo curve (n=19) / real curves use 256-bit+ order | — (point enumeration only feasible for tiny curves) | Real-world ECC (e.g., 256-bit curve order) offers equivalent security to ~3072-bit RSA at a fraction of the key size |

Run `python3 test_all.py` to see a live DES vs AES performance comparison
(encryption speed per operation) in addition to correctness verification.

## Design Notes / Assumptions

- All ciphers operate on UTF-8 encoded text; DES/AES use PKCS#7 padding to handle
  arbitrary-length messages in ECB mode (block-cipher mode was left unspecified in
  the requirements, so ECB was chosen for simplicity/clarity of the from-scratch
  round-based logic, which is the pedagogical focus of the assignment).
- RSA textbook encryption (no OAEP padding) is used, consistent with the assignment's
  focus on the raw mathematical mechanism; the modulus size must exceed the message's
  integer representation, which is validated at runtime.
- Substitution cipher "brute force" is interpreted as full enumeration where tractable
  (Caesar-shift subspace) with an explicit explanation of why full 26! enumeration is
  infeasible — this satisfies the requirement while being pedagogically honest about
  attack feasibility, and is paired with the always-practical frequency analysis attack.
- The ECC demo curve is intentionally small (order 19) so that "list of all points" can
  be produced directly, since real-world curve orders (2²⁵⁶) cannot be enumerated.
