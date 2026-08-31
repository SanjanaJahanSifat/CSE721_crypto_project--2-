"""
app.py


"""

import time
import streamlit as st

from classical import substitution, transposition
from symmetric import des, aes
from publickey import rsa, ecc


# Page config & light styling

st.set_page_config(
    page_title="CSE721 · Cryptography Lab",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
    :root {
        --accent: #4f8cff;
    }
    .main .block-container {
        padding-top: 2rem;
        max-width: 1100px;
    }
    h1, h2, h3 {
        font-family: 'Georgia', 'Times New Roman', serif;
    }
    .algo-badge {
        display: inline-block;
        padding: 0.15rem 0.65rem;
        border-radius: 999px;
        background: rgba(79, 140, 255, 0.12);
        color: #4f8cff;
        font-size: 0.75rem;
        font-weight: 600;
        letter-spacing: 0.03em;
        text-transform: uppercase;
        margin-bottom: 0.6rem;
    }
    .result-box {
        background: rgba(120, 120, 120, 0.07);
        border-left: 3px solid #4f8cff;
        border-radius: 6px;
        padding: 0.9rem 1.1rem;
        margin: 0.6rem 0;
        font-family: 'SFMono-Regular', Consolas, monospace;
        word-break: break-all;
    }
    .stTabs [data-baseweb="tab-list"] {
        gap: 4px;
    }
    footer {visibility: hidden;}
</style>
""", unsafe_allow_html=True)


def result_box(label, value):
    st.markdown(f"**{label}**")
    st.markdown(f"<div class='result-box'>{value}</div>", unsafe_allow_html=True)


def badge(text):
    st.markdown(f"<span class='algo-badge'>{text}</span>", unsafe_allow_html=True)



# Sidebar navigation

st.sidebar.title("🔐 Cryptography Lab")
st.sidebar.caption("CSE721 · Implementation & Security Analysis")

category = st.sidebar.radio(
    "Category",
    ["🏛️ Classical", "🔑 Symmetric-key", "🌐 Public-key", "ℹ️ About"],
)

st.sidebar.markdown("---")
st.sidebar.caption(
    "All algorithms are implemented from scratch — no crypto libraries "
    "are used for core operations. DES and AES are verified against "
    "official FIPS test vectors."
)


# CLASSICAL CRYPTOGRAPHY

if category == "🏛️ Classical":
    st.title("Classical Cryptography")
    algo = st.tabs(["Substitution Cipher", "Double Transposition"])

    # Substitution Cipher 
    with algo[0]:
        badge("Monoalphabetic Substitution")
        st.write(
            "Encrypts by mapping each letter of the alphabet to another letter "
            "via a 26-letter permutation key."
        )
        mode = st.radio(
            "Action", ["Encrypt", "Decrypt", "Brute Force Attack", "Frequency Analysis Attack"],
            horizontal=True, key="sub_mode"
        )

        if mode == "Encrypt":
            col1, col2 = st.columns([2, 1])
            with col1:
                pt = st.text_area("Plaintext", "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG", key="sub_enc_pt")
            with col2:
                use_random = st.checkbox("Use random key", value=True, key="sub_enc_random")
                key = "" if use_random else st.text_input("26-letter key", max_chars=26, key="sub_enc_key")
            if st.button("Encrypt", key="sub_enc_btn"):
                try:
                    if use_random or not key:
                        key = substitution.generate_random_key()
                    ct = substitution.encrypt(pt, key)
                    result_box("Key used", key)
                    result_box("Ciphertext", ct)
                except ValueError as e:
                    st.error(str(e))

        elif mode == "Decrypt":
            col1, col2 = st.columns([2, 1])
            with col1:
                ct = st.text_area("Ciphertext", key="sub_dec_ct")
            with col2:
                key = st.text_input("26-letter key", max_chars=26, key="sub_dec_key")
            if st.button("Decrypt", key="sub_dec_btn"):
                try:
                    pt = substitution.decrypt(ct, key)
                    result_box("Plaintext", pt)
                except ValueError as e:
                    st.error(str(e))

        elif mode == "Brute Force Attack":
            ct = st.text_area("Ciphertext to attack", "ZIT JXOEA WKGVF YGB PXDHL GCTK ZIT SQMN RGU", key="sub_bf_ct")
            if st.button("Run Brute Force", key="sub_bf_btn"):
                st.info(substitution.brute_force_keyspace_info())
                st.write("Showing all 26 Caesar-shift candidates (tractable subspace):")
                results = substitution.brute_force_caesar(ct)
                st.dataframe(
                    {"Shift": [r[0] for r in results], "Candidate Plaintext": [r[1] for r in results]},
                    use_container_width=True, hide_index=True
                )

        elif mode == "Frequency Analysis Attack":
            ct = st.text_area("Ciphertext to attack", "ZIT JXOEA WKGVF YGB PXDHL GCTK ZIT SQMN RGU", key="sub_fa_ct")
            if st.button("Run Frequency Analysis", key="sub_fa_btn"):
                result = substitution.frequency_analysis(ct)
                c1, c2 = st.columns(2)
                with c1:
                    result_box("Guessed key", result['guessed_key'])
                    result_box("Guessed plaintext", result['guessed_plaintext'])
                with c2:
                    freqs = {k: v for k, v in result['cipher_frequencies'].items() if v > 0}
                    st.bar_chart(freqs)
                st.caption(result['note'])

    # Double Transposition 
    with algo[1]:
        badge("Double Columnar Transposition")
        st.write(
            "Writes plaintext into a grid and permutes columns twice, "
            "using two independent numeric keys (e.g. `3 1 4 2`)."
        )
        mode = st.radio("Action", ["Encrypt", "Decrypt", "Frequency Analysis (demo)"],
                         horizontal=True, key="trans_mode")

        if mode == "Encrypt":
            pt = st.text_input("Plaintext (spaces removed automatically)", "ATTACKATDAWN", key="trans_enc_pt")
            c1, c2 = st.columns(2)
            with c1:
                k1 = st.text_input("First permutation key", "3 1 4 2", key="trans_enc_k1")
            with c2:
                k2 = st.text_input("Second permutation key", "2 4 1 3", key="trans_enc_k2")
            if st.button("Encrypt", key="trans_enc_btn"):
                try:
                    ct = transposition.encrypt(pt.replace(" ", ""), k1, k2)
                    result_box("Ciphertext", ct)
                except ValueError as e:
                    st.error(str(e))

        elif mode == "Decrypt":
            ct = st.text_input("Ciphertext", key="trans_dec_ct")
            c1, c2 = st.columns(2)
            with c1:
                k1 = st.text_input("First permutation key used", "3 1 4 2", key="trans_dec_k1")
            with c2:
                k2 = st.text_input("Second permutation key used", "2 4 1 3", key="trans_dec_k2")
            if st.button("Decrypt", key="trans_dec_btn"):
                try:
                    pt = transposition.decrypt(ct, k1, k2)
                    result_box("Plaintext (may include 'X' padding)", pt)
                except ValueError as e:
                    st.error(str(e))

        elif mode == "Frequency Analysis (demo)":
            ct = st.text_input("Ciphertext", "ANDWTAATXXXXKTCA", key="trans_fa_ct")
            if st.button("Analyze", key="trans_fa_btn"):
                result = transposition.frequency_analysis(ct)
                freqs = {k: v for k, v in result['frequencies'].items() if v > 0}
                st.bar_chart(freqs)
                st.caption(result['note'])


# SYMMETRIC-KEY CRYPTOGRAPHY

elif category == "🔑 Symmetric-key":
    st.title("Symmetric-key Cryptography")
    algo = st.tabs(["DES", "AES-128"])

    # DES 
    with algo[0]:
        badge("DES · FIPS 46-3 verified")
        mode = st.radio("Action", ["Encrypt", "Decrypt"], horizontal=True, key="des_mode")

        if mode == "Encrypt":
            pt = st.text_area("Plaintext", "HELLO DES ENCRYPTION TEST", key="des_enc_pt")
            if st.button("Generate Key & Encrypt", key="des_enc_btn"):
                key = des.generate_key()
                ct = des.encrypt(pt, key)
                result_box("Auto-generated key (hex)", key.hex())
                result_box("Ciphertext (hex)", ct.hex())
                with st.expander("Show all 16 round keys"):
                    for i, rk in enumerate(des.get_all_round_keys_hex(key), 1):
                        st.text(f"K{i:2}: {rk}")
                st.warning("Save the key above — you'll need it to decrypt!")

        elif mode == "Decrypt":
            ct_hex = st.text_input("Ciphertext (hex)", key="des_dec_ct")
            key_hex = st.text_input("Key (hex, 16 hex chars = 8 bytes)", key="des_dec_key")
            if st.button("Decrypt", key="des_dec_btn"):
                try:
                    pt = des.decrypt(bytes.fromhex(ct_hex), bytes.fromhex(key_hex))
                    result_box("Decrypted plaintext", pt)
                except Exception as e:
                    st.error(f"Error: {e}")

    # AES 
    with algo[1]:
        badge("AES-128 · FIPS 197 verified")
        mode = st.radio("Action", ["Encrypt", "Decrypt"], horizontal=True, key="aes_mode")

        if mode == "Encrypt":
            pt = st.text_area("Plaintext", "HELLO AES ENCRYPTION TEST", key="aes_enc_pt")
            if st.button("Generate Key & Encrypt", key="aes_enc_btn"):
                key = aes.generate_key()
                ct = aes.encrypt(pt, key)
                result_box("Auto-generated key (hex)", key.hex())
                result_box("Ciphertext (hex)", ct.hex())
                with st.expander("Show all 11 round keys"):
                    for i, rk in enumerate(aes.get_all_round_keys_hex(key)):
                        st.text(f"Round {i:2}: {rk}")
                st.warning("Save the key above — you'll need it to decrypt!")

        elif mode == "Decrypt":
            ct_hex = st.text_input("Ciphertext (hex)", key="aes_dec_ct")
            key_hex = st.text_input("Key (hex, 32 hex chars = 16 bytes)", key="aes_dec_key")
            if st.button("Decrypt", key="aes_dec_btn"):
                try:
                    pt = aes.decrypt(bytes.fromhex(ct_hex), bytes.fromhex(key_hex))
                    result_box("Decrypted plaintext", pt)
                except Exception as e:
                    st.error(f"Error: {e}")

    


# PUBLIC-KEY CRYPTOGRAPHY

elif category == "🌐 Public-key":
    st.title("Public-key Cryptography")
    algo = st.tabs(["RSA", "ECC"])

    # RSA 
    with algo[0]:
        badge("RSA")
        mode = st.radio(
            "Action", ["Generate Keys", "Encrypt", "Decrypt", "Factorization Attack"],
            horizontal=True, key="rsa_mode"
        )

        if mode == "Generate Keys":
            bits = st.select_slider("Key size (bits)", options=[256, 512, 768, 1024], value=512, key="rsa_gen_bits")
            if st.button("Generate Key Pair", key="rsa_gen_btn"):
                with st.spinner(f"Generating {bits}-bit RSA key pair..."):
                    t0 = time.time()
                    pub, priv, p, q = rsa.generate_keypair(bits=bits)
                    elapsed = time.time() - t0
                st.success(f"Generated in {elapsed:.2f}s")
                c1, c2 = st.columns(2)
                with c1:
                    result_box("Prime p", p)
                    result_box("Public key (e, n)", f"e = {pub[0]}<br>n = {pub[1]}")
                with c2:
                    result_box("Prime q", q)
                    result_box("Private key (d, n)", f"d = {priv[0]}<br>n = {priv[1]}")

        elif mode == "Encrypt":
            pt = st.text_input("Plaintext message", "HELLO", key="rsa_enc_pt")
            c1, c2 = st.columns(2)
            with c1:
                e = st.text_input("Public exponent e", "65537", key="rsa_enc_e")
            with c2:
                n = st.text_area("Modulus n", key="rsa_enc_n")
            if st.button("Encrypt", key="rsa_enc_btn"):
                try:
                    ct = rsa.encrypt(pt, (int(e), int(n)))
                    result_box("Ciphertext (integer)", ct)
                    result_box("Ciphertext (hex)", hex(ct))
                except (ValueError, Exception) as err:
                    st.error(f"Error: {err}")

        elif mode == "Decrypt":
            ct = st.text_area("Ciphertext (integer)", key="rsa_dec_ct")
            c1, c2 = st.columns(2)
            with c1:
                d = st.text_area("Private exponent d", key="rsa_dec_d")
            with c2:
                n = st.text_area("Modulus n", key="rsa_dec_n")
            if st.button("Decrypt", key="rsa_dec_btn"):
                try:
                    pt = rsa.decrypt(int(ct), (int(d), int(n)))
                    result_box("Decrypted message", pt)
                except Exception as err:
                    st.error(f"Error: {err}")

        elif mode == "Factorization Attack":
            st.caption(
                "Demonstrates Pollard's Rho factorization against an intentionally "
                "small/weak RSA key. Real 2048+ bit RSA is infeasible to factor this way."
            )
            bits = st.select_slider("Demo key size (bits)", options=[16, 20, 24, 28, 32, 36, 40], value=32, key="rsa_attack_bits")
            if st.button("Generate Weak Key & Attack", key="rsa_attack_btn"):
                with st.spinner("Generating weak key..."):
                    pub, priv, p, q = rsa.generate_keypair(bits=bits)
                result_box("Public key (e, n)", f"e = {pub[0]}<br>n = {pub[1]}")
                st.caption(f"(Actual private key for reference: d = {priv[0]})")
                with st.spinner("Running Pollard's Rho factorization attack..."):
                    t0 = time.time()
                    result = rsa.demonstrate_factorization_attack(pub)
                    elapsed = time.time() - t0
                if result['success']:
                    st.success(f"Factored in {elapsed:.4f}s")
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Recovered p", result['p'])
                    c2.metric("Recovered q", result['q'])
                    c3.metric("Recovered d", result['recovered_private_exponent'])
                else:
                    st.warning(result['message'])
                st.caption(result['message'])

    # ECC 
    with algo[1]:
        badge("ECC · Elliptic Curve Cryptography")
        curve = ecc.demo_curve()
        mode = st.radio(
            "Action", ["Domain Parameters & All Points", "Generate Key Pair", "ECDH Key Exchange"],
            horizontal=True, key="ecc_mode"
        )

        st.caption(
            f"Demo curve: y² = x³ + {curve.a}x + {curve.b} (mod {curve.p}), "
            f"base point G = {curve.g}, order n = {curve.n}"
        )

        if mode == "Domain Parameters & All Points":
            c1, c2 = st.columns(2)
            with c1:
                st.write("**Domain Parameters**")
                st.json({"p": curve.p, "a": curve.a, "b": curve.b, "G": curve.g, "n": curve.n})
            with c2:
                pts = curve.all_points()
                st.write(f"**All {len(pts)} points on the curve**")
                display_pts = [("∞", "point at infinity") if p is None else p for p in pts]
                st.dataframe({"Point": [str(p) for p in display_pts]}, use_container_width=True, hide_index=True)

                xs = [p[0] for p in pts if p is not None]
                ys = [p[1] for p in pts if p is not None]
                st.scatter_chart({"x": xs, "y": ys}, x="x", y="y")

        elif mode == "Generate Key Pair":
            if st.button("Generate Key Pair", key="ecc_gen_btn"):
                d, Q = ecc.generate_keypair(curve)
                result_box("Private key d", d)
                result_box("Public key Q = d·G", Q)

        elif mode == "ECDH Key Exchange":
            if st.button("Simulate Alice & Bob Key Exchange", key="ecc_ecdh_btn"):
                dA, QA = ecc.generate_keypair(curve)
                dB, QB = ecc.generate_keypair(curve)
                shared_A = ecc.ecdh_shared_secret(curve, dA, QB)
                shared_B = ecc.ecdh_shared_secret(curve, dB, QA)

                c1, c2 = st.columns(2)
                with c1:
                    st.write("**Alice**")
                    result_box("Private key a", dA)
                    result_box("Public key Qa = a·G", QA)
                    result_box("Shared secret = a·Qb", shared_A)
                with c2:
                    st.write("**Bob**")
                    result_box("Private key b", dB)
                    result_box("Public key Qb = b·G", QB)
                    result_box("Shared secret = b·Qa", shared_B)

                if shared_A == shared_B:
                    st.success("✅ Both parties derived the SAME shared secret!")
                else:
                    st.error("Shared secrets do not match (unexpected).")


# ABOUT

else:
    st.title("About This Project")
    st.markdown("""
### CSE721: Introduction to Cryptography
**Implementation and Security Analysis of Classical and Modern Cryptographic Algorithms**

This web app is a front-end for cryptographic algorithms implemented **entirely from
scratch** in Python — no external cryptography libraries (e.g. PyCryptodome, OpenSSL
bindings) are used for core algorithm logic. Only Python's built-in arbitrary-precision
integers and standard-library math utilities are used, as permitted by the assignment.

| Category | Algorithms | Attacks Implemented |
|---|---|---|
| Classical | Substitution Cipher, Double Transposition | Brute force, Frequency analysis |
| Symmetric-key | DES, AES-128 | — (round keys & performance shown) |
| Public-key | RSA, ECC (+ ECDH) | Pollard's Rho factorization (RSA) |

**Correctness verification:**
- DES is verified against the official **FIPS 46-3** test vector.
- AES-128 is verified against the official **FIPS 197** Appendix B test vector.

Use the sidebar to navigate between algorithm categories.
    """)
    
