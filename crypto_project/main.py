

import sys
import time

from classical import substitution, transposition
from symmetric import des, aes
from publickey import rsa, ecc


def pause():
    input("\nPress Enter to return to the menu...")


def print_header(title):
    print("\n" + "=" * 70)
    print(title.center(70))
    print("=" * 70)



# 1. Classical Cryptography Menus

def menu_substitution():
    print_header("SUBSTITUTION CIPHER")
    print("1. Encrypt")
    print("2. Decrypt")
    print("3. Brute Force Attack")
    print("4. Frequency Analysis Attack")
    print("5. Generate Random Key")
    print("0. Back")
    choice = input("Choose an option: ").strip()

    if choice == "1":
        pt = input("Enter plaintext: ")
        key = input("Enter 26-letter key (or leave blank for a random key): ").strip()
        if not key:
            key = substitution.generate_random_key()
            print(f"Generated random key: {key}")
        try:
            ct = substitution.encrypt(pt, key)
            print(f"\nCiphertext: {ct}")
        except ValueError as e:
            print("Error:", e)

    elif choice == "2":
        ct = input("Enter ciphertext: ")
        key = input("Enter 26-letter key: ").strip()
        try:
            pt = substitution.decrypt(ct, key)
            print(f"\nPlaintext: {pt}")
        except ValueError as e:
            print("Error:", e)

    elif choice == "3":
        ct = input("Enter ciphertext to attack: ")
        print("\n" + substitution.brute_force_keyspace_info())
        print("\nShowing all 26 Caesar-shift brute force candidates:\n")
        for shift, candidate in substitution.brute_force_caesar(ct):
            print(f"  Shift {shift:2}: {candidate}")

    elif choice == "4":
        ct = input("Enter ciphertext to attack: ")
        result = substitution.frequency_analysis(ct)
        print(f"\nTotal letters analyzed: {result['total_letters_analyzed']}")
        print("\nCipher letter frequencies (descending):")
        for letter, freq in result['cipher_frequencies'].items():
            if freq > 0:
                print(f"  {letter}: {freq:.2f}%")
        print(f"\nGuessed key      : {result['guessed_key']}")
        print(f"Guessed plaintext: {result['guessed_plaintext']}")
        print(f"\nNote: {result['note']}")

    elif choice == "5":
        print("Random key:", substitution.generate_random_key())

    pause()


def menu_transposition():
    print_header("DOUBLE TRANSPOSITION CIPHER")
    print("1. Encrypt")
    print("2. Decrypt")
    print("3. Frequency Analysis (demonstration)")
    print("0. Back")
    choice = input("Choose an option: ").strip()

    if choice == "1":
        pt = input("Enter plaintext (no spaces recommended): ").replace(" ", "")
        k1 = input("Enter first permutation key (e.g. 3 1 4 2): ").strip()
        k2 = input("Enter second permutation key (e.g. 2 4 1 3): ").strip()
        try:
            ct = transposition.encrypt(pt, k1, k2)
            print(f"\nCiphertext: {ct}")
        except ValueError as e:
            print("Error:", e)

    elif choice == "2":
        ct = input("Enter ciphertext: ").strip()
        k1 = input("Enter first permutation key used: ").strip()
        k2 = input("Enter second permutation key used: ").strip()
        try:
            pt = transposition.decrypt(ct, k1, k2)
            print(f"\nPlaintext (may include 'X' padding): {pt}")
        except ValueError as e:
            print("Error:", e)

    elif choice == "3":
        ct = input("Enter ciphertext: ")
        result = transposition.frequency_analysis(ct)
        print(f"\nTotal letters: {result['total_letters']}")
        for letter, freq in result['frequencies'].items():
            if freq > 0:
                print(f"  {letter}: {freq:.2f}%")
        print(f"\nNote: {result['note']}")

    pause()


def menu_classical():
    while True:
        print_header("1. CLASSICAL CRYPTOGRAPHY")
        print("1. Substitution Cipher")
        print("2. Double Transposition")
        print("0. Back to Main Menu")
        choice = input("Choose an option: ").strip()
        if choice == "1":
            menu_substitution()
        elif choice == "2":
            menu_transposition()
        elif choice == "0":
            break



# 2. Symmetric-key Cryptography Menus

def menu_des():
    print_header("DES (Data Encryption Standard)")
    print("1. Encrypt (auto-generates key)")
    print("2. Decrypt (requires hex key)")
    print("0. Back")
    choice = input("Choose an option: ").strip()

    if choice == "1":
        pt = input("Enter plaintext: ")
        key = des.generate_key()
        ct = des.encrypt(pt, key)
        print(f"\nAuto-generated Key (hex): {key.hex()}")
        print(f"Ciphertext (hex): {ct.hex()}")
        print("\nAll 16 round keys (48-bit each):")
        for i, rk in enumerate(des.get_all_round_keys_hex(key), 1):
            print(f"  K{i:2}: {rk}")
        print("\n(Save the key above - you will need it to decrypt!)")

    elif choice == "2":
        ct_hex = input("Enter ciphertext (hex): ").strip()
        key_hex = input("Enter key (hex, 16 hex chars = 8 bytes): ").strip()
        try:
            ct = bytes.fromhex(ct_hex)
            key = bytes.fromhex(key_hex)
            pt = des.decrypt(ct, key)
            print(f"\nDecrypted plaintext: {pt}")
        except Exception as e:
            print("Error:", e)

    pause()


def menu_aes():
    print_header("AES (Advanced Encryption Standard - 128 bit)")
    print("1. Encrypt (auto-generates key)")
    print("2. Decrypt (requires hex key)")
    print("0. Back")
    choice = input("Choose an option: ").strip()

    if choice == "1":
        pt = input("Enter plaintext: ")
        key = aes.generate_key()
        ct = aes.encrypt(pt, key)
        print(f"\nAuto-generated Key (hex): {key.hex()}")
        print(f"Ciphertext (hex): {ct.hex()}")
        print("\nAll 11 round keys (128-bit each):")
        for i, rk in enumerate(aes.get_all_round_keys_hex(key)):
            print(f"  Round {i:2}: {rk}")
        print("\n(Save the key above - you will need it to decrypt!)")

    elif choice == "2":
        ct_hex = input("Enter ciphertext (hex): ").strip()
        key_hex = input("Enter key (hex, 32 hex chars = 16 bytes): ").strip()
        try:
            ct = bytes.fromhex(ct_hex)
            key = bytes.fromhex(key_hex)
            pt = aes.decrypt(ct, key)
            print(f"\nDecrypted plaintext: {pt}")
        except Exception as e:
            print("Error:", e)

    pause()


def menu_symmetric():
    while True:
        print_header("2. SYMMETRIC-KEY CRYPTOGRAPHY")
        print("1. DES")
        print("2. AES")
        print("0. Back to Main Menu")
        choice = input("Choose an option: ").strip()
        if choice == "1":
            menu_des()
        elif choice == "2":
            menu_aes()
        elif choice == "0":
            break



# 3. Public-key Cryptography Menus

def menu_rsa():
    print_header("RSA")
    print("1. Generate Keys")
    print("2. Encrypt")
    print("3. Decrypt")
    print("4. Factorization Attack (demo on small key)")
    print("0. Back")
    choice = input("Choose an option: ").strip()

    if choice == "1":
        bits_in = input("Enter key size in bits (e.g. 512, 1024) [default 512]: ").strip()
        bits = int(bits_in) if bits_in else 512
        print(f"\nGenerating {bits}-bit RSA key pair... (this may take a moment)")
        pub, priv, p, q = rsa.generate_keypair(bits=bits)
        print(f"Prime p = {p}")
        print(f"Prime q = {q}")
        print(f"\nPublic  Key (e, n): {pub}")
        print(f"Private Key (d, n): {priv}")
        print("\n(Save these values - you will need them to encrypt/decrypt!)")

    elif choice == "2":
        pt = input("Enter plaintext message: ")
        e = int(input("Enter public exponent e: ").strip())
        n = int(input("Enter modulus n: ").strip())
        try:
            ct = rsa.encrypt(pt, (e, n))
            print(f"\nCiphertext (integer): {ct}")
            print(f"Ciphertext (hex)    : {hex(ct)}")
        except ValueError as err:
            print("Error:", err)

    elif choice == "3":
        ct = int(input("Enter ciphertext (integer): ").strip())
        d = int(input("Enter private exponent d: ").strip())
        n = int(input("Enter modulus n: ").strip())
        try:
            pt = rsa.decrypt(ct, (d, n))
            print(f"\nDecrypted message: {pt}")
        except Exception as err:
            print("Error:", err)

    elif choice == "4":
        bits_in = input("Enter demo key size in bits (small, e.g. 24-40 recommended) [default 32]: ").strip()
        bits = int(bits_in) if bits_in else 32
        print(f"\nGenerating a {bits}-bit demo RSA key (intentionally small/weak for demonstration)...")
        pub, priv, p, q = rsa.generate_keypair(bits=bits)
        print(f"Public key (e, n) = {pub}")
        print(f"(Actual private key for reference: {priv})")
        print("\nRunning Pollard's Rho factorization attack against n...")
        result = rsa.demonstrate_factorization_attack(pub)
        print(result)

    pause()


def menu_ecc():
    print_header("ECC (Elliptic Curve Cryptography)")
    print("1. Use Demo Curve & Show Domain Parameters + All Points")
    print("2. Generate Key Pair")
    print("3. ECDH Key Exchange Simulation (Alice & Bob)")
    print("0. Back")
    choice = input("Choose an option: ").strip()

    curve = ecc.demo_curve()

    if choice == "1":
        print(f"\nDomain Parameters:")
        print(f"  p (prime modulus) = {curve.p}")
        print(f"  a = {curve.a}, b = {curve.b}")
        print(f"  Curve equation: y^2 = x^3 + {curve.a}x + {curve.b} (mod {curve.p})")
        print(f"  Base point G = {curve.g}")
        print(f"  Order n of G = {curve.n}")
        pts = curve.all_points()
        print(f"\nAll {len(pts)} points on the curve (including point at infinity):")
        for pt in pts:
            print(" ", pt if pt is not None else "O (point at infinity)")

    elif choice == "2":
        d, Q = ecc.generate_keypair(curve)
        print(f"\nPrivate key d = {d}")
        print(f"Public key  Q = d*G = {Q}")

    elif choice == "3":
        print("\nSimulating ECDH key exchange between Alice and Bob using the demo curve...\n")
        dA, QA = ecc.generate_keypair(curve)
        dB, QB = ecc.generate_keypair(curve)
        print(f"Alice: private key a = {dA}, public key QA = a*G = {QA}")
        print(f"Bob  : private key b = {dB}, public key QB = b*G = {QB}")

        shared_A = ecc.ecdh_shared_secret(curve, dA, QB)
        shared_B = ecc.ecdh_shared_secret(curve, dB, QA)

        print(f"\nAlice computes shared secret = a*QB = {shared_A}")
        print(f"Bob   computes shared secret = b*QA = {shared_B}")
        if shared_A == shared_B:
            print("\nSuccess: Both parties derived the SAME shared secret key!")
        else:
            print("\nError: shared secrets do not match.")

    pause()


def menu_publickey():
    while True:
        print_header("3. PUBLIC-KEY CRYPTOGRAPHY")
        print("1. RSA")
        print("2. ECC")
        print("0. Back to Main Menu")
        choice = input("Choose an option: ").strip()
        if choice == "1":
            menu_rsa()
        elif choice == "2":
            menu_ecc()
        elif choice == "0":
            break



# Main Menu

def main():
    while True:
        print_header("CSE721 CRYPTOGRAPHY PROJECT")
        print("Implementation and Security Analysis of Classical and")
        print("Modern Cryptographic Algorithms")
        print("-" * 70)
        print("1. Classical Cryptography (Substitution, Double Transposition)")
        print("2. Symmetric-key Cryptography (DES, AES)")
        print("3. Public-key Cryptography (RSA, ECC)")
        print("0. Exit")
        choice = input("\nChoose a category: ").strip()

        if choice == "1":
            menu_classical()
        elif choice == "2":
            menu_symmetric()
        elif choice == "3":
            menu_publickey()
        elif choice == "0":
            print("\nExiting. Goodbye!")
            sys.exit(0)
        else:
            print("Invalid choice, please try again.")


if __name__ == "__main__":
    main()
