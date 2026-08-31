
#substitution.py


import string
import random

ALPHABET = string.ascii_uppercase


ENGLISH_FREQ = {
    'E': 12.70, 'T': 9.06, 'A': 8.17, 'O': 7.51, 'I': 6.97, 'N': 6.75,
    'S': 6.33, 'H': 6.09, 'R': 5.99, 'D': 4.25, 'L': 4.03, 'C': 2.78,
    'U': 2.76, 'M': 2.41, 'W': 2.36, 'F': 2.23, 'G': 2.02, 'Y': 1.97,
    'P': 1.93, 'B': 1.49, 'V': 0.98, 'K': 0.77, 'J': 0.15, 'X': 0.15,
    'Q': 0.10, 'Z': 0.07
}


def generate_random_key():
    shuffled = list(ALPHABET)
    random.shuffle(shuffled)
    return ''.join(shuffled)


def validate_key(key):
    key = key.upper()
    if len(key) != 26 or set(key) != set(ALPHABET):
        raise ValueError("Key must be a 26-letter permutation of the alphabet (A-Z each used once).")
    return key


def encrypt(plaintext, key):
    key = validate_key(key)
    mapping = {ALPHABET[i]: key[i] for i in range(26)}
    result = []
    for ch in plaintext:
        if ch.isalpha():
            upper = ch.upper()
            sub = mapping[upper]
            result.append(sub.lower() if ch.islower() else sub)
        else:
            result.append(ch)
    return ''.join(result)


def decrypt(ciphertext, key):
    key = validate_key(key)
    inverse_mapping = {key[i]: ALPHABET[i] for i in range(26)}
    result = []
    for ch in ciphertext:
        if ch.isalpha():
            upper = ch.upper()
            orig = inverse_mapping[upper]
            result.append(orig.lower() if ch.islower() else orig)
        else:
            result.append(ch)
    return ''.join(result)



# Brute Force Attack

def brute_force_caesar(ciphertext):
    results = []
    for shift in range(26):
        shifted_key = ALPHABET[shift:] + ALPHABET[:shift]
        candidate = decrypt(ciphertext, shifted_key)
        results.append((shift, candidate))
    return results


def brute_force_keyspace_info():
    keyspace = 1
    for i in range(1, 27):
        keyspace *= i
    return (f"Full substitution cipher key space = 26! = {keyspace:,} possible keys.\n"
            f"Even at 10 billion keys/sec, exhausting this space would take "
            f"approximately {keyspace / 1e10 / 3600 / 24 / 365:.3e} years.\n"
            f"Hence practical cryptanalysis uses frequency analysis instead.")



# Frequency Analysis Attack

def compute_letter_frequency(text):
    text = text.upper()
    letters_only = [ch for ch in text if ch.isalpha()]
    total = len(letters_only)
    freq = {letter: 0 for letter in ALPHABET}
    for ch in letters_only:
        freq[ch] += 1
    if total > 0:
        freq = {k: (v / total) * 100 for k, v in freq.items()}
    return freq, total


def frequency_analysis(ciphertext):
    
    cipher_freq, total_letters = compute_letter_frequency(ciphertext)

    cipher_sorted = sorted(cipher_freq.items(), key=lambda x: (-x[1], x[0]))
    english_sorted = sorted(ENGLISH_FREQ.items(), key=lambda x: (-x[1], x[0]))

    
    guessed_cipher_to_plain = {}
    for (cipher_letter, _), (plain_letter, _) in zip(cipher_sorted, english_sorted):
        guessed_cipher_to_plain[cipher_letter] = plain_letter

    
    plain_to_cipher = {v: k for k, v in guessed_cipher_to_plain.items()}
    # Fill any letters that didn't get mapped 
    unused_cipher_letters = [c for c in ALPHABET if c not in plain_to_cipher.values()]
    for p in ALPHABET:
        if p not in plain_to_cipher:
            plain_to_cipher[p] = unused_cipher_letters.pop(0)

    guessed_key = ''.join(plain_to_cipher[p] for p in ALPHABET)
    guessed_plaintext = decrypt(ciphertext, guessed_key)

    return {
        'total_letters_analyzed': total_letters,
        'cipher_frequencies': dict(cipher_sorted),
        'guessed_key': guessed_key,
        'guessed_plaintext': guessed_plaintext,
        'note': ("This is a statistical best-guess mapping based purely on single-letter ")
    }


if __name__ == "__main__":
    # Simple self-test
    key = "QWERTYUIOPASDFGHJKLZXCVBNM"
    pt = "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG"
    ct = encrypt(pt, key)
    print("Plaintext :", pt)
    print("Key       :", key)
    print("Ciphertext:", ct)
    print("Decrypted :", decrypt(ct, key))
    print()
    print(brute_force_keyspace_info())
    print()
    fa = frequency_analysis(ct)
    print("Guessed plaintext:", fa['guessed_plaintext'])

