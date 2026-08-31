
#transposition.py


PAD_CHAR = 'X'


def _validate_key(key):
    if isinstance(key, str):
        key = key.replace(",", " ").split() if " " in key or "," in key else list(key)
        key = [int(k) for k in key]
    key = list(key)
    n = len(key)
    if sorted(key) != list(range(1, n + 1)):
        raise ValueError(f"Key must be a permutation of 1..{n} (got {key}).")
    return key


def _single_transpose_encrypt(text, key):
    key = _validate_key(key)
    ncols = len(key)
    padded = text
    while len(padded) % ncols != 0:
        padded += PAD_CHAR

    nrows = len(padded) // ncols
    # Build grid row by row
    grid = [padded[r * ncols:(r + 1) * ncols] for r in range(nrows)]

    # Read columns out in the order specified by key
    col_order = sorted(range(ncols), key=lambda c: key[c])
    ciphertext_chars = []
    for col in col_order:
        for row in grid:
            ciphertext_chars.append(row[col])
    return ''.join(ciphertext_chars)


def _single_transpose_decrypt(ciphertext, key):
    key = _validate_key(key)
    ncols = len(key)
    nrows = len(ciphertext) // ncols
    if nrows * ncols != len(ciphertext):
        raise ValueError("Ciphertext length is not compatible with key length.")

    col_order = sorted(range(ncols), key=lambda c: key[c])

    # reconstruct columns in the order they were read
    columns = {}
    idx = 0
    for col in col_order:
        columns[col] = ciphertext[idx: idx + nrows]
        idx += nrows

    # Rebuild grid row by row from columns
    grid = []
    for r in range(nrows):
        row_chars = [columns[c][r] for c in range(ncols)]
        grid.append(''.join(row_chars))

    return ''.join(grid)


def encrypt(plaintext, key1, key2):
    first_pass = _single_transpose_encrypt(plaintext, key1)
    second_pass = _single_transpose_encrypt(first_pass, key2)
    return second_pass


def decrypt(ciphertext, key1, key2):
    first_undo = _single_transpose_decrypt(ciphertext, key2)
    original = _single_transpose_decrypt(first_undo, key1)
    return original



# Frequency analysis 

def frequency_analysis(ciphertext):
    from collections import Counter
    text = ''.join(ch.upper() for ch in ciphertext if ch.isalpha())
    total = len(text)
    counts = Counter(text)
    freq = {letter: (counts.get(letter, 0) / total * 100 if total else 0)
            for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}
    sorted_freq = dict(sorted(freq.items(), key=lambda x: -x[1]))
    return {
        'total_letters': total,
        'frequencies': sorted_freq,
        'note': ("Letter frequencies match ordinary English distribution because "
                 "transposition ciphers permute character positions without changing "
                 "character identity. This is the classic signature that distinguishes "
                 "a transposition cipher from a substitution cipher during cryptanalysis.")
    }


if __name__ == "__main__":
    pt = "ATTACKATDAWNXX"
    k1 = [3, 1, 4, 2]
    k2 = [2, 4, 1, 3]
    ct = encrypt(pt, k1, k2)
    print("Plaintext :", pt)
    print("Ciphertext:", ct)
    print("Decrypted :", decrypt(ct, k1, k2))
