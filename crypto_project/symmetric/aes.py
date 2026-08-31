
#aes.py


import os

Nb = 4   # block size in 32-bit words 
Nk = 4   # key length in 32-bit words 
Nr = 10  # number of rounds 


# S-Box and Inverse S-Box (FIPS 197)

S_BOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
]

INV_S_BOX = [0] * 256
for i, v in enumerate(S_BOX):
    INV_S_BOX[v] = i

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]



def gmul(a, b):
    
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi_bit_set = a & 0x80
        a = (a << 1) & 0xFF
        if hi_bit_set:
            a ^= 0x1B
        b >>= 1
    return p



# Key expansion

def sub_word(word):
    return [S_BOX[b] for b in word]


def rot_word(word):
    return word[1:] + word[:1]


def key_expansion(key_bytes):
    key_symbols = list(key_bytes)
    w = [key_symbols[4 * i:4 * i + 4] for i in range(Nk)]

    for i in range(Nk, Nb * (Nr + 1)):
        temp = list(w[i - 1])
        if i % Nk == 0:
            temp = sub_word(rot_word(temp))
            temp[0] ^= RCON[i // Nk - 1]
        w.append([w[i - Nk][j] ^ temp[j] for j in range(4)])
    return w


def words_to_round_key(words):
    state = [[0] * 4 for _ in range(4)]
    for c in range(4):
        for r in range(4):
            state[r][c] = words[c][r]
    return state



# State transformations

def bytes_to_state(data16):
    state = [[0] * 4 for _ in range(4)]
    for i in range(16):
        state[i % 4][i // 4] = data16[i]
    return state


def state_to_bytes(state):
    out = bytearray(16)
    for i in range(16):
        out[i] = state[i % 4][i // 4]
    return bytes(out)


def add_round_key(state, round_key):
    return [[state[r][c] ^ round_key[r][c] for c in range(4)] for r in range(4)]


def sub_bytes(state, inverse=False):
    box = INV_S_BOX if inverse else S_BOX
    return [[box[state[r][c]] for c in range(4)] for r in range(4)]


def shift_rows(state, inverse=False):
    new_state = [row[:] for row in state]
    for r in range(1, 4):
        shift = -r if inverse else r
        new_state[r] = state[r][shift:] + state[r][:shift]
    return new_state


def mix_columns(state, inverse=False):
    new_state = [[0] * 4 for _ in range(4)]
    if not inverse:
        matrix = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
    else:
        matrix = [[14, 11, 13, 9], [9, 14, 11, 13], [13, 9, 14, 11], [11, 13, 9, 14]]

    for c in range(4):
        col = [state[r][c] for r in range(4)]
        for r in range(4):
            new_state[r][c] = (gmul(matrix[r][0], col[0]) ^ gmul(matrix[r][1], col[1]) ^
                                gmul(matrix[r][2], col[2]) ^ gmul(matrix[r][3], col[3]))
    return new_state



# Block encrypt / decrypt

def _aes_encrypt_block(block16, key_words):
    state = bytes_to_state(block16)
    state = add_round_key(state, words_to_round_key(key_words[0:4]))

    for round_num in range(1, Nr):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, words_to_round_key(key_words[round_num * 4:(round_num + 1) * 4]))

    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, words_to_round_key(key_words[Nr * 4:(Nr + 1) * 4]))
    return state_to_bytes(state)


def _aes_decrypt_block(block16, key_words):
    state = bytes_to_state(block16)
    state = add_round_key(state, words_to_round_key(key_words[Nr * 4:(Nr + 1) * 4]))
    state = shift_rows(state, inverse=True)
    state = sub_bytes(state, inverse=True)

    for round_num in range(Nr - 1, 0, -1):
        state = add_round_key(state, words_to_round_key(key_words[round_num * 4:(round_num + 1) * 4]))
        state = mix_columns(state, inverse=True)
        state = shift_rows(state, inverse=True)
        state = sub_bytes(state, inverse=True)

    state = add_round_key(state, words_to_round_key(key_words[0:4]))
    return state_to_bytes(state)


def _pkcs7_pad(data, block_size=16):
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def _pkcs7_unpad(data):
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError("Invalid padding.")
    return data[:-pad_len]



def generate_key():
    
    return os.urandom(16)


def encrypt(plaintext, key_bytes):
    key_words = key_expansion(key_bytes)
    data = _pkcs7_pad(plaintext.encode('utf-8'))
    ciphertext = b''.join(_aes_encrypt_block(data[i:i + 16], key_words)
                           for i in range(0, len(data), 16))
    return ciphertext


def decrypt(ciphertext, key_bytes):
    key_words = key_expansion(key_bytes)
    plain_padded = b''.join(_aes_decrypt_block(ciphertext[i:i + 16], key_words)
                             for i in range(0, len(ciphertext), 16))
    return _pkcs7_unpad(plain_padded).decode('utf-8')


def get_all_round_keys_hex(key_bytes):
    key_words = key_expansion(key_bytes)
    round_keys = []
    for round_num in range(Nr + 1):
        words = key_words[round_num * 4:(round_num + 1) * 4]
        hex_str = ''.join(f'{b:02X}' for word in words for b in word)
        round_keys.append(hex_str)
    return round_keys


if __name__ == "__main__":
    key = generate_key()
    pt = "HELLO AES ENCRYPTION TEST 456"
    ct = encrypt(pt, key)
    dec = decrypt(ct, key)
    print("Key (hex)  :", key.hex())
    print("Plaintext  :", pt)
    print("Ciphertext :", ct.hex())
    print("Decrypted  :", dec)
    print("Round keys :")
    for i, rk in enumerate(get_all_round_keys_hex(key)):
        print(f"  Round {i:2}: {rk}")
    assert dec == pt, "AES round-trip failed!"
    print("\nSelf-test PASSED")
