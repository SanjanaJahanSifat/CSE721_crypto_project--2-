
#rsa.py


import random
import math



# Primality testing

def is_probable_prime(n, k=20):
    #Miller-Rabin probabilistic primality test
    if n < 2:
        return False
    for p in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31]:
        if n % p == 0:
            return n == p

    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits):
    while True:
        candidate = random.getrandbits(bits)
        candidate |= (1 << (bits - 1)) | 1  # ensure top bit and odd
        if is_probable_prime(candidate):
            return candidate



def extended_gcd(a, b):
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return gcd, x, y


def mod_inverse(e, phi):
    gcd, x, _ = extended_gcd(e, phi)
    if gcd != 1:
        raise ValueError("Modular inverse does not exist (e and phi are not coprime).")
    return x % phi



# Key generation

def generate_keypair(bits=512):
    half_bits = bits // 2
    p = generate_prime(half_bits)
    q = generate_prime(half_bits)
    while q == p:
        q = generate_prime(half_bits)

    n = p * q
    phi = (p - 1) * (q - 1)

    e = 65537  # standard public exponent
    if math.gcd(e, phi) != 1:
        # searching for a valid e 
        e = 3
        while math.gcd(e, phi) != 1:
            e += 2

    d = mod_inverse(e, phi)

    public_key = (e, n)
    private_key = (d, n)
    return public_key, private_key, p, q  



# Encryption / Decryption

def encrypt(plaintext, public_key):
    e, n = public_key
    m = int.from_bytes(plaintext.encode('utf-8'), byteorder='big')
    if m >= n:
        raise ValueError("Message too long for this RSA modulus size. Use a larger key or shorter message.")
    c = pow(m, e, n)
    return c


def decrypt(ciphertext, private_key):
    d, n = private_key
    m = pow(ciphertext, d, n)
    byte_len = (m.bit_length() + 7) // 8
    plain_bytes = m.to_bytes(byte_len, byteorder='big')
    return plain_bytes.decode('utf-8')



# Factorization Attack (Pollard's Rho)

def pollards_rho(n, max_iterations=200000):
    if n % 2 == 0:
        return 2

    x = random.randint(2, n - 1)
    y = x
    c = random.randint(1, n - 1)
    d = 1

    def f(val):
        return (val * val + c) % n

    iterations = 0
    while d == 1 and iterations < max_iterations:
        x = f(x)
        y = f(f(y))
        d = math.gcd(abs(x - y), n)
        iterations += 1

    if d != n and d != 1:
        return d
    return None  


def factorization_attack(n, attempts=10):
    for _ in range(attempts):
        factor = pollards_rho(n)
        if factor and 1 < factor < n:
            return factor, n // factor
    return None


def demonstrate_factorization_attack(public_key):
    e, n = public_key
    result = factorization_attack(n)
    if result is None:
        return {
            'success': False,
            'message': ("Factorization attack failed to complete within the iteration budget "
                         "(expected for realistically-sized keys, e.g. >= 512 bits).")
        }
    p, q = result
    phi = (p - 1) * (q - 1)
    try:
        d_recovered = mod_inverse(e, phi)
    except ValueError:
        return {'success': False, 'message': "Recovered factors were inconsistent with e."}

    return {
        'success': True,
        'p': p,
        'q': q,
        'recovered_private_exponent': d_recovered,
        'message': ("Successfully factored n and reconstructed the private key. ")
    }


if __name__ == "__main__":
    print("Generating small demo RSA keypair (32 bits) for factorization demo...")
    pub, priv, p, q = generate_keypair(bits=32)
    print(f"p={p}, q={q}")
    print(f"Public key  (e, n): {pub}")
    print(f"Private key (d, n): {priv}")

    msg = "HI"
    ct = encrypt(msg, pub)
    dec = decrypt(ct, priv)
    print(f"\nMessage   : {msg}")
    print(f"Ciphertext: {ct}")
    print(f"Decrypted : {dec}")
    assert dec == msg

    print("\nAttempting factorization attack on n...")
    attack_result = demonstrate_factorization_attack(pub)
    print(attack_result)
