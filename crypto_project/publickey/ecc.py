
#ecc.py




import random


INFINITY = None


class Curve:
    # elliptic curve = y^2 = x^3 + a*x + b (mod p)

    def __init__(self, p, a, b, g, n):
        self.p = p
        self.a = a
        self.b = b
        self.g = g   # base point (x, y) tuple
        self.n = n   # order of G

    def is_on_curve(self, point):
        if point is INFINITY:
            return True
        x, y = point
        return (y * y - (x ** 3 + self.a * x + self.b)) % self.p == 0

    def _inverse_mod(self, k, mod):
        # extended Euclidean algorithm
        if k == 0:
            raise ZeroDivisionError("Division by zero in modular inverse.")
        g, x, _ = self._extended_gcd(k % mod, mod)
        return x % mod

    @staticmethod
    def _extended_gcd(a, b):
        if a == 0:
            return b, 0, 1
        gcd, x1, y1 = Curve._extended_gcd(b % a, a)
        return gcd, y1 - (b // a) * x1, x1

    def point_add(self, p1, p2):
        
        if p1 is INFINITY:
            return p2
        if p2 is INFINITY:
            return p1

        x1, y1 = p1
        x2, y2 = p2

        if x1 == x2 and (y1 + y2) % self.p == 0:
            return INFINITY  # p1 + (-p1) = infinity

        if p1 == p2:
            # Point doubling
            m = (3 * x1 * x1 + self.a) * self._inverse_mod(2 * y1, self.p) % self.p
        else:
            # Point addition
            m = (y2 - y1) * self._inverse_mod(x2 - x1, self.p) % self.p

        x3 = (m * m - x1 - x2) % self.p
        y3 = (m * (x1 - x3) - y1) % self.p
        return (x3, y3)

    def scalar_multiply(self, k, point):
        result = INFINITY
        addend = point
        while k > 0:
            if k & 1:
                result = self.point_add(result, addend)
            addend = self.point_add(addend, addend)
            k >>= 1
        return result

    def all_points(self):
        points = [INFINITY]
        for x in range(self.p):
            rhs = (x ** 3 + self.a * x + self.b) % self.p
            for y in range(self.p):
                if (y * y) % self.p == rhs:
                    points.append((x, y))
        return points



def demo_curve():
    
    #y^2 = x^3 + 2x + 2 (mod 17)
    #Base point G = (5, 1), order n = 19
    return Curve(p=17, a=2, b=2, g=(5, 1), n=19)





# Key generation / ECDH

def generate_keypair(curve):
    d = random.randint(1, curve.n - 1)
    Q = curve.scalar_multiply(d, curve.g)
    return d, Q


def ecdh_shared_secret(curve, my_private_key, their_public_key):
    
    return curve.scalar_multiply(my_private_key, their_public_key)


if __name__ == "__main__":
    curve = demo_curve()
    print(f"Curve: y^2 = x^3 + {curve.a}x + {curve.b} (mod {curve.p})")
    print(f"Base point G = {curve.g}, order n = {curve.n}")

    all_pts = curve.all_points()
    print(f"\nTotal points on curve (including infinity): {len(all_pts)}")
    print("All points:", all_pts)

    # Key generation for Alice and Bob
    dA, QA = generate_keypair(curve)
    dB, QB = generate_keypair(curve)
    print(f"\nAlice private key dA = {dA}, public key QA = {QA}")
    print(f"Bob   private key dB = {dB}, public key QB = {QB}")

    # ECDH key exchange
    shared_A = ecdh_shared_secret(curve, dA, QB)
    shared_B = ecdh_shared_secret(curve, dB, QA)
    print(f"\nAlice computes shared secret: {shared_A}")
    print(f"Bob computes shared secret  : {shared_B}")
    assert shared_A == shared_B, "ECDH shared secrets do not match!"
    print("\nECDH shared secrets MATCH - self-test PASSED")
