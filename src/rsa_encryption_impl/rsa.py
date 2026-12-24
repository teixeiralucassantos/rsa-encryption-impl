"""Textbook RSA - built from scratch - public-key encryption where
anyone can encrypt a message with a public `(e, n)` pair, but only
whoever holds the matching private exponent `d` can decrypt it,
because computing `d` from the public key alone requires factoring
`n` back into its two secret prime factors.

## Why encryption and decryption undo each other

Key generation picks two primes `p, q`, sets `n = p*q` and
`phi = (p-1)*(q-1)`, then chooses a public exponent `e` coprime
with `phi` and its modular inverse `d` - the number such that
`e*d mod phi == 1`. Encrypting is `c = m^e mod n`; decrypting is
`m = c^d mod n`. Substituting shows decryption recovers `m` exactly
because `e*d = 1 + k*phi` for some integer `k`, and Euler's theorem
says raising `m` to a multiple of `phi` (when `m` is coprime with
`n`) cycles back to 1 modulo `n` - so `m^(e*d) mod n = m^(1+k*phi)
mod n = m * (m^phi)^k mod n = m mod n`.

## Finding large primes: Miller-Rabin

Generating a keypair needs primes far too large to test by trial
division. The Miller-Rabin test instead picks random witnesses and
checks a necessary condition that composite numbers fail with
probability at least 3/4 per witness - so testing several
independent witnesses in a row drives the chance of wrongly
calling a composite "probably prime" down to a negligible level,
without ever factoring anything.

## A deliberately educational implementation

This uses small (demonstration-sized) primes and plain textbook
RSA with no padding scheme (no OAEP) - real-world RSA pads the
message first specifically because raw textbook RSA is
deterministic and leaks structure (equal messages encrypt to equal
ciphertexts, and small messages can sometimes be recovered without
the private key at all). This is built to show how the number
theory fits together, not to be used for actual secrets.
"""

from __future__ import annotations

import secrets

__all__ = ["mod_pow", "generate_prime", "generate_keypair", "encrypt", "decrypt"]


def mod_pow(base: int, exponent: int, modulus: int) -> int:
    if modulus == 1:
        return 0
    result = 1
    base = base % modulus
    while exponent > 0:
        if exponent & 1:
            result = (result * base) % modulus
        exponent >>= 1
        base = (base * base) % modulus
    return result


def _is_probable_prime(n: int, rounds: int = 20) -> bool:
    if n < 2:
        return False
    for small_prime in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if n == small_prime:
            return True
        if n % small_prime == 0:
            return False

    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        witness = secrets.randbelow(n - 3) + 2
        x = mod_pow(witness, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False

    return True


def generate_prime(bits: int) -> int:
    """Returns a random probable prime with exactly `bits` bits."""
    if bits < 8:
        raise ValueError("bits must be at least 8 for a usable prime")
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(candidate):
            return candidate


def _extended_gcd(a: int, b: int) -> tuple:
    if b == 0:
        return a, 1, 0
    gcd, x1, y1 = _extended_gcd(b, a % b)
    return gcd, y1, x1 - (a // b) * y1


def _mod_inverse(a: int, modulus: int) -> int:
    gcd, x, _y = _extended_gcd(a, modulus)
    if gcd != 1:
        raise ValueError("no modular inverse exists (a and modulus are not coprime)")
    return x % modulus


def generate_keypair(bits: int = 256) -> tuple:
    """Returns `(public_key, private_key)`, each a `(exponent, n)` pair."""
    p = generate_prime(bits // 2)
    q = generate_prime(bits // 2)
    while q == p:
        q = generate_prime(bits // 2)

    n = p * q
    phi = (p - 1) * (q - 1)

    e = 65537
    while _extended_gcd(e, phi)[0] != 1:
        e += 2

    d = _mod_inverse(e, phi)
    return (e, n), (d, n)


def encrypt(message: int, public_key: tuple) -> int:
    e, n = public_key
    if not (0 <= message < n):
        raise ValueError("message must satisfy 0 <= message < n")
    return mod_pow(message, e, n)


def decrypt(ciphertext: int, private_key: tuple) -> int:
    d, n = private_key
    return mod_pow(ciphertext, d, n)
