import math
import random

import pytest

from rsa_encryption_impl import decrypt, encrypt, generate_keypair, generate_prime, mod_pow
from rsa_encryption_impl.rsa import _extended_gcd, _is_probable_prime, _mod_inverse


def _trial_division_is_prime(n):
    if n < 2:
        return False
    i = 2
    while i * i <= n:
        if n % i == 0:
            return False
        i += 1
    return True


class TestModPow:
    def test_matches_pythons_built_in_pow(self):
        rng = random.Random(0)
        for _ in range(100):
            base, exp, mod = rng.randint(0, 10**6), rng.randint(0, 10**4), rng.randint(1, 10**6)
            assert mod_pow(base, exp, mod) == pow(base, exp, mod)


class TestPrimalityTest:
    def test_matches_trial_division_for_every_number_up_to_five_thousand(self):
        """The core correctness check for Miller-Rabin: it must
        agree with brute-force trial division (a trusted, if slow,
        ground truth) on every integer in a large range, with no
        false positives or false negatives."""
        for n in range(2, 5000):
            assert _is_probable_prime(n) == _trial_division_is_prime(n), f"mismatch at {n}"


class TestExtendedGcdAndModInverse:
    def test_extended_gcd_satisfies_bezouts_identity(self):
        rng = random.Random(1)
        for _ in range(50):
            a, b = rng.randint(1, 10**6), rng.randint(1, 10**6)
            g, x, y = _extended_gcd(a, b)
            assert g == math.gcd(a, b)
            assert a * x + b * y == g

    def test_mod_inverse_satisfies_its_definition(self):
        rng = random.Random(2)
        checked = 0
        for _ in range(100):
            a = rng.randint(2, 10**5)
            m = rng.randint(2, 10**5)
            if math.gcd(a, m) != 1:
                continue
            inv = _mod_inverse(a, m)
            assert (a * inv) % m == 1
            checked += 1
        assert checked > 20

    def test_mod_inverse_raises_when_not_coprime(self):
        with pytest.raises(ValueError):
            _mod_inverse(4, 8)


class TestGeneratePrime:
    def test_rejects_too_few_bits(self):
        with pytest.raises(ValueError):
            generate_prime(4)

    def test_generates_a_probable_prime_of_the_requested_bit_length(self):
        for bits in (8, 16, 32):
            for _ in range(5):
                p = generate_prime(bits)
                assert _is_probable_prime(p)
                assert p.bit_length() == bits


class TestKeypairRoundTrip:
    def test_decrypting_an_encrypted_message_recovers_it_exactly(self):
        """The core correctness property of RSA itself: for many
        random keypairs and messages, decrypt(encrypt(m)) must
        recover m exactly, which only holds because e*d = 1
        (mod phi) by construction."""
        for trial in range(10):
            public_key, private_key = generate_keypair(bits=64)
            n = public_key[1]
            message = random.Random(trial).randint(0, n - 1)
            ciphertext = encrypt(message, public_key)
            assert decrypt(ciphertext, private_key) == message

    def test_rejects_a_message_outside_the_valid_range(self):
        public_key, _private_key = generate_keypair(bits=64)
        with pytest.raises(ValueError):
            encrypt(public_key[1] + 10, public_key)
