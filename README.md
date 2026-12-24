# rsa-encryption-impl

Textbook RSA - built entirely from scratch - public-key encryption
where anyone can encrypt a message with a public `(e, n)` pair, but
only whoever holds the matching private exponent `d` can decrypt
it, because recovering `d` from the public key means factoring `n`
back into its two secret prime factors.

## Decisions worth knowing

- **Why encryption and decryption undo each other**: `d` is chosen
  so `e*d = 1 + k*phi` for some integer `k`. By Euler's theorem,
  raising a message coprime with `n` to a multiple of `phi` cycles
  back to 1 mod `n`, so `m^(e*d) mod n = m * (m^phi)^k mod n = m
  mod n` - decryption recovers the exact original message.
- **Finding large primes with Miller-Rabin**: real keypairs need
  primes far too large for trial division. Miller-Rabin instead
  checks random witnesses against a condition composite numbers
  fail at least 3/4 of the time each, so several independent
  witnesses in a row drive the error probability negligibly low
  without ever factoring anything.
- **Deliberately educational, not production crypto**: this is
  plain textbook RSA with no padding scheme (no OAEP) - real RSA
  pads the message first specifically because unpadded RSA is
  deterministic (equal messages encrypt identically) and can leak
  structure. This project exists to show how the number theory
  fits together, not to protect actual secrets.

## Usage

```python
from rsa_encryption_impl import generate_keypair, encrypt, decrypt

public_key, private_key = generate_keypair(bits=256)
ciphertext = encrypt(123456789, public_key)
decrypt(ciphertext, private_key)   # == 123456789
```

## Tests

`pytest` (9 tests, including Bezout's identity and modular-inverse
definition checks) plus an end-to-end demo: an Alice/Bob encrypted-
message scenario, a short-text round-trip, and 5 independent
keypairs confirmed to round-trip correctly.

- `test_matches_trial_division_for_every_number_up_to_five_thousand`
  is the strongest available correctness check - Miller-Rabin must
  agree with brute-force trial division (a trusted, if slow,
  ground truth) on every integer in a large range, with no false
  positives or negatives.

## Known limitations

- **Not suitable for real secrets** - no padding scheme, so this
  is vulnerable to the well-known weaknesses of raw textbook RSA
  (deterministic ciphertexts, structural leaks for small messages).
  Use a vetted cryptography library for anything real.
- Key sizes here (demonstrated at 64-256 bits) are far smaller
  than the 2048+ bits a real RSA key needs; they're chosen purely
  so the test suite and demo run quickly.
