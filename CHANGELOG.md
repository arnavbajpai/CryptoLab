# Changelog

## Unreleased

CryptoLab is in development. The version in the package metadata identifies
the working build. No official release has been published.

### Added

- Typed top-level imports and seven domain subpackages.
- Executable examples for hashing, encryption, key exchange and signatures.
- Installation checks, regression tests and CI for Python 3.11–3.14.

### Changed

- The Python import name is `cryptolab`. Move flat imports such as
  `cryptolab.modes` to `cryptolab.symmetric`. Timing comparisons are
  available as `cryptolab.utils.compare_tags`.
- Invalid padding, malformed block and key sizes, oversized authenticated
  headers, empty repeating keys, negative integer encodings, DH modulus
  lengths below three bits and non-32-byte Davies–Meyer inputs can now
  raise `ValueError`.
