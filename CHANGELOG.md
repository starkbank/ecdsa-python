# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to the following versioning pattern:

Given a version number MAJOR.MINOR.PATCH, increment:

- MAJOR version when **breaking changes** are introduced;
- MINOR version when **backwards compatible changes** are introduced;
- PATCH version when backwards compatible bug **fixes** are implemented.


## [Unreleased]
### Changed
- Ecdsa.sign blinds the nonce inversion and the private key product with a fresh random factor, to mitigate timing side channels on the nonce and the key
- Signing nonce and private key scalar multiplication now run a fixed-length Montgomery ladder, so the number of point operations no longer depends on the secret scalar (signing is about 6x slower)
- Math.multiplyGenerator now uses the same ladder, and its precomputed generator powers table was removed
- Math.multiply requires a point whose order divides N (N*p at infinity), which holds on the built-in curves but not for points outside the subgroup of a curve with a cofactor registered through curve.add (for those points, earlier versions were only correct for 0 <= n < N)
- The scalar multiplication ladder starts from random projective coordinates, so the value inverted at its end no longer depends on the nonce or the private key alone

## [3.0.1] - 2026-12-17
### Fixed
- Distribution name is starkbank_ecdsa again, so the source archive is named starkbank_ecdsa-<version>.tar.gz and PyPI accepts it with any setuptools version (3.0.0 shipped the wheel only)

## [3.0.0] - 2026-12-17
### Added
- secp384r1 (P-384) curve, signing and verifying with SHA-384 by default
### Changed
- A secp384r1 curve registered by the caller now signs and verifies with SHA-384 when no hash is given; pass SHA-256 explicitly to keep the previous default
- Package name reverted to starkbank-ecdsa

## [2.3.1] - 2026-04-23
### Fixed
- Package name normalized to use underscores to comply with PyPI filename requirements

## [2.3.0] - 2026-04-23
### Changed 
- Security changes

## [2.2.0] - 2022-10-24
### Added
- PublicKey.toCompressed() function to dump a public key in compressed format
- PublicKey.fromCompressed() function to read a public key in compressed format

## [2.1.0] - 2022-09-20
### Added
- curve.add() function to dynamically add curves to the library
### Changed
- curve.getCurveByOid() to curve.getByOid()

## [2.0.3] - 2021-11-24
### Fixed
- OID integer encoding when single number has more than 2 bytes

## [2.0.2] - 2021-11-09
### Fixed
- Missing point at infinity checks on signature and public key verifications

## [2.0.1] - 2021-11-04
### Fixed
- Signature r and s range check

## [2.0.0] - 2021-10-08
### Added
- root imports: from ellipticcurve import PrivateKey, PublicKey, Signature, Ecdsa, File
### Changed
- return type of toDer() methods from str to bytes
- internal DER parsing structure for better maintainability, translatability and usability

## [1.1.1] - 2021-06-06
### Fixed
- unstable results on certain curves due to missing modulo operator on signature verification

## [1.1.0] - 2020-09-04
### Added
- recoveryId generation and encoding in Signatures

## [1.0.0] - 2020-04-13
### Added
- first official version
