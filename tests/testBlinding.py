from hashlib import sha256
from unittest.case import TestCase
from contextlib import contextmanager
from ellipticcurve.math import Math
from ellipticcurve import ecdsa, Ecdsa, PrivateKey
from ellipticcurve.utils.integer import RandomInteger
from ellipticcurve.utils.compatibility import toBytes
from ellipticcurve.utils.binary import numberFromByteString
from ellipticcurve.curve import secp256k1, prime256v1, secp384r1


message = "sample"
curves = [secp256k1, prime256v1, secp384r1]


@contextmanager
def swapped(owner, name, replacement):
    # unittest.mock does not exist on Python 2.7, so the attribute is swapped by hand
    original = owner.__dict__[name]
    setattr(owner, name, replacement)
    try:
        yield
    finally:
        setattr(owner, name, original)


@contextmanager
def recordedInversions(N):
    operands = []
    inv = Math.inv

    def recordingInv(cls, x, n):
        if n == N:
            operands.append(x)
        return inv(x, n)

    with swapped(Math, "inv", classmethod(recordingInv)):
        yield operands


@contextmanager
def recordedProducts():
    factors = []
    multiplyModN = ecdsa._multiplyModN

    def recordingMultiplyModN(a, b, N):
        factors.append((a, b))
        return multiplyModN(a, b, N)

    with swapped(ecdsa, "_multiplyModN", recordingMultiplyModN):
        yield factors


def pinnedNonce():
    return swapped(RandomInteger, "_extraEntropy", classmethod(lambda cls, orderByteLen: b""))


def pinnedBlind(blind, ranges):

    def between(cls, min, max):
        ranges.append((min, max))
        return blind

    return swapped(RandomInteger, "between", classmethod(between))


def unblindedS(numberMessage, r, secret, nonce, N):
    return ((numberMessage + r * secret) * Math.inv(nonce, N)) % N


def unblindedSignature(privateKey):
    curve = privateKey.curve
    digest = sha256(toBytes(message)).digest()
    numberMessage = numberFromByteString(digest, curve.nBitLength)
    nonce = next(RandomInteger.rfc6979(digest, privateKey.secret, curve, sha256))
    point = Math.multiply(curve.G, n=nonce, N=curve.N, A=curve.A, P=curve.P)
    r = point.x % curve.N
    s = unblindedS(numberMessage, r, privateKey.secret, nonce, curve.N)
    recoveryId = (point.y & 1) + 2 * (point.x >= curve.N)
    if s > curve.N // 2:
        return nonce, numberMessage, (r, curve.N - s, recoveryId ^ 1)
    return nonce, numberMessage, (r, s, recoveryId)


class BlindedSigningTest(TestCase):

    def testSignatureMatchesUnblindedFormula(self):
        for curve in curves:
            highS = set()
            # Fixed secrets, so both sides of the low-s normalization run on every curve in every execution
            for secret in range(1, 9):
                privateKey = PrivateKey(curve=curve, secret=secret)
                for blind in [1, 2, curve.N - 1]:
                    with pinnedNonce(), pinnedBlind(blind, ranges=[]):
                        nonce, numberMessage, expected = unblindedSignature(privateKey)
                        signature = Ecdsa.sign(message, privateKey, hashfunc=sha256)

                    self.assertEqual(expected, (signature.r, signature.s, signature.recoveryId), curve.name)
                highS.add(unblindedS(numberMessage, expected[0], secret, nonce, curve.N) > curve.N // 2)
            self.assertEqual({True, False}, highS, curve.name)

    def testSecretsOnlyMeetTheBlind(self):
        for curve in curves:
            N = curve.N
            privateKey = PrivateKey(curve=curve)
            secret = privateKey.secret
            blind = RandomInteger.between(2, N - 1)
            ranges = []

            with pinnedNonce(), pinnedBlind(blind, ranges), recordedInversions(N) as operands:
                nonce, numberMessage, (r, s, recoveryId) = unblindedSignature(privateKey)
                del operands[:]
                with recordedProducts() as factors:
                    Ecdsa.sign(message, privateKey, hashfunc=sha256)

            blindedNonce = (blind * nonce) % N
            blindedSecret = (blind * secret) % N
            blindedSum = (blind * numberMessage) % N + (blindedSecret * r) % N
            # the ladder also draws from [1, P-1] to randomize the projective coordinates
            self.assertEqual([(1, N - 1)], [bounds for bounds in ranges if bounds != (1, curve.P - 1)], curve.name)
            self.assertEqual([blindedNonce], operands, curve.name)
            expected = [
                (blind, nonce),
                (blind, secret),
                (blind, numberMessage),
                (blindedSecret, r),
                (Math.inv(blindedNonce, N), blindedSum),
            ]
            self.assertEqual(
                sorted(sorted(pair) for pair in expected),
                sorted(sorted(pair) for pair in factors),
                curve.name,
            )

    def testBlindIsFreshPerSignature(self):
        for curve in curves:
            privateKey = PrivateKey(curve=curve)

            with pinnedNonce(), recordedInversions(curve.N) as operands:
                nonce, numberMessage, expected = unblindedSignature(privateKey)
                del operands[:]
                first = Ecdsa.sign(message, privateKey, hashfunc=sha256)
                second = Ecdsa.sign(message, privateKey, hashfunc=sha256)

            self.assertEqual((first.r, first.s), (second.r, second.s), curve.name)
            self.assertEqual(2, len(set(operands)), curve.name)
            self.assertNotIn(nonce, operands, curve.name)

    def testMessageAboveOrderMatchesUnblindedFormula(self):
        for curve in curves:
            N = curve.N
            numberMessage = (1 << curve.nBitLength) - 1
            r, secret, nonce = [RandomInteger.between(1, N - 1) for _ in range(3)]

            s = ecdsa._blindedS(numberMessage=numberMessage, r=r, secret=secret, randNum=nonce, N=N)

            self.assertGreater(numberMessage, N, curve.name)
            self.assertEqual(unblindedS(numberMessage, r, secret, nonce, N), s, curve.name)

    def testZeroBlindFailsClosed(self):
        privateKey = PrivateKey()

        with pinnedBlind(0, ranges=[]):
            with self.assertRaises(ValueError):
                Ecdsa.sign(message, privateKey)

    def testProductsKeepOneDigitCount(self):
        for curve in curves:
            N = curve.N
            base = type(N)
            products = []

            class Factor(base):
                def __add__(self, other):
                    return Factor(base.__add__(self, other))

                def __mul__(self, other):
                    products.append(base.__mul__(self, other))
                    return products[-1]

                __radd__ = __add__
                __rmul__ = __mul__

            # One factor is always below N; a digest value or the unreduced blinded sum can reach 2N
            for a in (0, N - 1):
                for b in (0, 2 * N - 1):
                    ecdsa._multiplyModN(Factor(a), Factor(b), N)

            self.assertEqual(4, len(products), curve.name)
            # CPython stores integers in 30-bit digits, or 15-bit on some 32-bit builds; PyPy uses 63-bit digits
            for digitBits in [15, 30, 63]:
                digitCounts = set((product.bit_length() - 1) // digitBits for product in products)
                self.assertEqual(1, len(digitCounts), curve.name)
