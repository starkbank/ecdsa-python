from hashlib import sha256, sha384
from .signature import Signature
from .math import Math
from .utils.integer import RandomInteger
from .utils.binary import numberFromByteString
from .utils.compatibility import *


class Ecdsa:

    @classmethod
    def sign(cls, message, privateKey, hashfunc=None):
        curve = privateKey.curve
        hashfunc = hashfunc or _defaultHash(curve)
        byteMessage = hashfunc(toBytes(message)).digest()
        numberMessage = numberFromByteString(byteMessage, curve.nBitLength)

        r, s, randSignPoint = 0, 0, None
        kIterator = RandomInteger.rfc6979(byteMessage, privateKey.secret, curve, hashfunc)
        while r == 0 or s == 0:
            randNum = next(kIterator)
            randSignPoint = Math.multiply(curve.G, n=randNum, N=curve.N, A=curve.A, P=curve.P)
            r = randSignPoint.x % curve.N
            s = _blindedS(
                numberMessage=numberMessage,
                r=r,
                secret=privateKey.secret,
                randNum=randNum,
                N=curve.N,
            )
        recoveryId = randSignPoint.y & 1
        if randSignPoint.x >= curve.N:
            recoveryId += 2
        if s > curve.N // 2:
            s = curve.N - s
            recoveryId ^= 1

        return Signature(r=r, s=s, recoveryId=recoveryId)

    @classmethod
    def verify(cls, message, signature, publicKey, hashfunc=None):
        curve = publicKey.curve
        hashfunc = hashfunc or _defaultHash(curve)
        byteMessage = hashfunc(toBytes(message)).digest()
        numberMessage = numberFromByteString(byteMessage, curve.nBitLength)
        r = signature.r
        s = signature.s

        if not 1 <= r <= curve.N - 1:
            return False
        if not 1 <= s <= curve.N - 1:
            return False
        if not curve.contains(publicKey.point):
            return False
        inv = Math.inv(s, curve.N)
        v = Math.multiplyAndAdd(
            curve.G, (numberMessage * inv) % curve.N,
            publicKey.point, (r * inv) % curve.N,
            curve=curve,
        )
        if v.isAtInfinity():
            return False
        return v.x % curve.N == r


def _defaultHash(curve):
    if curve.oid and tuple(curve.oid) == (1, 3, 132, 0, 34):
        return sha384
    return sha256


def _blindedS(numberMessage, r, secret, randNum, N):
    # s = (numberMessage + r * secret) / randNum, with the nonce and the key each scaled by a fresh random factor.
    # Apart from the 2N shift in _multiplyModN, the raw secrets only meet that factor: the inversion and the later
    # products run on values unrelated to both, so their duration does not follow either
    blind = RandomInteger.between(1, N - 1)
    blindedNonce = _multiplyModN(blind, randNum, N)
    blindedSecret = _multiplyModN(blind, secret, N)
    blindedSum = _multiplyModN(blind, numberMessage, N) + _multiplyModN(blindedSecret, r, N)
    return _multiplyModN(Math.inv(blindedNonce, N), blindedSum, N)


def _multiplyModN(a, b, N):
    # Adding 2N to both factors leaves the result unchanged and, on the built-in curves, gives every product of the
    # s computation the same number of machine digits, so the bignum multiply and reduction run as many steps for a
    # short nonce or key as for a long one
    return ((a + 2 * N) * (b + 2 * N)) % N
