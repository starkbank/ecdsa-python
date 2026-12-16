from os.path import dirname, join
from contextlib import contextmanager
from hashlib import sha256, sha384, sha512
from unittest.case import TestCase
from ellipticcurve import Ecdsa, PrivateKey, PublicKey, Signature, File
from ellipticcurve.curve import CurveFp, secp256k1, prime256v1, secp384r1, p384, getByOid
from ellipticcurve.math import Math
from ellipticcurve.utils.integer import RandomInteger
from ellipticcurve.utils.binary import numberFromByteString, byteStringFromHex
from ellipticcurve.utils.der import encodeConstructed, encodePrimitive, DerFieldType


FIXTURES = dirname(__file__)
RFC_X = 0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5
RFC_UX = 0xEC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13
RFC_UY = 0x8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720
RFC_SAMPLE_R = 0x94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46
RFC_SAMPLE_S = 0x99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8
RFC_SAMPLE_K_SHA384 = 0x94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA87A555FD56D10FBCA2907E3E83BA95368623B8C4686915CF9
RFC_SAMPLE_K_SHA512 = 0x92FC3C7183A883E24216D1141F1A8976C5B0DD797DFA597E3D7B32198BD35331A4E966532593A52980D0E3AAA5E10EC3
RFC_TEST_R = 0x8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB
RFC_TEST_S = 0xDDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5


@contextmanager
def noExtraEntropy():
    # unittest.mock does not exist on Python 2.7, so the seam is swapped by hand
    original = RandomInteger.__dict__["_extraEntropy"]
    RandomInteger._extraEntropy = classmethod(lambda cls, orderByteLen: b"")
    try:
        yield
    finally:
        RandomInteger._extraEntropy = original


def read(name, mode="r"):
    return File.read(join(FIXTURES, name), mode)


def signatureFrom(name):
    return Signature.fromDer(string=read(name, "rb"))


class P384Test(TestCase):

    def setUp(self):
        self.message = read("message.txt")
        self.privateKey = PrivateKey.fromPem(read("p384PrivateKey.pem"))
        self.publicKey = PublicKey.fromPem(read("p384PublicKey.pem"))

    def testOpenSslSignatureDefaultHash(self):
        signature = signatureFrom("p384SignatureDer.txt")
        self.assertTrue(Ecdsa.verify(message=self.message, signature=signature, publicKey=self.publicKey))

    def testOpenSslSha512Signature(self):
        signature = signatureFrom("p384Sha512SignatureDer.txt")
        self.assertTrue(Ecdsa.verify(self.message, signature, self.publicKey, hashfunc=sha512))

    def testPrivateKeyPem(self):
        self.assertEqual("secp384r1", self.privateKey.curve.name)
        der = self.privateKey.toDer()
        self.assertEqual(167, len(der))
        self.assertEqual(b"\x30\x81", der[:2])
        self.assertEqual(self.privateKey.secret, PrivateKey.fromPem(self.privateKey.toPem()).secret)

    def testDerivedPublicKey(self):
        point = self.privateKey.publicKey().point
        self.assertEqual(self.publicKey.point.x, point.x)
        self.assertEqual(self.publicKey.point.y, point.y)

    def testRoundTrip(self):
        signature = Ecdsa.sign(self.message, self.privateKey)
        self.assertTrue(Ecdsa.verify(self.message, signature, self.publicKey))
        self.assertFalse(Ecdsa.verify(self.message[:-1] + "x", signature, self.publicKey))
        # sign normalizes to low-s in this library
        self.assertLessEqual(signature.s, secp384r1.N // 2)

    def testDefaultIsSha384(self):
        signature = Ecdsa.sign(self.message, self.privateKey)
        self.assertTrue(Ecdsa.verify(self.message, signature, self.publicKey, hashfunc=sha384))
        self.assertFalse(Ecdsa.verify(self.message, signature, self.publicKey, hashfunc=sha256))

    def testExplicitSha256(self):
        signature = Ecdsa.sign(self.message, self.privateKey, hashfunc=sha256)
        self.assertTrue(Ecdsa.verify(self.message, signature, self.publicKey, hashfunc=sha256))

    def testRfc6979Vectors(self):
        privateKey = PrivateKey(curve=secp384r1, secret=RFC_X)
        point = privateKey.publicKey().point
        self.assertEqual(RFC_UX, point.x)
        self.assertEqual(RFC_UY, point.y)
        for message, r, s in [("sample", RFC_SAMPLE_R, RFC_SAMPLE_S), ("test", RFC_TEST_R, RFC_TEST_S)]:
            publicKey = privateKey.publicKey()
            self.assertTrue(Ecdsa.verify(message, Signature(r=r, s=s), publicKey, hashfunc=sha384))
            self.assertFalse(Ecdsa.verify(message, Signature(r=r, s=s + 1), publicKey, hashfunc=sha384))

    def testRfc6979NonceSha384(self):
        for hashfunc, expectedK in [(sha384, RFC_SAMPLE_K_SHA384), (sha512, RFC_SAMPLE_K_SHA512)]:
            hashBytes = hashfunc(b"sample").digest()
            with noExtraEntropy():
                k = next(RandomInteger.rfc6979(hashBytes, RFC_X, secp384r1, hashfunc))
            self.assertEqual(expectedK, k)
        privateKey = PrivateKey(curve=secp384r1, secret=RFC_X)
        with noExtraEntropy():
            signature = Ecdsa.sign("sample", privateKey, hashfunc=sha384)
        self.assertEqual(RFC_SAMPLE_R, signature.r)

    def testCompressedKey(self):
        compressed = self.publicKey.toCompressed()
        restored = PublicKey.fromCompressed(compressed, curve=secp384r1)
        self.assertEqual(self.publicKey.point.x, restored.point.x)
        self.assertEqual(self.publicKey.point.y, restored.point.y)

    def testCrossCurveVerifyReturnsFalse(self):
        signature = Ecdsa.sign(self.message, self.privateKey)
        k1Key = PublicKey.fromPem(read("publicKey.pem"))
        self.assertFalse(Ecdsa.verify(self.message, signature, k1Key))
        k1Signature = signatureFrom("signatureDer.txt")
        self.assertFalse(Ecdsa.verify(self.message, k1Signature, self.publicKey))
        p256Signature = signatureFrom("p256SignatureDer.txt")
        self.assertFalse(Ecdsa.verify(self.message, p256Signature, self.publicKey))

    def testOutOfRangeScalars(self):
        n = secp384r1.N
        for r, s in [(0, 1), (1, 0), (n, 1), (1, n)]:
            self.assertFalse(Ecdsa.verify(self.message, Signature(r=r, s=s), self.publicKey))

    def testInvalidPoints(self):
        point = secp384r1.G
        string = "{:096x}{:096x}".format(point.x, point.y + 1)
        with self.assertRaises(Exception) as context:
            PublicKey.fromString(string, curve=secp384r1)
        self.assertIn("is not valid for curve secp384r1", str(context.exception))
        pointString = "0004" + self.publicKey.toString()
        der = byteStringFromHex(encodeConstructed(
            encodeConstructed(
                encodePrimitive(DerFieldType.object, (1, 2, 840, 10045, 2, 1)),
                encodePrimitive(DerFieldType.object, secp256k1.oid),
            ),
            encodePrimitive(DerFieldType.bitString, pointString),
        ))
        with self.assertRaises(Exception) as context:
            PublicKey.fromDer(der)
        self.assertIn("is not valid for curve secp256k1", str(context.exception))

    def testDerLengthClasses(self):
        for name in ["p384SignatureDer.txt", "p384SignatureDer101.txt", "p384SignatureDer102.txt", "p384SignatureDer103.txt"]:
            der = read(name, "rb")
            signature = Signature.fromDer(string=der)
            self.assertTrue(Ecdsa.verify(self.message, signature, self.publicKey), name)
            self.assertEqual(der, signature.toDer(), name)

    def testNonceAndKeyWidth(self):
        n = secp384r1.N
        z = numberFromByteString(sha384(self.message.encode()).digest(), secp384r1.nBitLength)
        for _ in range(16):
            signature = Ecdsa.sign(self.message, self.privateKey)
            k = (Math.inv(signature.s, n) * (z + signature.r * self.privateKey.secret)) % n
            # s is normalized to low-s, so the recovered value is the nonce or N - nonce
            self.assertGreaterEqual(min(k.bit_length(), (n - k).bit_length()), 320)
        secrets = [PrivateKey(curve=secp384r1).secret for _ in range(16)]
        self.assertTrue(any(secret.bit_length() > 256 for secret in secrets))

    def testHedged(self):
        first = Ecdsa.sign(self.message, self.privateKey)
        second = Ecdsa.sign(self.message, self.privateKey)
        self.assertNotEqual((first.r, first.s), (second.r, second.s))

    def testLookup(self):
        self.assertIs(secp384r1, getByOid((1, 3, 132, 0, 34)))
        self.assertIs(secp384r1, p384)
        self.assertEqual("P-384", secp384r1.nistName)


class DefaultHashRegressionTest(TestCase):

    def testExistingCurvesDefaultToSha256(self):
        message = read("message.txt")
        for curve in [secp256k1, prime256v1]:
            privateKey = PrivateKey(curve=curve)
            signature = Ecdsa.sign(message, privateKey)
            self.assertTrue(Ecdsa.verify(message, signature, privateKey.publicKey(), hashfunc=sha256))

    def testUnregisteredCurveWithSecp384r1OidDefaultsToSha384(self):
        message = read("message.txt")
        curve = CurveFp(
            name="custom384",
            A=secp384r1.A,
            B=secp384r1.B,
            P=secp384r1.P,
            N=secp384r1.N,
            Gx=secp384r1.G.x,
            Gy=secp384r1.G.y,
            oid=[1, 3, 132, 0, 34],
        )
        privateKey = PrivateKey(curve=curve)
        publicKey = privateKey.publicKey()
        signature = Ecdsa.sign(message, privateKey)
        self.assertTrue(Ecdsa.verify(message, signature, publicKey))
        self.assertTrue(Ecdsa.verify(message, signature, publicKey, hashfunc=sha384))
        self.assertFalse(Ecdsa.verify(message, signature, publicKey, hashfunc=sha256))

    def testCurveWithoutOidDefaultsToSha256(self):
        message = read("message.txt")
        curve = CurveFp(
            name="custom",
            A=secp256k1.A,
            B=secp256k1.B,
            P=secp256k1.P,
            N=secp256k1.N,
            Gx=secp256k1.G.x,
            Gy=secp256k1.G.y,
            oid=None,
        )
        privateKey = PrivateKey(curve=curve)
        publicKey = privateKey.publicKey()
        signature = Ecdsa.sign(message, privateKey)
        self.assertTrue(Ecdsa.verify(message, signature, publicKey))
        self.assertTrue(Ecdsa.verify(message, signature, publicKey, hashfunc=sha256))

    def testNewKeysDefaultToSecp256k1(self):
        self.assertIs(secp256k1, PrivateKey().curve)


class Prime256v1OpenSslTest(TestCase):

    def setUp(self):
        self.message = read("message.txt")
        self.privateKey = PrivateKey.fromPem(read("p256PrivateKey.pem"))
        self.publicKey = PublicKey.fromPem(read("p256PublicKey.pem"))

    def testParsesAndDerives(self):
        self.assertEqual("prime256v1", self.privateKey.curve.name)
        point = self.privateKey.publicKey().point
        self.assertEqual((self.publicKey.point.x, self.publicKey.point.y), (point.x, point.y))

    def testOpenSslSignatureDefaultHash(self):
        signature = signatureFrom("p256SignatureDer.txt")
        self.assertTrue(Ecdsa.verify(message=self.message, signature=signature, publicKey=self.publicKey))

    def testPemRoundTrip(self):
        self.assertEqual(self.privateKey.secret, PrivateKey.fromPem(self.privateKey.toPem()).secret)

    def testNewKeySignsAndVerifies(self):
        privateKey = PrivateKey(curve=prime256v1)
        signature = Ecdsa.sign(self.message, privateKey)
        self.assertTrue(Ecdsa.verify(self.message, signature, privateKey.publicKey()))
