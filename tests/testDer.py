from binascii import hexlify
from unittest.case import TestCase

from ellipticcurve import Ecdsa, PrivateKey, PublicKey, Signature
from ellipticcurve.utils.der import parse


def _toBytes(values):
    return bytes(bytearray(values))


def _lengthBytes(size):
    if size < 128:
        return _toBytes([size])
    encoded = []
    while size > 0:
        encoded.insert(0, size & 0xff)
        size >>= 8
    return _toBytes([0x80 | len(encoded)] + encoded)


def _sequence(content):
    return b"\x30" + _lengthBytes(len(content)) + content


class DerParsingHardeningTest(TestCase):

    def testEmptyInputStillReturnsEmptyList(self):
        self.assertEqual(parse(""), [])

    def testFlatElementsDoNotHitRecursionLimit(self):
        self.assertEqual(parse("0500" * 1000), [None] * 1000)

    def testLongFormLengthSequenceStillParses(self):
        der = _sequence(b"\x05\x00" * 100)
        self.assertEqual(
            parse(hexlify(der).decode("ascii")),
            [[None] * 100],
        )

    def testDeeplyNestedSequencesAreRejectedWithoutRecursionError(self):
        der = b""
        for _ in range(1200):
            der = _sequence(der)
        with self.assertRaises(Exception) as context:
            parse(hexlify(der).decode("ascii"))
        self.assertNotIsInstance(context.exception, RuntimeError)

    def testMalformedHexIsRejected(self):
        for hexadecimal in ("3", "0g"):
            with self.assertRaises(Exception) as context:
                parse(hexadecimal)
            self.assertNotIsInstance(context.exception, ValueError)

    def testTruncatedAndEmptyDerValuesRaiseCleanException(self):
        inputs = [
            "30",        # tag without length
            "308200",    # truncated long-form length
            "30020200",  # integer with empty value
            "30020600",  # OID with empty value
            "1302ffff",  # printableString with invalid UTF-8
            "170d" + hexlify(b"261301000000Z").decode("ascii"),  # invalid UTCTime
        ]
        for hexadecimal in inputs:
            with self.assertRaises(Exception) as context:
                parse(hexadecimal)
            self.assertNotIsInstance(
                context.exception,
                (RuntimeError, IndexError, ValueError, UnicodeDecodeError),
            )

    def testSerializationRoundTripsStillWork(self):
        privateKey = PrivateKey()
        publicKey = privateKey.publicKey()
        signature = Ecdsa.sign("der round-trip", privateKey)

        restoredSignature = Signature.fromDer(signature.toDer())
        self.assertEqual((restoredSignature.r, restoredSignature.s), (signature.r, signature.s))

        restoredPublicKey = PublicKey.fromDer(publicKey.toDer())
        self.assertEqual(restoredPublicKey.toString(), publicKey.toString())

        restoredPrivateKey = PrivateKey.fromDer(privateKey.toDer())
        self.assertEqual(restoredPrivateKey.secret, privateKey.secret)
