"""core.sha512crypt: the Crypt-Password FreeRADIUS checks PAP logins against, against the published test vectors."""
import unittest

from core import sha512crypt
from core.nthash import nt_hash


class Sha512CryptTests(unittest.TestCase):
    # from "Unix crypt using SHA-256 and SHA-512" (Ulrich Drepper), the vectors glibc is tested with
    VECTORS = [
        ("Hello world!", "saltstring", 5000,
         "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"),
        ("Hello world!", "saltstringsaltstring", 10000,
         "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/"
         "YTBmSK6H9qs/y3RnOaw5v."),
        ("we have a short salt string but not a short password", "short", 77777,
         "$6$rounds=77777$short$WuQyW2YR.hBNpjjRhpYD/ifIw05xdfeEyQoMxIXbkvr0gge1a1x3yRULJ5CCaUeOxFmtlcGZelFl5CxtgfiAc0"),
    ]

    def test_published_vectors(self):
        for password, salt, rounds, expected in self.VECTORS:
            self.assertEqual(sha512crypt.sha512_crypt(password, salt, rounds), expected)
            self.assertTrue(sha512crypt.verify(password, expected))

    def test_explicit_default_rounds_verify(self):
        self.assertTrue(sha512crypt.verify(
            "This is just a test",
            "$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/"
            "e1JSbq3y6JMxxl8audkUEm0"))

    def test_random_salt_and_wrong_password(self):
        first, second = sha512crypt.sha512_crypt("Pässwörd-1"), sha512crypt.sha512_crypt("Pässwörd-1")
        self.assertNotEqual(first, second)                            # a new salt every time
        self.assertRegex(first, r"^\$6\$[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{86}$")
        self.assertTrue(sha512crypt.verify("Pässwörd-1", first))
        self.assertFalse(sha512crypt.verify("Pässwörd-2", first))
        self.assertFalse(sha512crypt.verify("Pässwörd-1", "$5$abc$def"))
        self.assertFalse(sha512crypt.verify("Pässwörd-1", "$6$rounds=x$abc$def"))

    def test_radius_rows_keep_the_nt_hash_for_mikrotik(self):
        from unittest import mock
        import sys
        # services imports Django models; only password_rows is needed, so the module is read without them
        fake = {name: mock.MagicMock() for name in ("django.conf", "django.db", "django.db.models",
                                                     "infrastructure.radius.models", "infrastructure.radius.repositories",
                                                     "infrastructure.radius.selectors", "domain.radius")}
        with mock.patch.dict(sys.modules, fake):
            sys.modules.pop("infrastructure.radius.services", None)
            from infrastructure.radius import services
            rows = dict(services.password_rows("longenough"))
            sys.modules.pop("infrastructure.radius.services", None)
        self.assertEqual(set(rows), {"Crypt-Password", "NT-Password"})
        self.assertTrue(sha512crypt.verify("longenough", rows["Crypt-Password"]))
        self.assertEqual(rows["NT-Password"], nt_hash("longenough"))


if __name__ == "__main__":
    unittest.main()
