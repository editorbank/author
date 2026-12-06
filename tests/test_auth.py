import unittest
from app.auth import normalize_login, parse_basic, hash_key


class TestAuthHelpers(unittest.TestCase):
    def test_normalize_login(self):
        self.assertEqual(normalize_login("vasya"), "vasya")
        self.assertEqual(normalize_login(r"CORP\vasya"), "vasya")
        self.assertEqual(normalize_login("vasya@corp.local"), "vasya")
        self.assertEqual(normalize_login("User"), "user")
        self.assertEqual(normalize_login(r"CORP\User@corp.local"), "user")
        self.assertEqual(normalize_login(r"DOM\sub\user"), "user")

    def test_parse_basic(self):
        c = parse_basic("Basic dXNlcjpwYXNz")
        self.assertIsNotNone(c)
        self.assertEqual(c.login, "user")
        self.assertEqual(c.password, "pass")
        self.assertIsNone(parse_basic("Basic !!!"))
        self.assertIsNone(parse_basic("Bearer abc"))

    def test_hash_key_normalized_equivalence(self):
        salt = "0123456789abcdef"
        k1 = hash_key(salt, normalize_login("vasya"), "p")
        k2 = hash_key(salt, normalize_login(r"CORP\vasya"), "p")
        k3 = hash_key(salt, normalize_login("vasya@corp.local"), "p")
        k4 = hash_key(salt, normalize_login("Vasya"), "p")
        self.assertEqual(k1, k2)
        self.assertEqual(k1, k3)
        self.assertEqual(k1, k4)


if __name__ == "__main__":
    unittest.main()
