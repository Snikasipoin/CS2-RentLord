import ast
import base64
import subprocess
import unittest
from pathlib import Path

from cryptography.fernet import Fernet


ROOT = Path(__file__).resolve().parents[1]


def load_normalizer():
    # Extract the real function without starting Telegram or opening the database.
    tree = ast.parse((ROOT / "bot.py").read_text(encoding="utf-8-sig"))
    function = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_normalize_fernet_key"
    )
    namespace = {"base64": base64}
    exec(compile(ast.Module(body=[function], type_ignores=[]), "bot.py", "exec"), namespace)
    return namespace[function.name]


class EncryptionKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.normalize = staticmethod(load_normalizer())
        cls.raw_key = bytes(range(32))
        cls.key = base64.urlsafe_b64encode(cls.raw_key).decode("ascii")

    def test_canonical_key_is_unchanged(self):
        self.assertEqual(self.normalize(self.key), self.key.encode("ascii"))

    def test_45_character_key_preserves_all_original_bytes(self):
        value = self.key + "="
        self.assertEqual(len(value), 45)
        normalized = self.normalize(value)
        self.assertEqual(normalized, self.key.encode("ascii"))
        self.assertEqual(base64.urlsafe_b64decode(normalized), self.raw_key)
        Fernet(normalized)

    def test_existing_format_variants_preserve_the_key(self):
        variants = [
            self.key.rstrip("="),
            self.key + "===",
            '"' + self.key + '"',
            "'" + self.key + "'",
            " \n" + self.key[:20] + "\t" + self.key[20:] + "\r\n",
            base64.b64encode(b"\xfb" * 32).decode("ascii"),
        ]
        for value in variants:
            with self.subTest(length=len(value)):
                normalized = self.normalize(value)
                self.assertEqual(
                    base64.urlsafe_b64decode(normalized),
                    base64.urlsafe_b64decode(value.strip().strip("\"'") + "==="),
                )
                Fernet(normalized)

    def test_wrong_decoded_lengths_are_rejected(self):
        for size in (0, 16, 31, 33, 64):
            with self.subTest(size=size):
                value = base64.urlsafe_b64encode(bytes(size)).decode("ascii")
                with self.assertRaises(ValueError):
                    self.normalize(value)

    def test_existing_tokens_remain_readable(self):
        original = Fernet(self.key.encode("ascii"))
        restored = Fernet(self.normalize(self.key + "="))
        token = original.encrypt(b"test-account-password")
        self.assertEqual(restored.decrypt(token), b"test-account-password")
        self.assertEqual(original.decrypt(restored.encrypt(b"test")), b"test")

    def test_ciphertext_compatibility_with_cryptography_43(self):
        legacy_python = ROOT / ".python-runtime" / "legacy" / "Scripts" / "python.exe"
        if not legacy_python.exists():
            self.skipTest("Optional cryptography 43 test environment is not installed")
        script = (
            "import base64, sys; from cryptography.fernet import Fernet; "
            "key=base64.urlsafe_b64encode(bytes(range(32)))+b'===='; "
            "f=Fernet(key); "
            "print(f.encrypt(b'legacy-password').decode() if len(sys.argv)==1 "
            "else f.decrypt(sys.argv[1].encode()).decode())"
        )
        token = subprocess.check_output([str(legacy_python), "-c", script], text=True).strip()
        current = Fernet(self.normalize(self.key + "="))
        self.assertEqual(current.decrypt(token), b"legacy-password")
        modern_token = current.encrypt(b"modern-password").decode("ascii")
        result = subprocess.check_output(
            [str(legacy_python), "-c", script, modern_token], text=True,
        ).strip()
        self.assertEqual(result, "modern-password")


if __name__ == "__main__":
    unittest.main()
