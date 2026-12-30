"""Модульные тесты для консольного генератора паролей passgen."""

import re
import string
import subprocess
import sys
import unittest
from pathlib import Path

# Путь к тестируемой программе и допустимые наборы символов из спецификации.
PASSGEN_PATH: Path = Path(__file__).with_name("passgen.py")
SYMBOLS: str = "!@#$%^&*()-_=+"
LETTERS: str = string.ascii_letters
LOWERCASE: str = string.ascii_lowercase
DIGITS: str = string.digits


class TestPassgen(unittest.TestCase):
    """Проверки функциональных требований спецификации passgen."""

    def _run_passgen(self, *args: str) -> subprocess.CompletedProcess[str]:
        """Запустить passgen.py с переданными аргументами."""
        return subprocess.run(
            [sys.executable, str(PASSGEN_PATH), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def _get_password(self, *args: str) -> str:
        """Запустить passgen.py и вернуть сгенерированный пароль."""
        result = self._run_passgen(*args)
        self.assertEqual(
            result.returncode,
            0,
            msg=f"Ожидался код 0, stderr: {result.stderr!r}",
        )
        return result.stdout.strip()

    def test_default_length_and_charset(self) -> None:
        """Без флагов пароль имеет длину 12 и состоит из латинских букв."""
        upper_found = False
        lower_found = False
        for _ in range(10):
            result = self._run_passgen()
            self.assertEqual(result.returncode, 0)
            lines = result.stdout.splitlines()
            self.assertEqual(len(lines), 1, msg="Пароль должен быть одной строкой")
            password = lines[0]
            self.assertEqual(len(password), 12)
            self.assertTrue(
                all(char in LETTERS for char in password),
                msg=f"Недопустимые символы: {password!r}",
            )
            upper_found = upper_found or any(
                char in string.ascii_uppercase for char in password
            )
            lower_found = lower_found or any(
                char in string.ascii_lowercase for char in password
            )
        self.assertTrue(upper_found, msg="Не встретились заглавные буквы")
        self.assertTrue(lower_found, msg="Не встретились строчные буквы")

    def test_length_short_and_long_options(self) -> None:
        """Опции -l и --length задают длину пароля."""
        for option in ("-l", "--length"):
            with self.subTest(option=option):
                password = self._get_password(option, "32")
                self.assertEqual(len(password), 32)
                self.assertTrue(all(char in LETTERS for char in password))

    def test_digits_flag(self) -> None:
        """Флаги -d и --digits добавляют цифры в пароль."""
        allowed = LETTERS + DIGITS
        for option in ("-d", "--digits"):
            with self.subTest(option=option):
                digits_found = False
                for _ in range(5):
                    password = self._get_password(option, "-l", "128")
                    self.assertEqual(len(password), 128)
                    self.assertTrue(
                        all(char in allowed for char in password),
                        msg=f"Недопустимые символы: {password!r}",
                    )
                    digits_found = digits_found or any(
                        char in DIGITS for char in password
                    )
                self.assertTrue(digits_found, msg="Не встретились цифры")

    def test_symbols_flag(self) -> None:
        """Флаги -s и --symbols добавляют спецсимволы в пароль."""
        allowed = LETTERS + SYMBOLS
        for option in ("-s", "--symbols"):
            with self.subTest(option=option):
                symbols_found = False
                for _ in range(5):
                    password = self._get_password(option, "-l", "128")
                    self.assertEqual(len(password), 128)
                    self.assertTrue(
                        all(char in allowed for char in password),
                        msg=f"Недопустимые символы: {password!r}",
                    )
                    symbols_found = symbols_found or any(
                        char in SYMBOLS for char in password
                    )
                self.assertTrue(symbols_found, msg="Не встретились спецсимволы")

    def test_no_upper_flag(self) -> None:
        """Флаг --no-upper исключает заглавные латинские буквы."""
        password = self._get_password("--no-upper", "-l", "128")
        self.assertEqual(len(password), 128)
        self.assertTrue(
            all(char in LOWERCASE for char in password),
            msg=f"Недопустимые символы: {password!r}",
        )

    def test_combined_flags(self) -> None:
        """Все флаги могут использоваться одновременно."""
        allowed = LOWERCASE + DIGITS + SYMBOLS
        password = self._get_password(
            "--digits", "--symbols", "--no-upper", "-l", "128"
        )
        self.assertEqual(len(password), 128)
        self.assertTrue(all(char in allowed for char in password))
        self.assertTrue(any(char in DIGITS for char in password))
        self.assertTrue(any(char in SYMBOLS for char in password))

    def test_allowed_length_boundaries(self) -> None:
        """Длины 4 и 128 включительно допустимы."""
        for length in (4, 128):
            with self.subTest(length=length):
                password = self._get_password("-l", str(length))
                self.assertEqual(len(password), length)

    def test_invalid_length_returns_error(self) -> None:
        """При длине меньше 4 или больше 128 выводится ошибка и код 1."""
        for length in (0, 3, 129):
            with self.subTest(length=length):
                result = self._run_passgen("-l", str(length))
                self.assertEqual(result.returncode, 1)
                self.assertTrue(
                    result.stderr.strip(),
                    msg="Ожидалось сообщение об ошибке в stderr",
                )
                self.assertEqual(
                    result.stdout.strip(),
                    "",
                    msg="При ошибке пароль не должен печататься в stdout",
                )

    def test_uses_secrets_and_not_random(self) -> None:
        """В исходном коде используется secrets и не используется random."""
        source = PASSGEN_PATH.read_text(encoding="utf-8")
        self.assertRegex(
            source,
            re.compile(r"\bimport\s+secrets\b|\bfrom\s+secrets\s+import\b"),
            msg="Модуль secrets должен использоваться",
        )
        self.assertNotRegex(
            source,
            re.compile(r"\bimport\s+random\b|\bfrom\s+random\s+import\b"),
            msg="Модуль random запрещён спецификацией",
        )


if __name__ == "__main__":
    unittest.main()
