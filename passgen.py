"""Консольный генератор криптографически стойких паролей."""

import argparse
import secrets
import string
import sys

# Спецсимволы, допустимые спецификацией.
SYMBOLS: str = "!@#$%^&*()-_=+"
MIN_LENGTH: int = 4
MAX_LENGTH: int = 128
DEFAULT_LENGTH: int = 12


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Разобрать аргументы командной строки."""
    parser = argparse.ArgumentParser(
        description="Генератор криптографически стойких паролей."
    )
    parser.add_argument(
        "-l",
        "--length",
        type=int,
        default=DEFAULT_LENGTH,
        help="Длина пароля (от 4 до 128, по умолчанию 12).",
    )
    parser.add_argument(
        "-d",
        "--digits",
        action="store_true",
        help="Включить цифры 0-9.",
    )
    parser.add_argument(
        "-s",
        "--symbols",
        action="store_true",
        help="Включить спецсимволы.",
    )
    parser.add_argument(
        "--no-upper",
        action="store_true",
        help="Исключить заглавные латинские буквы A-Z.",
    )
    return parser.parse_args(argv)


def validate_length(length: int) -> None:
    """Проверить допустимость длины пароля."""
    if length < MIN_LENGTH or length > MAX_LENGTH:
        print(
            f"Ошибка: длина пароля должна быть от {MIN_LENGTH} "
            f"до {MAX_LENGTH} символов включительно.",
            file=sys.stderr,
        )
        sys.exit(1)


def build_alphabet(use_digits: bool, use_symbols: bool, no_upper: bool) -> str:
    """Сформировать набор символов для генерации пароля."""
    alphabet = string.ascii_lowercase
    if not no_upper:
        alphabet += string.ascii_uppercase
    if use_digits:
        alphabet += string.digits
    if use_symbols:
        alphabet += SYMBOLS
    return alphabet


def generate_password(
    length: int,
    use_digits: bool,
    use_symbols: bool,
    no_upper: bool,
) -> str:
    """Сгенерировать пароль заданной длины из выбранного набора символов."""
    alphabet = build_alphabet(use_digits, use_symbols, no_upper)
    return "".join(secrets.choice(alphabet) for _ in range(length))


def main(argv: list[str] | None = None) -> int:
    """Точка входа программы."""
    args = parse_args(argv)
    validate_length(args.length)
    password = generate_password(
        args.length,
        args.digits,
        args.symbols,
        args.no_upper,
    )
    print(password)
    return 0


if __name__ == "__main__":
    sys.exit(main())
