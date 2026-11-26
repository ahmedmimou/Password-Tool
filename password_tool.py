"""Password Strength Checker + Generator."""

import argparse
import getpass
import math
import secrets
import string
import sys
from pathlib import Path

# The list sits next to this script, whatever folder you run it from
COMMON_PASSWORDS_FILE = Path(__file__).parent / "common_passwords.txt"


def load_common_passwords():
    """Read the common passwords file and return them as a set."""
    try:
        with open(COMMON_PASSWORDS_FILE, encoding="utf-8") as f:
            return {line.strip().lower() for line in f if line.strip()}
    except FileNotFoundError:
        print(f"Warning: {COMMON_PASSWORDS_FILE} not found, skipping that check.")
        return set()


def calculate_entropy(password):
    """Estimate entropy in bits: length x log2(size of the character pool)."""
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)

    if pool == 0:
        return 0.0
    return len(password) * math.log2(pool)


def get_level(entropy):
    """Turn an entropy value into Weak / Medium / Strong."""
    if entropy < 40:
        return "Weak"
    if entropy < 60:
        return "Medium"
    return "Strong"


def check_password(password):
    """Analyse a password and return (entropy, level, tips)."""
    tips = []

    # 1. Common passwords: weak no matter the length or variety
    if password.lower() in load_common_passwords():
        tips.append("This password is among the most common ones. Never use it.")
        return 0.0, "Weak", tips

    # 2. Entropy: how hard the password is to guess
    entropy = calculate_entropy(password)
    level = get_level(entropy)

    # 3. Tips to improve it
    if len(password) < 12:
        tips.append("Make it longer: 12+ characters is much safer.")
    if not any(c.islower() for c in password):
        tips.append("Add lowercase letters.")
    if not any(c.isupper() for c in password):
        tips.append("Add uppercase letters.")
    if not any(c.isdigit() for c in password):
        tips.append("Add digits.")
    if not any(c in string.punctuation for c in password):
        tips.append("Add symbols like ! @ # $.")

    return entropy, level, tips


def generate_password(length=16, use_symbols=True):
    """Generate a random password using the secrets module."""
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if use_symbols:
        pools.append(string.punctuation)

    if length < 8:
        raise ValueError("Password length must be at least 8.")

    all_chars = "".join(pools)

    # One character from each pool guarantees variety...
    chars = [secrets.choice(pool) for pool in pools]
    # ...then we fill the rest with random characters from everything
    chars += [secrets.choice(all_chars) for _ in range(length - len(chars))]

    # Shuffle so the guaranteed characters are not always at the start
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def read_password_masked(prompt="Password: "):
    """Read a password from the keyboard and show a * for each character."""
    # Not a real terminal (piped input, some editors): fall back to hidden input
    if not sys.stdin.isatty():
        return getpass.getpass(prompt)

    sys.stdout.write(prompt)
    sys.stdout.flush()
    chars = []

    if sys.platform == "win32":
        import msvcrt

        while True:
            ch = msvcrt.getwch()
            if ch in ("\r", "\n"):  # Enter
                break
            if ch == "\x03":  # Ctrl+C
                raise KeyboardInterrupt
            if ch == "\b":  # Backspace
                if chars:
                    chars.pop()
                    sys.stdout.write("\b \b")
            elif ch in ("\x00", "\xe0"):  # Arrow keys, F-keys: ignore
                msvcrt.getwch()
            else:
                chars.append(ch)
                sys.stdout.write("*")
            sys.stdout.flush()
    else:
        import termios
        import tty

        fd = sys.stdin.fileno()
        old_settings = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd)  # read key by key, without echo
            while True:
                ch = sys.stdin.read(1)
                if ch in ("\r", "\n"):  # Enter
                    break
                if ch in ("\x7f", "\b"):  # Backspace
                    if chars:
                        chars.pop()
                        sys.stdout.write("\b \b")
                else:
                    chars.append(ch)
                    sys.stdout.write("*")
                sys.stdout.flush()
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)

    sys.stdout.write("\n")
    return "".join(chars)


def print_report(password):
    """Check a password and print the result."""
    entropy, level, tips = check_password(password)

    print(f"\nEntropy: {entropy:.1f} bits")
    print(f"Strength: {level}")

    if tips:
        print("\nTips:")
        for tip in tips:
            print(f"  - {tip}")


def build_parser():
    """Define the command-line interface."""
    parser = argparse.ArgumentParser(
        description="Check password strength or generate secure passwords."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Command: check
    check_parser = subparsers.add_parser(
        "check", help="check the strength of a password"
    )
    check_parser.add_argument(
        "password",
        nargs="?",
        help="password to check (if omitted, you are asked to type it, hidden)",
    )

    # Command: generate
    gen_parser = subparsers.add_parser(
        "generate", help="generate a random password"
    )
    gen_parser.add_argument(
        "-l", "--length", type=int, default=16,
        help="password length (default: 16, minimum: 8)",
    )
    gen_parser.add_argument(
        "--no-symbols", action="store_true",
        help="do not use symbols",
    )

    return parser


def main():
    args = build_parser().parse_args()

    if args.command == "generate":
        try:
            password = generate_password(args.length, use_symbols=not args.no_symbols)
        except ValueError as error:
            print(f"Error: {error}")
            return
        print(f"Generated password: {password}")
    else:
        password = args.password or read_password_masked("Enter a password to check: ")

    print_report(password)


if __name__ == "__main__":
    main()