# Password Tool

A small command-line tool written in Python to **check the strength of a password** and **generate secure random passwords**.

I built it as a beginner project to learn about password security, entropy and the `secrets` module.

## Features

- **Strength checker**: estimates the entropy of a password (in bits) and rates it Weak, Medium or Strong
- **Common-password detection**: any password found in a list of leaked passwords is rated Weak, whatever its length
- **Tips**: tells you what to improve (length, uppercase, digits, symbols)
- **Secure generator**: creates random passwords with Python's `secrets` module (not `random`)
- **Hidden input**: when you type a password, each character shows as `*`
- **Tests**: 23 automated tests with pytest

## Requirements

- Python 3.8 or newer
- No external library to run the tool (`pytest` is only needed for the tests)

## Installation

```bash
git clone https://github.com/<your-username>/password-tool.git
cd password-tool
```

## Usage

```bash
# Check a password (typed with * shown for each character)
python password_tool.py check

# Check a password given directly (see the security note below)
python password_tool.py check "Hello123"

# Generate a password (16 characters by default)
python password_tool.py generate

# Generate a 24-character password
python password_tool.py generate -l 24

# Generate a password without symbols
python password_tool.py generate --no-symbols

# Show all options
python password_tool.py --help
```

On Linux and macOS, use `python3` instead of `python`.

### Example

```
$ python password_tool.py check "Hello123"

Entropy: 47.6 bits
Strength: Medium

Tips:
  - Make it longer: 12+ characters is much safer.
  - Add symbols like ! @ # $.
```

```
$ python password_tool.py generate
Generated password: k#9Rt!vQ2m@Lx7Zp

Entropy: 104.9 bits
Strength: Strong
```

## How it works

### Entropy

The strength is estimated with the entropy formula:

```
entropy (bits) = length x log2(size of the character pool)
```

The pool depends on the types of characters used: 26 lowercase, 26 uppercase, 10 digits and 32 symbols (94 in total). Each extra bit doubles the number of guesses an attacker needs.

| Entropy | Level |
|---------|--------|
| under 40 bits | Weak |
| 40 to 59 bits | Medium |
| 60 bits or more | Strong |

A consequence worth knowing: **length matters more than complexity**. A long password with only lowercase letters (like `purplehorsejumping`, about 84 bits) beats a short one with every character type (like `Xk9$mP2!`, about 52 bits).

### Common passwords

Before computing entropy, the tool compares the password (in lowercase) with `common_passwords.txt`. If it is in the list, the result is Weak with 0 bits. The included list is short (about 60 entries) so the project stays easy to read. You can replace it with a bigger public list, one password per line, without changing the code.

### Generator

`generate_password()` uses `secrets.choice` and `secrets.SystemRandom().shuffle`. The `secrets` module gets its randomness from the operating system, so it is suitable for passwords. The `random` module is predictable and should never be used for this. The generator also guarantees at least one lowercase letter, one uppercase letter, one digit and, by default, one symbol.

## Security notes

- Passing a password directly on the command line (`check "MyPassword"`) can leave it in your shell history and make it visible to other users on the machine. For real passwords, run `check` with no argument and type it at the prompt.
- This tool runs fully offline. Nothing you type is sent anywhere or saved.
- The entropy value is an **estimate**. It assumes the password is random, which is not true for passwords built from real words.

## Running the tests

```bash
python -m pip install pytest
python -m pytest
```

Run the command from the project root. Using `python -m pytest` (and not only `pytest`) lets the tests import `password_tool`.

## Project structure

```
password-tool/
├── password_tool.py        # the tool: checker, generator and CLI
├── common_passwords.txt    # list of common passwords
├── tests/
│   └── test_password_tool.py
├── README.md
└── .gitignore
```

## Known limitations

- The entropy formula over-rates passwords based on words, such as `Tr0ub4dor&3`
- The common-password check is an exact match: `password1!` is caught, but `password1!!` is not
- The masked input and the command-line parsing are not covered by automated tests, because they need a real terminal
- On Linux and macOS, arrow keys add extra `*` while typing a password

## Future work

- Detect variations of common passwords (added digits, `a` replaced by `@`)
- Detect keyboard patterns (`qwerty`, `1234`) and repeated characters
- Add a passphrase generator (several random words)
- Use a much larger common-password list

## What I learned

- How entropy measures password strength
- Why `secrets` must be used instead of `random` for security
- Building a command-line interface with `argparse` and subcommands
- Reading input without showing it (`getpass`, `msvcrt`, `termios`)
- Splitting code into small functions and testing them with pytest

## License

Copyright (c) 2026 Ahmed. All rights reserved. This code is published for viewing and learning only. Copying, modifying or redistributing it requires written permission. See the [LICENSE](LICENSE) file.