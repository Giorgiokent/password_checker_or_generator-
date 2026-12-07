import secrets
import string


def make_secure_password(length=16, include_uppercase=True, include_numbers=True, include_symbols=True):
    if length < 1:
        raise ValueError("Password length must be at least 1")

    chars = string.ascii_lowercase
    required_groups = [string.ascii_lowercase]

    if include_uppercase:
        chars += string.ascii_uppercase
        required_groups.append(string.ascii_uppercase)
    if include_numbers:
        chars += string.digits
        required_groups.append(string.digits)
    if include_symbols:
        chars += string.punctuation
        required_groups.append(string.punctuation)

    if length < len(required_groups):
        raise ValueError(
            f"Password length must be at least {len(required_groups)} "
            "for the requested character types"
        )

    password_chars = [secrets.choice(group) for group in required_groups]
    password_chars += [
        secrets.choice(chars)
        for _ in range(length - len(password_chars))
    ]

    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars)


if __name__ == "__main__":
    print("password examples")
    print(f"default password: {make_secure_password()}")
    print(f"easy password(8, no numbers): {make_secure_password(length=8, include_numbers=False)}")
    print(f"symbols and letters: {make_secure_password(length=18, include_numbers=False, include_symbols=True)}")
