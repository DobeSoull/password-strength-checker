"""Simple password strength tester."""

import re
import string
from dataclasses import dataclass

COMMON_PASSWORDS = {
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "password",
    "password1",
    "password123",
    "qwerty",
    "abc123",
    "letmein",
    "admin",
    "welcome",
    "iloveyou",
    "monkey",
    "dragon",
    "master",
    "sunshine",
    "princess",
    "football",
    "baseball",
}


@dataclass
class PasswordResult:
    """Result of a password strength evaluation."""

    score: int
    max_score: int
    rating: str
    feedback: list[str]


def _has_sequence(password: str, min_length: int = 4) -> bool:
    """Return True if password contains ascending/descending sequences of length >= min_length."""
    lowered = password.lower()
    if len(lowered) < min_length:
        return False

    for i in range(len(lowered) - min_length + 1):
        chunk = lowered[i : i + min_length]
        if all(ch.isalnum() for ch in chunk):
            diffs = [ord(chunk[j + 1]) - ord(chunk[j]) for j in range(len(chunk) - 1)]
            if all(d == 1 for d in diffs) or all(d == -1 for d in diffs):
                return True
    return False


def evaluate_password(password: str) -> PasswordResult:
    """Evaluate the strength of a password and return a score, rating, and feedback."""
    if not password:
        return PasswordResult(
            score=0,
            max_score=6,
            rating="Very Weak",
            feedback=["Password cannot be empty."],
        )

    feedback: list[str] = []
    score = 0

    # Length checks
    if len(password) >= 8:
        score += 1
    else:
        feedback.append("Use at least 8 characters.")

    if len(password) >= 12:
        score += 1
    elif len(password) >= 8:
        feedback.append("Consider using 12 or more characters for stronger security.")

    # Character variety checks
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(c in string.punctuation for c in password)

    if has_lower:
        score += 1
    else:
        feedback.append("Add lowercase letters (a-z).")

    if has_upper:
        score += 1
    else:
        feedback.append("Add uppercase letters (A-Z).")

    if has_digit:
        score += 1
    else:
        feedback.append("Add numbers (0-9).")

    if has_special:
        score += 1
    else:
        feedback.append("Add special characters (e.g. !@#$%^&*).")

    # Penalties for common or predictable patterns
    if password.lower() in COMMON_PASSWORDS:
        score = min(score, 1)
        feedback.append("Avoid commonly used passwords.")

    if re.search(r"(.)\1{2,}", password):
        score = max(0, score - 1)
        feedback.append("Avoid repeating the same character 3 or more times in a row.")

    if _has_sequence(password):
        score = max(0, score - 1)
        feedback.append("Avoid sequential characters like '1234' or 'abcd'.")

    ratings = {
        0: "Very Weak",
        1: "Very Weak",
        2: "Weak",
        3: "Fair",
        4: "Good",
        5: "Strong",
        6: "Very Strong",
    }

    return PasswordResult(
        score=score,
        max_score=6,
        rating=ratings[score],
        feedback=feedback,
    )


def main() -> None:
    """Run the interactive password strength tester CLI."""
    print("Password Strength Tester (type 'q' to quit)")
    print("-" * 44)

    while True:
        try:
            password = input("\nEnter a password to test: ")
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            break

        if password.lower() == "q":
            print("Goodbye!")
            break

        result = evaluate_password(password)
        print(f"Strength: {result.rating} ({result.score}/{result.max_score})")

        if result.feedback:
            print("Suggestions:")
            for tip in result.feedback:
                print(f"  - {tip}")
        else:
            print("Great job! No improvements needed.")


if __name__ == "__main__":
    main()
