"""Unit tests for password_tester."""

import unittest

from password_tester import evaluate_password


class TestPasswordTester(unittest.TestCase):
    def test_empty_password(self):
        result = evaluate_password("")
        self.assertEqual(result.score, 0)
        self.assertEqual(result.rating, "Very Weak")

    def test_common_password(self):
        result = evaluate_password("password")
        self.assertLessEqual(result.score, 1)
        self.assertIn("Avoid commonly used passwords.", result.feedback)

    def test_short_password(self):
        result = evaluate_password("Ab1!")
        self.assertIn("Use at least 8 characters.", result.feedback)

    def test_repeated_characters_penalty(self):
        result = evaluate_password("Aaaabbbb111!")
        self.assertIn(
            "Avoid repeating the same character 3 or more times in a row.",
            result.feedback,
        )

    def test_sequential_characters_penalty(self):
        result = evaluate_password("MyPass1234!")
        self.assertIn(
            "Avoid sequential characters like '1234' or 'abcd'.",
            result.feedback,
        )

    def test_strong_password(self):
        result = evaluate_password("T9#mK2$vL8@pQ5!z")
        self.assertEqual(result.score, 6)
        self.assertEqual(result.rating, "Very Strong")
        self.assertEqual(result.feedback, [])


if __name__ == "__main__":
    unittest.main()
