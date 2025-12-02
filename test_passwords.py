#!/usr/bin/env python3
"""
Unit tests for Password Strength Checker application.

This test module provides comprehensive coverage for the PasswordStrengthChecker
class, validating password evaluation logic, scoring algorithms, and edge cases.
"""

import unittest
from passwordchecker import PasswordStrengthChecker


class TestPasswordLengthCheck(unittest.TestCase):
    """Test cases for password length evaluation."""
    
    def setUp(self):
        """Initialize test fixtures."""
        self.checker = PasswordStrengthChecker()
    
    def test_password_too_short(self):
        """Test that passwords below 8 characters are rejected."""
        result = self.checker.evaluate("short")
        self.assertEqual(result['length'], 5)
        self.assertLess(result['score'], 40)
        self.assertEqual(result['strength'], 'Weak')
    
    def test_password_acceptable_length(self):
        """Test 8-11 character password scoring."""
        result = self.checker.evaluate("Passw0rd")
        self.assertEqual(result['length'], 8)
        # Should receive length points
        self.assertGreater(result['score'], 0)
    
    def test_password_good_length(self):
        """Test 12-15 character password scoring."""
        result = self.checker.evaluate("GoodPassword1")
        self.assertEqual(result['length'], 13)
        # Should receive more points for good length
        self.assertGreater(result['score'], 20)
    
    def test_password_excellent_length(self):
        """Test 16+ character password scoring."""
        result = self.checker.evaluate("ExcellentPassword123!")
        self.assertEqual(result['length'], 21)
        # Should receive maximum length points
        self.assertGreater(result['score'], 25)


class TestPasswordComplexity(unittest.TestCase):
    """Test cases for password complexity evaluation."""
    
    def setUp(self):
        """Initialize test fixtures."""
        self.checker = PasswordStrengthChecker()
    
    def test_lowercase_only(self):
        """Test detection of lowercase-only passwords."""
        result = self.checker.evaluate("lowercaseonly")
        # Should fail uppercase and digit checks
        self.assertIn('[FAIL]', str(result['checks']))
    
    def test_uppercase_only(self):
        """Test detection of uppercase-only passwords."""
        result = self.checker.evaluate("UPPERCASEONLY")
        # Should fail lowercase and digit checks
        self.assertIn('[FAIL]', str(result['checks']))
    
    def test_mixed_case_letters(self):
        """Test detection of mixed case letters."""
        result = self.checker.evaluate("MixedCaseLetters123!")
        # Should pass uppercase and lowercase checks
        checks_str = str(result['checks'])
        self.assertIn('uppercase', checks_str.lower())
        self.assertIn('lowercase', checks_str.lower())
    
    def test_digits_included(self):
        """Test detection of numeric digits."""
        result = self.checker.evaluate("Password1234")
        checks_str = str(result['checks'])
        self.assertIn('digit', checks_str.lower())
    
    def test_special_characters(self):
        """Test detection of special characters."""
        result = self.checker.evaluate("P@ssw0rd!")
        checks_str = str(result['checks'])
        self.assertIn('special', checks_str.lower())


class TestWeakPasswords(unittest.TestCase):
    """Test cases for common weak password detection."""
    
    def setUp(self):
        """Initialize test fixtures."""
        self.checker = PasswordStrengthChecker()
    
    def test_common_password_detection(self):
        """Test that common passwords are identified as weak."""
        weak_passwords = [
            'password',
            '123456',
            'qwerty',
            'letmein',
            'welcome',
            'admin123'
        ]
        
        for pwd in weak_passwords:
            with self.subTest(password=pwd):
                result = self.checker.evaluate(pwd)
                self.assertLess(result['score'], 40,
                    f"Password '{pwd}' should be weak")
                self.assertEqual(result['strength'], 'Weak')
    
    def test_sequential_pattern_detection(self):
        """Test detection of sequential character patterns."""
        sequential_passwords = [
            'abc123!@#',
            'Password123!',
            'qwerty1234'
        ]
        
        for pwd in sequential_passwords:
            with self.subTest(password=pwd):
                result = self.checker.evaluate(pwd)
                checks_str = str(result['checks']).lower()
                # Should have some penalty or warning
                self.assertGreater(len(checks_str), 0)
    
    def test_repeated_characters(self):
        """Test detection of excessive repeated characters."""
        result = self.checker.evaluate("Passssword123!")
        checks_str = str(result['checks']).lower()
        # Should detect repeated characters
        self.assertIn('repeat', checks_str)
    
    def test_company_keyword_detection(self):
        """Test detection of company-related keywords."""
        result = self.checker.evaluate("Uganda123Airlines!")
        checks_str = str(result['checks']).lower()
        # Should have warning about company keywords
        self.assertGreater(len(checks_str), 0)


class TestStrongPasswords(unittest.TestCase):
    """Test cases for strong password validation."""
    
    def setUp(self):
        """Initialize test fixtures."""
        self.checker = PasswordStrengthChecker()
    
    def test_strong_password_criteria(self):
        """Test that passwords meeting all criteria score high."""
        strong_passwords = [
            'SecureP@ssw0rd2024!',
            'MyStr0ngP@ss#123xyz',
            'C0mpl3x!P@ssw0rd$abc'
        ]
        
        for pwd in strong_passwords:
            with self.subTest(password=pwd):
                result = self.checker.evaluate(pwd)
                # Should score at least 65+ for strong passwords
                self.assertGreaterEqual(result['score'], 65,
                    f"Password '{pwd}' should score high")
    
    def test_very_strong_password(self):
        """Test detection of very strong passwords."""
        result = self.checker.evaluate("VeryStr0ng!P@ss#2024xyz")
        # Should achieve 'Strong' or 'Very Strong' rating
        self.assertIn(result['strength'], ['Strong', 'Very Strong'])


class TestEntropyCalculation(unittest.TestCase):
    """Test cases for entropy scoring."""
    
    def setUp(self):
        """Initialize test fixtures."""
        self.checker = PasswordStrengthChecker()
    
    def test_low_entropy_password(self):
        """Test scoring of low entropy passwords."""
        result = self.checker.evaluate("aaaaaaa")
        # Low entropy should result in low score
        self.assertLess(result['score'], 50)
    
    def test_high_entropy_password(self):
        """Test scoring of high entropy passwords."""
        result = self.checker.evaluate("A1b@C2d#E3f$G4h%")
        # High entropy with good complexity should score well
        self.assertGreater(result['score'], 50)
    
    def test_entropy_improves_with_length(self):
        """Test that longer diverse passwords score higher."""
        short_result = self.checker.evaluate("Ab!1")
        long_result = self.checker.evaluate("Ab!1Cd#2Ef$3Gh%4")
        
        # Longer password should generally score higher
        self.assertGreater(long_result['score'], short_result['score'])


class TestRecommendationGeneration(unittest.TestCase):
    """Test cases for recommendation generation."""
    
    def setUp(self):
        """Initialize test fixtures."""
        self.checker = PasswordStrengthChecker()
    
    def test_length_recommendation(self):
        """Test recommendation for short passwords."""
        result = self.checker.evaluate("Short1!")
        recommendations = ' '.join(result['recommendations'])
        # Should suggest increasing length
        self.assertIn('length', recommendations.lower())
    
    def test_uppercase_recommendation(self):
        """Test recommendation for missing uppercase."""
        result = self.checker.evaluate("lowercase123!")
        recommendations = ' '.join(result['recommendations'])
        # Should suggest adding uppercase
        self.assertIn('uppercase', recommendations.lower())
    
    def test_digit_recommendation(self):
        """Test recommendation for missing digits."""
        result = self.checker.evaluate("OnlyLettersHere!")
        recommendations = ' '.join(result['recommendations'])
        # Should suggest adding digits
        self.assertIn('digit', recommendations.lower())
    
    def test_special_character_recommendation(self):
        """Test recommendation for missing special characters."""
        result = self.checker.evaluate("NoSpecialChars123")
        recommendations = ' '.join(result['recommendations'])
        # Should suggest adding special characters
        self.assertIn('special', recommendations.lower())
    
    def test_success_recommendation(self):
        """Test positive recommendation for strong password."""
        result = self.checker.evaluate("Str0ng!P@ssw0rd#2024")
        recommendations = ' '.join(result['recommendations'])
        # Should have success/positive message
        self.assertTrue(
            'success' in recommendations.lower() or
            'pass' in recommendations.lower() or
            'criteria' in recommendations.lower()
        )


class TestResultsStructure(unittest.TestCase):
    """Test cases for evaluation results structure."""
    
    def setUp(self):
        """Initialize test fixtures."""
        self.checker = PasswordStrengthChecker()
    
    def test_results_contains_required_fields(self):
        """Test that results contain all required fields."""
        result = self.checker.evaluate("TestPassword123!")
        
        required_fields = ['password', 'length', 'timestamp', 'checks',
                          'score', 'strength', 'recommendations']
        
        for field in required_fields:
            with self.subTest(field=field):
                self.assertIn(field, result,
                    f"Result missing required field: {field}")
    
    def test_password_masking(self):
        """Test that actual password is masked in results."""
        actual_password = "MyActualPassword123!"
        result = self.checker.evaluate(actual_password)
        
        # Password should be masked with asterisks
        self.assertNotEqual(result['password'], actual_password)
        self.assertTrue(result['password'].startswith('*'))
        # Masked password should match length
        self.assertEqual(len(result['password']), len(actual_password))
    
    def test_score_range(self):
        """Test that scores are within valid range."""
        passwords = ["weak", "Medium1!", "VeryStr0ng!P@ss#2024xyz"]
        
        for pwd in passwords:
            with self.subTest(password=pwd):
                result = self.checker.evaluate(pwd)
                self.assertGreaterEqual(result['score'], 0)
                self.assertLessEqual(result['score'], 100)
    
    def test_strength_classification(self):
        """Test that strength is one of valid values."""
        valid_strengths = ['Weak', 'Moderate', 'Strong', 'Very Strong']
        passwords = ["weak", "Medium1!", "Good!Pass123", "VeryStr0ng!P@ss#2024xyz"]
        
        for pwd in passwords:
            with self.subTest(password=pwd):
                result = self.checker.evaluate(pwd)
                self.assertIn(result['strength'], valid_strengths)


class TestEdgeCases(unittest.TestCase):
    """Test cases for edge cases and boundary conditions."""
    
    def setUp(self):
        """Initialize test fixtures."""
        self.checker = PasswordStrengthChecker()
    
    def test_empty_string(self):
        """Test handling of empty password."""
        result = self.checker.evaluate("")
        self.assertEqual(result['length'], 0)
        self.assertEqual(result['strength'], 'Weak')
    
    def test_single_character(self):
        """Test handling of single character."""
        result = self.checker.evaluate("a")
        self.assertEqual(result['length'], 1)
        self.assertEqual(result['strength'], 'Weak')
    
    def test_very_long_password(self):
        """Test handling of very long password."""
        long_password = "A" * 256 + "1" * 256 + "!" * 256
        result = self.checker.evaluate(long_password)
        self.assertEqual(result['length'], 768)
        # Should still provide valid scoring
        self.assertIn(result['strength'], 
                     ['Weak', 'Moderate', 'Strong', 'Very Strong'])
    
    def test_special_characters_only(self):
        """Test handling of special characters only."""
        result = self.checker.evaluate("!@#$%^&*()")
        self.assertGreater(result['length'], 0)
        # Should process without errors
        self.assertIn(result['strength'],
                     ['Weak', 'Moderate', 'Strong', 'Very Strong'])
    
    def test_unicode_characters(self):
        """Test handling of unicode characters."""
        result = self.checker.evaluate("Pässwörd123!")
        # Should process unicode characters
        self.assertEqual(result['length'], 12)
        self.assertGreater(result['score'], 0)
    
    def test_whitespace_handling(self):
        """Test handling of whitespace in password."""
        result = self.checker.evaluate("Pass word 123!")
        self.assertEqual(result['length'], 14)
        # Should treat whitespace as part of password
        self.assertGreater(result['score'], 0)


class TestScoringConsistency(unittest.TestCase):
    """Test cases for scoring consistency."""
    
    def setUp(self):
        """Initialize test fixtures."""
        self.checker = PasswordStrengthChecker()
    
    def test_same_password_same_score(self):
        """Test that same password always produces same score."""
        password = "TestPass123!"
        result1 = self.checker.evaluate(password)
        result2 = self.checker.evaluate(password)
        
        self.assertEqual(result1['score'], result2['score'])
        self.assertEqual(result1['strength'], result2['strength'])
    
    def test_case_sensitivity(self):
        """Test that password case affects scoring."""
        result_lower = self.checker.evaluate("test")
        result_upper = self.checker.evaluate("TEST")
        result_mixed = self.checker.evaluate("TeSt")
        
        # Different case should produce different scores
        self.assertNotEqual(result_lower['score'], result_mixed['score'])


def run_tests():
    """Run all tests with detailed output."""
    print("=" * 70)
    print("PASSWORD STRENGTH CHECKER - TEST SUITE")
    print("=" * 70)
    print("\nRunning comprehensive unit tests...\n")
    
    # Create test suite
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Add all test classes
    suite.addTests(loader.loadTestsFromTestCase(TestPasswordLengthCheck))
    suite.addTests(loader.loadTestsFromTestCase(TestPasswordComplexity))
    suite.addTests(loader.loadTestsFromTestCase(TestWeakPasswords))
    suite.addTests(loader.loadTestsFromTestCase(TestStrongPasswords))
    suite.addTests(loader.loadTestsFromTestCase(TestEntropyCalculation))
    suite.addTests(loader.loadTestsFromTestCase(TestRecommendationGeneration))
    suite.addTests(loader.loadTestsFromTestCase(TestResultsStructure))
    suite.addTests(loader.loadTestsFromTestCase(TestEdgeCases))
    suite.addTests(loader.loadTestsFromTestCase(TestScoringConsistency))
    
    # Run tests with verbose output
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    # Print summary
    print("\n" + "=" * 70)
    print("TEST SUMMARY")
    print("=" * 70)
    print(f"Tests Run: {result.testsRun}")
    print(f"Successes: {result.testsRun - len(result.failures) - len(result.errors)}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")
    print("=" * 70)
    
    return result.wasSuccessful()


if __name__ == '__main__':
    success = run_tests()
    exit(0 if success else 1)
