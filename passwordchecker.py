#!/usr/bin/env python3
"""
Password Strength Checker
Evaluates password strength based on multiple criteria and provides feedback.
"""

import os
import re
import sys
import json
from datetime import datetime
from typing import Dict, List, Tuple
import getpass  # For secure password input


class PasswordStrengthChecker:
    """
    A comprehensive password strength evaluation tool.
    """
    
    # Common weak passwords to check against
    COMMON_PASSWORDS = {
        'password', '123456', 'qwerty', 'letmein', 'welcome',
        'monkey', 'dragon', 'baseball', 'football', 'admin123',
        'password123', 'iloveyou', 'sunshine', 'master', 'hello',
        'charlie', 'donald', 'trustno1', 'mustang', 'superman'
    }
    
    # Company-specific weak patterns (for Uganda Airlines example)
    COMPANY_KEYWORDS = ['uganda', 'airlines', 'entebbe', 'airline', 'flight']
    
    def __init__(self):
        self.results = {}
        self.score = 0
        self.max_score = 100
        
    def check_length(self, password: str) -> Tuple[int, str]:
        """Check password length and award points accordingly.
        
        Args:
            password: The password to evaluate.
            
        Returns:
            Tuple of (points_awarded, feedback_message).
        """
        password_length = len(password)
        
        if password_length < 8:
            return 0, "Too short (minimum 8 characters required)"
        elif password_length < 12:
            return 15, "Acceptable length"
        elif password_length < 16:
            return 25, "[PASS] Good length"
        else:
            return 30, "[PASS] Excellent length"
    
    def check_complexity(self, password: str) -> Tuple[int, List[str]]:
        """Check for character variety and complexity.
        
        Args:
            password: The password to evaluate.
            
        Returns:
            Tuple of (points_awarded, list_of_feedback_messages).
        """
        complexity_checks = []
        points = 0
        
        # Check for lowercase letters
        if re.search(r'[a-z]', password):
            points += 10
            complexity_checks.append("[PASS] Contains lowercase letters")
        else:
            complexity_checks.append("[FAIL] Missing lowercase letters")
        
        # Check for uppercase letters
        if re.search(r'[A-Z]', password):
            points += 10
            complexity_checks.append("[PASS] Contains uppercase letters")
        else:
            complexity_checks.append("[FAIL] Missing uppercase letters")
        
        # Check for digits
        if re.search(r'\d', password):
            points += 10
            complexity_checks.append("[PASS] Contains digits")
        else:
            complexity_checks.append("[FAIL] Missing digits")
        
        # Check for special characters
        if re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?]', password):
            points += 15
            complexity_checks.append("[PASS] Contains special characters")
        else:
            complexity_checks.append("[WARNING] No special characters present")
        
        return points, complexity_checks
    
    def check_common_patterns(self, password: str) -> Tuple[int, List[str], bool]:
        """Check for weak patterns and common passwords.
        
        Args:
            password: The password to evaluate.
            
        Returns:
            Tuple of (points_awarded, list_of_issues_found).
        """
        issues = []
        penalty = 0
        password_lower = password.lower()
        is_common_password = False
        
        # Check against dictionary of common passwords
        if password_lower in self.COMMON_PASSWORDS:
            penalty -= 30
            issues.append("[FAIL] Password found in common passwords list")
            is_common_password = True
        
        # Check for sequential character patterns
        sequential_patterns = [
            '123', '234', '345', '456', '567', '678', '789',
            'abc', 'bcd', 'cde', 'def', 'efg', 'fgh', 'ghi',
            'qwe', 'wer', 'ert', 'rty', 'tyu', 'yui', 'uio', 'iop'
        ]
        
        for pattern in sequential_patterns:
            if pattern in password_lower:
                penalty -= 10
                issues.append(f"[FAIL] Contains sequential pattern: {pattern}")
                break
        
        # Check for company-related weak patterns
        for keyword in self.COMPANY_KEYWORDS:
            if keyword in password_lower:
                penalty -= 15
                issues.append("[WARNING] Avoid using company-related words")
                break
        
        # Check for excessive repeated characters
        if re.search(r'(.)\1{2,}', password_lower):
            penalty -= 10
            issues.append("[FAIL] Too many repeated consecutive characters")
        
        if not issues:
            issues.append("[PASS] No weak patterns detected")

        # Calculate base points accounting for penalties
        # Reduce base points for very short passwords to avoid awarding
        # high pattern points when length is insufficient.
        if len(password) < 8:
            default_base = 10
        else:
            default_base = 25

        base_points = default_base if penalty == 0 else max(0, default_base + penalty)

        return base_points, issues, is_common_password
    
    def check_entropy(self, password: str) -> Tuple[int, str]:
        """Calculate password entropy (simplified approximation).
        
        Args:
            password: The password to evaluate.
            
        Returns:
            Tuple of (points_awarded, entropy_feedback_message).
        """
        character_set_size = 0
        
        if re.search(r'[a-z]', password):
            character_set_size += 26
        if re.search(r'[A-Z]', password):
            character_set_size += 26
        if re.search(r'\d', password):
            character_set_size += 10
        if re.search(r'[^a-zA-Z0-9]', password):
            character_set_size += 32
        
        if character_set_size == 0:
            return 0, "[FAIL] No valid character set detected"
        
        # Calculate entropy approximation
        entropy_value = len(password) * (character_set_size.bit_length())
        
        if entropy_value < 100:
            return 5, "[WARNING] Low entropy detected"
        elif entropy_value < 200:
            return 15, "[PASS] Moderate entropy level"
        else:
            return 25, "[PASS] High entropy level"
    
    def evaluate(self, password: str) -> Dict:
        """Main evaluation function for password strength assessment.
        
        Performs comprehensive password evaluation across multiple criteria:
        - Length validation
        - Character complexity
        - Common pattern detection
        - Entropy calculation
        
        Args:
            password: The password string to evaluate.
            
        Returns:
            Dictionary containing evaluation results including score, strength,
            individual check details, and recommendations.
        """
        self.results = {
            'password': '*' * len(password),
            'length': len(password),
            'timestamp': datetime.now().isoformat(),
            'checks': [],
            'score': 0,
            'strength': '',
            'recommendations': []
        }
        
        self.score = 0
        
        # Perform length check
        points, message = self.check_length(password)
        self.score += points
        self.results['checks'].append({
            'category': 'Length',
            'score': points,
            'message': message
        })
        
        # Perform complexity check
        points, messages = self.check_complexity(password)
        self.score += points
        for msg in messages:
            self.results['checks'].append({
                'category': 'Complexity',
                'score': points if msg.startswith('[PASS]') else 0,
                'message': msg
            })
        
        # Perform pattern analysis
        points, messages, is_common = self.check_common_patterns(password)
        self.score += points
        for msg in messages:
            self.results['checks'].append({
                'category': 'Patterns',
                'score': points if msg.startswith('[PASS]') else 0,
                'message': msg
            })
        
        # Perform entropy calculation
        points, message = self.check_entropy(password)
        self.score += points
        self.results['checks'].append({
            'category': 'Entropy',
            'score': points,
            'message': message
        })
        
        # Normalize final score to 0-100 range
        # Apply an extra penalty for known common passwords to ensure
        # they do not receive misleadingly high scores.
        if 'is_common' in locals() and is_common:
            self.score = max(0, self.score - 10)

        self.results['score'] = max(0, min(self.score, self.max_score))
        
        # Classify strength level
        self._classify_strength(self.results['score'])
        
        # Generate personalized recommendations
        self._generate_recommendations(password)
        
        return self.results
    
    def _classify_strength(self, score: int) -> None:
        """Classify password strength based on score.
        
        Args:
            score: The numerical score (0-100) to classify.
        """
        if score < 40:
            self.results['strength'] = 'Weak'
            self.results['color'] = 'red'
        elif score < 70:
            self.results['strength'] = 'Moderate'
            self.results['color'] = 'yellow'
        elif score < 85:
            self.results['strength'] = 'Strong'
            self.results['color'] = 'light_green'
        else:
            self.results['strength'] = 'Very Strong'
            self.results['color'] = 'green'
    
    def _generate_recommendations(self, password: str) -> None:
        """Generate personalized improvement recommendations.
        
        Args:
            password: The password being evaluated.
        """
        recommendations = []
        
        if len(password) < 12:
            recommendations.append(
                "[SUGGESTION] Increase password length to at least 12 characters"
            )
        
        if not re.search(r'[A-Z]', password):
            recommendations.append("[SUGGESTION] Add uppercase letters to password")
        
        if not re.search(r'\d', password):
            recommendations.append("[SUGGESTION] Include numeric digits in password")
        
        if not re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?]', password):
            recommendations.append(
                "[SUGGESTION] Add special characters (e.g., !@#$%)"
            )
        
        if password.lower() in self.COMMON_PASSWORDS:
            recommendations.append(
                "[SUGGESTION] Avoid using common dictionary words"
            )
        
        if not recommendations:
            recommendations.append(
                "[SUCCESS] Password meets all basic security criteria"
            )
            recommendations.append(
                "[TIP] Consider using a password manager for secure storage"
            )
        
        self.results['recommendations'] = recommendations
    
    def display_results(self, results: Dict) -> None:
        """Display password evaluation results in formatted output.
        
        Args:
            results: The evaluation results dictionary from evaluate() method.
        """
        print("\n" + "="*50)
        print("PASSWORD STRENGTH REPORT")
        print("="*50)
        
        print(f"\nPassword: {'*' * results['length']}")
        print(f"Length: {results['length']} characters")
        print(f"\nSecurity Score: {results['score']}/100")
        print(f"Strength Level: {results['strength']}")
        
        print("\n" + "-"*50)
        print("EVALUATION RESULTS")
        print("-"*50)
        
        for check in results['checks']:
            if 'Complexity' in check['category'] and 'score' in check:
                continue
            print(f"{check['message']}")
        
        print("\n" + "-"*50)
        print("RECOMMENDATIONS FOR IMPROVEMENT")
        print("-"*50)
        
        for recommendation in results['recommendations']:
            print(recommendation)
        
        print("\n" + "="*50)
        
        # Persist results to file
        self._save_to_file(results)
    
    def _save_to_file(self, results: Dict) -> str:
        """Save evaluation results to JSON file for audit trail.
        
        The actual password is never written to file. Only evaluation
        results and metadata are persisted.
        
        Args:
            results: The evaluation results dictionary.
            
        Returns:
            The filename of the saved report.
        """
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"password_report_{timestamp}.json"

        # Ensure reports directory exists
        reports_dir = 'password reports'
        try:
            os.makedirs(reports_dir, exist_ok=True)
        except OSError:
            # Fall back to current directory if creation fails
            reports_dir = '.'

        # Create safe copy without sensitive data
        safe_results = results.copy()
        safe_results.pop('password', None)

        filepath = os.path.join(reports_dir, filename)
        with open(filepath, 'w', encoding='utf-8') as file:
            json.dump(safe_results, file, indent=2)

        print(f"Report saved to: {filepath}")
        return filepath


def main() -> None:
    """Main entry point for the password strength checker CLI application.
    
    Provides interactive menu for users to:
    - Evaluate existing passwords
    - Generate new strong passwords
    - View detailed reports
    """
    print("="*50)
    print("PASSWORD STRENGTH CHECKER")
    print("="*50)
    print("\nThis tool evaluates password security based on:")
    print("- Password length requirements")
    print("- Character variety (uppercase, lowercase, numbers, symbols)")
    print("- Pattern analysis for common weak passwords")
    print("- Entropy calculation for randomness")
    
    while True:
        print("\n" + "-"*30)
        print("Main Menu:")
        print("1. Check password strength")
        print("2. Generate new strong password")
        print("3. Exit application")
        
        user_choice = input("\nPlease select an option (1-3): ").strip()
        
        if user_choice == '1':
            _handle_password_check()
            
        elif user_choice == '2':
            _handle_password_generation()
            
        elif user_choice == '3':
            print("\nGoodbye! Remember to keep your passwords secure.")
            sys.exit(0)
        
        else:
            print("[ERROR] Invalid selection. Please enter 1, 2, or 3.")


def _handle_password_check() -> None:
    """Handle password strength checking workflow."""
    print("\nPassword Check Mode")
    print("(Your input will be hidden for security)")
    password = getpass.getpass("Enter password: ")
    
    if not password:
        print("[ERROR] No password provided. Returning to main menu.")
        return
    
    checker = PasswordStrengthChecker()
    results = checker.evaluate(password)
    checker.display_results(results)


def _handle_password_generation() -> None:
    """Handle strong password generation workflow."""
    import secrets
    import string
    
    print("\nPassword Generation Mode")
    length_input = input("Enter desired password length (default 16): ").strip()
    
    password_length = _parse_password_length(length_input)
    
    # Build character set for password generation
    available_chars = string.ascii_letters + string.digits + "!@#$%^&*"
    generated_password = ''.join(
        secrets.choice(available_chars) for _ in range(password_length)
    )
    
    print(f"\nGenerated Password: {generated_password}")
    print("[IMPORTANT] Save this password in a secure location!")
    
    # Automatically evaluate generated password
    checker = PasswordStrengthChecker()
    results = checker.evaluate(generated_password)
    checker.display_results(results)


def _parse_password_length(user_input: str) -> int:
    """Parse and validate password length input.
    
    Args:
        user_input: User-provided length string.
        
    Returns:
        Valid password length (minimum 8, default 16).
    """
    default_length = 16
    minimum_length = 8
    
    if not user_input:
        return default_length
    
    try:
        requested_length = int(user_input)
        if requested_length < minimum_length:
            print(f"[WARNING] Minimum length is {minimum_length}. Using {minimum_length}.")
            return minimum_length
        return requested_length
    except ValueError:
        print("[WARNING] Invalid input. Using default length 16.")
        return default_length


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nApplication interrupted by user. Goodbye!")
        sys.exit(0)
