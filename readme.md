# Password Strength Checker

[![Python Version](https://img.shields.io/badge/python-3.6%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A comprehensive password strength evaluation tool built in Python. This tool assesses password security based on multiple criteria and provides actionable feedback for improvement.

## Features

- **Multi-criteria Evaluation**: Checks length, complexity, patterns, and entropy
- **Common Password Detection**: Compares against a list of weak passwords
- **Pattern Recognition**: Identifies sequential characters, repetitions, and company-related keywords
- **Strength Scoring**: Provides a 0-100 score with detailed breakdown
- **Recommendations**: Offers specific suggestions for improvement
- **Report Generation**: Saves results as JSON files for audit trail
- **Password Generator**: Built-in strong password generator with automatic validation
- **Unit Tests**: Comprehensive test suite for reliable evaluation

## Evaluation Criteria

### 1. Length Requirements

| Character Count | Strength Level |
|---|---|
| 0-7 | Too short (not accepted) |
| 8-11 | Acceptable length |
| 12-15 | Good length |
| 16+ | Excellent length |

### 2. Character Complexity

The tool evaluates the presence of multiple character types:
- Uppercase letters (A-Z): +10 points
- Lowercase letters (a-z): +10 points
- Digits (0-9): +10 points
- Special characters (!@#$%^&* etc.): +15 points

### 3. Pattern Analysis

The evaluation detects and penalizes:
- Common passwords (password123, qwerty, letmein, etc.)
- Sequential patterns (123, abc, qwe, etc.)
- Repeated consecutive characters (aaa, bbb, etc.)
- Company-related keywords (configurable list)

### 4. Entropy Calculation

Estimates password randomness based on:
- Character set variety
- Password length
- Distribution complexity

## Quick Start

### Installation

1. Clone or download the repository:
```bash
git clone https://github.com/yourusername/password-strength-checker.git
cd password-strength-checker
```

2. Ensure Python 3.6+ is installed:
```bash
python --version
```

3. No additional dependencies required (standard library only)

### Usage

#### Run the Application

```bash
python passwordchecker.py
```

This launches an interactive menu with three options:

**Option 1: Check Password Strength**
- Enter your password securely (hidden input)
- Receive detailed analysis with score (0-100)
- Get personalized recommendations
- View report saved as JSON file

**Option 2: Generate Strong Password**
- Specify desired length (default 16 characters)
- Receive cryptographically secure password
- Automatic validation of generated password
- Full evaluation report

**Option 3: Exit**
- Safely exit the application

#### Example Output

```
==================================================
PASSWORD STRENGTH REPORT
==================================================

Password: *******************
Length: 19 characters

Security Score: 87/100
Strength Level: Strong

--------------------------------------------------
EVALUATION RESULTS
--------------------------------------------------
[PASS] Excellent length
[PASS] Contains lowercase letters
[PASS] Contains uppercase letters
[PASS] Contains digits
[PASS] Contains special characters
[PASS] No weak patterns detected
[PASS] High entropy level

--------------------------------------------------
RECOMMENDATIONS FOR IMPROVEMENT
--------------------------------------------------
[SUCCESS] Password meets all basic security criteria
[TIP] Consider using a password manager for secure storage

==================================================
Report saved to: password_report_20251202_190051.json
```

## Running Unit Tests

Execute the test suite to verify functionality:

```bash
python test_passwords.py
```

### Test Coverage

The test suite validates:
- Weak password detection
- Strong password evaluation
- Length scoring accuracy
- Company keyword recognition
- Entropy calculations
- Special character handling

## File Structure

```
password-strength-checker/
├── passwordchecker.py      # Main application
├── test_passwords.py       # Unit test suite
├── requirements.txt        # Project dependencies
├── readme.md              # This file
└── password_report_*.json # Generated evaluation reports
```

## Code Quality

This project follows clean coding principles:

- **DRY (Don't Repeat Yourself)**: Reusable functions and methods
- **Single Responsibility**: Each method has one clear purpose
- **Descriptive Naming**: Clear, self-documenting variable and function names
- **Type Hints**: Full type annotations for better IDE support
- **Comprehensive Documentation**: Detailed docstrings for all functions
- **Error Handling**: Graceful handling of edge cases and user input
- **No Emojis**: Clean text output without special characters

## Security Considerations

- Passwords are never stored in memory longer than necessary
- Reports never contain actual passwords, only masked representations
- JSON reports are saved with timestamp for audit trails
- Uses `getpass` module for secure password input
- Uses `secrets` module for cryptographically secure random generation

## Customization

### Add Company Keywords

Edit the `COMPANY_KEYWORDS` list in the `PasswordStrengthChecker` class:

```python
COMPANY_KEYWORDS = ['yourcompany', 'companycode', 'branchname', ...]
```

### Adjust Scoring

Modify point values in check methods:
- `check_length()`: Adjust length thresholds and points
- `check_complexity()`: Change complexity point allocation
- `check_common_patterns()`: Modify penalty values
- `check_entropy()`: Adjust entropy thresholds

### Extend Weak Passwords List

Add more weak passwords to `COMMON_PASSWORDS` set:

```python
COMMON_PASSWORDS = {
    'password', '123456', 'qwerty', ..., 'yourweakpassword'
}
```

## Performance

- Single password evaluation: < 1ms
- Report generation: < 5ms
- Memory usage: < 5MB

## Troubleshooting

### Issue: "No module named 'getpass'"

**Solution**: Install Python 3.6+. The `getpass` module is part of the standard library.

### Issue: Permission denied when saving reports

**Solution**: Ensure write permissions in the working directory.

### Issue: Password check seems inaccurate

**Solution**: Run the unit tests to verify functionality, or check the detailed evaluation results.

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/improvement`)
3. Make your changes following clean code principles
4. Add or update tests as needed
5. Submit a pull request with clear description

## License

This project is licensed under the MIT License. See LICENSE file for details.

## Support

For issues, questions, or suggestions:
- Open an issue on GitHub
- Check existing documentation
- Review test cases for usage examples

## Best Practices for Password Security

1. **Use Unique Passwords**: Never reuse passwords across different services
2. **Minimum Length**: Aim for 12+ characters
3. **Character Variety**: Mix uppercase, lowercase, numbers, and symbols
4. **Avoid Patterns**: Don't use sequential characters or common words
5. **Use Password Manager**: Store passwords securely in a password manager
6. **Change Regularly**: Update critical passwords periodically
7. **No Personal Info**: Avoid names, dates, or personal information
8. **Avoid Predictable Patterns**: Don't use keyboard patterns (qwerty, asdfgh)

## Version History

### Version 1.0.0
- Initial release
- Core password evaluation features
- Report generation
- Unit test suite
- Comprehensive documentation
- Clean code implementation
