# Email Risk Analyzer

## Project Overview
Email Risk Analyzer is a Python-based cybersecurity project that detects potentially suspicious and phishing emails using rule-based detection.

It analyzes email content, identifies warning signs, assigns risk scores, and classifies emails as Low, Medium, or High risk.

## Features
- Detects urgent and threatening words.
- Identifies requests for passwords, OTPs, PINs and bank details.
- Extracts URLs using regular expressions.
- Detects shortened URLs.
- Identifies raw IP address links.
- Detects possible brand-imitating domains.
- Checks suspicious email attachments.
- Generates risk scores and explanations.
- Exports results into a CSV file.

## Risk Scoring Rules

| Warning sign | Points |
|---|---:|
| Urgent language | 2 |
| Sensitive information request | 4 |
| Suspicious prize claims | 2 |
| Contains a link | 1 |
| Shortened URL | 3 |
| Raw IP address | 4 |
| Lookalike domain | 4 |
| Attachment | 1 |
| Dangerous attachment | 4 |

**Risk Levels**
- Low: Score below 3
- Medium: Score 3–6
- High: Score 7 or above

## Sample Email Results

| Email ID | Expected | Detected |
|---|---|---|
| 1 | Safe | Low |
| 2 | Safe | Low |
| 3 | Safe | Low |
| 4 | Safe | Low |
| 5 | Safe | Low |
| 6 | Suspicious | High |
| 7 | Suspicious | High |
| 8 | Suspicious | High |
| 9 | Suspicious | High |
| 10 | Suspicious | High |

## Summary

- Total emails analyzed: 10
- Low risk: 5
- Medium risk: 0
- High risk: 5
- Correct classifications: 10

## False Alarm or Miss

The earlier practice-set evaluation identified a miss involving email #29, "Work from home: earn Rs 5,000 a day."

The email promised unusually high daily earnings but did not contain enough warning words recognized by the basic detection rules. This demonstrates a limitation of rule-based phishing detection.

## Technologies Used
- Python
- Regular Expressions
- CSV
- IP Address Validation
- VS Code

## How to Run

1. Install Python.
2. Open the project folder in VS Code.
3. Open the terminal.
4. Run:

```bash
python email_risk_analyzer.py sample_emails.csv -o sample_results.csv
```

5. View the results in the terminal and the generated CSV file.

## Disclaimer

This project is for educational and cybersecurity awareness purposes. It uses fictional sample emails and does not guarantee detection of every phishing attempt.
