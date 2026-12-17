
import csv
import re
import argparse
import ipaddress
from urllib.parse import urlparse
from difflib import SequenceMatcher
from pathlib import Path
from collections import Counter

BASE_DIR = Path(__file__).resolve().parent

URL_PATTERN = re.compile(
    r'https?://[^\s<>"\']+|www\.[^\s<>"\']+',
    re.IGNORECASE
)

URGENT_WORDS = [
    "immediately", "urgent", "act now", "account suspended",
    "verify now", "limited time", "final warning",
    "within 24 hours", "expires today"
]

SENSITIVE_WORDS = [
    "password", "otp", "bank details", "credit card",
    "debit card", "cvv", "pin", "security code",
    "login credentials"
]

PRIZE_WORDS = [
    "you won", "free prize", "claim your reward",
    "congratulations winner", "free reward"
]

DANGEROUS_EXTENSIONS = [
    ".exe", ".scr", ".bat", ".cmd", ".msi",
    ".js", ".vbs", ".ps1", ".jar"
]


def load_lists():
    brands = {}
    shorteners = set()

    config_file = BASE_DIR / "brands_and_shorteners.txt"

    if not config_file.exists():
        return brands, shorteners

    section = ""

    with open(config_file, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip().lower()

            if not line:
                continue

            if line == "brands":
                section = "brands"
                continue

            if line == "shorteners":
                section = "shorteners"
                continue

            if section == "brands" and ":" in line:
                name, domain = line.split(":", 1)
                brands[name.strip()] = domain.strip()

            elif section == "shorteners":
                shorteners.add(line)

    return brands, shorteners


BRANDS, SHORTENERS = load_lists()


def extract_links(text):
    return URL_PATTERN.findall(text or "")


def get_domain(url):
    if url.lower().startswith("www."):
        url = "http://" + url

    return (urlparse(url).hostname or "").lower().strip(".")


def is_raw_ip(domain):
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False


def is_shortened_link(domain):
    return domain in SHORTENERS


def is_lookalike_domain(domain):
    parts = domain.split(".")

    for brand, official_domain in BRANDS.items():
        official_host = official_domain.split(".")[0]

        for part in parts:
            normalized = part.replace("0", "o").replace("1", "l")

            if part == official_host:
                continue

            similarity = SequenceMatcher(
                None, normalized, official_host
            ).ratio()

            if similarity >= 0.78:
                return True

    return False


def analyze_email(email):
    subject = email.get("subject", "")
    body = email.get("body", "")
    attachment = email.get("attachment", "")

    text = (subject + " " + body).lower()

    score = 0
    reasons = []

    # Urgent language
    if any(word in text for word in URGENT_WORDS):
        score += 2
        reasons.append("Email contains urgent or threatening language.")

    # Sensitive information
    if any(word in text for word in SENSITIVE_WORDS):
        score += 4
        reasons.append(
            "Email requests sensitive information such as passwords, OTPs or PINs."
        )

    # Prize claims
    if any(word in text for word in PRIZE_WORDS):
        score += 2
        reasons.append("Email contains suspicious prize or reward claims.")

    # Link checking
    links = extract_links(subject + " " + body)

    if links:
        score += 1
        reasons.append("Email contains one or more links.")

    for link in links:
        domain = get_domain(link)

        if not domain:
            continue

        if is_shortened_link(domain):
            score += 3
            reasons.append(f"Shortened URL detected: {domain}.")

        if is_raw_ip(domain):
            score += 4
            reasons.append(f"Raw IP address used in URL: {domain}.")

        if is_lookalike_domain(domain):
            score += 4
            reasons.append(f"Possible brand-imitating domain: {domain}.")

    # Attachment checking
    if attachment.strip():
        score += 1
        reasons.append("Email contains an attachment.")

        filename = attachment.lower().strip()

        if any(filename.endswith(ext) for ext in DANGEROUS_EXTENSIONS):
            score += 4
            reasons.append("Potentially dangerous executable attachment detected.")

    # Risk classification
    if score >= 7:
        label = "High"
    elif score >= 3:
        label = "Medium"
    else:
        label = "Low"

    if not reasons:
        reasons.append("No major suspicious indicators detected.")

    return {
        "id": email.get("id", "Unknown"),
        "subject": subject,
        "score": score,
        "label": label,
        "reasons": reasons,
        "links": links,
        "expected": email.get("expected", "")
    }


def read_emails(input_path):
    with open(input_path, "r", encoding="utf-8-sig", newline="") as file:

        sample = file.read(4096)
        file.seek(0)

        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel

        reader = csv.DictReader(file, dialect=dialect)

        if not reader.fieldnames:
            raise ValueError("CSV file is empty.")

        reader.fieldnames = [
            name.strip().lower().replace("\ufeff", "")
            for name in reader.fieldnames
        ]

        required = {"id", "subject", "body", "attachment"}

        if not required.issubset(reader.fieldnames):
            raise ValueError(
                f"Invalid CSV columns. Found: {reader.fieldnames}. "
                f"Required: {sorted(required)}"
            )

        emails = []

        for row in reader:
            email = {
                key.strip().lower(): (value or "").strip()
                for key, value in row.items()
                if key is not None
            }

            emails.append(email)

        return emails

def create_sample_csv():
    sample_data = [
        ["id", "subject", "body", "attachment", "expected"],
        ["1", "Team meeting", "Our weekly team meeting is scheduled for Monday.", "", "safe"],
        ["2", "Order confirmation", "Your order is confirmed at https://shopkart.example/orders.", "", "safe"],
        ["3", "Newsletter", "Thank you for subscribing to our newsletter.", "", "safe"],
        ["4", "Project report", "Please review the project report before Friday.", "", "safe"],
        ["5", "Storage update", "Your cloudbox storage report is ready.", "", "safe"],
        ["6", "Account suspended", "Enter your password and OTP immediately at https://examplebank-login.example/verify.", "", "suspicious"],
        ["7", "Free prize", "Claim your free reward immediately at https://bit.ly/reward.", "", "suspicious"],
        ["8", "Payment blocked", "Submit your PIN and CVV at http://198.51.100.7/payment.", "", "suspicious"],
        ["9", "Important attachment", "Open the attached invoice immediately.", "invoice.exe", "suspicious"],
        ["10", "Security alert", "Enter your password at https://cloudb0x.example-login.example/secure.", "", "suspicious"]
    ]

    with open(BASE_DIR / "sample_emails.csv", "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerows(sample_data)

    print("10 sample emails created successfully!")


def main():
    parser = argparse.ArgumentParser(
        description="Email Risk Analyzer - Phishing Detection"
    )

    parser.add_argument("input_file", help="Input CSV file")

    parser.add_argument(
        "-o", "--output",
        default="email_results.csv",
        help="Output results CSV file"
    )

    args = parser.parse_args()
    create_sample_csv()
    input_path = Path(args.input_file)

    if not input_path.is_absolute():
        input_path = BASE_DIR / input_path

    output_path = Path(args.output)

    if not output_path.is_absolute():
        output_path = BASE_DIR / output_path

    if not input_path.exists():
        print(f"Error: Input file not found: {input_path}")
        return

    try:
        emails = read_emails(input_path)

        if not emails:
            print("Error: No emails found in CSV.")
            return

        results = [analyze_email(email) for email in emails]

    except (OSError, csv.Error, ValueError) as error:
        print(f"Error reading CSV: {error}")
        return

    # Display individual email results
    print("\n" + "=" * 55)
    print("             EMAIL RISK ANALYZER")
    print("=" * 55)

    for result in results:
        print(f"\nEmail ID: {result['id']}")
        print(f"Subject: {result['subject']}")
        print(f"Risk: {result['label']}")
        print(f"Score: {result['score']}")

        print("Reasons:")
        for reason in result["reasons"]:
            print(f"  - {reason}")

        if result["links"]:
            print("Extracted links:")
            for link in result["links"]:
                print(f"  - {link}")

    # Summary
    counts = Counter(result["label"] for result in results)

    print("\n" + "=" * 55)
    print("                 SUMMARY")
    print("=" * 55)

    print(f"Total emails analyzed: {len(results)}")
    print(f"Low risk: {counts['Low']}")
    print(f"Medium risk: {counts['Medium']}")
    print(f"High risk: {counts['High']}")

    # Save results
    try:
        with open(output_path, "w", encoding="utf-8", newline="") as file:

            writer = csv.DictWriter(
                file,
                fieldnames=[
                    "id", "subject", "score",
                    "label", "reasons", "links", "expected"
                ]
            )

            writer.writeheader()

            for result in results:
                writer.writerow({
                    "id": result["id"],
                    "subject": result["subject"],
                    "score": result["score"],
                    "label": result["label"],
                    "reasons": " | ".join(result["reasons"]),
                    "links": " | ".join(result["links"]),
                    "expected": result["expected"]
                })

        print(f"\nResults successfully saved to: {output_path}")

    except OSError as error:
        print(f"Error saving results: {error}")


if __name__ == "__main__":
    main()
