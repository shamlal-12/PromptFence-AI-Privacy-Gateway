"""Generate a fictional, synthetic PromptFence dataset (600 rows by default).
All people, organizations, and identifiers are fabricated for testing only.
"""
import argparse, csv, random
from pathlib import Path

NAMES = ["Ayesha Malik", "Hamza Ahmed", "Sara Khan", "Bilal Hussain", "Maria Chen", "Ali Raza", "Zara Iqbal", "Omar Shah"]
COMPANIES = ["Northstar Labs", "Riverstone Traders", "BluePeak Systems", "Cedar Solutions", "Orbit Learning"]
CITIES = ["Islamabad", "Lahore", "Karachi", "Multan", "Peshawar"]
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rows", type=int, default=600)
    parser.add_argument("--output", default="dataset/synthetic_prompts.csv")
    args = parser.parse_args()
    random.seed(42)
    rows = []
    for i in range(args.rows):
        name = random.choice(NAMES)
        company = random.choice(COMPANIES)
        city = random.choice(CITIES)
        phone = f"03{random.randint(0,99):02d}{random.randint(0,9999999):07d}"
        cnic = f"{random.randint(10000,99999)}-{random.randint(0,9999999):07d}-{random.randint(1,9)}"
        email = f"person{i:04d}@example.test"
        template = i % 6
        if template == 0:
            prompt = f"Draft a payment reminder for {name}. Phone: {phone}. Email: {email}."
            labels = "PERSON,PHONE,EMAIL"
        elif template == 1:
            prompt = f"Create an employee record for {name}, CNIC {cnic}, working at {company}."
            labels = "PERSON,CNIC,ORG"
        elif template == 2:
            prompt = f"Send a meeting invitation to {name} in {city}. Contact: {phone}."
            labels = "PERSON,LOC,PHONE"
        elif template == 3:
            prompt = f"Summarize the customer complaint for {name} at {company}; email {email}."
            labels = "PERSON,ORG,EMAIL"
        elif template == 4:
            prompt = f"Update the profile of {name}; CNIC {cnic}; city {city}."
            labels = "PERSON,CNIC,LOC"
        else:
            prompt = f"Please contact {name} at {email} or {phone} about the order from {company}."
            labels = "PERSON,EMAIL,PHONE,ORG"
        rows.append({"record_id": f"PF-{i+1:04d}", "prompt": prompt, "expected_entity_types": labels, "source": "synthetic"})
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    print(f"Created {len(rows)} synthetic rows: {out}")
if __name__ == "__main__":
    main()
