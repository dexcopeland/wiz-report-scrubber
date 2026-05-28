# Wiz Report Scrubber

A lightweight CLI tool for anonymizing Wiz security reports. Replaces sensitive identifiers (IP addresses, asset names, ARNs, subscription IDs) with consistent fake values while preserving data format and relationships.

## Features

- **Memory efficient**: Streams large files without loading into memory (handles 10,000+ rows)
- **Consistent anonymization**: Same original value always produces the same fake ID
- **Preserves IP format**: Fake IPs stay in private ranges (10.x.x.x)
- **No dependencies**: Uses only Python standard library
- **Supports CSV and JSON**: Auto-detects format from file extension

## Usage

```bash
python scrubber.py <input_file> [options]
```

### Examples

```bash
# Anonymize a CSV report (outputs wiz_report_anonymized.csv)
python scrubber.py wiz_report.csv

# Anonymize with verbose output
python scrubber.py wiz_report.csv -v

# Custom output filename
python scrubber.py wiz_report.csv -o cleaned_report.csv

# Anonymize JSON report
python scrubber.py wiz_report.json
```

## Fields Anonymized

The tool automatically detects and anonymizes these fields:

| Field | Anonymization |
|-------|--------------|
| `AssetID` | Generic ID (ASSET-000001) |
| `AssetName` | Generic name (ASSET-NAME-000001) |
| `IPAddresses` | Private IP from 10.0.0.0/8 range |
| `ProviderUniqueId` | AWS ARN with fake account/resource IDs |
| `SubscriptionExternalId` | Generic ID (SUB-EXT-000001) |
| `SubscriptionId` | Generic ID (SUB-000001) |
| `SubscriptionName` | Generic name (SUB-NAME-000001) |

### Tags

The `Tags` field (a nested object in JSON reports, a JSON-encoded string in CSV
reports) is parsed and the following sensitive keys are anonymized. All other
tag keys and the surrounding structure are left unchanged.

| Tag key | Anonymization |
|---------|--------------|
| `Account` | Generic ID (TAG-ACCOUNT-000001) |
| `Agency` | Generic ID (TAG-AGENCY-000001) |
| `Builder` | Generic ID (TAG-BUILDER-000001) |
| `Domain` | Generic ID (TAG-DOMAIN-000001) |
| `Name` | Generic ID (TAG-NAME-000001) |
| `Owner` | Generic ID (TAG-OWNER-000001) |
| `PrimaryContact` | Generic ID (TAG-CONTACT-000001) |
| `Program` | Generic ID (TAG-PROGRAM-000001) |

## Output

By default, creates a new file with `_anonymized` suffix in the same directory:
- `report.csv` → `report_anonymized.csv`
- `data.json` → `data_anonymized.json`

## How It Works

1. **IP Addresses**: Replaced with sequential IPs from 10.0.0.0/8 private range
2. **AWS ARNs**: Account IDs and resource IDs anonymized, ARN structure preserved
3. **Generic IDs**: Replaced with sequential numbered IDs

All mappings are consistent within a single file run - the same input value always produces the same output value. Mappings reset between files.

## Requirements

- Python 3.7+
- No external dependencies

## Installation

No installation needed. Just download and run:

```bash
git clone https://github.com/dexcopeland/wiz-report-scrubber
cd wiz-report-scrubber
python scrubber.py your_report.csv
```
