#!/usr/bin/env python3
"""
Wiz Report Scrubber - CLI tool for anonymizing Wiz security reports.

Replaces sensitive identifiers (IPs, asset names, ARNs, subscription IDs) 
with consistent fake values while preserving data format and relationships.
"""

import argparse
import sys
from pathlib import Path
from anonymizer import anonymize_file


def create_parser() -> argparse.ArgumentParser:
    """Create and configure argument parser."""
    parser = argparse.ArgumentParser(
        prog='scrubber',
        description='Anonymize Wiz security reports by replacing sensitive identifiers with fake values.',
        epilog='Example: python scrubber.py wiz_report.csv'
    )
    
    parser.add_argument(
        'input_file',
        help='Input file to anonymize (CSV or JSON)'
    )
    
    parser.add_argument(
        '-o', '--output',
        dest='output_name',
        help='Custom output filename (default: <input>_anonymized.<ext>)'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Print detailed progress information'
    )
    
    return parser


def main():
    """Main entry point."""
    parser = create_parser()
    args = parser.parse_args()
    
    input_file = args.input_file
    
    # Check if input file exists
    if not Path(input_file).exists():
        print(f"Error: File not found: {input_file}", file=sys.stderr)
        sys.exit(1)
    
    try:
        output_path, rows = anonymize_file(input_file, args.output_name)
        
        if args.verbose:
            print(f"Processed {rows} rows")
            print(f"Anonymized file saved to: {output_path}")
        else:
            print(output_path)
            
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    except FileNotFoundError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Unexpected error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
