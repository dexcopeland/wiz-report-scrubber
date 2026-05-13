"""Core anonymization logic for Wiz reports."""

import csv
import json
import os
from pathlib import Path
from typing import Dict, List, Optional, Iterator
from field_handlers import CompositeAnonymizer


def anonymize_csv(input_path: Path, output_path: Path) -> int:
    """
    Anonymize a CSV file using streaming for memory efficiency.
    
    Args:
        input_path: Path to input CSV
        output_path: Path to output CSV
        
    Returns:
        Number of rows processed
    """
    anonymizer = CompositeAnonymizer()
    row_count = 0
    
    with open(input_path, 'r', newline='', encoding='utf-8') as infile, \
         open(output_path, 'w', newline='', encoding='utf-8') as outfile:
        
        reader = csv.DictReader(infile)
        fieldnames = reader.fieldnames or []
        
        writer = csv.DictWriter(outfile, fieldnames=fieldnames)
        writer.writeheader()
        
        for row in reader:
            anonymized_row = anonymizer.anonymize_row(row)
            writer.writerow(anonymized_row)
            row_count += 1
            
    return row_count


def anonymize_json(input_path: Path, output_path: Path) -> int:
    """
    Anonymize a JSON file using streaming for large arrays.
    
    Args:
        input_path: Path to input JSON
        output_path: Path to output JSON
        
    Returns:
        Number of records processed
    """
    anonymizer = CompositeAnonymizer()
    row_count = 0
    
    with open(input_path, 'r', encoding='utf-8') as infile, \
         open(output_path, 'w', encoding='utf-8') as outfile:
        
        # Try to parse as array of objects (most common for reports)
        try:
            data = json.load(infile)
            
            if isinstance(data, list):
                # Array of records
                anonymized_data = []
                for record in data:
                    anonymized_data.append(anonymizer.anonymize_row(record))
                    row_count += 1
                json.dump(anonymized_data, outfile, indent=2)
                
            elif isinstance(data, dict):
                # Single record or nested structure
                # Check if it's a paginated response with items key
                items_key = None
                for key in ['items', 'data', 'results', 'resources', 'assets']:
                    if key in data and isinstance(data[key], list):
                        items_key = key
                        break
                
                if items_key:
                    anonymized_data = []
                    for record in data[items_key]:
                        anonymized_data.append(anonymizer.anonymize_row(record))
                        row_count += 1
                    data[items_key] = anonymized_data
                    json.dump(data, outfile, indent=2)
                else:
                    # Single record
                    anonymized_data = anonymizer.anonymize_row(data)
                    json.dump(anonymized_data, outfile, indent=2)
                    row_count = 1
            else:
                # Just write back as-is
                json.dump(data, outfile, indent=2)
                
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON in {input_path}: {e}")
            
    return row_count


def get_output_path(input_path: Path, output_name: Optional[str] = None) -> Path:
    """
    Generate output path based on input path.
    
    Args:
        input_path: Original file path
        output_name: Optional custom output name
        
    Returns:
        Path for output file
    """
    if output_name:
        return input_path.parent / output_name
        
    # Default: append _anonymized before extension
    stem = input_path.stem
    suffix = input_path.suffix
    return input_path.parent / f"{stem}_anonymized{suffix}"


def anonymize_file(input_path: str, output_name: Optional[str] = None) -> tuple[Path, int]:
    """
    Anonymize a Wiz report file (CSV or JSON).
    
    Args:
        input_path: Path to input file
        output_name: Optional custom output filename
        
    Returns:
        Tuple of (output_path, rows_processed)
        
    Raises:
        ValueError: If file format is not supported
        FileNotFoundError: If input file doesn't exist
    """
    input_file = Path(input_path)
    
    if not input_file.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")
        
    output_path = get_output_path(input_file, output_name)
    
    # Prevent overwriting original
    if output_path == input_file:
        raise ValueError("Output path must be different from input path")
    
    extension = input_file.suffix.lower()
    
    if extension == '.csv':
        rows = anonymize_csv(input_file, output_path)
    elif extension == '.json':
        rows = anonymize_json(input_file, output_path)
    else:
        raise ValueError(f"Unsupported file format: {extension}. Use .csv or .json")
        
    return output_path, rows
