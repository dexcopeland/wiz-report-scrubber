"""Field-specific anonymization handlers for Wiz reports."""

import csv
import json
import re
import ipaddress
from typing import Dict, List, Optional


class IPAnonymizer:
    """Anonymize IP addresses while keeping them in private ranges."""
    
    PRIVATE_RANGES = [
        ('10.0.0.0', 8),      # 10.0.0.0/8
        ('172.16.0.0', 12),   # 172.16.0.0/12
        ('192.168.0.0', 16),  # 192.168.0.0/16
    ]
    
    def __init__(self):
        self._mapping: Dict[str, str] = {}
        self._counter = 0
        
    def _generate_private_ip(self) -> str:
        """Generate next available private IP."""
        # Use 10.0.0.0/8 range primarily for simplicity
        # Supports ~16.7 million IPs which is plenty for reports
        network = ipaddress.IPv4Network('10.0.0.0/8')
        hosts = list(network.hosts())
        
        if self._counter >= len(hosts):
            raise RuntimeError("Exhausted private IP space")
            
        ip = str(hosts[self._counter])
        self._counter += 1
        return ip
    
    def anonymize(self, ip_value: str) -> str:
        """Anonymize an IP or comma-separated list of IPs."""
        if not ip_value or ip_value.strip() == '':
            return ip_value
            
        # Handle multiple IPs (comma-separated)
        if ',' in ip_value:
            ips = [ip.strip() for ip in ip_value.split(',')]
            return ', '.join(self._anonymize_single(ip) for ip in ips)
        
        return self._anonymize_single(ip_value)
    
    def _anonymize_single(self, ip: str) -> str:
        """Anonymize a single IP address."""
        ip = ip.strip()
        if ip in self._mapping:
            return self._mapping[ip]
            
        fake_ip = self._generate_private_ip()
        self._mapping[ip] = fake_ip
        return fake_ip


class ARNAnonymizer:
    """Anonymize AWS ARN identifiers while preserving structure."""
    
    def __init__(self):
        self._account_mapping: Dict[str, str] = {}
        self._resource_mapping: Dict[str, str] = {}
        self._account_counter = 100000000000
        self._resource_counters: Dict[str, int] = {}
        
    def anonymize(self, arn: str) -> str:
        """Anonymize an AWS ARN."""
        if not arn or not arn.startswith('arn:'):
            return arn
            
        if arn in self._resource_mapping:
            return self._resource_mapping[arn]
        
        # Parse ARN: arn:partition:service:region:account-id:resource-type/resource-id
        # or arn:partition:service:region:account-id:resource-type:resource-id
        parts = arn.split(':')
        if len(parts) < 6:
            return arn
            
        partition = parts[1]
        service = parts[2]
        region = parts[3]
        account_id = parts[4]
        resource = ':'.join(parts[5:])  # Handle resource with colons
        
        # Anonymize account ID consistently
        if account_id not in self._account_mapping:
            self._account_mapping[account_id] = str(self._account_counter)
            self._account_counter += 1
        fake_account = self._account_mapping[account_id]
        
        # Anonymize resource portion
        resource_key = f"{service}:{resource}"
        if resource_key not in self._resource_mapping:
            service_counter = self._resource_counters.get(service, 0)
            self._resource_counters[service] = service_counter + 1
            
            # Preserve resource structure but replace IDs
            if '/' in resource:
                resource_type, resource_id = resource.split('/', 1)
                fake_resource = f"{resource_type}/i-{service_counter:017x}"
            else:
                fake_resource = f"i-{service_counter:017x}"
                
            self._resource_mapping[resource_key] = fake_resource
        fake_resource = self._resource_mapping[resource_key]
        
        fake_arn = f"arn:{partition}:{service}:{region}:{fake_account}:{fake_resource}"
        self._resource_mapping[arn] = fake_arn
        return fake_arn


class GenericIDAnonymizer:
    """Anonymize generic IDs and names with consistent fake values."""
    
    def __init__(self, prefix: str = "ID"):
        self._mapping: Dict[str, str] = {}
        self._counter = 1
        self._prefix = prefix
        
    def anonymize(self, value: str) -> str:
        """Anonymize a generic ID or name."""
        if not value or value.strip() == '':
            return value
            
        if value in self._mapping:
            return self._mapping[value]
            
        fake_id = f"{self._prefix}-{self._counter:06d}"
        self._counter += 1
        self._mapping[value] = fake_id
        return fake_id


class TagsAnonymizer:
    """Anonymize sensitive values inside a Tags object.

    The Tags field arrives either as a nested object (JSON reports) or as a
    JSON-encoded string (CSV reports). Only the sensitive keys are scrubbed;
    all other tag keys and the surrounding structure are preserved.
    """

    # Tag key -> fake-value prefix. Each key gets its own consistent mapping.
    SENSITIVE_TAG_KEYS = {
        'Account': 'TAG-ACCOUNT',
        'Agency': 'TAG-AGENCY',
        'Builder': 'TAG-BUILDER',
        'Domain': 'TAG-DOMAIN',
        'Name': 'TAG-NAME',
        'Owner': 'TAG-OWNER',
        'PrimaryContact': 'TAG-CONTACT',
        'Program': 'TAG-PROGRAM',
    }

    def __init__(self):
        self._anonymizers: Dict[str, GenericIDAnonymizer] = {
            key: GenericIDAnonymizer(prefix)
            for key, prefix in self.SENSITIVE_TAG_KEYS.items()
        }

    def anonymize(self, value):
        """Anonymize sensitive keys within a Tags value.

        Accepts a dict or a JSON string and returns the same type it received.
        Non-JSON strings and non-dict values are returned unchanged.
        """
        if not value:
            return value

        is_string = isinstance(value, str)
        if is_string:
            try:
                tags = json.loads(value)
            except (json.JSONDecodeError, ValueError):
                return value
        else:
            tags = value

        if not isinstance(tags, dict):
            return value

        for key, anonymizer in self._anonymizers.items():
            if tags.get(key):
                tags[key] = anonymizer.anonymize(str(tags[key]))

        if is_string:
            # Preserve the compact, separator-free style of the source JSON.
            return json.dumps(tags, separators=(',', ':'))
        return tags


class CompositeAnonymizer:
    """Handles multiple fields with appropriate anonymizers."""

    SENSITIVE_FIELDS = {
        'AssetID': 'asset',
        'AssetName': 'asset-name',
        'IPAddresses': 'ip',
        'ProviderUniqueId': 'arn',
        'SubscriptionExternalId': 'sub-ext',
        'SubscriptionId': 'sub',
        'SubscriptionName': 'sub-name',
    }

    def __init__(self):
        self._anonymizers: Dict[str, object] = {
            'ip': IPAnonymizer(),
            'arn': ARNAnonymizer(),
            'asset': GenericIDAnonymizer('ASSET'),
            'asset-name': GenericIDAnonymizer('ASSET-NAME'),
            'sub-ext': GenericIDAnonymizer('SUB-EXT'),
            'sub': GenericIDAnonymizer('SUB'),
            'sub-name': GenericIDAnonymizer('SUB-NAME'),
        }
        self._tags_anonymizer = TagsAnonymizer()

    def anonymize_field(self, field_name: str, value):
        """Anonymize a field value if it's a sensitive field."""
        if field_name == 'Tags':
            return self._tags_anonymizer.anonymize(value)

        field_type = self.SENSITIVE_FIELDS.get(field_name)
        if not field_type or not value:
            return value

        anonymizer = self._anonymizers[field_type]
        return anonymizer.anonymize(value)
    
    def anonymize_row(self, row: Dict[str, str]) -> Dict[str, str]:
        """Anonymize all sensitive fields in a row."""
        return {
            key: self.anonymize_field(key, value)
            for key, value in row.items()
        }
