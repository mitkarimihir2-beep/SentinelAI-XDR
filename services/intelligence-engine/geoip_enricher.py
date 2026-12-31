"""
SentinelAI XDR - GeoIP & ASN Enricher
Resolves IP addresses to GeoIP country codes, regions, ISPs, and ASNs.
Includes offline lookup for internal RFC1918 IPs and known threat IPs.
"""

import ipaddress
from typing import Dict, Any

# Known Public IP GeoIP database for offline/demo operation
STATIC_GEOIP_DB: Dict[str, Dict[str, Any]] = {
    "45.33.32.156": {
        "country": "United States", "country_code": "US", "city": "Dallas",
        "region": "Texas", "asn": "AS63949 Linode, LLC", "isp": "Linode", "is_tor": False
    },
    "185.220.101.5": {
        "country": "Germany", "country_code": "DE", "city": "Frankfurt",
        "region": "Hesse", "asn": "AS200019 Zwiebelfreunde e.V.", "isp": "Tor Exit Node", "is_tor": True
    },
    "198.51.100.42": {
        "country": "Netherlands", "country_code": "NL", "city": "Amsterdam",
        "region": "North Holland", "asn": "AS49981 WorldStream B.V.", "isp": "WorldStream Hosting", "is_tor": False
    },
    "203.0.113.19": {
        "country": "China", "country_code": "CN", "city": "Beijing",
        "region": "Beijing", "asn": "AS4134 CHINANET-BACKBONE", "isp": "China Telecom", "is_tor": False
    },
    "91.108.56.0": {
        "country": "Russia", "country_code": "RU", "city": "Moscow",
        "region": "Moscow", "asn": "AS62005 Rostelecom", "isp": "Rostelecom", "is_tor": False
    },
    "45.142.212.100": {
        "country": "Russia", "country_code": "RU", "city": "Saint Petersburg",
        "region": "Saint Petersburg", "asn": "AS48092 Selectel", "isp": "Selectel LLC", "is_tor": False
    },
    "8.8.8.8": {
        "country": "United States", "country_code": "US", "city": "Mountain View",
        "region": "California", "asn": "AS15169 Google LLC", "isp": "Google Public DNS", "is_tor": False
    },
    "1.1.1.1": {
        "country": "Australia", "country_code": "AU", "city": "Sydney",
        "region": "New South Wales", "asn": "AS13335 Cloudflare, Inc.", "isp": "Cloudflare DNS", "is_tor": False
    }
}

def is_private_ip(ip_str: str) -> bool:
    """Check if IP address is a private RFC1918 / Loopback address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
    except ValueError:
        return False

def resolve_geoip(ip_address: str) -> Dict[str, Any]:
    """
    Resolve IP address to GeoIP and ASN metadata.

    Returns:
        {
            "ip": str,
            "is_private": bool,
            "country": str,
            "country_code": str,
            "city": str,
            "region": str,
            "asn": str,
            "isp": str,
            "is_tor": bool
        }
    """
    if not ip_address or ip_address in ("0.0.0.0", "127.0.0.1", "localhost"):
        return {
            "ip": ip_address or "127.0.0.1",
            "is_private": True,
            "country": "Internal / Localhost",
            "country_code": "INT",
            "city": "Internal Network",
            "region": "LAN",
            "asn": "AS0 Internal Subnet",
            "isp": "Local Area Network",
            "is_tor": False
        }

    if is_private_ip(ip_address):
        return {
            "ip": ip_address,
            "is_private": True,
            "country": "Internal Enterprise Network",
            "country_code": "INT",
            "city": "Corporate Subnet",
            "region": "Private LAN",
            "asn": "AS0 Private IP Space",
            "isp": "Enterprise Intranet",
            "is_tor": False
        }

    # Public IP lookup
    if ip_address in STATIC_GEOIP_DB:
        geo = STATIC_GEOIP_DB[ip_address].copy()
        geo["ip"] = ip_address
        geo["is_private"] = False
        return geo

    # Default fallback for unlisted public IPs
    return {
        "ip": ip_address,
        "is_private": False,
        "country": "United States",
        "country_code": "US",
        "city": "Unknown City",
        "region": "External Subnet",
        "asn": "AS12000 Public Backbone",
        "isp": "Global ISP Provider",
        "is_tor": False
    }
