#!/usr/bin/env python3
"""
fortQRF v2 - Multi-source passive IP intelligence.

Authorized/passive use only.
This tool does not obtain device GPS, bypass consent, scan ports,
exploit systems, or hide network activity.

IP geolocation is approximate and is not exact GPS.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import math
import socket
from datetime import datetime, timezone
from typing import Any

import httpx
from rich.console import Console
from rich.panel import Panel
from rich.table import Table


console = Console()

APP = "fortQRF"
VERSION = "2.0.1"
UA = f"{APP}/{VERSION}"


# ============================================================
# HTTP JSON REQUEST
# ============================================================

async def get_json(
    client: httpx.AsyncClient,
    url: str
) -> dict[str, Any]:

    try:
        response = await client.get(
            url,
            headers={
                "User-Agent": UA,
                "Accept": "application/json",
            },
        )

        response.raise_for_status()

        data = response.json()

        if isinstance(data, dict):
            return data

        return {
            "_error": "Unexpected response format"
        }

    except Exception as e:

        return {
            "_error": str(e)
        }


# ============================================================
# REVERSE DNS
# ============================================================

async def reverse_dns(ip: str) -> dict[str, Any]:

    try:

        host, aliases, addresses = await asyncio.to_thread(
            socket.gethostbyaddr,
            ip
        )

        return {
            "hostname": host,
            "aliases": aliases,
            "addresses": addresses,
        }

    except Exception as e:

        return {
            "hostname": None,
            "aliases": [],
            "addresses": [],
            "error": str(e),
        }


# ============================================================
# RDAP
# ============================================================

async def rdap(
    client: httpx.AsyncClient,
    ip: str
) -> dict[str, Any]:

    return await get_json(
        client,
        f"https://rdap.org/ip/{ip}"
    )


# ============================================================
# GEOLOCATION PROVIDERS
# ============================================================

async def ipwhois_geo(
    client: httpx.AsyncClient,
    ip: str
) -> dict[str, Any]:

    return await get_json(
        client,
        f"https://ipwho.is/{ip}"
    )


async def ipapi_geo(
    client: httpx.AsyncClient,
    ip: str
) -> dict[str, Any]:

    return await get_json(
        client,
        f"https://ipapi.co/{ip}/json/"
    )


async def ipinfo_geo(
    client: httpx.AsyncClient,
    ip: str
) -> dict[str, Any]:

    return await get_json(
        client,
        f"https://ipinfo.io/{ip}/json"
    )


# ============================================================
# COORDINATE EXTRACTION
# ============================================================

def coord(
    source: str,
    data: dict[str, Any]
) -> tuple[float, float] | None:

    try:

        if source == "ipwho.is":

            latitude = float(data["latitude"])
            longitude = float(data["longitude"])

        elif source == "ipapi.co":

            latitude = float(data["latitude"])
            longitude = float(data["longitude"])

        elif source == "ipinfo.io":

            lat, lon = data["loc"].split(",")

            latitude = float(lat)
            longitude = float(lon)

        else:

            return None

        # Basic coordinate validation

        if not -90 <= latitude <= 90:
            return None

        if not -180 <= longitude <= 180:
            return None

        return latitude, longitude

    except (
        KeyError,
        ValueError,
        TypeError,
        AttributeError,
    ):

        return None


# ============================================================
# HAVERSINE DISTANCE
# ============================================================

def haversine(
    a: tuple[float, float],
    b: tuple[float, float]
) -> float:

    earth_radius = 6371.0

    lat1 = math.radians(a[0])
    lon1 = math.radians(a[1])

    lat2 = math.radians(b[0])
    lon2 = math.radians(b[1])

    dlat = lat2 - lat1
    dlon = lon2 - lon1

    h = (
        math.sin(dlat / 2) ** 2
        +
        math.cos(lat1)
        * math.cos(lat2)
        * math.sin(dlon / 2) ** 2
    )

    return (
        2
        * earth_radius
        * math.asin(math.sqrt(h))
    )


# ============================================================
# GEOLOCATION CONSENSUS
# ============================================================

def consensus(
    points: list[tuple[float, float]]
) -> dict[str, Any]:

    if not points:

        return {
            "latitude": None,
            "longitude": None,
            "spread_km": None,
            "agreement": "none",
            "sources": 0,
        }

    latitude = sum(
        point[0] for point in points
    ) / len(points)

    longitude = sum(
        point[1] for point in points
    ) / len(points)

    if len(points) == 1:

        return {
            "latitude": round(latitude, 6),
            "longitude": round(longitude, 6),
            "spread_km": 0.0,
            "agreement": "single-source",
            "sources": 1,
        }

    center = (
        latitude,
        longitude,
    )

    distances = [
        haversine(center, point)
        for point in points
    ]

    spread = max(distances)

    if spread <= 25:

        agreement = "high"

    elif spread <= 100:

        agreement = "moderate"

    else:

        agreement = "low"

    return {
        "latitude": round(latitude, 6),
        "longitude": round(longitude, 6),
        "spread_km": round(spread, 2),
        "agreement": agreement,
        "sources": len(points),
    }


# ============================================================
# RDAP CLEANUP
# ============================================================

def compact_rdap(
    data: dict[str, Any]
) -> dict[str, Any]:

    if "_error" in data:
        return data

    return {
        "handle": data.get("handle"),
        "name": data.get("name"),
        "type": data.get("type"),
        "country": data.get("country"),
        "startAddress": data.get("startAddress"),
        "endAddress": data.get("endAddress"),
        "parentHandle": data.get("parentHandle"),

        "entities": [
            {
                "handle": entity.get("handle"),
                "roles": entity.get("roles", []),
            }

            for entity in data.get(
                "entities",
                []
            )

            if (
                entity.get("handle")
                or entity.get("roles")
            )
        ],
    }


# ============================================================
# IP VALIDATION
# ============================================================

def validate_ip(value: str) -> str:

    try:

        return str(
            ipaddress.ip_address(value)
        )

    except ValueError as e:

        raise argparse.ArgumentTypeError(
            f"Invalid IP address: {value}"
        ) from e


# ============================================================
# SAFE VALUE DISPLAY
# ============================================================

def display_value(value: Any) -> str:

    if value is None:
        return "N/A"

    if isinstance(value, str) and not value.strip():
        return "N/A"

    return str(value)


# ============================================================
# MAIN
# ============================================================

async def main():

    parser = argparse.ArgumentParser(
        prog=APP,
        description=(
            "Multi-source passive IP intelligence tool."
        ),
    )

    parser.add_argument(
        "ip",
        type=validate_ip,
        help="IPv4 or IPv6 address",
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON",
    )

    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress normal terminal interface",
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=10,
        help="HTTP timeout in seconds",
    )

    args = parser.parse_args()


    # --------------------------------------------------------
    # HTTP CLIENT
    # --------------------------------------------------------

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(args.timeout),
        follow_redirects=True,
    ) as client:

        (
            rdap_data,
            whois_data,
            ipapi_data,
            ipinfo_data,
            dns_data,
        ) = await asyncio.gather(

            rdap(
                client,
                args.ip
            ),

            ipwhois_geo(
                client,
                args.ip
            ),

            ipapi_geo(
                client,
                args.ip
            ),

            ipinfo_geo(
                client,
                args.ip
            ),

            reverse_dns(
                args.ip
            ),
        )


    # --------------------------------------------------------
    # PROVIDER DATA
    # --------------------------------------------------------

    providers = {

        "ipwho.is": whois_data,

        "ipapi.co": ipapi_data,

        "ipinfo.io": ipinfo_data,
    }


    locations = []

    source_results = {}


    # --------------------------------------------------------
    # PROCESS PROVIDERS
    # --------------------------------------------------------

    for name, data in providers.items():

        coordinates = coord(
            name,
            data
        )


        # ISP / organization

        if name == "ipwho.is":

            connection = data.get(
                "connection",
                {}
            )

            isp = connection.get(
                "isp"
            )

            organization = connection.get(
                "org"
            )

            asn = connection.get(
                "asn"
            )

        else:

            isp = (
                data.get("org")
                or data.get("org_name")
            )

            organization = (
                data.get("org")
                or data.get("org_name")
            )

            asn = data.get(
                "asn"
            )


        source_results[name] = {

            "latitude": (
                coordinates[0]
                if coordinates
                else None
            ),

            "longitude": (
                coordinates[1]
                if coordinates
                else None
            ),

            "city": data.get(
                "city"
            ),

            "region": (
                data.get("region")
                or data.get("region_code")
            ),

            "country": (
                data.get("country")
                or data.get("country_name")
            ),

            "country_code": (
                data.get("country_code")
            ),

            "postal": (
                data.get("postal")
                or data.get("postal_code")
            ),

            "isp": isp,

            "organization": organization,

            "asn": asn,
        }


        if coordinates:

            locations.append(
                coordinates
            )


    # --------------------------------------------------------
    # CONSENSUS
    # --------------------------------------------------------

    consensus_data = consensus(
        locations
    )


    ip_object = ipaddress.ip_address(
        args.ip
    )


    # --------------------------------------------------------
    # MAP LINK
    # --------------------------------------------------------

    if (
        consensus_data["latitude"]
        is not None
        and
        consensus_data["longitude"]
        is not None
    ):

        map_url = (
            "https://www.google.com/maps?q="
            f"{consensus_data['latitude']},"
            f"{consensus_data['longitude']}"
        )

    else:

        map_url = None


    # --------------------------------------------------------
    # FINAL RESULT
    # --------------------------------------------------------

    result = {

        "tool": APP,

        "version": VERSION,

        "timestamp_utc": (
            datetime.now(
                timezone.utc
            ).isoformat()
        ),

        "target": args.ip,


        "ip": {

            "address": args.ip,

            "version": ip_object.version,

            "is_private": (
                ip_object.is_private
            ),

            "is_global": (
                ip_object.is_global
            ),

            "is_loopback": (
                ip_object.is_loopback
            ),

        },


        "reverse_dns": dns_data,


        "geolocation": {

            "consensus": consensus_data,

            "providers": source_results,

            "map": map_url,

        },


        "rdap": compact_rdap(
            rdap_data
        ),


        "limitations": [

            "IP geolocation is approximate and is not exact GPS.",

            "Provider disagreement is reported rather than hidden.",

            "Coordinates represent an estimated network location.",

        ],
    }


    # ========================================================
    # JSON OUTPUT
    # ========================================================

    if args.json:

        print(
            json.dumps(
                result,
                indent=2,
                ensure_ascii=False,
            )
        )

        return


    # ========================================================
    # QUIET MODE
    # ========================================================

    if args.quiet:
        return


    # ========================================================
    # HEADER
    # ========================================================

    console.print(

        Panel.fit(

            f"[bold cyan]fortQRF "
            f"v{VERSION}[/bold cyan]\n"

            f"Target: "
            f"[bold]{args.ip}[/bold]\n"

            "[dim]"
            "Multi-source passive IP intelligence"
            "[/dim]",

            border_style="cyan",
        )
    )


    # ========================================================
    # SUMMARY TABLE
    # ========================================================

    summary = Table(
        show_header=False,
        box=None,
    )

    summary.add_column(
        style="bold cyan"
    )

    summary.add_column()


    summary.add_row(
        "IP Version",
        display_value(
            ip_object.version
        ),
    )

    summary.add_row(
        "Reverse DNS",
        display_value(
            dns_data.get(
                "hostname"
            )
        ),
    )

    summary.add_row(
        "Consensus Latitude",
        display_value(
            consensus_data[
                "latitude"
            ]
        ),
    )

    summary.add_row(
        "Consensus Longitude",
        display_value(
            consensus_data[
                "longitude"
            ]
        ),
    )

    summary.add_row(
        "Provider Spread",
        (
            f"{consensus_data['spread_km']} km"
            if consensus_data[
                "spread_km"
            ] is not None
            else "N/A"
        ),
    )

    summary.add_row(
        "Provider Count",
        display_value(
            consensus_data[
                "sources"
            ]
        ),
    )

    summary.add_row(
        "Agreement",
        display_value(
            consensus_data[
                "agreement"
            ]
        ),
    )


    console.print(
        summary
    )


    # ========================================================
    # PROVIDER COMPARISON
    # ========================================================

    console.print(
        "\n[bold]Provider comparison[/bold]"
    )


    provider_table = Table()


    for column in [

        "Provider",
        "City",
        "Region",
        "Country",
        "Latitude",
        "Longitude",
        "ISP/Org",
        "ASN",

    ]:

        provider_table.add_column(
            column
        )


    for name, data in source_results.items():

        provider_table.add_row(

            name,

            display_value(
                data["city"]
            ),

            display_value(
                data["region"]
            ),

            display_value(
                data["country"]
            ),

            display_value(
                data["latitude"]
            ),

            display_value(
                data["longitude"]
            ),

            display_value(
                data["isp"]
            ),

            display_value(
                data["asn"]
            ),
        )


    console.print(
        provider_table
    )


    # ========================================================
    # MAP
    # ========================================================

    if map_url:

        console.print(
            f"\n[cyan]Map:[/cyan] "
            f"{map_url}"
        )


    # ========================================================
    # ACCURACY NOTE
    # ========================================================

    console.print(

        "\n[yellow]Accuracy note:[/yellow] "

        "Multiple providers can improve confidence "
        "when they agree, but an IP address cannot "
        "provide exact device GPS coordinates."

    )


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":

    try:

        asyncio.run(
            main()
        )

    except KeyboardInterrupt:

        console.print(
            "\n[yellow]Interrupted.[/yellow]"
        )

        raise SystemExit(130)