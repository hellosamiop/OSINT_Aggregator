#!/usr/bin/env python3
"""
Enhanced OSINT Aggregator - Multi-Platform Intelligence Tool
Queries: Shodan, Censys, ZoomEye, FOFA
Features: Async architecture, geolocation, host validation, multi-format export
"""

import asyncio
import aiohttp
import json
import csv
import base64
import logging
import argparse
import sys
from typing import Dict, List, Set, Optional
from datetime import datetime
import dns.resolver
import socket

# Try to import config, provide helpful error if missing
try:
    import config
    SHODAN_API_KEY = config.SHODAN_API_KEY
    CENSYS_API_ID = config.CENSYS_API_ID
    CENSYS_API_SECRET = config.CENSYS_API_SECRET
    ZOOMEYE_KEY = config.ZOOMEYE_KEY
    FOFA_EMAIL = config.FOFA_EMAIL
    FOFA_KEY = config.FOFA_KEY
    IPINFO_TOKEN = getattr(config, 'IPINFO_TOKEN', '')
    IPGEOLOCATION_KEY = getattr(config, 'IPGEOLOCATION_KEY', '')
except ImportError:
    print("\n❌ ERROR: config.py not found!")
    print("Please copy config.example.py to config.py and add your API keys.")
    print("\nQuick fix:")
    print("  cp config.example.py config.py")
    print("  # Then edit config.py with your API keys\n")
    sys.exit(1)

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%H:%M:%S'
)
logger = logging.getLogger(__name__)

# Query presets
QUERY_PRESETS = {
    "webservers": {"product": "apache", "port": "80"},
    "https_servers": {"port": "443"},
    "ssh_servers": {"port": "22"},
    "ftp_servers": {"port": "21"},
    "vpn_gateways": {"keyword": "vpn"},
    "databases": {"keyword": "database"},
    "mail_servers": {"port": "25"},
    "rdp_servers": {"port": "3389"}
}


class PlatformQuerier:
    """Handles API queries to all platforms"""
    
    def __init__(self, session: aiohttp.ClientSession):
        self.session = session
        
    def build_shodan_query(self, filters: Dict) -> str:
        """Build Shodan query string"""
        parts = []
        if filters.get("device"): parts.append(f"device:{filters['device']}")
        if filters.get("product"): parts.append(f'product:"{filters["product"]}"')
        if filters.get("ip"): parts.append(f"ip:{filters['ip']}")
        if filters.get("domain"): parts.append(f"hostname:{filters['domain']}")
        if filters.get("port"): parts.append(f"port:{filters['port']}")
        if filters.get("country"): parts.append(f"country:{filters['country']}")
        if filters.get("keyword"): parts.append(filters["keyword"])
        if filters.get("custom"): parts.append(filters["custom"])
        return " ".join(parts).strip() or "port:80"
    
    def build_censys_query(self, filters: Dict) -> str:
        """Build Censys query string"""
        parts = []
        if filters.get("ip"): parts.append(f"ip:{filters['ip']}")
        if filters.get("domain"): parts.append(f'services.dns.names:"{filters["domain"]}"')
        if filters.get("port"): parts.append(f"services.port:{filters['port']}")
        if filters.get("country"): parts.append(f'location.country:"{filters["country"]}"')
        if filters.get("product"): parts.append(f'services.software.product:"{filters["product"]}"')
        if filters.get("keyword"): parts.append(filters["keyword"])
        if filters.get("custom"): parts.append(filters["custom"])
        return " AND ".join(parts).strip() or "services.port:80"
    
    def build_zoomeye_query(self, filters: Dict) -> str:
        """Build ZoomEye query string"""
        parts = []
        if filters.get("product"): parts.append(f'app:"{filters["product"]}"')
        if filters.get("ip"): parts.append(f'ip:{filters["ip"]}')
        if filters.get("domain"): parts.append(f'site:{filters["domain"]}')
        if filters.get("port"): parts.append(f'port:{filters["port"]}')
        if filters.get("country"): parts.append(f'country:{filters["country"]}')
        if filters.get("keyword"): parts.append(filters["keyword"])
        if filters.get("custom"): parts.append(filters["custom"])
        return " ".join(parts).strip() or "port:80"
    
    def build_fofa_query(self, filters: Dict) -> str:
        """Build FOFA query string"""
        parts = []
        if filters.get("product"): parts.append(f'app="{filters["product"]}"')
        if filters.get("ip"): parts.append(f'ip="{filters["ip"]}"')
        if filters.get("domain"): parts.append(f'domain="{filters["domain"]}"')
        if filters.get("port"): parts.append(f'port="{filters["port"]}"')
        if filters.get("country"): parts.append(f'country="{filters["country"]}"')
        if filters.get("keyword"): parts.append(filters["keyword"])
        if filters.get("custom"): parts.append(filters["custom"])
        return " && ".join(parts).strip() or 'port="80"'
    
    async def query_shodan(self, query: str, max_results: int = 100) -> List[Dict]:
        """Query Shodan API"""
        results = []
        try:
            logger.info("🔍 Querying Shodan...")
            url = "https://api.shodan.io/shodan/host/search"
            params = {"key": SHODAN_API_KEY, "query": query}
            
            async with self.session.get(url, params=params, timeout=20) as response:
                if response.status == 200:
                    data = await response.json()
                    matches = data.get("matches", [])[:max_results]
                    
                    for m in matches:
                        results.append({
                            "ip": m.get("ip_str"),
                            "port": m.get("port"),
                            "banner": (m.get("data") or m.get("banner") or "")[:500],
                            "org": m.get("org"),
                            "country": m.get("location", {}).get("country_code"),
                            "source": "Shodan"
                        })
                    logger.info(f"✓ Shodan: {len(results)} results")
                else:
                    logger.warning(f"Shodan API error: {response.status}")
        except Exception as e:
            logger.error(f"Shodan error: {e}")
        
        return results
    
    async def query_censys(self, query: str, max_results: int = 100) -> List[Dict]:
        """Query Censys API"""
        results = []
        try:
            logger.info("🔍 Querying Censys...")
            url = "https://search.censys.io/api/v2/hosts/search"
            payload = {"q": query, "per_page": min(max_results, 100)}
            auth = aiohttp.BasicAuth(CENSYS_API_ID, CENSYS_API_SECRET)
            
            async with self.session.post(url, json=payload, auth=auth, timeout=20) as response:
                if response.status == 200:
                    data = await response.json()
                    hits = data.get("result", {}).get("hits", [])
                    
                    for h in hits:
                        ip = h.get("ip")
                        services = h.get("services", [])
                        port = services[0].get("port") if services else None
                        banner = str(services[0])[:500] if services else ""
                        
                        results.append({
                            "ip": ip,
                            "port": port,
                            "banner": banner,
                            "org": h.get("autonomous_system", {}).get("name"),
                            "country": h.get("location", {}).get("country"),
                            "source": "Censys"
                        })
                    logger.info(f"✓ Censys: {len(results)} results")
                else:
                    logger.warning(f"Censys API error: {response.status}")
        except Exception as e:
            logger.error(f"Censys error: {e}")
        
        return results
    
    async def query_zoomeye(self, query: str, max_results: int = 100) -> List[Dict]:
        """Query ZoomEye API"""
        results = []
        try:
            logger.info("🔍 Querying ZoomEye...")
            headers = {"API-KEY": ZOOMEYE_KEY}
            url = f"https://api.zoomeye.org/host/search"
            params = {"query": query, "page": 1}
            
            async with self.session.get(url, headers=headers, params=params, timeout=20) as response:
                if response.status == 200:
                    data = await response.json()
                    matches = data.get("matches", [])[:max_results]
                    
                    for m in matches:
                        portinfo = m.get("portinfo", {})
                        results.append({
                            "ip": m.get("ip"),
                            "port": portinfo.get("port"),
                            "banner": portinfo.get("banner", "")[:500],
                            "org": m.get("geoinfo", {}).get("organization"),
                            "country": m.get("geoinfo", {}).get("country", {}).get("code"),
                            "source": "ZoomEye"
                        })
                    logger.info(f"✓ ZoomEye: {len(results)} results")
                else:
                    logger.warning(f"ZoomEye API error: {response.status}")
        except Exception as e:
            logger.error(f"ZoomEye error: {e}")
        
        return results
    
    async def query_fofa(self, query: str, max_results: int = 100) -> List[Dict]:
        """Query FOFA API"""
        results = []
        try:
            logger.info("🔍 Querying FOFA...")
            qbase64 = base64.b64encode(query.encode()).decode()
            url = "https://fofa.info/api/v1/search/all"
            params = {
                "qbase64": qbase64,
                "email": FOFA_EMAIL,
                "key": FOFA_KEY,
                "size": min(max_results, 100),
                "fields": "ip,port,host,country,banner"
            }
            
            async with self.session.get(url, params=params, timeout=20) as response:
                if response.status == 200:
                    data = await response.json()
                    for row in data.get("results", []):
                        if len(row) >= 2:
                            results.append({
                                "ip": row[0] if row[0] else None,
                                "port": row[1] if len(row) > 1 else None,
                                "banner": row[4][:500] if len(row) > 4 else "",
                                "org": None,
                                "country": row[3] if len(row) > 3 else None,
                                "source": "FOFA"
                            })
                    logger.info(f"✓ FOFA: {len(results)} results")
                else:
                    logger.warning(f"FOFA API error: {response.status}")
        except Exception as e:
            logger.error(f"FOFA error: {e}")
        
        return results


class GeolocationService:
    """Handles IP geolocation lookups"""
    
    def __init__(self, session: aiohttp.ClientSession):
        self.session = session
    
    async def geolocate_ip(self, ip: str) -> Dict:
        """Get geolocation data for an IP"""
        # Try ip-api.com first (free, no key needed)
        try:
            url = f"http://ip-api.com/json/{ip}"
            async with self.session.get(url, timeout=5) as response:
                if response.status == 200:
                    data = await response.json()
                    if data.get("status") == "success":
                        return {
                            "country": data.get("country"),
                            "region": data.get("regionName"),
                            "city": data.get("city"),
                            "isp": data.get("isp"),
                            "asn": data.get("as"),
                            "coordinates": f"{data.get('lat')},{data.get('lon')}",
                            "timezone": data.get("timezone")
                        }
        except Exception as e:
            logger.debug(f"Geolocation error for {ip}: {e}")
        
        return {}
    
    async def geolocate_batch(self, ips: List[str]) -> Dict[str, Dict]:
        """Geolocate multiple IPs concurrently"""
        logger.info(f"🌍 Performing geolocation on {len(ips)} IPs...")
        tasks = [self.geolocate_ip(ip) for ip in ips]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        geo_data = {}
        for ip, result in zip(ips, results):
            if isinstance(result, dict):
                geo_data[ip] = result
            else:
                geo_data[ip] = {}
        
        return geo_data


class HostValidator:
    """Validates if hosts are alive"""
    
    def __init__(self, session: aiohttp.ClientSession, timeout: int = 5):
        self.session = session
        self.timeout = timeout
    
    async def check_http(self, ip: str, port: int = 80) -> Dict:
        """Check if HTTP/HTTPS is accessible"""
        result = {"alive": False, "http_status": None, "server_header": ""}
        
        for scheme in ["http", "https"]:
            try:
                url = f"{scheme}://{ip}" if port in [80, 443] else f"{scheme}://{ip}:{port}"
                async with self.session.get(url, timeout=self.timeout, ssl=False) as response:
                    result["alive"] = True
                    result["http_status"] = response.status
                    result["server_header"] = response.headers.get("Server", "")
                    return result
            except:
                continue
        
        return result
    
    async def check_dns(self, ip: str) -> bool:
        """Check if IP has reverse DNS"""
        try:
            socket.gethostbyaddr(ip)
            return True
        except:
            return False
    
    async def probe_host(self, ip: str, ports: List[int]) -> Dict:
        """Probe a host comprehensively"""
        # Try HTTP check first
        for port in ports[:3]:  # Check up to 3 ports
            result = await self.check_http(ip, port)
            if result["alive"]:
                result["probed_port"] = port
                return result
        
        return {"alive": False, "http_status": None, "server_header": "", "probed_port": None}
    
    async def probe_batch(self, targets: Dict[str, List[int]]) -> Dict[str, Dict]:
        """Probe multiple hosts concurrently"""
        logger.info(f"🔍 Probing {len(targets)} hosts for alive status...")
        tasks = [self.probe_host(ip, ports) for ip, ports in targets.items()]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        probe_data = {}
        for ip, result in zip(targets.keys(), results):
            if isinstance(result, dict):
                probe_data[ip] = result
            else:
                probe_data[ip] = {"alive": False}
        
        return probe_data


def aggregate_results(all_results: List[Dict]) -> Dict[str, Dict]:
    """Aggregate and deduplicate results by IP"""
    aggregated = {}
    
    for r in all_results:
        ip = r.get("ip")
        if not ip:
            continue
        
        if ip not in aggregated:
            aggregated[ip] = {
                "ip": ip,
                "ports": set(),
                "banners": set(),
                "sources": set(),
                "orgs": set(),
                "countries": set()
            }
        
        if r.get("port"):
            aggregated[ip]["ports"].add(str(r["port"]))
        if r.get("banner"):
            aggregated[ip]["banners"].add(r["banner"][:200])
        if r.get("source"):
            aggregated[ip]["sources"].add(r["source"])
        if r.get("org"):
            aggregated[ip]["orgs"].add(r["org"])
        if r.get("country"):
            aggregated[ip]["countries"].add(r["country"])
    
    return aggregated


def export_results(results: List[Dict], prefix: str):
    """Export results to CSV, JSON, and HTML"""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_file = f"{prefix}_{timestamp}.csv"
    json_file = f"{prefix}_{timestamp}.json"
    html_file = f"{prefix}_{timestamp}.html"
    
    # CSV Export
    if results:
        fieldnames = list(results[0].keys())
        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results)
    
    # JSON Export
    with open(json_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2)
    
    # HTML Export
    html_content = f"""
    <html>
    <head>
        <title>OSINT Aggregation Results</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 20px; }}
            h1 {{ color: #333; }}
            table {{ border-collapse: collapse; width: 100%; margin-top: 20px; }}
            th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
            th {{ background-color: #4CAF50; color: white; }}
            tr:nth-child(even) {{ background-color: #f2f2f2; }}
            .alive {{ color: green; font-weight: bold; }}
            .dead {{ color: red; }}
        </style>
    </head>
    <body>
        <h1>OSINT Aggregation Results</h1>
        <p>Total IPs: {len(results)}</p>
        <p>Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
        <table>
            <tr>
                {''.join(f'<th>{k}</th>' for k in results[0].keys() if results)}
            </tr>
            {''.join(f"<tr>{''.join(f'<td>{v}</td>' for v in r.values())}</tr>" for r in results)}
        </table>
    </body>
    </html>
    """
    
    with open(html_file, 'w', encoding='utf-8') as f:
        f.write(html_content)
    
    return csv_file, json_file, html_file


async def run_aggregation(filters: Dict, probe_enabled: bool, probe_timeout: int,
                          skip_geolocation: bool, max_results: int, workers: int,
                          output_prefix: str, args) -> List[Dict]:
    """Main aggregation workflow"""
    
    # Apply preset if specified
    if filters.get("preset"):
        preset = QUERY_PRESETS.get(filters["preset"], {})
        for k, v in preset.items():
            if not filters.get(k):
                filters[k] = v
    
    # Create aiohttp session
    connector = aiohttp.TCPConnector(limit=workers, limit_per_host=10)
    timeout = aiohttp.ClientTimeout(total=30)
    
    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
        querier = PlatformQuerier(session)
        
        # Build queries
        shodan_q = querier.build_shodan_query(filters)
        censys_q = querier.build_censys_query(filters)
        zoomeye_q = querier.build_zoomeye_query(filters)
        fofa_q = querier.build_fofa_query(filters)
        
        # Query all platforms concurrently
        tasks = [
            querier.query_shodan(shodan_q, max_results),
            querier.query_censys(censys_q, max_results),
            querier.query_zoomeye(zoomeye_q, max_results),
            querier.query_fofa(fofa_q, max_results)
        ]
        
        all_results = []
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, list):
                all_results.extend(r)
        
        # Aggregate by IP
        aggregated = aggregate_results(all_results)
        
        # Geolocation
        geo_data = {}
        if not skip_geolocation and aggregated:
            geo_service = GeolocationService(session)
            geo_data = await geo_service.geolocate_batch(list(aggregated.keys()))
        
        # Probing
        probe_data = {}
        if probe_enabled and aggregated:
            validator = HostValidator(session, probe_timeout)
            targets = {ip: [int(p) for p in data["ports"] if p.isdigit()] or [80] 
                      for ip, data in aggregated.items()}
            probe_data = await validator.probe_batch(targets)
        
        # Build final results
        final_results = []
        for ip, data in aggregated.items():
            entry = {
                "ip": ip,
                "ports": ",".join(sorted(data["ports"])),
                "sources": ",".join(sorted(data["sources"])),
                "orgs": ",".join(sorted(x for x in data["orgs"] if x)),
                "countries": ",".join(sorted(x for x in data["countries"] if x)),
                "banners": " | ".join(list(data["banners"])[:3])
            }
            
            # Add geolocation
            if geo_data.get(ip):
                entry.update({
                    "country": geo_data[ip].get("country", ""),
                    "region": geo_data[ip].get("region", ""),
                    "city": geo_data[ip].get("city", ""),
                    "isp": geo_data[ip].get("isp", ""),
                    "asn": geo_data[ip].get("asn", ""),
                    "coordinates": geo_data[ip].get("coordinates", ""),
                    "timezone": geo_data[ip].get("timezone", "")
                })
            
            # Add probe results
            if probe_data.get(ip):
                entry.update({
                    "alive": probe_data[ip].get("alive", False),
                    "http_status": probe_data[ip].get("http_status"),
                    "server_header": probe_data[ip].get("server_header", ""),
                    "probed_port": probe_data[ip].get("probed_port")
                })
            
            final_results.append(entry)
        
        # Sort by IP
        final_results.sort(key=lambda x: tuple(map(int, x["ip"].split("."))))
    
    # Export
    csv_file, json_file, html_file = export_results(final_results, output_prefix)
    
    # Print summary
    print("\n" + "="*80)
    print("OSINT AGGREGATION COMPLETE")
    print("="*80)
    print(f"Total Unique IPs: {len(final_results)}")
    
    if probe_enabled:
        alive_count = sum(1 for r in final_results if r.get('alive'))
        print(f"Alive Hosts: {alive_count}/{len(final_results)}")
    
    # Stats by source
    source_stats = {}
    for r in final_results:
        for src in r.get('sources', '').split(','):
            if src:
                source_stats[src] = source_stats.get(src, 0) + 1
    
    print(f"\nResults by Platform:")
    for src, count in sorted(source_stats.items()):
        print(f"  {src}: {count} IPs")
    
    # Country distribution
    if not skip_geolocation:
        country_stats = {}
        for r in final_results:
            country = r.get('country', 'Unknown')
            if country:
                country_stats[country] = country_stats.get(country, 0) + 1
        
        print(f"\nTop Countries:")
        for country, count in sorted(country_stats.items(), key=lambda x: x[1], reverse=True)[:10]:
            print(f"  {country}: {count} IPs")
    
    print(f"\nResults saved to:")
    print(f"  - {csv_file}")
    print(f"  - {json_file}")
    print(f"  - {html_file}")
    print("="*80)
    
    return final_results


async def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description="Enhanced OSINT Aggregator - Multi-Platform Intelligence Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python osint_aggregator.py --preset webservers --country US
  python osint_aggregator.py --product nginx --probe --confirm-authorized
  python osint_aggregator.py --port 22 --max-results 500 --output ssh_hosts
        """
    )
    
    # Search filters
    parser.add_argument("--preset", choices=list(QUERY_PRESETS.keys()),
                       help="Query preset")
    parser.add_argument("--device", help="Device type")
    parser.add_argument("--product", help="Product/software name")
    parser.add_argument("--ip", help="IP or CIDR range")
    parser.add_argument("--domain", help="Domain name")
    parser.add_argument("--port", help="Port number")
    parser.add_argument("--country", help="Country code (US, CN, etc.)")
    parser.add_argument("--keyword", help="Keyword search")
    parser.add_argument("--custom", help="Custom query")
    
    # Probing
    parser.add_argument("--probe", action="store_true",
                       help="Enable host probing (requires --confirm-authorized)")
    parser.add_argument("--confirm-authorized", action="store_true",
                       help="Confirm authorization to probe targets")
    parser.add_argument("--probe-timeout", type=int, default=5,
                       help="Probe timeout (default: 5)")
    
    # Output
    parser.add_argument("--output", "-o", default="aggregated_results",
                       help="Output file prefix")
    parser.add_argument("--max-results", type=int, default=100,
                       help="Max results per platform (default: 100)")
    parser.add_argument("--workers", type=int, default=50,
                       help="Concurrent workers (default: 50)")
    parser.add_argument("--skip-geolocation", action="store_true",
                       help="Skip geolocation lookups")
    parser.add_argument("--verbose", "-v", action="store_true",
                       help="Verbose output")
    
    args = parser.parse_args()
    
    # Validate probe authorization
    if args.probe and not args.confirm_authorized:
        parser.error(
            "\n❌ --probe requires --confirm-authorized\n"
            "You must confirm authorization to probe targets.\n"
        )
    
    # Set logging level
    if args.verbose:
        logger.setLevel(logging.DEBUG)
    
    # Build filters
    filters = {
        k: v for k, v in vars(args).items()
        if k in ['preset', 'device', 'product', 'ip', 'domain', 'port', 'country', 'keyword', 'custom']
        and v is not None
    }
    
    # Print config
    print("\n" + "="*80)
    print("ENHANCED OSINT AGGREGATOR")
    print("="*80)
    print(f"Filters: {json.dumps(filters, indent=2)}")
    print(f"Probing: {'✓' if args.probe else '✗'}")
    print(f"Geolocation: {'✗' if args.skip_geolocation else '✓'}")
    print(f"Max Results/Platform: {args.max_results}")
    print("="*80 + "\n")
    
    # Run
    await run_aggregation(
        filters=filters,
        probe_enabled=args.probe,
        probe_timeout=args.probe_timeout,
        skip_geolocation=args.skip_geolocation,
        max_results=args.max_results,
        workers=args.workers,
        output_prefix=args.output,
        args=args
    )


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n\n⚠️  Interrupted by user")
        sys.exit(0)
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        sys.exit(1)