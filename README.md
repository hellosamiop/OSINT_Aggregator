\# OSINT-Aggregator



\[!\[Python Version](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)

\[!\[License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

\[!\[Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)

\[!\[Security: bandit](https://img.shields.io/badge/security-bandit-yellow.svg)](https://github.com/PyCQA/bandit)



> Advanced Multi-Platform OSINT Aggregator with Geolocation \& Intelligence Correlation



A comprehensive security research tool that queries multiple threat intelligence platforms (Shodan, Censys, ZoomEye, FOFA), correlates results, performs geolocation lookups, validates live hosts, and exports actionable intelligence in multiple formats.



!\[OSINT Aggregator Demo](assets/demo.png)



---



\## ADDITIONAL REPOSITORY FILES



\### 1. requirements.txt

```

aiohttp>=3.9.0

asyncio>=3.4.3

aiofiles>=23.2.1

dnspython>=2.4.0

```



\### 2. requirements-dev.txt

```

pytest>=7.4.0

pytest-asyncio>=0.21.0

black>=23.0.0

pylint>=2.17.0

bandit>=1.7.5

mypy>=1.5.0

```



\### 3. .gitignore

```

\# Configuration files with API keys

config.py



\# Python

\_\_pycache\_\_/

.py\[cod]

$py.class

.so

.Python

build/

develop-eggs/

dist/

downloads/

eggs/

.eggs/

lib/

lib64/

parts/

sdist/

var/

wheels/

.egg-info/

.installed.cfg

.egg



\# Virtual environments

venv/

ENV/

env/



\# IDE

.vscode/

.idea/

.swp

.swo

~



\# Output files

.csv

.json

.html

aggregated\_results

results\_



\# OS

.DS\_Store

Thumbs.db



\# Logs

.log

```



\### 4. config.example.py

```python

"""

Configuration file for OSINT Aggregator

Copy this file to config.py and add your API keys

"""



\# ============================================

\# PLATFORM API KEYS (REQUIRED)

\# ============================================



\# Shodan - https://account.shodan.io/

SHODAN\_API\_KEY = "YOUR\_SHODAN\_API\_KEY\_HERE"



\# Censys - https://search.censys.io/account/api

CENSYS\_API\_ID = "YOUR\_CENSYS\_API\_ID\_HERE"

CENSYS\_API\_SECRET = "YOUR\_CENSYS\_API\_SECRET\_HERE"



\# ZoomEye - https://www.zoomeye.org/api/doc

ZOOMEYE\_KEY = "YOUR\_ZOOMEYE\_JWT\_TOKEN\_HERE"



\# FOFA - https://fofa.info/api

FOFA\_EMAIL = "YOUR\_FOFA\_EMAIL\_HERE"

FOFA\_KEY = "YOUR\_FOFA\_API\_KEY\_HERE"



\# ============================================

\# GEOLOCATION API KEYS (OPTIONAL)

\# ============================================



\# IPInfo - https://ipinfo.io/account/token

\# Free tier: 50,000 requests/month

IPINFO\_TOKEN = ""  # Leave empty to use free services



\# IPGeolocation - https://ipgeolocation.io/

\# Free tier: 30,000 requests/month

IPGEOLOCATION\_KEY = ""  # Leave empty to use free services



\# ============================================

\# PERFORMANCE SETTINGS

\# ============================================



\# Maximum concurrent workers for async operations

MAX\_WORKERS = 50



\# Request timeout in seconds

REQUEST\_TIMEOUT = 15



\# Probe timeout for alive checks

PROBE\_TIMEOUT = 5



\# Maximum results per platform

MAX\_RESULTS\_PER\_PLATFORM = 200



\# Retry settings

MAX\_RETRIES = 3

RETRY\_DELAY = 1  # seconds



\# ============================================

\# RATE LIMITING (requests per minute)

\# ============================================



RATE\_LIMITS = {

&nbsp;   'shodan': 1,      # 1 request per second

&nbsp;   'censys': 0.5,    # 1 request per 2 seconds

&nbsp;   'zoomeye': 1,     # 1 request per second

&nbsp;   'fofa': 1,        # 1 request per second

}

```



\### Submitting Pull Requests



1\. Fork the repository

2\. Create a feature branch (`git checkout -b feature/amazing-feature`)

3\. Make your changes

4\. Run tests and linting

5\. Commit with clear messages

6\. Push to your fork

7\. Open a Pull Request



\## Development Setup



```bash

git clone https://github.com/hellosamiop/OSINT\_Aggregator.git

cd OSINT\_Aggregator

python -m venv venv

source venv/bin/activate

pip install -r requirements-dev.txt

```



\## Questions?

Feel free to open a Discussion or reach out via Issues!

```





\## Features



\### Multi-Platform Intelligence Gathering

\- 4 Major Platforms: Shodan, Censys, ZoomEye, FOFA

\- Unified query interface with platform-specific optimizations

\- Parallel asynchronous API calls for maximum speed

\- Smart rate limiting and retry logic



\### Advanced Geolocation

\- 4 Geolocation Providers with automatic fallback

&nbsp; - ip-api.com (primary, no API key required)

&nbsp; - ipapi.co (backup)

&nbsp; - ipinfo.io (optional, with token)

&nbsp; - ipgeolocation.io (optional, with API key)

\- Comprehensive data: Country, Region, City, ISP, ASN, Coordinates, Timezone



\### Intelligent Host Validation

\- HTTP/HTTPS alive checking with status code validation

\- DNS resolution verification

\- TCP port connectivity testing

\- SSL/TLS certificate extraction

\- Server header identification

\- Multi-protocol fallback (HTTP → HTTPS)



\### Data Intelligence

\- Smart deduplication and aggregation

\- Cross-platform correlation

\- Metadata enrichment from multiple sources

\- Banner and service fingerprinting

\- Port and service consolidation



\### Rich Export Formats

\- CSV: Spreadsheet-compatible for bulk analysis

\- JSON: Structured data for automation/parsing

\- HTML: Interactive sortable tables with statistics

\- Comprehensive statistics and country distribution



\### Performance \& Reliability

\- Async/await architecture (5-10x faster than threading)

\- Configurable concurrent workers (default: 50)

\- Connection pooling and session management

\- Exponential backoff retry logic

\- Graceful error handling and degradation



---



\## Installation



\### Prerequisites

\- Python 3.8 or higher

\- pip package manager



\### Quick Install



```bash

\# Clone the repository

git clone https://github.com/hellosamiop/OSINT\_Aggregator.git

cd OSINT\_Aggregator



\# Install dependencies

pip install -r requirements.txt



\# (Optional) Create virtual environment

python -m venv venv

source venv/bin/activate  # On Windows: venv\\Scripts\\activate

pip install -r requirements.txt

```



\### Configuration



1\. Copy the example config file:

```bash

cp config.example.py config.py

```



2\. Edit `config.py` and add your API keys:

```python

SHODAN\_API\_KEY = "your\_shodan\_api\_key\_here"

CENSYS\_API\_ID = "your\_censys\_id\_here"

CENSYS\_API\_SECRET = "your\_censys\_secret\_here"

ZOOMEYE\_KEY = "your\_zoomeye\_jwt\_here"

FOFA\_EMAIL = "your\_fofa\_email\_here"

FOFA\_KEY = "your\_fofa\_api\_key\_here"



\# Optional (for enhanced geolocation)

IPINFO\_TOKEN = "your\_ipinfo\_token\_here"

IPGEOLOCATION\_KEY = "your\_ipgeolocation\_key\_here"

```



---



\## Usage



\### Basic Examples



```bash

\# Search for Apache web servers in the US

python osint\_aggregator.py --preset webservers --country US



\# Search for SSH servers with probing (authorized targets only)

python osint\_aggregator.py --preset ssh\_servers --probe --confirm-authorized



\# Custom search with multiple filters

python osint\_aggregator.py --product nginx --port 443 --country CN --keyword "admin"



\# High-volume search with custom output

python osint\_aggregator.py --product "Microsoft Exchange" --max-results 500 --output exchange\_servers

```



\### Advanced Usage



```bash

\# Fast search without geolocation

python osint\_aggregator.py --preset databases --skip-geolocation --workers 100



\# Verbose debugging mode

python osint\_aggregator.py --ip 192.168.1.0/24 --verbose



\# Custom timeout for slow networks

python osint\_aggregator.py --preset vpn\_gateways --probe --probe-timeout 10 --confirm-authorized



\# Search specific domain infrastructure

python osint\_aggregator.py --domain example.com --probe --confirm-authorized

```



\### Query Presets



Available presets (use with `--preset`):

\- `webservers` - Apache/Nginx web servers (port 80)

\- `https\_servers` - HTTPS servers (port 443)

\- `ssh\_servers` - SSH servers (port 22)

\- `ftp\_servers` - FTP servers (port 21)

\- `vpn\_gateways` - VPN endpoints

\- `databases` - Database servers

\- `mail\_servers` - SMTP servers (port 25)

\- `rdp\_servers` - RDP servers (port 3389)



\### Command-Line Options



```

Search Filters:

&nbsp; --preset PRESET       Query preset (webservers, ssh\_servers, etc.)

&nbsp; --device DEVICE       Device type filter

&nbsp; --product PRODUCT     Product/software filter (e.g., 'nginx', 'apache')

&nbsp; --ip IP               Specific IP or CIDR range

&nbsp; --domain DOMAIN       Domain name filter

&nbsp; --port PORT           Port number filter

&nbsp; --country COUNTRY     Country code (e.g., 'US', 'CN', 'RU')

&nbsp; --keyword KEYWORD     Keyword search

&nbsp; --custom CUSTOM       Custom query string (platform-specific)



Probing Options:

&nbsp; --probe               Enable HTTP/HTTPS probing

&nbsp; --confirm-authorized  REQUIRED with --probe: Confirm authorization

&nbsp; --probe-timeout N     Probe timeout in seconds (default: 5)



Output Options:

&nbsp; --output PREFIX       Output filename prefix (default: aggregated\_results)

&nbsp; --max-results N       Maximum results per platform (default: 200)

&nbsp; --workers N           Concurrent workers (default: 50)

&nbsp; --skip-geolocation    Skip IP geolocation lookups

&nbsp; --verbose, -v         Enable verbose output

```



---



\## Output Examples



\### Console Output

```

================================================================================

ENHANCED OSINT AGGREGATOR

================================================================================

Active Filters: {

&nbsp; "preset": "webservers",

&nbsp; "country": "US"

}

Probing: ✓ Enabled

Geolocation: ✓ Enabled

Max Results/Platform: 200

Workers: 50

================================================================================



&nbsp;Querying Shodan...

&nbsp;Querying Censys...

&nbsp;Querying ZoomEye...

&nbsp;Querying FOFA...



✓ Shodan: 156 results

✓ Censys: 142 results

✓ ZoomEye: 98 results

✓ FOFA: 87 results



&nbsp;Performing geolocation on 342 unique IPs...

&nbsp;Probing 342 hosts for alive status...



================================================================================

OSINT AGGREGATION COMPLETE

================================================================================

Total Unique IPs: 342

Alive Hosts: 287/342



Results by Platform:

&nbsp; Censys: 142 IPs

&nbsp; FOFA: 87 IPs

&nbsp; Shodan: 156 IPs

&nbsp; ZoomEye: 98 IPs



Top Countries:

&nbsp; United States: 342 IPs



Results saved to:

&nbsp; - aggregated\_results.csv

&nbsp; - aggregated\_results.json

&nbsp; - aggregated\_results.html

================================================================================

```



\### CSV Output

```csv

ip,ports,sources,country,city,isp,asn,alive,http\_status,banners

192.0.2.1,80,Shodan,United States,New York,Example ISP,AS12345,True,200,Apache/2.4.41

198.51.100.5,"80,443",Shodan|Censys,United States,Los Angeles,Cloud Provider,AS54321,True,200,nginx/1.18.0

```



\### JSON Output

```json

\[

&nbsp; {

&nbsp;   "ip": "192.0.2.1",

&nbsp;   "ports": "80",

&nbsp;   "sources": "Shodan",

&nbsp;   "country": "United States",

&nbsp;   "region": "New York",

&nbsp;   "city": "New York",

&nbsp;   "isp": "Example ISP",

&nbsp;   "asn": "AS12345",

&nbsp;   "coordinates": "40.7128,-74.0060",

&nbsp;   "timezone": "America/New\_York",

&nbsp;   "alive": true,

&nbsp;   "http\_status": 200,

&nbsp;   "server\_header": "Apache/2.4.41",

&nbsp;   "ssl\_cert": "",

&nbsp;   "banners": "HTTP/1.1 200 OK..."

&nbsp; }

]

```



---



\##  Legal \& Ethical Use



\###  IMPORTANT DISCLAIMER



This tool is designed for authorized security research, penetration testing, and defensive security operations ONLY.



You MUST have explicit written authorization before:

\- Scanning any network or system you do not own

\- Probing hosts for alive status (--probe flag)

\- Accessing any services or ports

\- Collecting intelligence on third-party infrastructure



Legal Considerations:

\- Unauthorized scanning may violate laws in your jurisdiction (CFAA in US, Computer Misuse Act in UK, etc.)

\- Some countries consider port scanning without permission illegal

\- Always obtain written consent before conducting any security testing

\- Respect rate limits and terms of service for all platforms

\- Do not use this tool for malicious purposes



The developers assume NO LIABILITY for misuse of this tool.



\### Responsible Use Guidelines



&nbsp;DO:

\- Use only on systems you own or have explicit permission to test

\- Respect API rate limits and terms of service

\- Use `--confirm-authorized` only when you have proper authorization

\- Report security vulnerabilities responsibly

\- Follow coordinated disclosure practices



&nbsp;DON'T:

\- Scan systems without authorization

\- Abuse platform APIs or circumvent rate limits

\- Use for unauthorized reconnaissance or intelligence gathering



---



\## 🛠️ Development



\### Project Structure

```

OSINT-Aggregator/

├── osint\_aggregator.py    # Main script

├── config.py              # Configuration file (gitignored)

├── config.example.py      # Example configuration

├── requirements.txt       # Python dependencies

├── README.md              # This file

├── LICENSE                # MIT License

├── .gitignore            # Git ignore rules

├── CONTRIBUTING.md        # Contribution guidelines

└── assets/               # Screenshots and demos

&nbsp;   └── demo.png

```



\### Contributing



We welcome contributions! Please see \[CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.



Ways to contribute:

\- Report bugs and issues

\-  Suggest new features or platforms

\-  Submit pull requests

\-  Improve documentation

\- ⭐ Star the repository



\### Running Tests

```bash

\# Install dev dependencies

pip install -r requirements-dev.txt



\# Run tests

python -m pytest tests/



\# Check code style

black osint\_aggregator.py

pylint osint\_aggregator.py



\# Security scan

bandit -r osint\_aggregator.py

```



---



\## 🆘 Troubleshooting



\### Common Issues



"API key invalid" errors

\- Verify your API keys in `config.py`

\- Check that keys have appropriate permissions

\- Some platforms require paid subscriptions for API access



"Rate limit exceeded"

\- Reduce `--max-results` value

\- Increase `--workers` to spread requests over time

\- Wait before retrying (most platforms have hourly limits)



Slow performance

\- Use `--skip-geolocation` to disable geolocation lookups

\- Reduce `--max-results` per platform

\- Increase `--workers` for more concurrent connections



Connection timeouts

\- Increase `--probe-timeout` for slow networks

\- Check your internet connection

\- Some platforms may be temporarily unavailable



"No results found"

\- Try broader search filters

\- Check that your query syntax is correct for each platform

\- Verify API keys are valid and have sufficient credits



---



\## API Documentation



\### Platform APIs Used

\- \[Shodan API](https://developer.shodan.io/api)

\- \[Censys Search API](https://search.censys.io/api)

\- \[ZoomEye API](https://www.zoomeye.org/api/doc)

\- \[FOFA API](https://fofa.info/api)



\### Geolocation APIs

\- \[ip-api.com](https://ip-api.com/docs)

\- \[ipapi.co](https://ipapi.co/docs/)

\- \[IPInfo](https://ipinfo.io/developers)

\- \[IPGeolocation](https://ipgeolocation.io/documentation.html)



---



\## License



This project is licensed under the MIT License - see the \[LICENSE](LICENSE) file for details.



In summary:

\- Commercial use allowed

\- Modification allowed

\- Distribution allowed

\- Private use allowed

\- No liability or warranty



---



\## Acknowledgments



\- \[Shodan](https://www.shodan.io/) - Search engine for Internet-connected devices

\- \[Censys](https://censys.io/) - Internet-wide scanning and intelligence platform

\- \[ZoomEye](https://www.zoomeye.org/) - Cyberspace search engine

\- \[FOFA](https://fofa.info/) - Network assets search engine

\- All geolocation providers for their free tier services



---



\## Support



\- Issues: \[GitHub Issues](https://github.com/hellosamiop/OSINT\_Aggregator/issues)

\- Discussions: \[GitHub Discussions](https://github.com//hellosamiop/OSINT\_Aggregator/discussions)

---



---



Made with ❤️ by security researchers, for security researchers





