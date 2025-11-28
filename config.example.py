"""
Configuration file for OSINT Aggregator
Copy this file to config.py and add your API keys
"""

# ============================================
# PLATFORM API KEYS (REQUIRED)
# ============================================

# Shodan - https://account.shodan.io/
SHODAN_API_KEY = "YOUR_SHODAN_API_KEY_HERE"

# Censys - https://search.censys.io/account/api
CENSYS_API_ID = "YOUR_CENSYS_API_ID_HERE"
CENSYS_API_SECRET = "YOUR_CENSYS_API_SECRET_HERE"

# ZoomEye - https://www.zoomeye.org/api/doc
ZOOMEYE_KEY = "YOUR_ZOOMEYE_JWT_TOKEN_HERE"

# FOFA - https://fofa.info/api
FOFA_EMAIL = "YOUR_FOFA_EMAIL_HERE"
FOFA_KEY = "YOUR_FOFA_API_KEY_HERE"

# ============================================
# GEOLOCATION API KEYS (OPTIONAL)
# ============================================

# IPInfo - https://ipinfo.io/account/token
IPINFO_TOKEN = ""

# IPGeolocation - https://ipgeolocation.io/
IPGEOLOCATION_KEY = ""

# ============================================
# PERFORMANCE SETTINGS
# ============================================

MAX_WORKERS = 50
REQUEST_TIMEOUT = 15
PROBE_TIMEOUT = 5
MAX_RESULTS_PER_PLATFORM = 200
MAX_RETRIES = 3
RETRY_DELAY = 1
