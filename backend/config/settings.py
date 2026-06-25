import os
from dotenv import load_dotenv

# Load environment variables from .env file (if it exists)
load_dotenv()

TARGET_DOMAIN = os.getenv("TARGET_DOMAIN", "")  
SUBDOMAIN_WORDLIST = os.getenv("SUBDOMAIN_WORDLIST", "wordlists/subdomains-top1000.txt")
RATE_LIMIT = int(os.getenv("RATE_LIMIT", "10"))
OUTPUT_DIR = os.getenv("OUTPUT_DIR", "output")

SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")
NVD_API_KEY = os.getenv("NVD_API_KEY", "")
VULNERS_API_KEY = os.getenv("VULNERS_API_KEY", "")