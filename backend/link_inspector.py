import hashlib
import logging
import asyncio
import aiohttp
import requests
import tldextract
from datetime import datetime, timedelta
from typing import Dict, Any, Optional
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from .database import LinkCache

logger = logging.getLogger(__name__)

# Standard list of popular URL shortening services
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "adf.ly", "bit.do", "mcaf.ee",
    "su.pr", "ow.ly", "goo.gl", "rebrand.ly", "tiny.cc", "shorte.st", "lnkd.in", "db.tt",
    "qr.ae", "git.io", "linktr.ee", "clck.ru", "cutt.ly"
}

class LinkInspector:
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key
        self.safe_browsing_url = (
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}" 
            if api_key else None
        )

    def is_shortened(self, url: str) -> bool:
        """Determines if a URL is hosted on a known URL shortening domain."""
        try:
            # Extract domain and suffix
            ext = tldextract.extract(url)
            domain = f"{ext.domain}.{ext.suffix}".lower()
            return domain in SHORTENER_DOMAINS
        except Exception as e:
            logger.debug(f"Error checking if URL is shortened ({url}): {e}")
            return False

    async def unshorten_url(self, url: str) -> str:
        """
        Resolves redirects of shortened URLs using HTTP HEAD (falling back to GET).
        Runs inside an executor to prevent blocking the asyncio event loop.
        """
        try:
            loop = asyncio.get_running_loop()
            
            def _resolve():
                headers = {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) TwitchThreatHubInspector/1.0'
                }
                try:
                    # Attempt lightweight HEAD request first
                    response = requests.head(url, allow_redirects=True, timeout=3.5, headers=headers)
                    return response.url
                except requests.RequestException:
                    try:
                        # Fallback to GET request if HEAD is blocked or fails
                        response = requests.get(url, allow_redirects=True, timeout=3.5, headers=headers)
                        return response.url
                    except Exception as exc:
                        logger.debug(f"Failed resolving URL redirects for {url}: {exc}")
                        return url

            final_url = await loop.run_in_executor(None, _resolve)
            return final_url
        except Exception as e:
            logger.error(f"Error unshortening URL {url}: {e}")
            return url

    async def check_google_safe_browsing(self, url: str) -> bool:
        """
        Queries Google Safe Browsing API v4.
        Returns True if the URL is SAFE, and False if it is UNSAFE (Phishing/Malware).
        """
        if not self.safe_browsing_url:
            # Fallback: simple heuristic scanning of URLs to identify basic phishing signatures
            lower_url = url.lower()
            suspicious_keywords = ["paypal-security", "steamcommunity-login", "twitch-rewards", "free-giftcard", "crypto-airdrop"]
            for keyword in suspicious_keywords:
                if keyword in lower_url:
                    logger.warning(f"Heuristics flagged URL as suspicious: {url}")
                    return False
            return True

        payload = {
            "client": {
                "clientId": "twitch-threat-hub",
                "clientVersion": "1.0.0"
            },
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }

        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(self.safe_browsing_url, json=payload, timeout=4.0) as response:
                    if response.status == 200:
                        data = await response.json()
                        if "matches" in data and len(data["matches"]) > 0:
                            logger.warning(f"Unsafe URL matched on Google Safe Browsing: {url}")
                            return False # Unsafe
                        return True # Safe
                    else:
                        logger.error(f"Google Safe Browsing API returned non-200 code: {response.status}")
                        return True # Fallback to true to avoid blocking users on API failure
        except Exception as e:
            logger.error(f"Google Safe Browsing check experienced an error: {e}")
            return True

    def _get_url_hash(self, url: str) -> str:
        """Creates a SHA256 hash of the URL to use as a primary key in SQLite."""
        return hashlib.sha256(url.encode('utf-8')).hexdigest()

    async def inspect_url(self, url: str, db_session: AsyncSession) -> Dict[str, Any]:
        """
        Inspects a URL. Checks the cache first, otherwise follows redirects and scans the final link.
        Saves results inside the cache.
        """
        url_hash = self._get_url_hash(url)
        
        # 1. Query LinkCache from SQLite
        try:
            stmt = select(LinkCache).filter(LinkCache.url_hash == url_hash)
            result = await db_session.execute(stmt)
            cached = result.scalar_one_or_none()
            
            if cached:
                # If cache is younger than 12 hours, use it immediately
                if datetime.utcnow() - cached.checked_at < timedelta(hours=12):
                    return {
                        "original_url": cached.original_url,
                        "final_url": cached.final_url,
                        "is_safe": cached.is_safe,
                        "cached": True
                    }
        except Exception as e:
            logger.error(f"Cache lookup failed: {e}")
            cached = None

        # 2. Unshorten URL if required
        final_url = url
        if self.is_shortened(url):
            final_url = await self.unshorten_url(url)

        # 3. Perform Google Safe Browsing Scan
        is_safe = await self.check_google_safe_browsing(final_url)

        # 4. Save/Update cached results in database
        try:
            if cached:
                cached.final_url = final_url
                cached.is_safe = is_safe
                cached.checked_at = datetime.utcnow()
            else:
                db_cache_entry = LinkCache(
                    url_hash=url_hash,
                    original_url=url,
                    final_url=final_url,
                    is_safe=is_safe,
                    checked_at=datetime.utcnow()
                )
                db_session.add(db_cache_entry)
            
            await db_session.commit()
        except Exception as e:
            await db_session.rollback()
            logger.error(f"Database caching of inspected link failed: {e}")

        return {
            "original_url": url,
            "final_url": final_url,
            "is_safe": is_safe,
            "cached": False
        }
