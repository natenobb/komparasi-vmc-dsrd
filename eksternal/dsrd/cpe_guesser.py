"""
DSRD CPE Guesser Client - API call către cpe-guesser.cve-search.org

"""

import json
import urllib.request
import urllib.error
from typing import List, Optional
from dataclasses import dataclass


# API Configuration
CPE_GUESSER_BASE_URL = "https://cpe-guesser.cve-search.org"
DEFAULT_TIMEOUT = 10  # seconds


@dataclass
class CPEResult:
    """Rezultat CPE de la API."""
    cpe: str
    score: int = 0
    vendor: str = ""
    product: str = ""
    
    def __post_init__(self):
        """Extrage vendor și product din CPE string."""
        if self.cpe and self.cpe.startswith("cpe:2.3:"):
            parts = self.cpe.split(":")
            if len(parts) >= 5:
                self.vendor = parts[3]
                self.product = parts[4]


class CPEGuesserClient:
    """
    Client pentru cpe-guesser.cve-search.org API.
    
    Endpoints:
    - /unique - returnează cel mai bun CPE match (string)
    - /search - returnează lista de CPE-uri cu scoruri
    
    """
    
    def __init__(self, base_url: str = CPE_GUESSER_BASE_URL, timeout: int = DEFAULT_TIMEOUT):
        self.base_url = base_url.rstrip('/')
        self.timeout = timeout
    
    def guess_unique(self, keywords: List[str]) -> Optional[str]:
       
        url = f"{self.base_url}/unique"
        payload = {"query": keywords}
        
        try:
            response = self._post_json(url, payload)
            if response:
                # Răspunsul e un string JSON (cu ghilimele)
                return response.strip().strip('"')
        except Exception as e:
            print(f"[CPEGuesser] Eroare la /unique: {e}")
        
        return None
    
    def guess_multiple(self, keywords: List[str], limit: int = 10) -> List[CPEResult]:
       
        url = f"{self.base_url}/search"
        payload = {"query": keywords}
        
        try:
            response = self._post_json(url, payload)
            if response:
                data = json.loads(response)
                results = []
                for item in data[:limit]:
                    if isinstance(item, list) and len(item) >= 2:
                        score, cpe = item[0], item[1]
                        results.append(CPEResult(cpe=cpe, score=score))
                return results
        except Exception as e:
            print(f"[CPEGuesser] Eroare la /search: {e}")
        
        return []
    
    def guess_best(self, keywords: List[str], prefer_vendor: str = None) -> Optional[str]:
        
        results = self.guess_multiple(keywords, limit=30)
        if not results:
            return None
        
       
        keywords_lower = set(kw.lower() for kw in keywords)
        if prefer_vendor:
            keywords_lower.add(prefer_vendor.lower())
        
        software_results = [r for r in results if r.cpe and ':h:' not in r.cpe]
        hardware_results = [r for r in results if r.cpe and ':h:' in r.cpe]
        
        def score_result(r: CPEResult) -> tuple:
           
            score = 0
            vendor_lower = r.vendor.lower()
            product_lower = r.product.lower()
            
            for kw in keywords_lower:
                
                if kw == product_lower:
                    score += 100  
                elif kw in product_lower:
                    score += 10   # 
                
                
                if kw == vendor_lower:
                    score += 50   
                elif kw in vendor_lower:
                    score += 5    
            
            if vendor_lower == product_lower:
                score += 200
            
            return (score, -len(product_lower))
        
        
        scored_software = [(r, score_result(r)) for r in software_results]
        scored_software.sort(key=lambda x: x[1], reverse=True)
        
        
        for r, (score, _) in scored_software:
            if score > 0:
                return r.cpe
        
        
        scored_hardware = [(r, score_result(r)) for r in hardware_results]
        scored_hardware.sort(key=lambda x: x[1], reverse=True)
        
        for r, (score, _) in scored_hardware:
            if score > 0:
                return r.cpe
        
        if software_results:
            return software_results[0].cpe
        
        return results[0].cpe if results else None
    
    def guess_from_image(self, image: str) -> Optional[str]:
        
        keywords = self._extract_keywords_from_image(image)
        if keywords:
            
            return self.guess_best(keywords)
        return None
    
    def _extract_keywords_from_image(self, image: str) -> List[str]:
       
        
        if ':' in image:
            parts = image.rsplit(':', 1)
            if parts[1] and '/' not in parts[1]:
                image = parts[0]
        
        
        if '/' in image:
            parts = image.split('/')
            
            relevant = parts[-2:] if len(parts) >= 2 else parts[-1:]
            image = '/'.join(relevant)
        
        
        keywords = []
        for part in image.replace('/', ' ').replace('_', ' ').replace('-', ' ').split():
            part = part.lower().strip()
            if len(part) >= 2 and not part.isdigit():
                keywords.append(part)
        
        return keywords
    
    def _post_json(self, url: str, payload: dict) -> Optional[str]:
       
        data = json.dumps(payload).encode('utf-8')
        
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                'Content-Type': 'application/json',
                'Accept': 'application/json'
            },
            method='POST'
        )
        
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                return response.read().decode('utf-8')
        except urllib.error.HTTPError as e:
            print(f"[CPEGuesser] HTTP Error {e.code}: {e.reason}")
        except urllib.error.URLError as e:
            print(f"[CPEGuesser] URL Error: {e.reason}")
        except Exception as e:
            print(f"[CPEGuesser] Error: {e}")
        
        return None


# ============================================================================
# Funcții helper
# ============================================================================

def guess_cpe(keywords: List[str]) -> Optional[str]:
    """
    Funcție helper pentru a ghici CPE rapid (folosește /unique).
    
    >>> guess_cpe(["nginx"])
    "cpe:2.3:a:f5:nginx"
    """
    client = CPEGuesserClient()
    return client.guess_unique(keywords)


def guess_cpe_best(keywords: List[str]) -> Optional[str]:
    """
    Funcție helper pentru a ghici CPE cu vendor matching.
    
    Preferă CPE-uri unde vendor-ul match-uiește keywords.
    
    >>> guess_cpe_best(["microsoft", "sql", "server"])
    "cpe:2.3:a:microsoft:sql_server"  # Nu IBM Tivoli!
    """
    client = CPEGuesserClient()
    return client.guess_best(keywords)


def guess_cpe_from_image(image: str) -> Optional[str]:
    """
    Funcție helper pentru a ghici CPE din imagine Docker.
    
    >>> guess_cpe_from_image("nginx:1.21")
    "cpe:2.3:a:f5:nginx"
    """
    client = CPEGuesserClient()
    return client.guess_from_image(image)


# ============================================================================
# Test
# ============================================================================

if __name__ == "__main__":
    print("=" * 70)
    print("CPE Guesser Client - Test")
    print("=" * 70)
    
    client = CPEGuesserClient()
    
    test_cases = [
        ["nginx"],
        ["apache", "tomcat"],
        ["microsoft", "sql", "server"],
        ["fortinet", "fortigate"],
        ["cisco", "ios"],
        ["postgresql"],
        ["postgres"],
    ]
    
    
    print("\n[Comparație: /unique vs guess_best]")
    print("-" * 70)
    
    for keywords in test_cases:
        unique_cpe = client.guess_unique(keywords)
        best_cpe = client.guess_best(keywords)
        
        print(f"Keywords: {keywords}")
        print(f"  /unique:    {unique_cpe}")
        print(f"  guess_best: {best_cpe}")
        if unique_cpe != best_cpe:
            print(f"  ^ DIFERIT!")
        print()
    
    
    print("[Test from Docker images]")
    print("-" * 70)
    images = [
        "nginx:1.21.3",
        "fortinet/fortios:7.2.4",
        "postgres:15.3",
        "ghcr.io/nokia/srlinux:23.10",
    ]
    for image in images:
        cpe = client.guess_from_image(image)
        print(f"  {image} -> {cpe}")
    
    print("\n" + "=" * 70)