"""
CVE Parser — Căutare CVE-uri țintită pe bază de CPE.

"""

import json
import re
import subprocess
import time
import logging
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError

from dsrd.models import CVE

log = logging.getLogger("dsrd.cve_parser")

# Regex compilat o singură dată la import (nu per-apel)
_CWE_PATTERN = re.compile(r'(CWE-[1-9][0-9]*)')


# =============================================================================
# EPSS CLIENT
# =============================================================================

class EPSSClient:
    """
    Client EPSS API (FIRST.org).
    Fetch în batch, cu cache per-sesiune.
    """

    BASE_URL = "https://api.first.org/data/v1/epss"
    BATCH_SIZE = 100

    def __init__(self, timeout: int = 30):
        self.timeout = timeout
        self._cache: Dict[str, float] = {}

    def get_epss_batch(self, cve_ids: List[str]) -> Dict[str, float]:
        """Fetch EPSS pentru o listă de CVE-uri. Returnează {cve_id: score}."""
        results = {}

        to_fetch = []
        for cve_id in cve_ids:
            if cve_id in self._cache:
                results[cve_id] = self._cache[cve_id]
            else:
                to_fetch.append(cve_id)

        if not to_fetch:
            return results

        log.info(f"  Fetching EPSS for {len(to_fetch)} CVEs...")

        for i in range(0, len(to_fetch), self.BATCH_SIZE):
            batch = to_fetch[i:i + self.BATCH_SIZE]

            try:
                url = f"{self.BASE_URL}?cve={','.join(batch)}"
                req = Request(url, headers={"User-Agent": "DSRD/1.0"})

                with urlopen(req, timeout=self.timeout) as resp:
                    data = json.loads(resp.read().decode('utf-8'))

                if data.get("status") == "OK":
                    for item in data.get("data", []):
                        cve_id = item["cve"]
                        epss = float(item["epss"])
                        results[cve_id] = epss
                        self._cache[cve_id] = epss

                if i + self.BATCH_SIZE < len(to_fetch):
                    time.sleep(0.5)

            except (URLError, HTTPError, json.JSONDecodeError) as e:
                log.warning(f"  EPSS batch error: {e}")
                continue

        log.info(f"  EPSS obtained for {len(results)}/{len(cve_ids)} CVEs")
        return results



class CVEProvider:
    """
    Căutare CVE-uri din cvelistV5 pe bază de CPE.

    """

    def __init__(self, cves_path: str = "cvelistV5/cves"):
        self.cves_path = Path(cves_path)
        if not self.cves_path.exists():
            raise FileNotFoundError(
                f"cvelistV5 not found: {self.cves_path.resolve()}\n"
                f"Run: git clone --depth 1 "
                f"https://github.com/CVEProject/cvelistV5.git"
            )
        self.epss = EPSSClient()
        self._search_cache: Dict[str, List[CVE]] = {}

    def get_lookup(self, topology) -> Dict[str, List[CVE]]:
        
       
        cpe_image_map: Dict[str, str] = {}
        all_cpes: Set[str] = set()
        for comp in topology.components.values():
            for cpe in comp.cpes:
                all_cpes.add(cpe)
                if cpe not in cpe_image_map and comp.image:
                    cpe_image_map[cpe] = comp.image

        if not all_cpes:
            log.warning("  No CPEs in topology — no CVE lookup possible")
            return {}

        log.info(f"  Searching CVEs for {len(all_cpes)} unique CPEs...")

        lookup: Dict[str, List[CVE]] = {}
        all_cve_ids: Set[str] = set()
        all_cves: Dict[str, CVE] = {}

        for cpe in sorted(all_cpes):
            key = self._normalize_cpe(cpe)
            vendor, product = self._extract_vendor_product(cpe)

            if not vendor or not product:
                log.warning(f"    Cannot extract vendor/product from: {cpe}")
                continue

            image_tag = cpe_image_map.get(cpe, "")
            cves = self._search_cpe(vendor, product, image_tag=image_tag)
            if cves:
                lookup[key] = cves
                for cve in cves:
                    all_cve_ids.add(cve.id)
                    all_cves[cve.id] = cve
                log.info(f"    {key}: {len(cves)} CVEs")
            else:
                log.info(f"    {key}: 0 CVEs")

        
        if all_cve_ids:
            epss_scores = self.epss.get_epss_batch(list(all_cve_ids))
            for cve_id, score in epss_scores.items():
                if cve_id in all_cves:
                    all_cves[cve_id].epss = score

        total_cves = sum(len(v) for v in lookup.values())
        with_epss = sum(1 for c in all_cves.values() if c.epss > 0)
        log.info(f"  Total: {total_cves} CVEs, {with_epss} with EPSS")

        return lookup


    def _search_cpe(self, vendor: str, product: str,
                    image_tag: str = "") -> List[CVE]:
       
        from version_filter import (
            extract_version_from_tag, version_affected,
            get_top_n_versions, parse_version
        )

        cache_key = f"{vendor}:{product}:{image_tag}"
        if cache_key in self._search_cache:
            return self._search_cache[cache_key]

        candidate_files = self._grep_product(product)

        cves = []
        seen_ids: Set[str] = set()

        for filepath in candidate_files:
            cve = self._parse_and_match(filepath, vendor, product)
            if cve and cve.id not in seen_ids:
                cves.append(cve)
                seen_ids.add(cve.id)

        # ── Version filtering ──
        if cves:
            before = len(cves)
            our_version = extract_version_from_tag(image_tag) if image_tag else None

            if our_version:
                # Exact version filtering
                filtered = []
                for cve in cves:
                    if not cve.version_ranges:
                        filtered.append(cve)  # No version info → keep
                    elif version_affected(our_version, cve.version_ranges):
                        filtered.append(cve)
                cves = filtered
                log.info(f"      Version v{our_version}: {before} → {len(cves)} CVEs")
            elif image_tag:
                
                all_versions = []
                for cve in cves:
                    for vr in cve.version_ranges:
                        for key in ("version", "lessThan", "lessThanOrEqual"):
                            v = vr.get(key, "")
                            if v and v not in ("0", "unspecified") and re.match(r'^\d', v):
                                all_versions.append(v)

                top3 = get_top_n_versions(all_versions, 3)
                if top3:
                    filtered = []
                    for cve in cves:
                        if not cve.version_ranges:
                            filtered.append(cve)
                        else:
                            for tv in top3:
                                if version_affected(tv, cve.version_ranges):
                                    filtered.append(cve)
                                    break
                    cves = filtered
                    log.info(f"      Fallback top-3 {top3}: {before} → {len(cves)} CVEs")

        cves.sort(key=lambda c: c.cvss, reverse=True)

        self._search_cache[cache_key] = cves
        return cves

    def _grep_product(self, product: str) -> List[Path]:
      
        try:
            result = subprocess.run(
                ["grep", "-rli", "--include=*.json", product,
                 str(self.cves_path)],
                capture_output=True, text=True, timeout=120,
            )
            if result.returncode == 0 and result.stdout.strip():
                return [Path(f) for f in result.stdout.strip().split('\n') if f]
        except (subprocess.TimeoutExpired, FileNotFoundError) as e:
            log.warning(f"  grep failed for '{product}': {e}")

        return []

    def _parse_and_match(self, filepath: Path,
                         vendor: str, product: str) -> Optional[CVE]:
       
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                data = json.load(f)

            cve_id = data.get('cveMetadata', {}).get('cveId', '')
            if not cve_id:
                return None

            # Colectează TOATE containerele (cna + adp)
            all_containers = []
            containers_raw = data.get('containers', {})

            cna = containers_raw.get('cna', {})
            if isinstance(cna, dict):
                all_containers.append(cna)

            adp = containers_raw.get('adp', [])
            if isinstance(adp, dict):
                all_containers.append(adp)
            elif isinstance(adp, list):
                all_containers.extend(
                    c for c in adp if isinstance(c, dict)
                )

           
            matched = False
            for cont in all_containers:
                if self._affected_matches(cont, vendor, product):
                    matched = True
                    break

            if not matched:
                return None

           
            best_cvss = 0.0
            best_severity = ""
            for cont in all_containers:
                cvss, severity = self._extract_cvss(cont)
                if cvss > best_cvss:
                    best_cvss = cvss
                    best_severity = severity

            
            all_cpes = []
            for cont in all_containers:
                all_cpes.extend(self._extract_cpes(cont))

            
            all_cwes = []
            for cont in all_containers:
                all_cwes.extend(self._extract_cwes(cont))

           
            version_ranges = []
            for cont in all_containers:
                for affected in cont.get('affected', []):
                    for vr in affected.get('versions', []):
                        if isinstance(vr, dict) and vr.get('status') == 'affected':
                            version_ranges.append(vr)

            return CVE(
                id=cve_id,
                cvss=best_cvss,
                epss=0.0,
                severity=best_severity,
                cpes=all_cpes,
                cwes=list(set(all_cwes)),
                version_ranges=version_ranges,
            )

        except Exception:
            return None

    

    @staticmethod
    def _normalize_name(s: str) -> str:
        return re.sub(r'[^a-z0-9]', '', s.lower())

    @staticmethod
    def _affected_matches(container: dict, vendor: str, product: str) -> bool:
       
        v_norm = CVEProvider._normalize_name(vendor)
        p_norm = CVEProvider._normalize_name(product)

        for affected in container.get('affected', []):
            
            entry_vendor = CVEProvider._normalize_name(
                str(affected.get('vendor', ''))
            )
            entry_product = CVEProvider._normalize_name(
                str(affected.get('product', ''))
            )

            if v_norm in entry_vendor and p_norm in entry_product:
                return True
            if p_norm in entry_vendor and v_norm in entry_product:
                return True

            
            for cpe in affected.get('cpes', []):
                cpe_norm = CVEProvider._normalize_name(str(cpe))
                if v_norm in cpe_norm and p_norm in cpe_norm:
                    return True

        return False

    
    @staticmethod
    def _extract_cpes(container: dict) -> List[str]:
        """Extrage CPE-uri din affected[].cpes[] (dacă există)."""
        cpes = []
        for affected in container.get('affected', []):
            for cpe in affected.get('cpes', []):
                if isinstance(cpe, str) and cpe.startswith('cpe:'):
                    cpes.append(cpe)
        return cpes

    @staticmethod
    def _extract_cwes(container: dict) -> List[str]:
       
        cwes = []
        for pt in container.get('problemTypes', []):
            for desc in pt.get('descriptions', []):
                
                cwe_id = desc.get('cweId', '')
                if cwe_id and cwe_id.startswith('CWE-'):
                    cwes.append(cwe_id)
                    continue
                
                text = desc.get('description', '')
                match = _CWE_PATTERN.search(text)
                if match:
                    cwes.append(match.group(1))
        return cwes

    @staticmethod
    def _extract_cvss(container: dict) -> Tuple[float, str]:
       
        for metric in container.get('metrics', []):
            for version_key in ['cvssV4_0', 'cvssV3_1', 'cvssV3_0', 'cvssV2_0']:
                if version_key in metric:
                    cvss_data = metric[version_key]
                    score = cvss_data.get('baseScore', 0)
                    severity = cvss_data.get('baseSeverity', '')
                    if score:
                        return float(score), severity.upper()
        return 0.0, ""

    

    @staticmethod
    def _extract_vendor_product(cpe: str) -> Tuple[str, str]:
        """Extrage vendor și product din CPE string."""
        if cpe.startswith('cpe:2.3:'):
            parts = cpe.split(':')
            if len(parts) >= 5:
                vendor = parts[3] if parts[3] not in ('*', '-') else ''
                product = parts[4] if parts[4] not in ('*', '-') else ''
                return vendor.lower(), product.lower()
        return '', ''

    @staticmethod
    def _normalize_cpe(cpe: str) -> str:
       
        if cpe.startswith('cpe:2.3:'):
            parts = cpe.split(':')
            if len(parts) >= 5:
                part = parts[2] if parts[2] not in ('*', '-') else ''
                vendor = parts[3] if parts[3] not in ('*', '-') else ''
                product = parts[4] if parts[4] not in ('*', '-') else ''
                if vendor and product:
                    return f"{part}:{vendor}:{product}".lower()
        return cpe.lower()