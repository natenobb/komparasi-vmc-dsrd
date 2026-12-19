"""
DSRD Version Filter — Filtrare CVE-uri pe baza versiunii software.

"""

import re
import logging
from typing import List, Optional, Tuple, Dict, Any

log = logging.getLogger("dsrd.version_filter")



NON_VERSION_TAGS = {
    "latest", "stable", "lts", "edge", "nightly", "dev",
    "alpine", "slim", "bullseye", "bookworm", "buster",
    "jammy", "focal", "noble",
}


def extract_version_from_tag(image: str) -> Optional[str]:
    """
    Extrage versiunea numerică din tag-ul Docker image.

    Exemple:
        redis:7.2-alpine        → '7.2'
        jenkins/jenkins:2.426.1-lts → '2.426.1'
        nginx:1.25.3            → '1.25.3'
        postgres:16             → '16'
        grafana/grafana:latest   → None
        nginx:stable-alpine      → None
        myapp                    → None

    Returns:
        String cu versiune (e.g. '7.2.1') sau None dacă nu se poate extrage.
    """
    
    if ":" in image:
        tag = image.split(":")[-1]
    else:
        return None  

    tag_clean = tag.lstrip("v").lstrip("V")

    
    tag_lower = tag.lower()
    for nv in NON_VERSION_TAGS:
        if tag_lower == nv:
            return None

    match = re.search(r'(\d+(?:\.\d+)+)', tag_clean)
    if match:
        return match.group(1)

    match = re.match(r'^(\d+)', tag_clean)
    if match and int(match.group(1)) > 0:
        return match.group(1)

    return None


def parse_version(v: str) -> Tuple[int, ...]:
    """
    Parsează string de versiune în tuple numeric pentru comparare.

    '7.2.1' → (7, 2, 1)
    '16'    → (16,)
    '2.426.1' → (2, 426, 1)
    """
    parts = []
    for p in re.split(r'[.\-_]', v):
        match = re.match(r'^(\d+)', p)
        if match:
            parts.append(int(match.group(1)))
        else:
            break 
    return tuple(parts) if parts else (0,)


def version_compare(a: str, b: str) -> int:
   
    va = parse_version(a)
    vb = parse_version(b)
    
    max_len = max(len(va), len(vb))
    va = va + (0,) * (max_len - len(va))
    vb = vb + (0,) * (max_len - len(vb))
    if va < vb:
        return -1
    elif va > vb:
        return 1
    return 0



def version_affected(our_version: str, version_entries: List[Dict]) -> bool:
   
    if not version_entries:
        return True  

    our_v = parse_version(our_version)

    for entry in version_entries:
        status = entry.get("status", "affected")
        if status != "affected":
            continue

        v_start = entry.get("version", "0")
        less_than = entry.get("lessThan")
        less_than_eq = entry.get("lessThanOrEqual")

        v_start_parsed = parse_version(v_start)

        
        max_len = max(len(our_v), len(v_start_parsed))

        our_padded = our_v + (0,) * (max_len - len(our_v))
        start_padded = v_start_parsed + (0,) * (max_len - len(v_start_parsed))

        if less_than:
           
            lt_parsed = parse_version(less_than)
            lt_padded = lt_parsed + (0,) * (max(max_len, len(lt_parsed)) - len(lt_parsed))
            our_ext = our_padded + (0,) * (len(lt_padded) - len(our_padded))
            start_ext = start_padded + (0,) * (len(lt_padded) - len(start_padded))
            if start_ext <= our_ext < lt_padded:
                return True

        elif less_than_eq:
            
            lte_parsed = parse_version(less_than_eq)
            lte_padded = lte_parsed + (0,) * (max(max_len, len(lte_parsed)) - len(lte_parsed))
            our_ext = our_padded + (0,) * (len(lte_padded) - len(our_padded))
            start_ext = start_padded + (0,) * (len(lte_padded) - len(start_padded))
            if start_ext <= our_ext <= lte_padded:
                return True

        else:
            
            if v_start == "0" or v_start == "unspecified":
                return True  # All versions affected
            if start_padded == our_padded:
                return True

    return False


def extract_versions_from_cve_json(cve_json: Dict) -> List[str]:
   
    versions = set()
    try:
        containers = cve_json.get("containers", {})
        cna = containers.get("cna", {})
        for affected in cna.get("affected", []):
            for v_entry in affected.get("versions", []):
                
                v = v_entry.get("version", "")
                if v and v != "0" and v != "unspecified":
                    if re.match(r'^\d', v):
                        versions.add(v)
                
                lt = v_entry.get("lessThan", "")
                if lt and re.match(r'^\d', lt):
                    versions.add(lt)
                lte = v_entry.get("lessThanOrEqual", "")
                if lte and re.match(r'^\d', lte):
                    versions.add(lte)
    except Exception:
        pass
    return list(versions)


def get_top_n_versions(all_versions: List[str], n: int = 3) -> List[str]:
    """
    Sortează versiunile descrescător și returnează primele N.
    """
    if not all_versions:
        return []

    sorted_v = sorted(set(all_versions),
                      key=lambda v: parse_version(v),
                      reverse=True)
    return sorted_v[:n]


def filter_cves_by_version(cve_jsons: List[Dict],
                           our_version: str,
                           vendor: str,
                           product: str) -> List[Dict]:
    filtered = []
    for cve_json in cve_jsons:
        try:
            containers = cve_json.get("containers", {})
            cna = containers.get("cna", {})
            dominated = False

            for affected in cna.get("affected", []):
                versions = affected.get("versions", [])
                if not versions:
                    
                    dominated = True
                    break

                if version_affected(our_version, versions):
                    dominated = True
                    break

            if dominated:
                filtered.append(cve_json)
        except Exception:
            filtered.append(cve_json)  # On error, keep

    return filtered


def filter_cves_top_versions(cve_jsons: List[Dict],
                             n: int = 3) -> List[Dict]:
    all_versions = []
    for cve_json in cve_jsons:
        all_versions.extend(extract_versions_from_cve_json(cve_json))

    top_versions = get_top_n_versions(all_versions, n)
    if not top_versions:
        return cve_jsons  

    log.debug(f"  Top {n} versions: {top_versions}")

    
    filtered = []
    for cve_json in cve_jsons:
        try:
            containers = cve_json.get("containers", {})
            cna = containers.get("cna", {})
            keep = False

            for affected in cna.get("affected", []):
                versions = affected.get("versions", [])
                if not versions:
                    keep = True  
                    break

                for top_v in top_versions:
                    if version_affected(top_v, versions):
                        keep = True
                        break
                if keep:
                    break

            if keep:
                filtered.append(cve_json)
        except Exception:
            filtered.append(cve_json)

    return filtered


def filter_cves_smart(cve_jsons: List[Dict],
                      image_tag: str,
                      vendor: str = "",
                      product: str = "",
                      fallback_top_n: int = 3) -> List[Dict]:
    
    if not cve_jsons:
        return cve_jsons

    our_version = extract_version_from_tag(image_tag)

    if our_version:
        log.info(f"    Version filter: {image_tag} → v{our_version} (exact)")
        result = filter_cves_by_version(cve_jsons, our_version, vendor, product)
        log.info(f"    {len(cve_jsons)} → {len(result)} CVEs after version filter")
        return result
    else:
        log.info(f"    Version filter: {image_tag} → fallback top {fallback_top_n}")
        result = filter_cves_top_versions(cve_jsons, fallback_top_n)
        log.info(f"    {len(cve_jsons)} → {len(result)} CVEs after top-{fallback_top_n} filter")
        return result



if __name__ == "__main__":
   
    tests = [
        ("redis:7.2-alpine", "7.2"),
        ("jenkins/jenkins:2.426.1-lts", "2.426.1"),
        ("nginx:1.25.3", "1.25.3"),
        ("postgres:16", "16"),
        ("grafana/grafana:latest", None),
        ("nginx:stable-alpine", None),
        ("nginx", None),
        ("redis:7.2.4", "7.2.4"),
        ("hashicorp/vault:1.15.4", "1.15.4"),
    ]

    print("=== extract_version_from_tag ===")
    for image, expected in tests:
        result = extract_version_from_tag(image)
        status = "✅" if result == expected else "❌"
        print(f"  {status} {image:40s} → {result!s:10s} (expected {expected})")

   
    print("\n=== version_compare ===")
    assert version_compare("7.2", "7.2") == 0
    assert version_compare("7.2", "7.3") == -1
    assert version_compare("7.3", "7.2") == 1
    assert version_compare("2.426.1", "2.426.2") == -1
    assert version_compare("16", "15") == 1
    print("  ✅ All comparisons passed")

    
    print("\n=== version_affected ===")
    entries = [
        {"version": "7.0.0", "lessThan": "7.0.12", "status": "affected"},
    ]
    assert version_affected("7.0.5", entries) == True
    assert version_affected("7.0.12", entries) == False
    assert version_affected("6.2.0", entries) == False
    assert version_affected("7.0.0", entries) == True
    assert version_affected("7.0.11", entries) == True

    entries2 = [
        {"version": "6.2.0", "lessThanOrEqual": "6.2.14", "status": "affected"},
    ]
    assert version_affected("6.2.14", entries2) == True
    assert version_affected("6.2.15", entries2) == False
    assert version_affected("6.2.0", entries2) == True

    print("All range checks passed")

    # Test get_top_n_versions
    print("\n=== get_top_n_versions ===")
    versions = ["7.0.0", "7.0.12", "6.2.14", "7.2.0", "6.0.0", "7.2.4"]
    top3 = get_top_n_versions(versions, 3)
    print(f"  Top 3 of {versions}: {top3}")
    assert top3[0] == "7.2.4"

    print("\nAll tests passed!")