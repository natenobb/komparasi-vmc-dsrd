"""
DSRD Models - Structuri de date 

"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional
from enum import Enum


class NodeType(Enum):
    ENTRY = "entry"
    VULNERABILITY = "vulnerability"
    COMPROMISED = "compromised"
    TARGET = "target"


class EdgeType(Enum):
    ACCESS = "access"
    EXPLOIT = "exploit"
    REACH = "reach"


@dataclass
class Node:
    """Nod în graful de atac."""
    id: str
    node_type: NodeType
    host: str = ""
    cve_id: str = ""
    epss: float = 0.0
    cvss: float = 0.0
    zone: str = ""
    trust: int = 0

    def __hash__(self):
        return hash(self.id)


@dataclass
class Edge:
    """Muchie în graful de atac."""
    source: str
    target: str
    edge_type: EdgeType
    weight: float = 1.0

    def __hash__(self):
        return hash((self.source, self.target))


@dataclass
class CVE:
    """Înregistrare CVE."""
    id: str
    cvss: float = 0.0
    epss: float = 0.0
    severity: str = ""
    cpes: List[str] = field(default_factory=list)
    cwes: List[str] = field(default_factory=list)
    is_kev: bool = False
    remediation_level: str = ""
    version_ranges: List[Dict] = field(default_factory=list)  



REMEDIATION_EFFECTIVENESS = {
    "official_fix": 1.0,
    "temporary_fix": 0.7,
    "workaround": 0.4,
    "unavailable": 0.0,
    "": 1.0,  
}


def get_patch_effectiveness(remediation_level: str) -> float:
    """Eficiența patch-ului din CVSS Remediation Level."""
    return REMEDIATION_EFFECTIVENESS.get(
        remediation_level.lower().strip(), 1.0
    )


@dataclass
class Component:

    id: str
    name: str
    category: str
    cpes: List[str] = field(default_factory=list)
    image: str = ""  
    zone: str = "default"
    trust: int = 1
    x: float = 0.0
    y: float = 0.0
    exposed_ports: List[int] = field(default_factory=list)
    asset_value: float = 1.0  


@dataclass
class Connection:
    """Conexiune între componente."""
    source: str
    target: str
    interface_src: str = ""
    interface_tgt: str = ""


@dataclass
class Topology:
    """Topologie de rețea."""
    name: str
    components: Dict[str, Component] = field(default_factory=dict)
    connections: List[Connection] = field(default_factory=list)
    entry_points: List[str] = field(default_factory=list)
    targets: List[str] = field(default_factory=list)
    zones: Dict[str, int] = field(default_factory=dict)
    description: str = ""
    version: str = "1.0"
    format_type: str = "dsrd"


@dataclass
class RankingResult:
    """Rezultat ranking pentru o vulnerabilitate."""
    node_id: str
    cve_id: str
    host: str
    score: float
    epss: float
    cvss: float
    rank: int = 0