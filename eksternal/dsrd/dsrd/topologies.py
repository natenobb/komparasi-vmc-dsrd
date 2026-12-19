"""
DSRD Topologies — Încărcare topologii din formate standard.

Formate suportate:
- GNS3 (.gns3) — JSON cu topology.nodes și topology.links
- Containerlab (.clab.yml) — YAML cu topology.nodes/links
- EVE-NG (.unl) — XML cu nodes și networks
- Cisco CML/VIRL (.yaml) — YAML cu nodes/links
- Docker Compose (.yaml/.yml) — YAML cu services/networks
- GraphML (.graphml) — XML standard pentru grafuri
- drawthe.net (.yaml) — YAML cu icons/connections
- DSRD (.json/.yaml) — format propriu

CPE Resolution:
    Exclusiv prin cpe_guesser.py (API cpe-guesser.cve-search.org).
    Nu există tabel hardcodat. Dacă API-ul nu e disponibil,
    componentele rămân fără CPE (și implicit fără CVE-uri).
"""

import io
import json
import re
import contextlib
from pathlib import Path
from typing import Dict, List, Optional
from xml.etree import ElementTree as ET

from dsrd.models import Topology, Component, Connection


# =============================================================================
# CPE GUESSER — singleton client, lazy-initialized
# =============================================================================

_cpe_client = None       # CPEGuesserClient sau None
_cpe_checked = False      # Am verificat deja conectivitatea?


def _get_cpe_client():
    """
    Returnează CPEGuesserClient dacă API-ul e disponibil.

    Lazy init + connectivity check o singură dată per proces.
    Dacă API-ul nu răspunde, returnează None permanent.
    """
    global _cpe_client, _cpe_checked

    if _cpe_checked:
        return _cpe_client

    _cpe_checked = True
    try:
        from cpe_guesser import CPEGuesserClient
        client = CPEGuesserClient(timeout=5)
        with contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(io.StringIO()):
            probe = client.guess_unique(["test"])
        if probe is not None:
            _cpe_client = client
    except Exception:
        pass

    return _cpe_client


def _guess_cpe(image: str = '', node_type: str = '',
               template: str = '', name: str = '') -> List[str]:
    """
    Rezolvă CPE prin cpe_guesser API.

    Prioritate: image > node_type > template > name.
    Dacă rezultatul e un CPE generic (qemu, cloud_hypervisor), încearcă
    fallback pe numele nodului cu keywords extrași inteligent.
    Returnează [] dacă API-ul nu e disponibil sau nu găsește nimic.
    """
    client = _get_cpe_client()
    if client is None:
        return []

    # CPE-uri generice (hypervisori) care nu descriu software-ul real
    GENERIC_CPES = {'qemu', 'cloud_hypervisor', 'virtualbox',
                    'vmware_workstation', 'vmware_player', 'libvirt'}

    def _is_generic(cpe: str) -> bool:
        parts = cpe.split(':')
        if len(parts) >= 5:
            return parts[4].lower() in GENERIC_CPES
        return False

    result_cpe = None

    # 1) Image Docker (cel mai specific)
    if image:
        try:
            with contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                result = client.guess_from_image(image)
            if result:
                result_cpe = result
        except Exception:
            pass

    # 2) Keywords: node_type, template
    if not result_cpe:
        for keyword in [node_type, template]:
            kw = keyword.strip().lower() if keyword else ''
            if kw and len(kw) >= 2:
                try:
                    with contextlib.redirect_stdout(io.StringIO()), \
                         contextlib.redirect_stderr(io.StringIO()):
                        result = client.guess_best([kw])
                    if result:
                        result_cpe = result
                        break
                except Exception:
                    pass

    # 3) Dacă CPE-ul e generic (qemu etc.) sau lipsește, fallback pe node name
    if name and (not result_cpe or _is_generic(result_cpe)):
        fallback = _cpe_from_node_name(name, client)
        if fallback:
            result_cpe = fallback

    # 4) Dacă tot nu avem, încearcă name ca keyword simplu
    if not result_cpe and name:
        kw = name.strip().lower()
        if len(kw) >= 2:
            try:
                with contextlib.redirect_stdout(io.StringIO()), \
                     contextlib.redirect_stderr(io.StringIO()):
                    result = client.guess_best([kw])
                if result and not _is_generic(result):
                    result_cpe = result
            except Exception:
                pass

    return [result_cpe] if result_cpe else []


# Vendor hints: prefixe de vendor pentru produse GNS3/enterprise comune
_VENDOR_HINTS = {
    'fortigate':    ['fortinet', 'fortigate'],
    'fortios':      ['fortinet', 'fortios'],
    'fortimanager': ['fortinet', 'fortimanager'],
    'fortianalyzer':['fortinet', 'fortianalyzer'],
    'fortiweb':     ['fortinet', 'fortiweb'],
    'fortimail':    ['fortinet', 'fortimail'],
    'exchange':     ['microsoft', 'exchange'],
    'sql':          ['microsoft', 'sql_server'],
    'domain':       ['microsoft', 'windows_server'],
    'esxi':         ['vmware', 'esxi'],
    'vcenter':      ['vmware', 'vcenter'],
    'nsx':          ['vmware', 'nsx'],
    'paloalto':     ['paloaltonetworks', 'pan-os'],
    'panorama':     ['paloaltonetworks', 'panorama'],
    'checkpoint':   ['checkpoint', 'gaia'],
    'cisco':        ['cisco', 'ios'],
    'juniper':      ['juniper', 'junos'],
    'arista':       ['arista', 'eos'],
    'splunk':       ['splunk', 'splunk'],
    'orion':        ['solarwinds', 'orion'],
    'solarwinds':   ['solarwinds', 'orion'],
    'adfs':         ['microsoft', 'active_directory_federation_services'],
    'azure':        ['microsoft', 'azure'],
    'citrix':       ['citrix', 'netscaler'],
}


def _cpe_from_node_name(name: str, client) -> Optional[str]:
    """
    Extrage CPE din numele nodului GNS3/Containerlab prin keyword matching.

    'FortiGate-Primary' → split → ['fortigate', 'primary']
    → vendor hint: ['fortinet', 'fortigate'] → guess_cpe → cpe:2.3:o:fortinet:fortios
    """
    # Normalizează: "FortiGate-Primary" → ["fortigate", "primary"]
    parts = re.split(r'[-_\s]+', name.lower())
    # Elimină sufixe generice
    skip = {'primary', 'secondary', 'server', 'host', 'node',
            'master', 'slave', 'worker', 'mgmt', 'management',
            'internal', 'external', 'perimeter', 'core', 'edge',
            'internet', 'wan', 'lan', 'dmz', 'switch', 'router',
            'firewall', 'gateway', 'proxy', 'lb', 'backup',
            'ci', 'cd', 'test', 'dev', 'prod', 'staging'}
    meaningful = [p for p in parts if p and p not in skip and len(p) >= 2]

    if not meaningful:
        return None

    # Caută vendor hints
    for part in meaningful:
        for hint_key, hint_keywords in _VENDOR_HINTS.items():
            if hint_key in part:
                try:
                    with contextlib.redirect_stdout(io.StringIO()), \
                         contextlib.redirect_stderr(io.StringIO()):
                        result = client.guess_best(hint_keywords)
                    if result:
                        return result
                except Exception:
                    pass

    # Fallback: trimite parts semnificative direct la API
    try:
        with contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(io.StringIO()):
            result = client.guess_best(meaningful)
        if result:
            GENERIC_CPES = {'qemu', 'cloud_hypervisor', 'virtualbox'}
            parts_check = result.split(':')
            if len(parts_check) >= 5 and parts_check[4].lower() not in GENERIC_CPES:
                return result
    except Exception:
        pass

    return None


# =============================================================================
# TARGET DETECTION — derivat din CPE-ul returnat de cpe_guesser
# =============================================================================

def _is_target_cpe(cpes: List[str]) -> bool:
    """
    Determină dacă o componentă e target (asset critic) din CPE-ul ei.

    CPE-ul vine de la cpe_guesser API — nu e hardcodat de noi.
    Formatul CPE: cpe:2.3:part:vendor:product:version:...

    Clasificăm ca target produsele care stochează date sau
    controlează accesul (databases, auth, secrets managers).
    Fără CPE → nu e target (nu știm ce e).
    """
    for cpe in cpes:
        parts = cpe.split(':')
        if len(parts) < 5:
            continue

        vendor = parts[3].lower()
        product = parts[4].lower()

        # Database engines (stochează datele — asset-ul principal)
        db_signals = ['sql', 'db', 'database', 'postgres', 'mongo',
                      'maria', 'redis', 'elastic', 'cassandra',
                      'couch', 'influx', 'cockroach', 'memcache']
        if any(s in product or s in vendor for s in db_signals):
            return True

        # Auth / identity (controlează accesul)
        auth_signals = ['keycloak', 'oauth', 'identity', 'ldap', 'kerberos']
        if any(s in product or s in vendor for s in auth_signals):
            return True

        # Secrets management
        secret_signals = ['vault', 'secret', 'cert_manager']
        if any(s in product or s in vendor for s in secret_signals):
            return True

    return False


# Fallback: detectează targets din numele nodului când CPE-ul e generic
# (GNS3/Containerlab unde cpe-guesser returnează qemu/cloud_hypervisor)
_TARGET_NAME_KEYWORDS = [
    "sql-server", "sql_server", "db-server", "db_server",
    "database", "db-primary",
    "domain-controller", "dc-primary", "dc-secondary",
    "exchange-server", "exchange",
    "file-server", "file_server",
    "backup-server", "backup_server",
    "vault", "keycloak", "redis", "postgres", "mongo",
    "mysql", "mariadb", "elasticsearch", "oracle", "secrets",
    "adfs", "azure-ad", "siem",
]


def _is_target_by_name(name: str) -> bool:
    """Detectează targets din numele nodului — fallback pentru CPE generic."""
    name_lower = name.lower().replace(" ", "-")
    return any(kw in name_lower for kw in _TARGET_NAME_KEYWORDS)


# =============================================================================
# TOPOLOGY LOADER
# =============================================================================

class TopologyLoader:
    """
    Încarcă topologii din diverse formate din industrie.

    Formate detectate automat după extensie și structură internă.
    """

    @staticmethod
    def load(source: str) -> Topology:
        """Încarcă topologie din fișier."""
        path = Path(source)
        if not path.exists():
            raise FileNotFoundError(f"Topology not found: {source}")

        ext = path.suffix.lower()

        if ext == '.gns3':
            topo = TopologyLoader._load_gns3(path)
        elif ext == '.unl':
            topo = TopologyLoader._load_eveng(path)
        elif ext == '.graphml':
            topo = TopologyLoader._load_graphml(path)
        elif ext == '.json':
            topo = TopologyLoader._load_json(path)
        elif ext in ('.yaml', '.yml'):
            topo = TopologyLoader._load_yaml(path)
        else:
            raise ValueError(f"Unsupported format: {ext}")

        # Post-processing: detectare entry/target dacă lipsesc
        topo = TopologyLoader._ensure_entry_targets(topo)
        return topo

    @staticmethod
    def _ensure_entry_targets(topo: Topology) -> Topology:
        """
        Detectează entry points și targets dacă nu sunt definite.

        Targets: componente cu CPE de tip database/auth/secrets
                 (via _is_target_cpe).
        Entries: dacă topologia nu are entries definite,
                 componentele cu CVE-uri care NU sunt targets
                 devin entry points (atacatorul poate intra pe
                 orice serviciu vulnerabil expus).

        Pentru topologii de rețea (GNS3, Containerlab, EVE-NG)
        unde nu există conceptul de "ports exposed", toate
        componentele vulnerabile sunt potențiale entry points.
        """
        # Detectare targets din CPE sau din numele nodului
        if not topo.targets:
            detected = [
                cid for cid, comp in topo.components.items()
                if _is_target_cpe(comp.cpes) or _is_target_by_name(comp.name)
            ]
            if detected:
                topo.targets = detected

        # Detectare entries: componente cu CPE-uri care nu sunt targets
        if not topo.entry_points:
            target_set = set(topo.targets)
            detected = [
                cid for cid, comp in topo.components.items()
                if comp.cpes and cid not in target_set
            ]
            if detected:
                topo.entry_points = detected

        return topo

    # ─────────────────────────────────────────────────────────────────
    # GNS3 (.gns3)
    # ─────────────────────────────────────────────────────────────────

    @staticmethod
    def _load_gns3(path: Path) -> Topology:
        """
        GNS3 topology: JSON cu topology.nodes și topology.links.
        Conexiuni: din links (point-to-point între noduri).
        """
        with open(path, encoding='utf-8') as f:
            data = json.load(f)

        topo_data = data.get('topology', {})
        nodes_data = topo_data.get('nodes', [])
        links_data = topo_data.get('links', [])

        node_map = {}   # node_id → clean_name
        components = {}

        for node in nodes_data:
            node_id = node.get('node_id', '')
            name = node.get('name', node_id)
            node_type = node.get('node_type', '')
            props = node.get('properties', {})
            template = props.get('template', '')
            image = props.get('image', '')

            clean_name = re.sub(r'[^a-zA-Z0-9_-]', '_', name)
            node_map[node_id] = clean_name

            components[clean_name] = Component(
                id=clean_name,
                name=name,
                category='generic',
                cpes=_guess_cpe(image=image, node_type=node_type, template=template, name=name),
                image=image,
                zone='default', trust=1,
                x=node.get('x', 0), y=node.get('y', 0),
            )

        connections = []
        for link in links_data:
            link_nodes = link.get('nodes', [])
            if len(link_nodes) >= 2:
                src_id = link_nodes[0].get('node_id', '')
                dst_id = link_nodes[1].get('node_id', '')
                src = node_map.get(src_id)
                dst = node_map.get(dst_id)
                if src and dst and src in components and dst in components:
                    connections.append(Connection(src, dst))

        return Topology(
            name=data.get('name', path.stem),
            components=components, connections=connections,
            entry_points=[], targets=[],
            zones={'default': 1}, format_type='gns3',
        )

    # ─────────────────────────────────────────────────────────────────
    # Containerlab (.clab.yml)
    # ─────────────────────────────────────────────────────────────────

    @staticmethod
    def _load_containerlab(path: Path, data: dict) -> Topology:
        """
        Containerlab: YAML cu topology.nodes (dict) și topology.links.
        Conexiuni: din links (endpoints point-to-point).
        """
        name = data.get('name', path.stem)
        topo = data.get('topology', {})
        nodes_data = topo.get('nodes', {})
        links_data = topo.get('links', [])
        kinds = topo.get('kinds', {})

        components = {}
        for node_name, node_info in nodes_data.items():
            if node_info is None:
                node_info = {}

            kind = node_info.get('kind', '')
            if not kind:
                for k in kinds:
                    if k in node_name.lower():
                        kind = k
                        break

            image = node_info.get('image', '')

            components[node_name] = Component(
                id=node_name, name=node_name,
                category='generic',
                cpes=_guess_cpe(image=image, node_type=kind, name=node_name),
                image=image,
                zone='default', trust=1,
            )

        connections = []
        for link in links_data:
            endpoints = link.get('endpoints', []) if isinstance(link, dict) else link
            if isinstance(endpoints, list) and len(endpoints) >= 2:
                src = endpoints[0].split(':')[0]
                dst = endpoints[1].split(':')[0]
                if src in components and dst in components:
                    connections.append(Connection(src, dst))

        return Topology(
            name=name, components=components, connections=connections,
            entry_points=[], targets=[],
            zones={'default': 1}, format_type='containerlab',
        )

    # ─────────────────────────────────────────────────────────────────
    # EVE-NG (.unl)
    # ─────────────────────────────────────────────────────────────────

    @staticmethod
    def _load_eveng(path: Path) -> Topology:
        """
        EVE-NG: XML cu nodes și networks.
        Conexiuni: din shared networks (EVE-NG network_id pe interfețe).
        Noduri pe aceeași rețea EVE-NG = conectate.
        """
        tree = ET.parse(path)
        root = tree.getroot()

        nodes = {}       # node_id → clean_name
        components = {}

        for node in root.findall('.//node'):
            node_id = node.get('id', '')
            name = node.get('name', f'node_{node_id}')
            template = node.get('template', '')
            image = node.get('image', '')

            clean_name = re.sub(r'[^a-zA-Z0-9_-]', '_', name)
            nodes[node_id] = clean_name

            components[clean_name] = Component(
                id=clean_name, name=name,
                category='generic',
                cpes=_guess_cpe(image=image, template=template, name=name),
                image=image,
                zone='default', trust=1,
                x=int(node.get('left', 0)),
                y=int(node.get('top', 0)),
            )

        # Conexiuni din shared networks
        network_nodes = {}  
        for node in root.findall('.//node'):
            node_id = node.get('id', '')
            for iface in node.findall('.//interface'):
                net_id = iface.get('network_id', '')
                if net_id:
                    network_nodes.setdefault(net_id, []).append(node_id)

        connections = []
        for net_id, nids in network_nodes.items():
            for i, n1 in enumerate(nids):
                for n2 in nids[i + 1:]:
                    src = nodes.get(n1)
                    dst = nodes.get(n2)
                    if src and dst:
                        connections.append(Connection(src, dst))

        return Topology(
            name=root.get('name', path.stem),
            components=components, connections=connections,
            entry_points=[], targets=[],
            zones={'default': 1}, format_type='eveng',
        )


    @staticmethod
    def _load_cml(path: Path, data: dict) -> Topology:
        """
        Cisco CML/VIRL: YAML cu lab.nodes (list) și lab.links.
        Conexiuni: din links (n1 ↔ n2 point-to-point).
        """
        lab_data = data.get('lab', data)
        name = lab_data.get('title', lab_data.get('name', path.stem))

        nodes_data = data.get('nodes', lab_data.get('nodes', []))
        links_data = data.get('links', lab_data.get('links', []))

        node_map = {}   
        components = {}

        for node in nodes_data:
            if not isinstance(node, dict):
                continue
            node_id = node.get('id', '')
            label = node.get('label', node_id)
            node_def = node.get('node_definition', '')

            clean_label = re.sub(r'[^a-zA-Z0-9_-]', '_', label)
            node_map[label] = clean_label
            node_map[node_id] = clean_label

            components[clean_label] = Component(
                id=clean_label, name=label,
                category='generic',
                cpes=_guess_cpe(node_type=node_def, name=label),
                zone='default', trust=1,
                x=node.get('x', 0), y=node.get('y', 0),
            )

        connections = []
        for link in links_data:
            if not isinstance(link, dict):
                continue
            src = node_map.get(link.get('n1', ''))
            dst = node_map.get(link.get('n2', ''))
            if src and dst and src in components and dst in components:
                connections.append(Connection(src, dst))

        return Topology(
            name=name, components=components, connections=connections,
            entry_points=[], targets=[],
            zones={'default': 1}, format_type='cml',
        )


    @staticmethod
    def _load_graphml(path: Path) -> Topology:
        """GraphML: XML standard cu node/edge."""
        tree = ET.parse(path)
        root = tree.getroot()

        ns = {'g': 'http://graphml.graphdrawing.org/xmlns'}

        xml_nodes = root.findall('.//g:node', ns) or root.findall('.//node')
        xml_edges = root.findall('.//g:edge', ns) or root.findall('.//edge')

        components = {}
        for node in xml_nodes:
            nid = node.get('id', '')
            label = nid
            for d in (node.findall('.//g:data', ns) or node.findall('.//data')):
                if 'label' in d.get('key', '').lower():
                    label = d.text or nid

            components[nid] = Component(
                id=nid, name=label,
                category='generic', cpes=[],
                zone='default', trust=1,
            )

        connections = []
        for edge in xml_edges:
            src, tgt = edge.get('source', ''), edge.get('target', '')
            if src in components and tgt in components:
                connections.append(Connection(src, tgt))

        return Topology(
            name=path.stem, components=components, connections=connections,
            entry_points=[], targets=[],
            zones={'default': 1}, format_type='graphml',
        )



    @staticmethod
    def _load_docker_compose(path: Path, data: dict) -> Topology:
        """
        CPE: exclusiv prin cpe_guesser API.
        Zone: din numele rețelei Docker.
        Entry points: servicii cu ports: expuse.
        Targets: servicii de tip database/auth/secrets.
        """
        services = data.get('services', {})

        
        network_services = {}   
        service_networks = {}   

        for svc_name, svc_config in services.items():
            if svc_config is None:
                svc_config = {}

            svc_nets = svc_config.get('networks', [])
            if isinstance(svc_nets, dict):
                svc_nets = list(svc_nets.keys())
            elif not isinstance(svc_nets, list):
                svc_nets = []

            service_networks[svc_name] = svc_nets
            for net in svc_nets:
                network_services.setdefault(net, []).append(svc_name)

       
        if not any(service_networks.values()):
            for svc_name in services:
                service_networks[svc_name] = ['default']
                network_services.setdefault('default', []).append(svc_name)

        
        connections = []
        seen_pairs = set()
        for net, svcs in network_services.items():
            for i, svc1 in enumerate(svcs):
                for svc2 in svcs[i + 1:]:
                    pair = tuple(sorted([svc1, svc2]))
                    if pair not in seen_pairs:
                        connections.append(Connection(svc1, svc2))
                        seen_pairs.add(pair)

        

        def _zone_from_networks(net_list):
            if not net_list:
                return 'default', 1
            
            return net_list[0], 1

       
        components = {}

        for svc_name, svc_config in services.items():
            if svc_config is None:
                svc_config = {}

            image = svc_config.get('image', '')
            base_image = image.split(':')[0].split('/')[-1].lower() if image else ''

            cpes = _guess_cpe(image=image, name=svc_name)

            zone, trust = _zone_from_networks(service_networks.get(svc_name, []))

            
            if svc_config.get('ports'):
                zone = 'dmz'

            components[svc_name] = Component(
                id=svc_name, name=svc_name,
                category='generic', cpes=cpes,
                image=image,
                zone=zone, trust=trust,
            )

        
        entry_points = [
            s for s, c in services.items()
            if c and c.get('ports')
        ]

       
        targets = [
            s for s, comp in components.items()
            if _is_target_cpe(comp.cpes)
        ]
       
        if not targets:
            targets = [
                s for s, comp in components.items()
                if _is_target_by_name(comp.name)
            ]

        zones = {}
        for comp in components.values():
            if comp.zone not in zones:
                zones[comp.zone] = comp.trust

        name = path.stem
        if 'docker-compose' in name.lower():
            name = path.parent.name if path.parent.name != '.' else 'Docker Compose App'

        return Topology(
            name=name, components=components, connections=connections,
            entry_points=entry_points, targets=targets,
            zones=zones, format_type='docker-compose',
        )


    @staticmethod
    def _load_drawthenet(path: Path, data: dict) -> Topology:
        """drawthe.net: YAML cu icons și connections."""
        icons = data.get('icons', {})
        connections_data = data.get('connections', [])

        components = {}
        for icon_id, icon_info in icons.items():
            icon_type = icon_info.get('icon', '') if isinstance(icon_info, dict) else ''
            x = icon_info.get('x', 0) if isinstance(icon_info, dict) else 0
            y = icon_info.get('y', 0) if isinstance(icon_info, dict) else 0

            components[icon_id] = Component(
                id=icon_id, name=icon_id,
                category='generic',
                cpes=[], zone='default', trust=1, x=x, y=y,
            )

        connections = []
        for conn in connections_data:
            endpoints = conn.get('endpoints', []) if isinstance(conn, dict) else conn
            if isinstance(endpoints, list) and len(endpoints) >= 2:
                src = endpoints[0].split(':')[0]
                dst = endpoints[1].split(':')[0]
                if src in components and dst in components:
                    connections.append(Connection(src, dst))

        title = data.get('title', {})
        name = title.get('text', path.stem) if isinstance(title, dict) else str(title)

        return Topology(
            name=name, components=components, connections=connections,
            entry_points=[], targets=[],
            zones={'default': 1}, format_type='drawthenet',
        )

    # ─────────────────────────────────────────────────────────────────
    # YAML dispatcher
    # ─────────────────────────────────────────────────────────────────

    @staticmethod
    def _load_yaml(path: Path) -> Topology:
        """Detectează formatul YAML și delegă la loader-ul corect."""
        try:
            import yaml
        except ImportError:
            raise ImportError("PyYAML required: pip install pyyaml")

        with open(path, encoding='utf-8') as f:
            data = yaml.safe_load(f)

        if data is None:
            raise ValueError(f"Empty YAML file: {path}")

        # Docker Compose: has 'services' with image/build
        if 'services' in data and isinstance(data.get('services'), dict):
            services = data['services']
            if any(isinstance(s, dict) and ('image' in s or 'build' in s)
                   for s in services.values() if s):
                return TopologyLoader._load_docker_compose(path, data)

        
        if 'topology' in data:
            topo = data['topology']
            if isinstance(topo.get('nodes'), dict):
                return TopologyLoader._load_containerlab(path, data)

        
        if 'lab' in data or (isinstance(data.get('nodes'), list) and
                any('node_definition' in n for n in data.get('nodes', [])
                    if isinstance(n, dict))):
            return TopologyLoader._load_cml(path, data)

        
        if 'icons' in data or 'connections' in data:
            return TopologyLoader._load_drawthenet(path, data)

        
        return TopologyLoader._parse_dsrd(data, path.stem)


    @staticmethod
    def _load_json(path: Path) -> Topology:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)

        if data.get('type') == 'topology':
            return TopologyLoader._load_gns3(path)

        return TopologyLoader._parse_dsrd(data, path.stem)



    @staticmethod
    def _parse_dsrd(data: dict, default_name: str) -> Topology:
        
        components = {}
        for comp_id, comp_data in data.get('components', {}).items():
            components[comp_id] = Component(
                id=comp_id,
                name=comp_data.get('name', comp_id),
                category=comp_data.get('category', 'generic'),
                cpes=comp_data.get('cpes', []),
                zone=comp_data.get('zone', 'default'),
                trust=comp_data.get('trust', 1),
            )

        connections = []
        for conn in data.get('connections', []):
            if isinstance(conn, dict):
                connections.append(Connection(conn['source'], conn['target']))
            elif isinstance(conn, (list, tuple)):
                connections.append(Connection(conn[0], conn[1]))

        return Topology(
            name=data.get('name', default_name),
            components=components, connections=connections,
            entry_points=data.get('entry_points', []),
            targets=data.get('targets', []),
            zones=data.get('zones', {}),
            format_type='dsrd',
        )




class TopologyExporter:
    """Exportă topologii în diverse formate."""

    @staticmethod
    def to_dsrd_json(topology: Topology) -> str:
        data = {
            'name': topology.name,
            'version': topology.version,
            'format_type': 'dsrd',
            'components': {
                cid: {
                    'name': c.name, 'category': c.category,
                    'cpes': c.cpes, 'zone': c.zone, 'trust': c.trust,
                }
                for cid, c in topology.components.items()
            },
            'connections': [
                {'source': c.source, 'target': c.target}
                for c in topology.connections
            ],
            'entry_points': topology.entry_points,
            'targets': topology.targets,
            'zones': topology.zones,
        }
        return json.dumps(data, indent=2)

    @staticmethod
    def to_graphml(topology: Topology) -> str:
        lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
            f'  <graph id="{topology.name}" edgedefault="directed">',
        ]
        for cid, c in topology.components.items():
            lines.append(f'    <node id="{cid}">')
            lines.append(f'      <data key="label">{c.name}</data>')
            lines.append(f'      <data key="category">{c.category}</data>')
            lines.append(f'    </node>')
        for i, conn in enumerate(topology.connections):
            lines.append(
                f'    <edge id="e{i}" source="{conn.source}" target="{conn.target}"/>'
            )
        lines.extend(['  </graph>', '</graphml>'])
        return '\n'.join(lines)

    @staticmethod
    def to_containerlab(topology: Topology) -> str:
        try:
            import yaml
        except ImportError:
            raise ImportError("PyYAML required: pip install pyyaml")

        data = {
            'name': topology.name.lower().replace(' ', '-'),
            'topology': {
                'nodes': {
                    cid: {'kind': 'linux', 'image': 'alpine:latest'}
                    for cid in topology.components
                },
                'links': [
                    {'endpoints': [f"{c.source}:eth1", f"{c.target}:eth1"]}
                    for c in topology.connections
                ],
            },
        }
        return yaml.dump(data, default_flow_style=False)


def get_topology(name: str) -> Topology:
    """Obține o topologie din fișier."""
    return TopologyLoader.load(name)


def supported_formats() -> List[str]:
    return ['gns3', 'containerlab', 'eveng', 'cml', 'graphml',
            'drawthenet', 'docker-compose', 'dsrd']