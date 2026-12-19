"""
DSRD Graph - Construcție graf de atac.

"""

from typing import List, Dict, Optional

from dsrd.models import (
    Node, Edge, NodeType, EdgeType,
    Topology, CVE
)


class AttackGraph:
    

    def __init__(self):
        self.nodes: Dict[str, Node] = {}
        self.edges: List[Edge] = []
        self._adjacency: Dict[str, List[str]] = {}

    def add_node(self, node: Node):
        if node.id not in self.nodes:
            self.nodes[node.id] = node
            self._adjacency[node.id] = []

    def add_edge(self, edge: Edge):
        self.edges.append(edge)
        if edge.source in self._adjacency:
            self._adjacency[edge.source].append(edge.target)

    def get_node(self, node_id: str) -> Optional[Node]:
        return self.nodes.get(node_id)

    def get_neighbors(self, node_id: str) -> List[str]:
        return self._adjacency.get(node_id, [])

    def get_vulnerability_nodes(self) -> List[Node]:
        return [n for n in self.nodes.values()
                if n.node_type == NodeType.VULNERABILITY]

    def get_entry_nodes(self) -> List[Node]:
        return [n for n in self.nodes.values()
                if n.node_type == NodeType.ENTRY]

    def get_target_nodes(self) -> List[Node]:
        return [n for n in self.nodes.values()
                if n.node_type == NodeType.TARGET]

    def get_exploit_edge(self, vuln_id: str) -> Optional[Edge]:
        for e in self.edges:
            if e.source == vuln_id and e.edge_type == EdgeType.EXPLOIT:
                return e
        return None

    def get_edges_through(self, node_id: str) -> List[Edge]:
        
        return [e for e in self.edges
                if e.source == node_id or e.target == node_id]

    @property
    def n_nodes(self) -> int:
        return len(self.nodes)

    @property
    def n_edges(self) -> int:
        return len(self.edges)

    @property
    def n_vulnerabilities(self) -> int:
        return len(self.get_vulnerability_nodes())

    def diameter_estimate(self) -> int:
       
        max_dist = 1
        for entry in self.get_entry_nodes():
            visited = {entry.id: 0}
            queue = [entry.id]
            while queue:
                current = queue.pop(0)
                for neighbor in self.get_neighbors(current):
                    if neighbor not in visited:
                        visited[neighbor] = visited[current] + 1
                        max_dist = max(max_dist, visited[neighbor])
                        queue.append(neighbor)
        return max_dist

    def max_degree(self) -> int:
        
        if not self._adjacency:
            return 1
        return max(len(v) for v in self._adjacency.values()) or 1


class GraphBuilder:

    def __init__(self,
                 max_cves: int = 20,
                 use_expected_value: bool = True):
        self.max_cves = max_cves
        self.use_expected_value = use_expected_value

    def build(self, topology: Topology,
              cve_lookup: Dict[str, List[CVE]]) -> AttackGraph:
        graph = AttackGraph()

        # 1. Entry points
        for entry_id in topology.entry_points:
            graph.add_node(Node(id=entry_id, node_type=NodeType.ENTRY))

        # 2. Componente → Vulnerabilități + EXPLOIT edges
        component_cves: Dict[str, List[CVE]] = {}

        for comp_id, comp in topology.components.items():
            zone = comp.zone
            trust = topology.zones.get(zone, comp.trust)

            graph.add_node(Node(
                id=f"{comp_id}:COMPROMISED",
                node_type=NodeType.COMPROMISED,
                host=comp_id, zone=zone, trust=trust
            ))

            # Colectează CVE-uri
            cves_found = []
            seen = set()
            for cpe in comp.cpes:
                key = self._normalize_cpe(cpe)
                for cve in cve_lookup.get(key, []):
                    if cve.id not in seen:
                        seen.add(cve.id)
                        cves_found.append(cve)

            # Sortare după EPSS descendent, limită practică
            cves_found.sort(key=lambda c: c.epss, reverse=True)
            cves_found = cves_found[:self.max_cves]
            component_cves[comp_id] = cves_found

            for cve in cves_found:
                # EPSS = 0 → nu creăm muchia (risc zero ≡ cale inexistentă)
                if cve.epss <= 0:
                    continue

                vuln_id = f"{comp_id}:{cve.id}"

                # EXPLOIT weight: probabilitate reală sau expected value
                if self.use_expected_value and cve.cvss > 0:
                    exploit_weight = cve.epss * (cve.cvss / 10.0)
                else:
                    exploit_weight = cve.epss

                graph.add_node(Node(
                    id=vuln_id, node_type=NodeType.VULNERABILITY,
                    host=comp_id, cve_id=cve.id,
                    epss=cve.epss, cvss=cve.cvss,
                    zone=zone, trust=trust,
                ))
                graph.add_edge(Edge(
                    source=vuln_id,
                    target=f"{comp_id}:COMPROMISED",
                    edge_type=EdgeType.EXPLOIT,
                    weight=exploit_weight
                ))

        for conn in topology.connections:
            self._add_connection(
                graph, topology, conn.source, conn.target, component_cves
            )

        for target_id in topology.targets:
            comp = topology.components.get(target_id)
            asset_value = comp.asset_value if comp else 1.0

            graph.add_node(Node(
                id=f"{target_id}:TARGET",
                node_type=NodeType.TARGET, host=target_id
            ))
            graph.add_edge(Edge(
                source=f"{target_id}:COMPROMISED",
                target=f"{target_id}:TARGET",
                edge_type=EdgeType.ACCESS,
                weight=asset_value
            ))

        return graph

    def _add_connection(self, graph, topology, src, tgt, component_cves):
        
        if src in topology.entry_points:
            
            for cve in component_cves.get(tgt, []):
                if cve.epss <= 0:
                    continue
                graph.add_edge(Edge(
                    source=src,
                    target=f"{tgt}:{cve.id}",
                    edge_type=EdgeType.ACCESS,
                    weight=1.0
                ))
            return

        src_comp = topology.components.get(src)
        tgt_comp = topology.components.get(tgt)
        if not src_comp or not tgt_comp:
            return

        src_trust = topology.zones.get(src_comp.zone, src_comp.trust)
        tgt_trust = topology.zones.get(tgt_comp.zone, tgt_comp.trust)
        delta_trust = max(0, tgt_trust - src_trust)
        reach_weight = 1.0 / (1.0 + delta_trust)

        for cve in component_cves.get(tgt, []):
            if cve.epss <= 0:
                continue
            graph.add_edge(Edge(
                source=f"{src}:COMPROMISED",
                target=f"{tgt}:{cve.id}",
                edge_type=EdgeType.REACH,
                weight=reach_weight
            ))

    def _normalize_cpe(self, cpe: str) -> str:
        
        if cpe.startswith('cpe:2.3:'):
            parts = cpe.split(':')
            if len(parts) >= 5:
                part = parts[2] if parts[2] not in ('*', '-') else ''
                vendor = parts[3] if parts[3] not in ('*', '-') else ''
                product = parts[4] if parts[4] not in ('*', '-') else ''
                if vendor and product:
                    return f"{part}:{vendor}:{product}".lower()
        return cpe.lower()
