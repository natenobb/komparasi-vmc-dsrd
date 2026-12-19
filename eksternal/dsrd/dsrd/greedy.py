"""
DSRD Greedy - Baseline pentru prioritizare vulnerabilități.

"""

from typing import List

from dsrd.models import RankingResult, Edge, get_patch_effectiveness
from dsrd.graph import AttackGraph
from dsrd.metrics import SERCalculator


class GreedyRanker:
    """Selectează vulnerabilitatea cu impact maxim pe reducerea riscului."""

    name = "greedy"

    def __init__(self, calculator: SERCalculator = None,
                 use_remediation_level: bool = False):
        self.calculator = calculator or SERCalculator()
        self.use_remediation_level = use_remediation_level

    def rank(self, graph: AttackGraph) -> List[RankingResult]:
        baseline = self.calculator.compute_agki(graph)
        results = []

        for vuln in graph.get_vulnerability_nodes():
            exploit_edge = graph.get_exploit_edge(vuln.id)
            if exploit_edge:
                impact = self._simulate_patch(
                    graph, vuln, exploit_edge, baseline
                )
            else:
                impact = 0.0

            results.append(RankingResult(
                node_id=vuln.id, cve_id=vuln.cve_id, host=vuln.host,
                score=impact, epss=vuln.epss, cvss=vuln.cvss, rank=0
            ))

        results.sort(key=lambda r: r.score, reverse=True)
        for i, r in enumerate(results):
            r.rank = i + 1
        return results

    def _get_patch_factor(self, vuln_node) -> float:
        
        if not self.use_remediation_level:
            return 0.0
        rl = getattr(vuln_node, 'remediation_level', '') or ''
        return 1.0 - get_patch_effectiveness(rl)

    def _simulate_patch(self, graph, vuln_node, exploit_edge, baseline):
        patch_factor = self._get_patch_factor(vuln_node)

        patched_edges = []
        for e in graph.edges:
            if (e.source == exploit_edge.source and
                    e.target == exploit_edge.target):
                if patch_factor <= 0:
                    continue  
                patched_edges.append(Edge(
                    source=e.source, target=e.target,
                    edge_type=e.edge_type,
                    weight=e.weight * patch_factor
                ))
            else:
                patched_edges.append(e)

        temp_graph = AttackGraph()
        for node in graph.nodes.values():
            temp_graph.add_node(node)
        for edge in patched_edges:
            temp_graph.add_edge(edge)

        return baseline - self.calculator.compute_agki(temp_graph)