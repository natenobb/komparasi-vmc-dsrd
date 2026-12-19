"""
DSRD Metrics — Kirchhoff Resistance + Probabilitate de Compromis.

"""

import numpy as np
from typing import Dict, List, Optional

from dsrd.models import NodeType, EdgeType, RankingResult
from dsrd.graph import AttackGraph



class SERCalculator:
    """
    Calculator rezistență efectivă spectrală.

    compute() → matrice R_eff (rezistențe) + matrice P (probabilități)
    """

    def __init__(self, symmetrize: str = 'average'):
        self.symmetrize = symmetrize

    def compute(self, graph: AttackGraph) -> Dict:
       
        node_ids = list(graph.nodes.keys())
        n = len(node_ids)
        idx = {nid: i for i, nid in enumerate(node_ids)}

        empty = {
            'r_eff_matrix': None, 'p_matrix': None,
            'risk': 0.0, 'node_ids': [], 'idx': {},
            'reachable_pairs': 0, 'disconnected_pairs': 0,
            'n_nodes': 0, 'n_edges': 0,
            # Backward compatibility
            'agki': 0.0, 'agki_finite': 0.0, 'srd_matrix': None,
        }
        if n == 0:
            return empty

        
        W = np.zeros((n, n))
        for edge in graph.edges:
            if edge.source in idx and edge.target in idx:
                i, j = idx[edge.source], idx[edge.target]
                W[i, j] += edge.weight

        
        if self.symmetrize == 'sum':
            W_sym = W + W.T
        else:
            W_sym = (W + W.T) / 2.0

        
        D = np.diag(W_sym.sum(axis=1))
        L = D - W_sym

        
        try:
            L_pinv = np.linalg.pinv(L, rcond=1e-10)
        except np.linalg.LinAlgError:
            L_pinv = np.zeros((n, n))

        
        diag = np.diag(L_pinv)
        r_eff = diag[:, np.newaxis] + diag[np.newaxis, :] - 2.0 * L_pinv
        np.fill_diagonal(r_eff, 0.0)
        r_eff = np.maximum(r_eff, 0.0)

        # Marchează perechile deconectate cu +inf
        r_eff = self._mark_disconnected(W_sym, r_eff)

        # P(compromise) = 1 / (1 + R_eff)
        # Deconectat (R_eff=inf) → P=0 (atacatorul nu poate ajunge)
        p_matrix = np.where(np.isfinite(r_eff), 1.0 / (1.0 + r_eff), 0.0)
        np.fill_diagonal(p_matrix, 0.0)

        # AGKI = media P(compromise) peste perechi entry→target
        entries = [nd.id for nd in graph.get_entry_nodes()]
        targets = [nd.id for nd in graph.get_target_nodes()]
        risk, reachable, disconnected = self._compute_risk(
            p_matrix, r_eff, idx, entries, targets
        )

        return {
            'r_eff_matrix': r_eff,
            'p_matrix': p_matrix,
            'risk': risk,
            'node_ids': node_ids,
            'idx': idx,
            'reachable_pairs': reachable,
            'disconnected_pairs': disconnected,
            'n_nodes': n,
            'n_edges': len(graph.edges),
            # Backward compatibility (tests, validation)
            'agki': risk,
            'agki_finite': risk,
            'srd_matrix': r_eff,
        }

    def compute_agki(self, graph: AttackGraph) -> float:
       
        return self.compute(graph)['risk']

    def _mark_disconnected(self, W, r_eff):
       
        n = W.shape[0]
        visited = [False] * n
        component = [-1] * n
        comp_id = 0

        for start in range(n):
            if visited[start]:
                continue
            queue = [start]
            while queue:
                node = queue.pop(0)
                if visited[node]:
                    continue
                visited[node] = True
                component[node] = comp_id
                for neighbor in range(n):
                    if W[node, neighbor] > 1e-15 and not visited[neighbor]:
                        queue.append(neighbor)
            comp_id += 1

        for i in range(n):
            for j in range(n):
                if i != j and component[i] != component[j]:
                    r_eff[i, j] = np.inf
        return r_eff

    def _compute_risk(self, p_matrix, r_eff, idx, entries, targets):
    
        risk_sum = 0.0
        n_pairs = 0
        reachable = 0
        disconnected = 0

        for entry in entries:
            for target in targets:
                if entry not in idx or target not in idx:
                    disconnected += 1
                    n_pairs += 1
                    continue

                ei, ti = idx[entry], idx[target]
                p = p_matrix[ei, ti]

                risk_sum += p
                n_pairs += 1

                if np.isfinite(r_eff[ei, ti]):
                    reachable += 1
                else:
                    disconnected += 1

        risk = risk_sum / n_pairs if n_pairs > 0 else 0.0
        return risk, reachable, disconnected


class PatchSimulator:

    def __init__(self, calculator: SERCalculator = None):
        self.calculator = calculator or SERCalculator()

    def apply_patch(self, graph: AttackGraph,
                    vuln_node_id: str) -> AttackGraph:
        """
        Creează o copie a grafului cu vulnerabilitatea patch-uită.
        Patch = eliminarea muchiilor EXPLOIT din nodul vulnerabilitate.
        """
        patched = AttackGraph()

        for node in graph.nodes.values():
            patched.add_node(node)

        for edge in graph.edges:
            is_patched = (
                edge.source == vuln_node_id
                and edge.edge_type == EdgeType.EXPLOIT
            )
            if not is_patched:
                patched.add_edge(edge)

        return patched

    def apply_patches_sequential(self, graph: AttackGraph,
                                  ranking: List[RankingResult],
                                  max_patches: int = None
                                  ) -> AttackGraph:
        
        if max_patches is None:
            max_patches = len(ranking)
        current = graph
        for r in ranking[:max_patches]:
            current = self.apply_patch(current, r.node_id)
        return current

    def graph_health(self, graph: AttackGraph) -> Dict:
        """Verifică sănătatea structurală a grafului."""
        result = self.calculator.compute(graph)
        reachable = result['reachable_pairs']
        disconnected = result['disconnected_pairs']
        n_total = reachable + disconnected

        entries = [nd.id for nd in graph.get_entry_nodes()]
        targets = [nd.id for nd in graph.get_target_nodes()]

        warnings = []

        if len(entries) == 0:
            warnings.append("WARN: Niciun entry point definit")
        if len(targets) == 0:
            warnings.append("WARN: Niciun target definit")
        if n_total == 0:
            warnings.append("WARN: Nicio pereche entry→target")
        elif reachable == 0:
            warnings.append(
                "CRITICAL: Nicio pereche entry→target conectată"
            )
        elif reachable < n_total:
            warnings.append(
                f"WARN: Doar {reachable}/{n_total} perechi conectate "
                f"({disconnected} deconectate la baseline)"
            )

        n_isolated = 0
        for vuln in graph.get_vulnerability_nodes():
            has_incoming = any(
                e.target == vuln.id for e in graph.edges
            )
            if not has_incoming:
                n_isolated += 1
        if n_isolated > 0:
            warnings.append(
                f"WARN: {n_isolated} vulnerabilități izolate"
            )

        return {
            "entries": entries,
            "targets": targets,
            "n_total_pairs": n_total,
            "reachable": reachable,
            "disconnected": disconnected,
            "risk": result['risk'],
            "n_vulnerabilities": graph.n_vulnerabilities,
            "warnings": warnings,
            "healthy": len(warnings) == 0,
        }

    def risk_curve(self, graph: AttackGraph,
                   ranking: List[RankingResult],
                   max_patches: int = 10) -> List[Dict]:
        """
        Calculează curba de risc după fiecare patch.

        """
        max_patches = min(max_patches, len(ranking))

        baseline = self.calculator.compute(graph)
        baseline_risk = baseline['risk']

        curve = [{
            "step": 0,
            "risk": baseline_risk,
            "delta": 0.0,
            "reachable": baseline['reachable_pairs'],
            "disconnected": baseline['disconnected_pairs'],
            "patched_cve": None,
            "patched_node": None,
            # Backward compatibility
            "agki": baseline_risk,
            "security_score": baseline_risk,
            "delta_pct": 0.0,
        }]

        current_graph = graph
        for i, r in enumerate(ranking[:max_patches]):
            current_graph = self.apply_patch(current_graph, r.node_id)
            result = self.calculator.compute(current_graph)

            risk = result['risk']
            delta = baseline_risk - risk  # pozitiv = riscul a scăzut

            curve.append({
                "step": i + 1,
                "risk": risk,
                "delta": delta,
                "reachable": result['reachable_pairs'],
                "disconnected": result['disconnected_pairs'],
                "patched_cve": r.cve_id,
                "patched_node": r.node_id,
                # Backward compatibility
                "agki": risk,
                "security_score": risk,
                "delta_pct": (delta / baseline_risk * 100)
                             if baseline_risk > 0 else 0.0,
            })

        return curve

    
    def agki_delta_curve(self, graph, ranking, max_patches=10):
        return self.risk_curve(graph, ranking, max_patches)

    def compare_orderings(self, graph: AttackGraph,
                           orderings: Dict[str, List[RankingResult]],
                           max_patches: int = 10) -> Dict[str, List[Dict]]:
        """Compară curbe de risc pentru mai multe ordering-uri."""
        results = {}
        for name, ranking in orderings.items():
            results[name] = self.risk_curve(graph, ranking, max_patches)
        return results

    def summary_table(self, curves: Dict[str, List[Dict]],
                      at_k: List[int] = None) -> List[Dict]:
        """
        Tabel sumar: risk reduction la K=3, K=5, K=10.

        agki_delta@K = risk reduction (pozitiv = bine).
        """
        if at_k is None:
            at_k = [3, 5, 10]

        table = []
        for algo_name, curve in curves.items():
            row = {"algorithm": algo_name}
            for k in at_k:
                if k < len(curve):
                    row[f"agki_delta@{k}"] = curve[k]["delta"]
                    row[f"agki_delta_pct@{k}"] = curve[k]["delta_pct"]
                    row[f"risk@{k}"] = curve[k]["risk"]
                    row[f"reachable@{k}"] = curve[k]["reachable"]
                    row[f"disconnected@{k}"] = curve[k]["disconnected"]
                else:
                    last = curve[-1] if curve else {
                        "delta": 0, "delta_pct": 0, "risk": 0,
                        "reachable": 0, "disconnected": 0,
                    }
                    row[f"agki_delta@{k}"] = last["delta"]
                    row[f"agki_delta_pct@{k}"] = last["delta_pct"]
                    row[f"risk@{k}"] = last.get("risk", 0)
                    row[f"reachable@{k}"] = last.get("reachable", 0)
                    row[f"disconnected@{k}"] = last.get("disconnected", 0)
            table.append(row)

        max_k = max(at_k)
        table.sort(
            key=lambda r: r.get(f"agki_delta@{max_k}", 0),
            reverse=True,
        )
        return table