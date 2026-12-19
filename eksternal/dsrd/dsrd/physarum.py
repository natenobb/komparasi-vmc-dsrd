"""
DSRD Physarum - Inspirat de Physarum polycephalum.

"""

import numpy as np
from typing import List

from dsrd.models import RankingResult, NodeType
from dsrd.graph import AttackGraph
from dsrd.metrics import SERCalculator


class PhysarumRanker:
    """Conductanță adaptivă — muchii cu flux mare cresc, altele se atrofiază."""

    name = "physarum"

    def __init__(self, calculator: SERCalculator = None,
                 mu: float = 1.0,
                 max_iterations: int = 300):
       
        self.calculator = calculator or SERCalculator()
        self.mu = mu
        self.max_iterations = max_iterations

    def rank(self, graph: AttackGraph) -> List[RankingResult]:
        node_ids = list(graph.nodes.keys())
        n = len(node_ids)
        idx = {nid: i for i, nid in enumerate(node_ids)}

        if n < 2:
            return []

        D = np.zeros((n, n))
        for edge in graph.edges:
            if edge.source in idx and edge.target in idx:
                i, j = idx[edge.source], idx[edge.target]
                D[i, j] += edge.weight
        D = (D + D.T) / 2.0

        entries = [idx[nd.id] for nd in graph.get_entry_nodes()
                   if nd.id in idx]
        targets = [idx[nd.id] for nd in graph.get_target_nodes()
                   if nd.id in idx]

        if not entries or not targets:
            return self._fallback(graph)

        diameter = graph.diameter_estimate()
        decay = 1.0 / max(diameter, 1)

       
        d_max = float(graph.max_degree())
        dt = 1.0 / (d_max + decay + 1.0)

        
        D_init_norm = np.linalg.norm(D, 'fro')
        if D_init_norm == 0:
            D_init_norm = 1.0

        min_cond = 1e-10

        conv_tol = 1e-4

        D_final = self._simulate(
            D, entries, targets, n, decay, dt, min_cond,
            D_init_norm, conv_tol
        )

        results = []
        for vuln in graph.get_vulnerability_nodes():
            if vuln.id not in idx:
                continue
            i = idx[vuln.id]
            total = np.sum(D_final[i, :]) + np.sum(D_final[:, i])
            results.append(RankingResult(
                node_id=vuln.id, cve_id=vuln.cve_id, host=vuln.host,
                score=total, epss=vuln.epss, cvss=vuln.cvss, rank=0
            ))

        results.sort(key=lambda r: r.score, reverse=True)
        for i, r in enumerate(results):
            r.rank = i + 1
        return results

    def _simulate(self, D, entries, targets, n, decay, dt,
                  min_cond, D_init_norm, conv_tol):
        for iteration in range(self.max_iterations):
            flux = self._flow_multi(D, entries, targets, n, min_cond)
            D_new = self._adapt(D, flux, decay, dt, min_cond)

            delta = np.linalg.norm(D_new - D, 'fro')
            if delta / D_init_norm < conv_tol:
                return D_new
            D = D_new
        return D

    def _flow_multi(self, D, entries, targets, n, min_cond):
        
        L = np.diag(D.sum(axis=1)) - D
        b = np.zeros(n)
        for s in entries:
            b[s] += 1.0 / len(entries)
        for t in targets:
            b[t] -= 1.0 / len(targets)

        try:

            p = np.linalg.solve(L + 1e-12 * np.eye(n), b)
        except np.linalg.LinAlgError:
            p = np.zeros(n)

        flux = np.zeros((n, n))
        for i in range(n):
            for j in range(n):
                if D[i, j] > min_cond:
                    flux[i, j] = D[i, j] * (p[i] - p[j])
        return flux

    def _adapt(self, D, flux, decay, dt, min_cond):
       
        n = D.shape[0]
        D_new = D.copy()
        for i in range(n):
            for j in range(n):
                if D[i, j] > 0:
                    f_Q = abs(flux[i, j]) ** self.mu
                    dD = f_Q - decay * D[i, j]
                    D_new[i, j] = D[i, j] + dt * dD
                    D_new[i, j] = max(D_new[i, j], min_cond)
        # Păstrează simetria
        D_new = (D_new + D_new.T) / 2.0
        return D_new

    def _fallback(self, graph):
        results = [RankingResult(
            node_id=v.id, cve_id=v.cve_id, host=v.host,
            score=v.epss, epss=v.epss, cvss=v.cvss, rank=0
        ) for v in graph.get_vulnerability_nodes()]
        results.sort(key=lambda r: r.score, reverse=True)
        for i, r in enumerate(results):
            r.rank = i + 1
        return results
