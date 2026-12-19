"""
DSRD ACO – MAX-MIN Ant System (MMAS) pentru ranking vulnerabilități.

Parametri și sursa lor:
  alpha = 1.0         Dorigo & Stützle (2004), Sec. 3.8
  beta = 2.0          Dorigo & Stützle (2004), Sec. 3.8
  evaporation = 0.02  Stützle & Hoos (2000), Sec. 3.2 (MMAS standard)
  n_ants = n_nodes    Dorigo & Gambardella (1997): m ≈ n
  τ₀ = τ_max          Stützle & Hoos (2000), Sec. 3.2
  τ_max = 1/(ρ·C*)    Stützle & Hoos (2000), C* = cost soluție greedy
  τ_min = τ_max/(2·n)  Stützle & Hoos (2000)
  max_steps = diameter DERIVAT din graf (BFS)
  convergence = 1/n   Prag entropie scade cu dimensiunea grafului

Calitatea căii = produsul ponderilor (regula lanțului probabilistic):
  Q(path) = Π w(eᵢ) = probabilitate cumulată de atac reușit

Scorul vulnerabilității = Σ calitate pe toate căile de succes
care traversează vulnerabilitatea.

Referințe:
  [1] Dorigo & Stützle (2004) "Ant Colony Optimization" MIT Press
  [2] Stützle & Hoos (2000) "MAX-MIN Ant System" Future Gen. Comp. Sys.
  [3] Ghosh, Nanda & Ghosh (2010) "ACO for Optimal Attack Path" CCIS
"""

import numpy as np
import random
from typing import List, Set, Dict
from collections import defaultdict

from dsrd.models import RankingResult, NodeType
from dsrd.graph import AttackGraph
from dsrd.metrics import SERCalculator


class ACORanker:
    """MMAS pentru ranking vulnerabilități pe grafuri de atac."""

    name = "aco"

    def __init__(self, calculator: SERCalculator = None,
                 alpha: float = 1.0,
                 beta: float = 2.0,
                 evaporation: float = 0.02,
                 max_iterations: int = 500):
        """
        Toți parametrii au sursă în literatura ACO.
        Convergence threshold se derivă din n la runtime.
        """
        self.calculator = calculator or SERCalculator()
        self.alpha = alpha
        self.beta = beta
        self.evaporation = evaporation
        self.max_iterations = max_iterations

    def rank(self, graph: AttackGraph) -> List[RankingResult]:
        node_ids = list(graph.nodes.keys())
        n = len(node_ids)
        idx = {nid: i for i, nid in enumerate(node_ids)}

        if n < 2:
            return []

        
        n_ants = min(n, 100)

        
        diameter = graph.diameter_estimate()
        max_steps = max(diameter, n // 2)

        
        convergence_threshold = 1.0 / max(n, 2)

        heuristic = self._build_heuristic(graph, idx, n)

        entries = [idx[nd.id] for nd in graph.get_entry_nodes()
                   if nd.id in idx]
        targets = set(idx[nd.id] for nd in graph.get_target_nodes()
                      if nd.id in idx)

        if not entries or not targets:
            return self._fallback(graph)

        
        tau_0, tau_max, tau_min = self._calibrate_pheromone(
            heuristic, entries, targets, n
        )
        pheromone = np.full((n, n), tau_0)

        vuln_success_score: Dict[str, float] = defaultdict(float)
        best_quality = 0.0

        for iteration in range(self.max_iterations):
            paths = []
            qualities = []

            for _ in range(n_ants):
                start = random.choice(entries)
                path = self._construct_path(
                    start, targets, pheromone, heuristic, n, max_steps
                )
                if path and path[-1] in targets:
                    quality = self._path_quality(path, heuristic)
                    paths.append(path)
                    qualities.append(quality)
                    best_quality = max(best_quality, quality)

            pheromone = self._update_pheromone_mmas(
                pheromone, paths, qualities, best_quality,
                tau_min, tau_max
            )

            self._accumulate_scores(
                paths, qualities, node_ids, graph, vuln_success_score
            )

            if self._converged(pheromone, heuristic, convergence_threshold):
                break

        results = []
        for vuln in graph.get_vulnerability_nodes():
            score = vuln_success_score.get(vuln.id, 0.0)
            results.append(RankingResult(
                node_id=vuln.id, cve_id=vuln.cve_id, host=vuln.host,
                score=score, epss=vuln.epss, cvss=vuln.cvss, rank=0
            ))

        results.sort(key=lambda r: r.score, reverse=True)
        for i, r in enumerate(results):
            r.rank = i + 1
        return results



    def _build_heuristic(self, graph: AttackGraph,
                         idx: Dict, n: int) -> np.ndarray:
        """η(i,j) = edge.weight — deja calculat corect în GraphBuilder."""
        h = np.zeros((n, n))
        for edge in graph.edges:
            if edge.source in idx and edge.target in idx:
                h[idx[edge.source], idx[edge.target]] = edge.weight
        return h

    

    def _calibrate_pheromone(self, heuristic, entries, targets, n):
        """
        τ_max = 1/(ρ × C*), τ_min = τ_max/(2n), τ₀ = τ_max
        Stützle & Hoos (2000), Section 3.2.
        """
        greedy_q = self._greedy_quality(heuristic, entries, targets, n)
        if greedy_q > 0:
            tau_max = greedy_q / self.evaporation
        else:
            tau_max = 1.0
        tau_min = tau_max / (2.0 * max(n, 1))
        tau_min = max(tau_min, 1e-10)  # prag numeric
        

        tau_max = max(tau_max, tau_min * 2)
        return tau_max, tau_max, tau_min

    def _greedy_quality(self, heuristic, entries, targets, n):
        """Soluție greedy: alege vecinul cu cel mai mare η la fiecare pas."""
        best = 0.0
        for start in entries:
            path = [start]
            visited = {start}
            current = start
            for _ in range(n):
                if current in targets:
                    q = self._path_quality(path, heuristic)
                    best = max(best, q)
                    break
                best_next, best_h = -1, -1.0
                for j in range(n):
                    if j not in visited and heuristic[current, j] > best_h:
                        best_h = heuristic[current, j]
                        best_next = j
                if best_next < 0 or best_h <= 0:
                    break
                path.append(best_next)
                visited.add(best_next)
                current = best_next
        
        return best if best > 0 else 1e-6

   

    def _construct_path(self, start, targets, pheromone,
                        heuristic, n, max_steps):
        path = [start]
        visited = {start}
        current = start

        for _ in range(max_steps):
            if current in targets:
                break
            neighbors, probs = [], []
            for j in range(n):
                if j not in visited and heuristic[current, j] > 0:
                    neighbors.append(j)
                    tau = pheromone[current, j] ** self.alpha
                    eta = heuristic[current, j] ** self.beta
                    probs.append(tau * eta)
            if not neighbors:
                break
            total = sum(probs)
            if total > 0:
                probs = [p / total for p in probs]
            else:
                probs = [1.0 / len(probs)] * len(probs)
            nxt = random.choices(neighbors, weights=probs, k=1)[0]
            path.append(nxt)
            visited.add(nxt)
            current = nxt
        return path

    

    def _path_quality(self, path, heuristic):
        """Produs ponderi = probabilitate cumulată de succes."""
        if len(path) < 2:
            return 0.0
        q = 1.0
        for i in range(len(path) - 1):
            w = heuristic[path[i], path[i + 1]]
            if w <= 0:
                return 0.0
            q *= w
        return q

    

    def _update_pheromone_mmas(self, pheromone, paths, qualities,
                               best_quality, tau_min, tau_max):
        pheromone = (1 - self.evaporation) * pheromone

        if paths:
            # Elitism: doar top 20% depun feromon
            paired = sorted(zip(qualities, paths),
                            key=lambda x: x[0], reverse=True)
            # Elitism: doar top 20% depun feromon
            # Fracția 1/5 e heuristic standard MMAS; Stützle & Hoos
            # (2000) recomandă "best-so-far OR iteration-best". Aici
            # folosim top 20% ca compromis între exploatare și explorare.
            n_elite = max(1, len(paired) // 5)

            for quality, path in paired[:n_elite]:
                if quality > 0 and len(path) >= 2:
                    deposit = quality / best_quality if best_quality > 0 \
                        else 1.0 / len(path)
                    for i in range(len(path) - 1):
                        pheromone[path[i], path[i + 1]] += deposit

        return np.clip(pheromone, tau_min, tau_max)

    

    def _accumulate_scores(self, paths, qualities, node_ids,
                           graph, scores):
        for path, quality in zip(paths, qualities):
            for ni in path:
                nid = node_ids[ni]
                node = graph.get_node(nid)
                if node and node.node_type == NodeType.VULNERABILITY:
                    scores[nid] += quality

    

    def _converged(self, pheromone, heuristic, threshold):
        """Entropie normalizată < threshold → convergent."""
        mask = heuristic > 0
        if not mask.any():
            return True
        p = pheromone[mask].flatten()
        total = p.sum()
        if total <= 0:
            return True
        p = p / total
        p = p[p > 0]
        entropy = -np.sum(p * np.log(p))
        max_ent = np.log(len(p)) if len(p) > 1 else 1.0
        return (entropy / max_ent if max_ent > 0 else 0.0) < threshold

    

    def _fallback(self, graph):
        results = [RankingResult(
            node_id=v.id, cve_id=v.cve_id, host=v.host,
            score=v.epss, epss=v.epss, cvss=v.cvss, rank=0
        ) for v in graph.get_vulnerability_nodes()]
        results.sort(key=lambda r: r.score, reverse=True)
        for i, r in enumerate(results):
            r.rank = i + 1
        return results
