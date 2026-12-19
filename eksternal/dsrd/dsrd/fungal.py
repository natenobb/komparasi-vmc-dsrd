"""
DSRD Fungal – HyphaNet, inspirat de rețele miceliene.

Model biologic (Bento & Wille 2020, Ad Hoc Networks):
  Sporii germinează de la entry points și cresc spre ținte.
  Biomasa se acumulează pe căi de succes proporțional cu
  "nutrienții" găsiți (= calitatea atacului = produsul ponderilor).
  Biomasa se retrage de pe căi de eșec.
  Resurse finite: conservare totală a biomasei.

TOȚI parametrii sunt derivați din graf:
  n_spores = |entries| × ⌈√n⌉      scalează cu complexitatea grafului
  decay_rate = 1/diameter            biomasa "expiră" în ~diameter pași
  biomass_init = mean(adj_weights)   pe aceeași scală cu ponderile
  max_steps = diameter               limita de creștere hifă
  growth = path_quality              produsul ponderilor PE CALE
                                     (nu un factor multiplicativ arbitrar)
  min_biomass = 1e-10                prag numeric

Conservarea biomasei elimină nevoia de growth_rate:
  După fiecare iterație, biomasa totală e normalizată la valoarea
  inițială. Astfel doar distribuția relativă se schimbă, nu scala.
  Echivalent biologic: organism cu resurse finite, alocă biomasă
  de pe ramuri moarte pe ramuri productive.

Calitatea căii (nutrienți) = Π adj[path[i], path[i+1]]
  = probabilitate cumulată de succes (regula lanțului)

Graful rămâne ORIENTAT (hifele cresc direcționat).

Referințe:
  [1] Bento & Wille (2020) "Bio-inspired routing for MANETs" Ad Hoc Net.
  [2] Bebber et al. (2008) "Biological solutions to transport" Proc. R. Soc. B
  [3] Xu et al. (2009) "FUNNet: Biologically-Inspired Routing" IEEE IRI
"""

import numpy as np
import random
import math
from typing import List, Set

from dsrd.models import RankingResult, NodeType
from dsrd.graph import AttackGraph
from dsrd.metrics import SERCalculator


class FungalRanker:
    """Biomasă pe căi de succes, retragere de pe eșecuri, conservare totală."""

    name = "fungal"

    def __init__(self, calculator: SERCalculator = None,
                 max_iterations: int = 300):
        """
        Singurul parametru extern: max_iterations (limită de siguranță).
        Toți ceilalți se derivă din graf la runtime.
        """
        self.calculator = calculator or SERCalculator()
        self.max_iterations = max_iterations

    def rank(self, graph: AttackGraph) -> List[RankingResult]:
        node_ids = list(graph.nodes.keys())
        n = len(node_ids)
        idx = {nid: i for i, nid in enumerate(node_ids)}

        if n < 2:
            return []

        # Matricea de adiacență (ORIENTATĂ)
        adj = np.zeros((n, n))
        for edge in graph.edges:
            if edge.source in idx and edge.target in idx:
                adj[idx[edge.source], idx[edge.target]] = edge.weight

        entries = [idx[nd.id] for nd in graph.get_entry_nodes()
                   if nd.id in idx]
        targets = set(idx[nd.id] for nd in graph.get_target_nodes()
                      if nd.id in idx)

        if not entries or not targets:
            return self._fallback(graph)

        # ── DERIVARE PARAMETRI DIN GRAF ──────────────────
        diameter = graph.diameter_estimate()

        # n_spores: |entries| × ⌈√n⌉
        n_spores = len(entries) * max(1, math.isqrt(n) + 1)

        # decay_rate: 1/diameter
        decay_rate = 1.0 / max(diameter, 1)

        # biomass_init: media ponderilor nenule din adj
        edge_weights = adj[adj > 0]
        biomass_init = float(np.mean(edge_weights)) \
            if len(edge_weights) > 0 else 1.0

        # max_steps per hifă: diametrul grafului, minim 2.
        # Minim 2: o hifă cu un singur pas nu poate traversa
        # VULN → COMPROMISED → next, deci nu produce căi utile.
        # Pe grafuri cu diameter=1, forțăm 2 pași pt a permite
        # cel puțin o exploatare completă.
        max_steps = max(diameter, 2)

        # Prag numeric
        min_biomass = 1e-10

        # Convergență: toleranță relativă standard
        conv_tol = 1e-4

        # ── INIȚIALIZARE BIOMASĂ ─────────────────────────
        biomass = np.where(adj > 0, biomass_init, 0.0)
        total_biomass_target = biomass.sum()
        if total_biomass_target <= 0:
            total_biomass_target = 1.0

        prev_norm = np.linalg.norm(biomass, 'fro')

        # ── SIMULARE ─────────────────────────────────────
        for iteration in range(self.max_iterations):
            successful_paths = []
            successful_qualities = []
            failed_paths = []

            for _ in range(n_spores):
                path = self._grow_hypha(
                    random.choice(entries), targets,
                    biomass, adj, n, max_steps, min_biomass
                )
                if path and path[-1] in targets:
                    q = self._path_nutrients(path, adj)
                    successful_paths.append(path)
                    successful_qualities.append(q)
                elif path and len(path) > 1:
                    failed_paths.append(path)

            # Update biomasă
            biomass = self._update_biomass(
                biomass, successful_paths, successful_qualities,
                failed_paths, adj, decay_rate, min_biomass
            )

            # Conservare: normalizare la masa totală inițială
            current_total = biomass.sum()
            if current_total > 0:
                biomass = biomass * (total_biomass_target / current_total)

            # Convergență
            curr_norm = np.linalg.norm(biomass, 'fro')
            if prev_norm > 0:
                rel_change = abs(curr_norm - prev_norm) / prev_norm
                if rel_change < conv_tol:
                    break
            prev_norm = curr_norm

        # ── SCOR: biomasă finală prin nod ────────────────
        results = []
        for vuln in graph.get_vulnerability_nodes():
            if vuln.id not in idx:
                continue
            i = idx[vuln.id]
            total = np.sum(biomass[i, :]) + np.sum(biomass[:, i])
            results.append(RankingResult(
                node_id=vuln.id, cve_id=vuln.cve_id, host=vuln.host,
                score=total, epss=vuln.epss, cvss=vuln.cvss, rank=0
            ))

        results.sort(key=lambda r: r.score, reverse=True)
        for i, r in enumerate(results):
            r.rank = i + 1
        return results

    # ── Creștere hifă ──────────────────────────────────

    def _grow_hypha(self, start, targets, biomass, adj, n,
                    max_steps, min_biomass) -> List[int]:
        path = [start]
        visited = {start}
        current = start

        for _ in range(max_steps):
            if current in targets:
                break
            neighbors, weights = [], []
            for j in range(n):
                if j not in visited and adj[current, j] > 0:
                    neighbors.append(j)
                    
                    weights.append(
                        biomass[current, j] * adj[current, j] + min_biomass
                    )
            if not neighbors:
                break
            total = sum(weights)
            if total > 0:
                probs = [w / total for w in weights]
            else:
                probs = [1.0 / len(weights)] * len(weights)
            nxt = random.choices(neighbors, weights=probs, k=1)[0]
            path.append(nxt)
            visited.add(nxt)
            current = nxt
        return path

    

    def _path_nutrients(self, path, adj):
       
        if len(path) < 2:
            return 0.0
        q = 1.0
        for i in range(len(path) - 1):
            w = adj[path[i], path[i + 1]]
            if w <= 0:
                return 0.0
            q *= w
        return q

   

    def _update_biomass(self, biomass, success_paths, success_quals,
                        failed_paths, adj, decay_rate, min_biomass):
        """
        1. Decay global (lent, pe toate muchiile)
        2. Growth pe căi succes: += calitate_cale (nutrienți direct)
        3. Decay accelerat pe căi eșec (retragere activă)
        """
       
        biomass = biomass * (1.0 - decay_rate)

        
        for path, quality in zip(success_paths, success_quals):
            if len(path) >= 2 and quality > 0:
                for i in range(len(path) - 1):
                    biomass[path[i], path[i + 1]] += quality

        
        for path in failed_paths:
            if len(path) >= 2:
                for i in range(len(path) - 1):
                    biomass[path[i], path[i + 1]] *= (1.0 - decay_rate * 2)

        # Prag numeric + mască adj
        biomass = np.maximum(biomass, min_biomass) * (adj > 0)
        return biomass

   

    def _fallback(self, graph):
        results = [RankingResult(
            node_id=v.id, cve_id=v.cve_id, host=v.host,
            score=v.epss, epss=v.epss, cvss=v.cvss, rank=0
        ) for v in graph.get_vulnerability_nodes()]
        results.sort(key=lambda r: r.score, reverse=True)
        for i, r in enumerate(results):
            r.rank = i + 1
        return results
