"""
DSRD Baselines  Ranking-uri fără informație de graf.



Baseline-uri:
  EPSSOnlyRanker     score = EPSS
  CVSSOnlyRanker     score = CVSS / 10 (normalizat la [0,1])
  EPSSxCVSSRanker    score = EPSS x CVSS/10 (Expected Exploitation Value)
  RandomRanker       score = random (lower bound, averaged over N runs)


"""

import random as _random
from typing import List

from dsrd.models import RankingResult, NodeType
from dsrd.graph import AttackGraph


class EPSSOnlyRanker:
    """
    Baseline: sortează vulnerabilități strict după EPSS descrescător.

    Acesta este baseline-ul PRINCIPAL pentru RQ1 ("adaugă graful valoare?").
    """

    name = "epss_only"

    def rank(self, graph: AttackGraph) -> List[RankingResult]:
        results = []
        for vuln in graph.get_vulnerability_nodes():
            results.append(RankingResult(
                node_id=vuln.id,
                cve_id=vuln.cve_id,
                host=vuln.host,
                score=vuln.epss,
                epss=vuln.epss,
                cvss=vuln.cvss,
                rank=0,
            ))

        results.sort(key=lambda r: r.score, reverse=True)
        for i, r in enumerate(results):
            r.rank = i + 1
        return results


class CVSSOnlyRanker:
    """
    Baseline: sortează vulnerabilități strict după CVSS descrescător.

    

    Score normalizat la [0, 1] prin CVSS / 10.
    """

    name = "cvss_only"

    def rank(self, graph: AttackGraph) -> List[RankingResult]:
        results = []
        for vuln in graph.get_vulnerability_nodes():
            results.append(RankingResult(
                node_id=vuln.id,
                cve_id=vuln.cve_id,
                host=vuln.host,
                score=vuln.cvss / 10.0,
                epss=vuln.epss,
                cvss=vuln.cvss,
                rank=0,
            ))

        results.sort(key=lambda r: r.score, reverse=True)
        for i, r in enumerate(results):
            r.rank = i + 1
        return results


class EPSSxCVSSRanker:
    """
    Baseline: sortează după Expected Exploitation Value = EPSS x CVSS/10.

  

    Dacă ACO ≈ EPSSxCVSSRanker, atunci ACO nu face decât să re-sorteze
    după ponderea EXPLOIT, fără a folosi structura căilor de atac.
    """

    name = "epss_x_cvss"

    def rank(self, graph: AttackGraph) -> List[RankingResult]:
        results = []
        for vuln in graph.get_vulnerability_nodes():
            
            if vuln.cvss > 0:
                score = vuln.epss * (vuln.cvss / 10.0)
            else:
                score = vuln.epss
            results.append(RankingResult(
                node_id=vuln.id,
                cve_id=vuln.cve_id,
                host=vuln.host,
                score=score,
                epss=vuln.epss,
                cvss=vuln.cvss,
                rank=0,
            ))

        results.sort(key=lambda r: r.score, reverse=True)
        for i, r in enumerate(results):
            r.rank = i + 1
        return results


class RandomRanker:
    """
    Baseline: ordine aleatoare (lower bound).


    Pentru reproducibilitate, media pe N run-uri este disponibilă
    prin metoda rank_averaged().
    """

    name = "random"

    def __init__(self, seed: int = None):
       
        self.seed = seed

    def rank(self, graph: AttackGraph) -> List[RankingResult]:
        rng = _random.Random(self.seed)

        results = []
        for vuln in graph.get_vulnerability_nodes():
            results.append(RankingResult(
                node_id=vuln.id,
                cve_id=vuln.cve_id,
                host=vuln.host,
                score=rng.random(),
                epss=vuln.epss,
                cvss=vuln.cvss,
                rank=0,
            ))

        results.sort(key=lambda r: r.score, reverse=True)
        for i, r in enumerate(results):
            r.rank = i + 1
        return results

    def rank_averaged(self, graph: AttackGraph, n_runs: int = 30
                      ) -> List[RankingResult]:
        """
        
        """
        from collections import defaultdict

        rank_sums = defaultdict(float)
        score_sums = defaultdict(float)
        node_info = {}

        for run in range(n_runs):
            rng = _random.Random(
                (self.seed or 0) * 1000 + run
            )
            self_copy = RandomRanker(seed=rng.randint(0, 2**31))
            ranking = self_copy.rank(graph)
            for r in ranking:
                rank_sums[r.node_id] += r.rank
                score_sums[r.node_id] += r.score
                node_info[r.node_id] = (r.cve_id, r.host, r.epss, r.cvss)

        results = []
        for nid, (cve_id, host, epss, cvss) in node_info.items():
            results.append(RankingResult(
                node_id=nid,
                cve_id=cve_id,
                host=host,
                score=score_sums[nid] / n_runs,
                epss=epss,
                cvss=cvss,
                rank=0,
            ))

       
        avg_ranks = {nid: rank_sums[nid] / n_runs for nid in rank_sums}
        results.sort(key=lambda r: avg_ranks[r.node_id])
        for i, r in enumerate(results):
            r.rank = i + 1
        return results
