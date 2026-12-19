#!/usr/bin/env python3
"""

"""

import sys
import copy
import math
import logging
import numpy as np
from pathlib import Path
from typing import Dict, List, Tuple, Set
from collections import defaultdict, Counter

from dsrd.models import CVE, Topology, RankingResult, Node, Edge, EdgeType, NodeType
from dsrd.graph import GraphBuilder, AttackGraph
from dsrd.metrics import SERCalculator, PatchSimulator
from dsrd.topologies import TopologyLoader
from cve_parser import CVEProvider

log = logging.getLogger("dsrd.category_b")
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s',
                    datefmt='%H:%M:%S')




def _build_nx_graph(graph: AttackGraph):
    
    adj = defaultdict(list)
    for e in graph.edges:
        adj[e.source].append((e.target, e.weight, e.edge_type))
        adj[e.target].append((e.source, e.weight, e.edge_type))  # undirected
    return adj


def _bfs_shortest_paths(adj, source, nodes):
    
    from collections import deque
    dist = {source: 0}
    count = {source: 1}  
    queue = deque([source])
    while queue:
        u = queue.popleft()
        for v, w, etype in adj.get(u, []):
            if v not in dist:
                dist[v] = dist[u] + 1
                count[v] = count[u]
                queue.append(v)
            elif dist[v] == dist[u] + 1:
                count[v] += count[u]
    return dist, count


def betweenness_ranking(graph: AttackGraph) -> List[RankingResult]:
    
    adj = _build_nx_graph(graph)
    entries = [n.id for n in graph.get_entry_nodes()]
    targets = {n.id for n in graph.get_target_nodes()}
    vulns = [n for n in graph.nodes.values() if n.node_type == NodeType.VULNERABILITY]
    all_nodes = set(graph.nodes.keys())

    
    node_betweenness = Counter()

    for entry in entries:
        
        dist_fwd, count_fwd = _bfs_shortest_paths(adj, entry, all_nodes)

        for target_id in targets:
            if target_id not in dist_fwd:
                continue
           
            dist_bwd, count_bwd = _bfs_shortest_paths(adj, target_id, all_nodes)

            total_sp = count_fwd.get(target_id, 0)
            if total_sp == 0:
                continue
            sp_len = dist_fwd[target_id]

            
            for node_id in all_nodes:
                if node_id in (entry, target_id):
                    continue
                d_fwd = dist_fwd.get(node_id, float('inf'))
                d_bwd = dist_bwd.get(node_id, float('inf'))
                if d_fwd + d_bwd == sp_len:
                    paths_through = count_fwd.get(node_id, 0) * count_bwd.get(node_id, 0)
                    node_betweenness[node_id] += paths_through / total_sp

    
    results = []
    for v in vulns:
        score = node_betweenness.get(v.id, 0.0)
        results.append(RankingResult(
            node_id=v.id, cve_id=v.cve_id, host=v.host,
            score=score, epss=v.epss, cvss=v.cvss
        ))
    results.sort(key=lambda r: r.score, reverse=True)
    for i, r in enumerate(results):
        r.rank = i + 1
    return results


def degree_centrality_ranking(graph: AttackGraph) -> List[RankingResult]:
   
    vulns = [n for n in graph.nodes.values() if n.node_type == NodeType.VULNERABILITY]
    node_degree = Counter()
    for e in graph.edges:
        node_degree[e.source] += e.weight
        node_degree[e.target] += e.weight

    results = []
    for v in vulns:
        score = node_degree.get(v.id, 0.0)
        results.append(RankingResult(
            node_id=v.id, cve_id=v.cve_id, host=v.host,
            score=score, epss=v.epss, cvss=v.cvss
        ))
    results.sort(key=lambda r: r.score, reverse=True)
    for i, r in enumerate(results):
        r.rank = i + 1
    return results


def path_count_ranking(graph: AttackGraph) -> List[RankingResult]:
   
    adj = _build_nx_graph(graph)
    entries = [n.id for n in graph.get_entry_nodes()]
    targets = {n.id for n in graph.get_target_nodes()}
    vulns = [n for n in graph.nodes.values() if n.node_type == NodeType.VULNERABILITY]
    all_nodes = set(graph.nodes.keys())

    
    vuln_pair_count = Counter()

    for entry in entries:
        dist_fwd, _ = _bfs_shortest_paths(adj, entry, all_nodes)
        for target_id in targets:
            if target_id not in dist_fwd:
                continue
            dist_bwd, _ = _bfs_shortest_paths(adj, target_id, all_nodes)
            sp_len = dist_fwd[target_id]
            for v in vulns:
                d_fwd = dist_fwd.get(v.id, float('inf'))
                d_bwd = dist_bwd.get(v.id, float('inf'))
                if d_fwd + d_bwd == sp_len:
                    vuln_pair_count[v.id] += 1

    results = []
    for v in vulns:
        score = vuln_pair_count.get(v.id, 0)
        results.append(RankingResult(
            node_id=v.id, cve_id=v.cve_id, host=v.host,
            score=float(score), epss=v.epss, cvss=v.cvss
        ))
    results.sort(key=lambda r: r.score, reverse=True)
    for i, r in enumerate(results):
        r.rank = i + 1
    return results



def run_ablation_no_version_filter(topology: Topology, cve_provider: CVEProvider,
                                   builder: GraphBuilder, calculator: SERCalculator,
                                   simulator: PatchSimulator, algorithms: Dict) -> Dict:
    
    # Deep copy topology and strip image tags to disable version filtering
    topo_nofilter = copy.deepcopy(topology)
    for comp in topo_nofilter.components.values():
        comp.image = ""  

    
    saved_cache = dict(cve_provider._search_cache)
    cve_provider._search_cache.clear()

    try:
        
        cve_lookup_nofilter = cve_provider.get_lookup(topo_nofilter)
        graph_nofilter = builder.build(topo_nofilter, cve_lookup_nofilter)
    finally:
        
        cve_provider._search_cache.update(saved_cache)

    log.info(f"      Ablation no-filter: {graph_nofilter.n_vulnerabilities} vulns")

    if graph_nofilter.n_vulnerabilities < 2:
        return {'vulns': graph_nofilter.n_vulnerabilities, 'deltas': {}, 'error': 'too few vulns'}

    # Run all algorithms on unfiltered graph
    unfiltered_orderings = {}
    for name, algo in algorithms.items():
        try:
            unfiltered_orderings[name] = algo.rank(graph_nofilter)
        except Exception as e:
            log.warning(f"      Ablation {name} failed: {e}")
    unfiltered_orderings['EPSS-only'] = epss_ordering(graph_nofilter)

    curves = simulator.compare_orderings(graph_nofilter, unfiltered_orderings, max_patches=10)
    deltas = {n: c[-1]['delta'] if c else 0.0 for n, c in curves.items()}

    return {
        'vulns': graph_nofilter.n_vulnerabilities,
        'deltas': deltas,
    }


# =============================================================================
# 3. ALTERNATIVE WEIGHT MAPPINGS
# =============================================================================

def remap_edge_weights(graph: AttackGraph, mapping: str) -> AttackGraph:
   
    modified = AttackGraph()
    for node in graph.nodes.values():
        modified.add_node(node)

    
    exploit_weights = [e.weight for e in graph.edges if e.edge_type == EdgeType.EXPLOIT]

    if mapping == 'logit':
        
        logit_vals = []
        for w in exploit_weights:
            clamped = max(0.001, min(0.999, w))
            logit_vals.append(math.log(clamped / (1 - clamped)))
        if logit_vals:
            lo, hi = min(logit_vals), max(logit_vals)
            rng = hi - lo if hi > lo else 1.0
        else:
            lo, rng = 0, 1

    elif mapping == 'percentile':
        sorted_w = sorted(exploit_weights)
        rank_map = {}
        for i, w in enumerate(sorted_w):
            if w not in rank_map:
                rank_map[w] = (i + 1) / len(sorted_w)

    for edge in graph.edges:
        if edge.edge_type != EdgeType.EXPLOIT:
            modified.add_edge(edge)
            continue

        w = edge.weight
        if mapping == 'epss':
            new_w = w
        elif mapping == 'logit':
            clamped = max(0.001, min(0.999, w))
            logit_v = math.log(clamped / (1 - clamped))
            new_w = max(0.01, (logit_v - lo) / rng)
        elif mapping == 'percentile':
            new_w = max(0.01, rank_map.get(w, 0.5))
        elif mapping == 'binary':
            new_w = 1.0 if w > 0.1 else 0.01
        else:
            new_w = w

        new_edge = Edge(
            source=edge.source, target=edge.target,
            edge_type=edge.edge_type, weight=new_w
        )
        modified.add_edge(new_edge)

    return modified


def weight_mapping_analysis(graph: AttackGraph, algorithms: Dict, calculator: SERCalculator,
                            mappings=('epss', 'logit', 'percentile', 'binary')) -> Dict:
    """
    Runs ALL algorithms on each weight mapping.
    Returns rankings + Kendall τ between each pair of mappings (using Greedy).
    """
    try:
        from scipy.stats import kendalltau
    except ImportError:
        def kendalltau(x, y):
            n = len(x)
            conc = disc = 0
            for i in range(n):
                for j in range(i+1, n):
                    if (x[i]-x[j])*(y[i]-y[j]) > 0: conc += 1
                    elif (x[i]-x[j])*(y[i]-y[j]) < 0: disc += 1
            d = n*(n-1)/2
            return ((conc-disc)/d if d > 0 else 0), 0.0

    greedy = algorithms['Greedy']
    greedy_rankings = {}
    all_deltas = {}  

    for m in mappings:
        remapped = remap_edge_weights(graph, m)

        # Run all algorithms on remapped graph
        m_orderings = {}
        for name, algo in algorithms.items():
            try:
                m_orderings[name] = algo.rank(remapped)
            except:
                pass
        m_orderings['EPSS-only'] = epss_ordering(remapped)

        greedy_rankings[m] = [r.node_id for r in m_orderings.get('Greedy', [])]

       
        sim = PatchSimulator(calculator)
        curves = sim.compare_orderings(graph, m_orderings, max_patches=10)
        all_deltas[m] = {n: c[-1]['delta'] if c else 0.0 for n, c in curves.items()}

    
    tau_matrix = {}
    mapping_list = list(mappings)
    for i, m1 in enumerate(mapping_list):
        for m2 in mapping_list[i+1:]:
            r1, r2 = greedy_rankings[m1], greedy_rankings[m2]
            common = sorted(set(r1) & set(r2))
            if len(common) < 5:
                tau_matrix[(m1, m2)] = (float('nan'), 0)
                continue
            rank1 = [r1.index(v) for v in common]
            rank2 = [r2.index(v) for v in common]
            tau, p = kendalltau(rank1, rank2)
            tau_matrix[(m1, m2)] = (tau, p)

    return {
        'greedy_rankings': greedy_rankings,
        'deltas': all_deltas,
        'tau_matrix': tau_matrix,
    }


# =============================================================================
# 4. TARGET-ADJACENT BIAS TEST
# =============================================================================

def target_adjacent_test(graph: AttackGraph, orderings: Dict[str, List[RankingResult]]) -> Dict:
   
    targets = {n.id for n in graph.nodes.values() if n.node_type == NodeType.TARGET}

    # Build adjacency
    adj = defaultdict(set)
    for e in graph.edges:
        adj[e.source].add(e.target)
        adj[e.target].add(e.source)

   
    target_adjacent = set()
    for t in targets:
        target_adjacent.add(t)
        for n1 in adj[t]:
            target_adjacent.add(n1)
            for n2 in adj[n1]:
                target_adjacent.add(n2)

    
    vulns = [n for n in graph.nodes.values() if n.node_type == NodeType.VULNERABILITY]
    total_vulns = len(vulns)
    total_adjacent = sum(1 for v in vulns if v.id in target_adjacent)
    base_rate = total_adjacent / total_vulns if total_vulns > 0 else 0

    results = {
        'total_vulns': total_vulns,
        'target_adjacent_vulns': total_adjacent,
        'base_rate': base_rate,
        'algorithms': {}
    }

    for algo_name, ranking in orderings.items():
        for k in [1, 5, 10]:
            top_k = ranking[:k]
            adj_count = sum(1 for r in top_k if r.node_id in target_adjacent)
            results['algorithms'].setdefault(algo_name, {})[f'top{k}_adjacent'] = adj_count
            results['algorithms'][algo_name][f'top{k}_fraction'] = adj_count / k if k > 0 else 0

    return results




def get_algorithms():
    from dsrd.aco import ACORanker
    from dsrd.physarum import PhysarumRanker
    from dsrd.fungal import FungalRanker
    from dsrd.greedy import GreedyRanker
    return {
        'ACO': ACORanker(),
        'Physarum': PhysarumRanker(),
        'Fungal': FungalRanker(),
        'Greedy': GreedyRanker(),
    }


def epss_ordering(graph):
    vulns = [n for n in graph.nodes.values() if n.node_type == NodeType.VULNERABILITY]
    vulns.sort(key=lambda n: n.epss, reverse=True)
    return [RankingResult(node_id=n.id, cve_id=n.cve_id, host=n.host,
                          score=n.epss, epss=n.epss, cvss=n.cvss, rank=i+1)
            for i, n in enumerate(vulns)]


def main():
    topo_dir = Path("test_topologies")
    if len(sys.argv) > 1:
        files = [Path(f) for f in sys.argv[1:]]
    else:
        files = sorted(topo_dir.glob("*"))
        files = [f for f in files if f.suffix in ('.yaml', '.yml', '.gns3', '.json')]

    cve_provider = CVEProvider()
    calculator = SERCalculator()
    simulator = PatchSimulator(calculator)
    builder = GraphBuilder(max_cves=20, use_expected_value=True)
    algorithms = get_algorithms()

    
    print("CATEGORY B VALIDATION")
   

    all_baseline_results = []
    all_ablation_results = []
    all_weight_results = []
    all_bias_results = []

    for filepath in files:
        print(f"\n{'='*80}")
        print(f"  {filepath.name}")
        print(f"{'='*80}")

        try:
            topology = TopologyLoader.load(str(filepath))
        except Exception as e:
            log.warning(f"  Skip {filepath.name}: {e}")
            continue

        if not topology.entry_points or not topology.targets:
            log.info(f"  Skip {filepath.name}: no entries or targets")
            continue

        cve_lookup = cve_provider.get_lookup(topology)
        graph = builder.build(topology, cve_lookup)

        if graph.n_vulnerabilities < 5:
            log.info(f"  Skip {filepath.name}: only {graph.n_vulnerabilities} vulns")
            continue

        log.info(f"  Graph: {len(graph.nodes)} nodes, {len(graph.edges)} edges, "
                 f"{graph.n_vulnerabilities} vulns")

        # Get orderings for all algorithms
        orderings = {}
        for name, algo in algorithms.items():
            try:
                orderings[name] = algo.rank(graph)
            except Exception as e:
                log.warning(f"    {name} failed: {e}")
        orderings['EPSS-only'] = epss_ordering(graph)

        # ─── ANALYSIS 1: TOPOLOGY-AWARE BASELINES ───
        print(f"\n  ┌── TOPOLOGY-AWARE BASELINES")
        try:
            btwn_ranking = betweenness_ranking(graph)
            deg_ranking = degree_centrality_ranking(graph)
            path_ranking = path_count_ranking(graph)

            baseline_orderings = dict(orderings)  # copy all algo orderings
            baseline_orderings['Betweenness'] = btwn_ranking
            baseline_orderings['PathCount'] = path_ranking
            baseline_orderings['Degree'] = deg_ranking

            # Compute Δ@10 for each baseline
            curves = simulator.compare_orderings(graph, baseline_orderings, max_patches=10)
            # Display order: graph-aware first, then structural baselines, then EPSS
            display_order = [n for n in ['Greedy', 'Physarum', 'ACO', 'Fungal',
                             'Betweenness', 'PathCount', 'Degree', 'EPSS-only']
                             if n in curves]
            print(f"  │  {'Algorithm':<15} {'Δ@10×10³':>10}  {'Top-1 CVE':<25}")
            print(f"  │  {'─'*55}")
            best_delta = max(c[-1]['delta']*1000 for c in curves.values() if c)
            for name in display_order:
                curve = curves.get(name, [])
                delta = curve[-1]['delta'] * 1000 if curve else 0.0
                ranking = baseline_orderings[name]
                top1 = ranking[0].cve_id if ranking else 'N/A'
                marker = " ◀" if delta == best_delta and delta > 0 else ""
                print(f"  │  {name:<15} {delta:>10.2f}  {top1:<25}{marker}")

            all_baseline_results.append({
                'topology': filepath.name,
                'curves': {n: c[-1]['delta']*1000 if c else 0 for n, c in curves.items()},
            })
        except Exception as e:
            print(f"  │  ERROR: {e}")
            import traceback; traceback.print_exc()
        print(f"  └──")

        
        print(f"\n  ┌── ABLATION: VERSION FILTER")
        try:
            
            curves_with = simulator.compare_orderings(graph, orderings, max_patches=10)

            
            abl = run_ablation_no_version_filter(
                topology, cve_provider, builder, calculator, simulator, algorithms)

            print(f"  │  {'':15} {'WITH filter':>20} {'WITHOUT filter':>20}")
            print(f"  │  {'':15} {'vulns':>8} {'Δ@10×10³':>10}  {'vulns':>8} {'Δ@10×10³':>10}")
            print(f"  │  {'─'*65}")
            for algo_name in ['Greedy', 'Physarum', 'ACO', 'Fungal', 'EPSS-only']:
                cw = curves_with.get(algo_name, [])
                dw = cw[-1]['delta'] * 1000 if cw else 0.0
                dwo = abl['deltas'].get(algo_name, 0) * 1000
                print(f"  │  {algo_name:<15} {graph.n_vulnerabilities:>8} {dw:>10.2f}  "
                      f"{abl['vulns']:>8} {dwo:>10.2f}")

            all_ablation_results.append({
                'topology': filepath.name,
                'vulns_with': graph.n_vulnerabilities,
                'vulns_without': abl['vulns'],
                'deltas_with': {n: c[-1]['delta']*1000 if c else 0 for n, c in curves_with.items()},
                'deltas_without': {n: d*1000 for n, d in abl['deltas'].items()},
            })
        except Exception as e:
            print(f"  │  ERROR: {e}")
            import traceback; traceback.print_exc()
        print(f"  └──")

        
        print(f"\n  ┌── WEIGHT MAPPINGS (epss, logit, percentile, binary)")
        try:
            wm = weight_mapping_analysis(graph, algorithms, calculator)

            
            algo_names = ['Greedy', 'Physarum', 'ACO', 'Fungal', 'EPSS-only']
            print(f"  │  {'Mapping':<12}", end="")
            for a in algo_names:
                print(f" {a[:8]:>8}", end="")
            print()
            print(f"  │  {'─'*60}")
            for m in ['epss', 'logit', 'percentile', 'binary']:
                print(f"  │  {m:<12}", end="")
                for a in algo_names:
                    d = wm['deltas'].get(m, {}).get(a, 0) * 1000
                    print(f" {d:>8.2f}", end="")
                print()

            print(f"  │")
            print(f"  │  Kendall τ between Greedy rankings (weight mappings):")
            for (m1, m2), (tau, p) in wm['tau_matrix'].items():
                stable = "✅" if abs(tau) > 0.7 else "⚠️"
                print(f"  │    {m1} vs {m2}: τ={tau:.3f} {stable}")

            all_weight_results.append({
                'topology': filepath.name,
                'deltas': wm['deltas'],
                'tau_matrix': wm['tau_matrix'],
            })
        except Exception as e:
            print(f"  │  ERROR: {e}")
            import traceback; traceback.print_exc()
        print(f"  └──")

       
        print(f"\n  ┌── TARGET-ADJACENT BIAS TEST")
        try:
            bias = target_adjacent_test(graph, orderings)
            br = bias['base_rate']
            print(f"  │  Base rate: {bias['target_adjacent_vulns']}/{bias['total_vulns']} "
                  f"vulns are target-adjacent ({br*100:.1f}%)")
            print(f"  │")
            print(f"  │  {'Algorithm':<15} {'Top-1':>6} {'Top-5':>6} {'Top-10':>6}")
            print(f"  │  {'─'*40}")
            for algo, data in bias['algorithms'].items():
                t1 = f"{data['top1_fraction']*100:.0f}%"
                t5 = f"{data['top5_fraction']*100:.0f}%"
                t10 = f"{data['top10_fraction']*100:.0f}%"
                print(f"  │  {algo:<15} {t1:>6} {t5:>6} {t10:>6}")

            is_biased = any(
                d.get('top1_fraction', 0) > br * 2
                for d in bias['algorithms'].values()
            )
            if is_biased:
                print(f"  │  ⚠️  Top-1 selections show target-adjacent concentration "
                      f"above 2× base rate")
            else:
                print(f"  │  ✅ No disproportionate target-adjacent bias detected")

            all_bias_results.append({
                'topology': filepath.name,
                'bias': bias,
            })
        except Exception as e:
            print(f"  │  ERROR: {e}")
            import traceback; traceback.print_exc()
        print(f"  └──")

    

   
    if all_baseline_results:
        algos = ['Greedy', 'Physarum', 'ACO', 'Fungal', 'Betweenness', 'PathCount', 'Degree', 'EPSS-only']
        header = f"  {'Topology':<35}"
        for a in algos:
            header += f" {a[:7]:>8}"
        print(header)
        print(f"  {'─' * (35 + 9*len(algos))}")
        for r in all_baseline_results:
            line = f"  {r['topology']:<35}"
            for a in algos:
                d = r['curves'].get(a, 0)
                line += f" {d:>8.2f}"
            print(line)

    
    print("\n  ABLATION — VERSION FILTER (Greedy Δ@10×10³):")
    if all_ablation_results:
        algos = ['Greedy', 'Physarum', 'ACO', 'Fungal', 'EPSS-only']
        print(f"  {'Topology':<35} {'Vulns':>6}→{'':>5}", end="")
        for a in algos:
            print(f" {a[:7]+' Δ':>10}", end="")
        print()
        print(f"  {'─' * (48 + 11*len(algos))}")
        for r in all_ablation_results:
            line = f"  {r['topology']:<35} {r['vulns_with']:>5}→{r['vulns_without']:>5}"
            for a in algos:
                dw = r['deltas_with'].get(a, 0)
                dwo = r['deltas_without'].get(a, 0)
                line += f"  {dw:>4.1f}/{dwo:<4.1f}"
            print(line)

    
    print("\n  WEIGHT MAPPINGS — Greedy Δ@10x10³:")
    if all_weight_results:
        print(f"  {'Topology':<35} {'epss':>8} {'logit':>8} {'pctile':>8} {'binary':>8}")
        print(f"  {'─'*67}")
        for r in all_weight_results:
            line = f"  {r['topology']:<35}"
            for m in ['epss', 'logit', 'percentile', 'binary']:
                d = r['deltas'].get(m, {}).get('Greedy', 0) * 1000
                line += f" {d:>8.2f}"
            print(line)

    # Bias summary
    print("\n  TARGET-ADJACENT BIAS (top-1 fraction):")
    if all_bias_results:
        algos = ['Greedy', 'Physarum', 'ACO', 'Fungal', 'EPSS-only']
        header = f"  {'Topology':<35} {'Base':>6}"
        for a in algos:
            header += f" {a[:7]:>8}"
        print(header)
        print(f"  {'─' * (42 + 9*len(algos))}")
        for r in all_bias_results:
            br = r['bias']['base_rate']
            line = f"  {r['topology']:<35} {br*100:>5.1f}%"
            for a in algos:
                t1 = r['bias']['algorithms'].get(a, {}).get('top1_fraction', 0)
                line += f" {t1*100:>7.0f}%"
            print(line)

    print()


if __name__ == "__main__":
    main()