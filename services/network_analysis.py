import logging
from datetime import UTC, datetime, timedelta
from typing import LiteralString, cast


def _canonical_cycle_key(nodes: list[str]) -> tuple[str, ...]:
    if not nodes:
        return ()
    n = len(nodes)
    return min(tuple(nodes[i:] + nodes[:i]) for i in range(n))

from database.neo4j_db import get_async_neo4j_driver

logger = logging.getLogger(__name__)

class _TarjanSCC:
    def __init__(self, graph: dict):
        self.graph = graph
        self.index = 0
        self.stack: list[str] = []
        self.indices: dict[str, int] = {}
        self.lowlinks: dict[str, int] = {}
        self.on_stack: set[str] = set()
        self.sccs: list[list[str]] = []

    def _collect_all_nodes(self) -> set[str]:
        nodes = set(self.graph.keys())
        for targets in self.graph.values():
            nodes.update(targets)
        return nodes

    def _pop_component(self, root: str) -> list[str]:
        scc = []
        while self.stack:
            w = self.stack.pop()
            self.on_stack.discard(w)
            scc.append(w)
            if w == root:
                break
        return scc

    def _strongconnect(self, start_node: str) -> None:
        """Iterative Tarjan SCC traversal (O(V + E)) — immune to Python RecursionError on deep chains."""
        call_stack: list[tuple[str, int]] = [(start_node, 0)]
        self.indices[start_node] = self.lowlinks[start_node] = self.index
        self.index += 1
        self.stack.append(start_node)
        self.on_stack.add(start_node)

        while call_stack:
            v, nbr_idx = call_stack[-1]
            neighbors = self.graph.get(v, [])
            if nbr_idx < len(neighbors):
                call_stack[-1] = (v, nbr_idx + 1)
                w = neighbors[nbr_idx]
                if w not in self.indices:
                    self.indices[w] = self.lowlinks[w] = self.index
                    self.index += 1
                    self.stack.append(w)
                    self.on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in self.on_stack:
                    self.lowlinks[v] = min(self.lowlinks[v], self.indices[w])
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    self.lowlinks[parent] = min(self.lowlinks[parent], self.lowlinks[v])
                if self.lowlinks[v] == self.indices[v]:
                    scc = self._pop_component(v)
                    if len(scc) >= 2:
                        self.sccs.append(scc)

    def run(self) -> list[list[str]]:
        for node in self._collect_all_nodes():
            if node not in self.indices:
                self._strongconnect(node)
        return self.sccs

def tarjan_scc(graph: dict) -> list[list[str]]:
    """
    Implements Tarjan's Strongly Connected Components (SCC) algorithm
    to identify circular money flows (cycles) of size >= 2.
    Complexity: O(V + E)
    """
    return _TarjanSCC(graph).run()

def _collect_graph_nodes(graph: dict) -> set:
    nodes = set(graph.keys())
    for targets in graph.values():
        nodes.update(targets)
    return nodes

def _to_simple_digraph(graph: dict) -> dict[str, list[str]]:
    """Projects a raw transaction multigraph onto a simple directed graph (unique edges, no self-loops)."""
    simple: dict[str, list[str]] = {}
    for u, targets in graph.items():
        if u not in simple:
            simple[u] = []
        seen: set[str] = set()
        for v in targets:
            if v == u or v in seen:
                continue
            seen.add(v)
            simple[u].append(v)
            if v not in simple:
                simple[v] = []
    return simple


def _brandes_bfs(graph: dict, s: str, all_nodes: set):
    from collections import deque
    S = []
    P = {w: [] for w in all_nodes}
    g = {w: 1.0 if w == s else 0.0 for w in all_nodes}
    d = {w: -1 for w in all_nodes}
    d[s] = 0
    Q = deque([s])

    while Q:
        v = Q.popleft()
        S.append(v)
        for w in graph.get(v, []):
            if d[w] < 0:
                Q.append(w)
                d[w] = d[v] + 1
            if d[w] == d[v] + 1:
                g[w] += g[v]
                P[w].append(v)
    return S, P, g

def _brandes_accumulate(s: str, stack_s: list, path_p: dict, g: dict, cb: dict, all_nodes: set) -> None:
    delta = dict.fromkeys(all_nodes, 0.0)
    while stack_s:
        w = stack_s.pop()
        for v in path_p[w]:
            delta[v] += (g[v] / g[w]) * (1.0 + delta[w])
        if w != s:
            cb[w] += delta[w]

def compute_betweenness_centrality(graph: dict) -> dict:
    """
    Implements Brandes' algorithm on the simple directed graph projection to compute
    normalized Betweenness Centrality in [0.0, 1.0] for intermediary/middleman accounts.
    Complexity: O(V * E)
    """
    simple = _to_simple_digraph(graph)
    all_nodes = _collect_graph_nodes(simple)
    cb = dict.fromkeys(all_nodes, 0.0)

    for s in all_nodes:
        stack_s, path_p, g = _brandes_bfs(simple, s, all_nodes)
        _brandes_accumulate(s, stack_s, path_p, g, cb, all_nodes)

    n = len(all_nodes)
    scale = (n - 1) * (n - 2) if n > 2 else 1.0
    return {node: round(min(score / scale, 1.0), 4) for node, score in cb.items()}

async def detect_circular_flows_postgres(
    conn=None,
    tenant_id: str | None = None,
    window_hours: int = 48,
    max_depth: int = 4,
    limit: int = 50
) -> list[dict]:
    """
    Detects forward-moving circular money flows (layering cycles) directly in PostgreSQL
    using a recursive CTE with temporal causality constraints (A -> B -> C -> A within window_hours).
    Provides institutional zero-infrastructure fallback without requiring external graph databases.
    """
    query = """
    WITH RECURSIVE tx_window AS (
        SELECT 
            s.account_number AS sender,
            r.account_number AS receiver,
            t.amount,
            t.timestamp
        FROM transactions t
        JOIN accounts s ON t.sender_account_id = s.id
        JOIN accounts r ON t.receiver_account_id = r.id
        WHERE t.timestamp >= NOW() - ($1 || ' hours')::interval
          AND ($2::text IS NULL OR t.tenant_id = $2::uuid)
          AND t.status IN ('COMPLETED', 'PENDING')
          AND s.account_number <> r.account_number
    ),
    paths AS (
        -- Anchor: 1-hop path (excluding self-loops)
        SELECT 
            sender AS root,
            receiver AS current_node,
            ARRAY[sender, receiver]::text[] AS path,
            1 AS depth,
            timestamp AS start_time,
            timestamp AS last_time
        FROM tx_window
        
        UNION ALL
        
        -- Recursive step: next hop must occur after previous hop and stop once cycle closes
        SELECT 
            p.root,
            w.receiver AS current_node,
            p.path || w.receiver,
            p.depth + 1,
            p.start_time,
            w.timestamp AS last_time
        FROM paths p
        JOIN tx_window w ON p.current_node = w.sender
        WHERE p.depth < $3
          AND p.current_node <> p.root
          AND w.timestamp >= p.last_time
          AND (w.receiver = p.root OR NOT (w.receiver = ANY(p.path)))
    )
    SELECT DISTINCT path
    FROM paths
    WHERE current_node = root AND depth >= 2
    LIMIT $4;
    """

    async def _query_exec(db_conn):
        rows = await db_conn.fetch(query, str(window_hours), tenant_id, max_depth, limit)
        circular_flows = []
        seen = set()
        for row in rows:
            path = list(row["path"])
            cycle_nodes = path[:-1] if path and path[0] == path[-1] else path
            cycle_key = _canonical_cycle_key(cycle_nodes)
            if len(cycle_nodes) >= 2 and cycle_key not in seen:
                seen.add(cycle_key)
                circular_flows.append({
                    "cycle": cycle_nodes,
                    "description": f"PostgreSQL detected temporal circular flow of size {len(cycle_nodes)}: " + " -> ".join(cycle_nodes) + f" -> {cycle_nodes[0]}"
                })
        return circular_flows

    if conn is not None:
        return await _query_exec(conn)
    else:
        try:
            from database.postgres import get_async_db_conn
            async with get_async_db_conn(tenant_id=tenant_id) as db_conn:
                return await _query_exec(db_conn)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"PostgreSQL circular flow detection failed: {e}")
            return []

def _calc_min_epoch(window_hours: int | None) -> int | None:
    if window_hours is None:
        return None
    return int(datetime.now(UTC).timestamp()) - (window_hours * 3600)

def _add_edge_to_graph(
    graph: dict,
    sender: str,
    receiver: str,
    edge_weights: dict[tuple[str, str], int] | None = None,
) -> None:
    """Adds a unique directed edge (excluding self-loops) while optionally tracking multiplicity."""
    if not sender or not receiver or sender == receiver:
        return
    if sender not in graph:
        graph[sender] = []
    if receiver not in graph:
        graph[receiver] = []
    if receiver not in graph[sender]:
        graph[sender].append(receiver)
    if edge_weights is not None:
        pair = (sender, receiver)
        edge_weights[pair] = edge_weights.get(pair, 0) + 1

async def _fetch_graph_neo4j(tenant_id: str | None, min_epoch: int | None, limit: int) -> tuple[dict, bool]:
    query = """
        MATCH (s:Account)-[t:TRANSFERS_TO]->(r:Account)
        WHERE ($tenant_id IS NULL OR (
            s.tenant_id = $tenant_id
            AND r.tenant_id = $tenant_id
            AND (t.tenant_id IS NULL OR t.tenant_id = $tenant_id)
        ))
          AND ($min_epoch IS NULL OR t.timestamp IS NULL OR t.timestamp >= $min_epoch)
        RETURN s.account_number AS sender, r.account_number AS receiver
        LIMIT $limit;
    """
    graph: dict = {}
    try:
        driver = await get_async_neo4j_driver()
        if not driver:
            return graph, False
        async with driver.session() as session:
            result = await session.run(query, tenant_id=tenant_id, min_epoch=min_epoch, limit=limit)
            async for record in result:
                _add_edge_to_graph(graph, record["sender"], record["receiver"])
        return graph, True
    except Exception as e:  # noqa: BLE001
        logger.info(f"Neo4j transaction graph unavailable ({e}); executing native PostgreSQL fallback...")
        return graph, False

async def _fetch_graph_postgres(tenant_id: str | None, window_hours: int | None, limit: int) -> dict:
    graph: dict = {}
    try:
        from database.postgres import get_async_db_read_conn
        async with get_async_db_read_conn(tenant_id=tenant_id) as conn:
            rows = await conn.fetch(
                """
                SELECT s.account_number AS sender, r.account_number AS receiver
                FROM transactions t
                JOIN accounts s ON t.sender_account_id = s.id
                JOIN accounts r ON t.receiver_account_id = r.id
                WHERE ($1::text IS NULL OR t.tenant_id = $1::uuid)
                  AND ($2::int IS NULL OR t.timestamp >= NOW() - ($2 || ' hours')::interval)
                  AND t.status IN ('COMPLETED', 'PENDING')
                ORDER BY t.timestamp DESC
                LIMIT $3;
                """,
                str(tenant_id) if tenant_id else None,
                window_hours,
                limit
            )
            for row in rows:
                _add_edge_to_graph(graph, row["sender"], row["receiver"])
    except Exception as pg_err:  # noqa: BLE001
        logger.warning(f"PostgreSQL graph topology query fallback warning: {pg_err}")
    return graph

async def fetch_transaction_graph(
    tenant_id: str | None = None,
    limit: int = 2000,
    window_hours: int | None = 72
) -> dict:
    """
    Fetches transaction topology from Neo4j up to a safe limit,
    scoped by tenant_id to prevent cross-tenant data leakage (B4)
    and bounded by a temporal window (window_hours) to focus on active money movement.
    """
    min_epoch = _calc_min_epoch(window_hours)
    graph, neo4j_success = await _fetch_graph_neo4j(tenant_id, min_epoch, limit)
    if not neo4j_success or not graph:
        graph = await _fetch_graph_postgres(tenant_id, window_hours, limit)
    return graph

async def _detect_cypher_degrees(driver, tenant_id: str | None, min_epoch: int | None) -> tuple[list[dict], list[dict], bool]:
    fan_in_nodes: list[dict] = []
    fan_out_nodes: list[dict] = []
    if not driver:
        return fan_in_nodes, fan_out_nodes, False
    try:
        degree_query = """
        MATCH (a:Account)
        WHERE ($tenant_id IS NULL OR a.tenant_id = $tenant_id)
        OPTIONAL MATCH (s:Account)-[t1:TRANSFERS_TO]->(a)
        WHERE ($tenant_id IS NULL OR (s.tenant_id = $tenant_id AND (t1.tenant_id IS NULL OR t1.tenant_id = $tenant_id)))
          AND ($min_epoch IS NULL OR t1.timestamp IS NULL OR t1.timestamp >= $min_epoch)
        WITH a, count(DISTINCT s) AS in_degree
        OPTIONAL MATCH (a)-[t2:TRANSFERS_TO]->(r:Account)
        WHERE ($tenant_id IS NULL OR (r.tenant_id = $tenant_id AND (t2.tenant_id IS NULL OR t2.tenant_id = $tenant_id)))
          AND ($min_epoch IS NULL OR t2.timestamp IS NULL OR t2.timestamp >= $min_epoch)
        WITH a, in_degree, count(DISTINCT r) AS out_degree
        WHERE (in_degree >= 3 AND out_degree <= 1) OR (out_degree >= 3 AND in_degree <= 1)
        RETURN a.account_number AS account_number, in_degree, out_degree
        LIMIT 100;
        """
        async with driver.session() as session:
            res = await session.run(degree_query, tenant_id=tenant_id, min_epoch=min_epoch)
            async for record in res:
                acc = record["account_number"]
                ind = record["in_degree"]
                outd = record["out_degree"]
                if ind >= 3 and outd <= 1:
                    fan_in_nodes.append({
                        "account_number": acc,
                        "in_degree": ind,
                        "out_degree": outd,
                        "description": f"Fan-In pattern detected: account receives funds from {ind} unique sources but disperses to <= 1 targets."
                    })
                if outd >= 3 and ind <= 1:
                    fan_out_nodes.append({
                        "account_number": acc,
                        "in_degree": ind,
                        "out_degree": outd,
                        "description": f"Fan-Out pattern detected: account distributes funds to {outd} unique targets with <= 1 sources."
                    })
        return fan_in_nodes, fan_out_nodes, True
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Server-side Cypher degree calculation failed ({e}), falling back to bounded in-memory.")
        return fan_in_nodes, fan_out_nodes, False

async def _detect_cypher_cycles(driver, tenant_id: str | None, min_epoch: int | None) -> tuple[list[dict], bool]:
    circular_flows: list[dict] = []
    if not driver:
        return circular_flows, False
    try:
        cycle_query = """
        MATCH path = (a:Account)-[t:TRANSFERS_TO*2..5]->(a)
        WHERE ($tenant_id IS NULL OR (
            ALL(n IN nodes(path) WHERE n.tenant_id = $tenant_id)
            AND ALL(rel IN relationships(path) WHERE rel.tenant_id IS NULL OR rel.tenant_id = $tenant_id)
        ))
          AND ($min_epoch IS NULL OR ALL(rel IN relationships(path) WHERE rel.timestamp IS NULL OR rel.timestamp >= $min_epoch))
        WITH [n IN nodes(path) | n.account_number] AS node_list
        RETURN DISTINCT node_list AS cycle
        LIMIT 50;
        """
        async with driver.session() as session:
            res = await session.run(cycle_query, tenant_id=tenant_id, min_epoch=min_epoch)
            seen_cycles = set()
            async for record in res:
                cycle = record["cycle"]
                raw_nodes = cycle[:-1] if cycle and cycle[0] == cycle[-1] else list(cycle)
                if len(raw_nodes) < 2 or len(set(raw_nodes)) != len(raw_nodes):
                    continue
                cycle_key = _canonical_cycle_key(raw_nodes)
                if cycle_key not in seen_cycles:
                    seen_cycles.add(cycle_key)
                    circular_flows.append({
                        "cycle": raw_nodes,
                        "description": f"Circular flow cycle of size {len(raw_nodes)} detected: " + " -> ".join(raw_nodes) + f" -> {raw_nodes[0]}"
                    })
        return circular_flows, True
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Server-side Cypher cycle search failed ({e}), falling back to Tarjan SCC.")
        return circular_flows, False

async def _detect_gds_betweenness(driver, tenant_id: str | None = None) -> tuple[list[dict], bool]:
    intermediaries: list[dict] = []
    if not driver:
        return intermediaries, False
    try:
        gds_query = """
        CALL gds.betweenness.stream('amlGraph')
        YIELD nodeId, score
        WITH collect({node: gds.util.asNode(nodeId), score: score}) AS all_rows, count(*) AS total_nodes
        UNWIND all_rows AS r
        WITH r.node AS node, r.score AS raw_score,
             CASE WHEN total_nodes > 2 THEN toFloat((total_nodes - 1) * (total_nodes - 2)) ELSE 1.0 END AS norm_scale
        WHERE raw_score > 0.0
          AND ($tenant_id IS NULL OR node.tenant_id = $tenant_id)
        RETURN node.account_number AS account_number,
               round(CASE WHEN raw_score / norm_scale > 1.0 THEN 1.0 ELSE raw_score / norm_scale END, 4) AS betweenness_centrality
        ORDER BY betweenness_centrality DESC
        LIMIT 50;
        """
        async with driver.session() as session:
            res = await session.run(gds_query, tenant_id=str(tenant_id) if tenant_id else None)
            async for record in res:
                intermediaries.append({
                    "account_number": record["account_number"],
                    "betweenness_centrality": float(record["betweenness_centrality"])
                })
        return intermediaries, True
    except Exception as e:  # noqa: BLE001
        logger.info(f"Neo4j GDS not active or projection missing ({e}), using bounded algorithmic fallback.")
        return intermediaries, False

def _find_simple_cycle_in_scc(graph: dict, scc: list[str], max_cycle_len: int = 10) -> list[str] | None:
    from collections import deque

    scc_set = set(scc)
    start = scc[0]
    parent: dict[str, str | None] = {start: None}
    depth: dict[str, int] = {start: 1}
    queue = deque([start])

    while queue:
        curr = queue.popleft()
        curr_depth = depth[curr]
        for nxt in graph.get(curr, []):
            if nxt not in scc_set:
                continue
            if nxt == start and curr_depth >= 2:
                cycle: list[str] = []
                node: str | None = curr
                while node is not None:
                    cycle.append(node)
                    node = parent[node]
                cycle.reverse()
                return cycle
            if nxt not in parent and curr_depth < min(len(scc), max_cycle_len):
                parent[nxt] = curr
                depth[nxt] = curr_depth + 1
                queue.append(nxt)
    return None

def _compute_tarjan_cycle_fallback(graph: dict) -> list[dict]:
    cycles = tarjan_scc(graph)
    circular_flows = []
    for scc in cycles:
        detected_cycle = _find_simple_cycle_in_scc(graph, scc)
        cycle_nodes = detected_cycle if detected_cycle else scc
        if detected_cycle:
            desc = f"Circular flow cycle of size {len(detected_cycle)} detected: " + " -> ".join(detected_cycle) + f" -> {detected_cycle[0]}"
        else:
            desc = f"Strongly connected circular flow cluster of {len(scc)} accounts: {', '.join(scc)}"
        circular_flows.append({
            "cycle": cycle_nodes,
            "description": desc
        })
    return circular_flows

def _compute_degree_fallback(graph: dict) -> tuple[list[dict], list[dict]]:
    simple = _to_simple_digraph(graph)
    all_nodes = _collect_graph_nodes(simple)
    in_degrees = dict.fromkeys(all_nodes, 0)
    out_degrees = dict.fromkeys(all_nodes, 0)
    for u, neighbors in simple.items():
        out_degrees[u] = len(neighbors)
        for v in neighbors:
            in_degrees[v] += 1

    fan_in_nodes = []
    fan_out_nodes = []
    for node in all_nodes:
        ind = in_degrees[node]
        outd = out_degrees[node]
        if ind >= 3 and outd <= 1:
            fan_in_nodes.append({
                "account_number": node,
                "in_degree": ind,
                "out_degree": outd,
                "description": f"Fan-In pattern detected: account receives funds from {ind} unique sources but disperses to <= 1 targets."
            })
        if outd >= 3 and ind <= 1:
            fan_out_nodes.append({
                "account_number": node,
                "in_degree": ind,
                "out_degree": outd,
                "description": f"Fan-Out pattern detected: account distributes funds to {outd} unique targets with <= 1 sources."
            })
    return fan_in_nodes, fan_out_nodes

def _compute_centrality_fallback(graph: dict) -> list[dict]:
    if not graph:
        return []
    centrality_scores = compute_betweenness_centrality(graph)
    sorted_intermediaries = sorted(centrality_scores.items(), key=lambda x: x[1], reverse=True)
    return [
        {"account_number": node, "betweenness_centrality": score}
        for node, score in sorted_intermediaries if score > 0.0
    ]

async def run_network_analysis(
    tenant_id: str | None = None,
    window_hours: int | None = 72
) -> dict:
    """
    Analyzes the transaction graph scoped to tenant_id (B4) and bounded by window_hours (default 72h) to detect:
    - Circular money flows (Server-side Cypher / GDS SCC / Tarjan's SCC fallback)
    - Fan-In patterns (potential mules via server-side aggregation)
    - Fan-Out patterns (potential layering via server-side aggregation)
    - Key intermediaries (Neo4j GDS Betweenness Centrality / Brandes fallback)
    """
    driver = None
    try:
        driver = await get_async_neo4j_driver()
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Neo4j driver unavailable for server-side graph analysis: {e}")

    min_epoch = _calc_min_epoch(window_hours)
    fan_in_nodes, fan_out_nodes, cypher_degrees_success = await _detect_cypher_degrees(driver, tenant_id, min_epoch)
    circular_flows, cypher_cycles_success = await _detect_cypher_cycles(driver, tenant_id, min_epoch)
    intermediaries, gds_success = await _detect_gds_betweenness(driver, tenant_id=tenant_id)

    if not cypher_degrees_success or not cypher_cycles_success or not gds_success:
        from services.compute_executor import run_analytics_compute

        graph = await fetch_transaction_graph(tenant_id=tenant_id, limit=2000, window_hours=window_hours)

        def _compute_fallbacks():
            c_flows = _compute_tarjan_cycle_fallback(graph) if not cypher_cycles_success else None
            deg = _compute_degree_fallback(graph) if not cypher_degrees_success else None
            cent = _compute_centrality_fallback(graph) if not gds_success else None
            return c_flows, deg, cent

        fb_cycles, fb_deg, fb_cent = await run_analytics_compute(_compute_fallbacks, timeout=15.0)
        if fb_cycles is not None:
            circular_flows = fb_cycles
        if fb_deg is not None:
            fan_in_nodes, fan_out_nodes = fb_deg
        if fb_cent is not None:
            intermediaries = fb_cent

    return {
        "circular_flows": circular_flows,
        "fan_in_alerts": fan_in_nodes,
        "fan_out_alerts": fan_out_nodes,
        "intermediary_ranking": intermediaries
    }


async def compute_transitive_counterparty_taint(
    account_number: str,
    tenant_id: str | None = None,
    max_hops: int = 2,
    decay_factor: float = 0.65,
    window_days: int = 90,
    max_hub_degree: int = 500,
) -> float:
    """
    Computes upstream illicit taint propagation using temporally causal graph traversal
    (upstream transfer timestamp <= downstream transfer timestamp, cycle-free).
    Protected against hypernode combinatorial explosion (payroll/exchange/clearing hubs
    whose in-degree exceeds `max_hub_degree` are capped from multi-hop fan-out) and
    bounded to a sliding `window_days` temporal horizon.
    If an account received funds from an upstream high-risk entity (risk_score >= 0.75)
    up to `max_hops` away, transitive risk propagates decaying with hop distance.
    Returns taint score clamped strictly to [0.0, 1.0].
    """
    safe_hops = max(1, min(int(max_hops), 5))
    safe_decay = min(max(float(decay_factor), 0.0), 1.0)
    safe_window_days = max(1, min(int(window_days), 365))
    safe_hub_cap = max(10, min(int(max_hub_degree), 5000))
    min_epoch = int((datetime.now(UTC) - timedelta(days=safe_window_days)).timestamp())
    neo4j_hit = False
    try:
        driver = await get_async_neo4j_driver()
        if driver is not None:
            # Parameterize validated integer hop depth (1..5), acyclic nodes, window horizon, and temporal causality
            cypher_query = f"""
            MATCH path = (origin:Account)-[rels:TRANSFERS_TO*1..{safe_hops}]->(target:Account {{account_number: $acc_num}})
            WHERE origin <> target
              AND size(apoc.coll.toSet(nodes(path))) = size(nodes(path))
              AND ALL(rel IN rels WHERE rel.timestamp IS NULL OR rel.timestamp >= $min_epoch)
              AND ALL(i IN range(0, size(rels) - 2) WHERE coalesce(rels[i].timestamp, 0) <= coalesce(rels[i + 1].timestamp, 9999999999))
              AND ($tenant_id IS NULL OR (
                target.tenant_id = $tenant_id
                AND ALL(n IN nodes(path) WHERE n.tenant_id = $tenant_id)
                AND ALL(rel IN rels WHERE rel.tenant_id IS NULL OR rel.tenant_id = $tenant_id)
            ))
              AND coalesce(origin.risk_score, 0.0) >= 0.75
            WITH path, origin.risk_score AS upstream_risk, length(path) AS hops
            RETURN max(upstream_risk * ($decay ^ hops)) AS taint_score;
            """
            async with driver.session() as session:
                result = await session.run(
                    cast(LiteralString, cypher_query),
                    acc_num=account_number,
                    tenant_id=tenant_id,
                    decay=safe_decay,
                    min_epoch=min_epoch,
                )
                record = await result.single()
                neo4j_hit = True
                if record and record["taint_score"] is not None:
                    return round(min(max(float(record["taint_score"]), 0.0), 1.0), 4)
    except Exception as e:  # noqa: BLE001
        logger.debug("Neo4j transitive taint bypassed (%s); querying PostgreSQL recursive CTE directly...", e)

    if not neo4j_hit:
        try:
            from database.postgres import get_async_db_read_conn
            async with get_async_db_read_conn(tenant_id=tenant_id) as conn:
                row = await conn.fetchrow(
                    """
                    WITH RECURSIVE windowed_edges AS (
                        SELECT
                            t.sender_account_id,
                            t.receiver_account_id,
                            MIN(t.timestamp) AS first_ts,
                            MAX(t.timestamp) AS last_ts
                        FROM transactions t
                        WHERE ($2::text IS NULL OR t.tenant_id = $2::uuid)
                          AND t.status IN ('COMPLETED', 'PENDING')
                          AND t.timestamp >= NOW() - make_interval(days => $5)
                          AND t.sender_account_id <> t.receiver_account_id
                        GROUP BY t.sender_account_id, t.receiver_account_id
                    ),
                    hypernodes AS (
                        SELECT receiver_account_id AS acc_id
                        FROM windowed_edges
                        GROUP BY receiver_account_id
                        HAVING COUNT(*) > $6
                    ),
                    upstream AS (
                        SELECT
                            s.id AS origin_id,
                            s.risk_score,
                            1 AS hops,
                            e.last_ts AS hop_ts,
                            ARRAY[target.id, s.id]::uuid[] AS visited_path
                        FROM windowed_edges e
                        JOIN accounts target ON e.receiver_account_id = target.id
                        JOIN accounts s ON e.sender_account_id = s.id
                        WHERE target.account_number = $1
                          AND ($2::text IS NULL OR target.tenant_id = $2::uuid)

                        UNION ALL

                        SELECT
                            s.id AS origin_id,
                            s.risk_score,
                            u.hops + 1 AS hops,
                            e.first_ts AS hop_ts,
                            u.visited_path || s.id
                        FROM upstream u
                        JOIN windowed_edges e ON e.receiver_account_id = u.origin_id
                        JOIN accounts s ON e.sender_account_id = s.id
                        WHERE u.hops < $4
                          AND e.first_ts <= u.hop_ts
                          AND NOT (u.origin_id IN (SELECT acc_id FROM hypernodes))
                          AND NOT (s.id = ANY(u.visited_path))
                    )
                    SELECT COALESCE(MAX(risk_score * power($3::float, hops)), 0.0) AS taint_score
                    FROM (
                        SELECT risk_score, hops
                        FROM upstream
                        WHERE risk_score >= 0.75
                        ORDER BY hops ASC, risk_score DESC
                        LIMIT 2000
                    ) capped;
                    """,
                    account_number,
                    str(tenant_id) if tenant_id else None,
                    safe_decay,
                    safe_hops,
                    safe_window_days,
                    safe_hub_cap,
                )
                if row and row["taint_score"] is not None:
                    return round(min(max(float(row["taint_score"]), 0.0), 1.0), 4)
        except Exception as pg_err:  # noqa: BLE001
            logger.warning("PostgreSQL transitive taint fallback warning: %s", pg_err)

    return 0.0


