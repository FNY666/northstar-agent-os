#!/usr/bin/env python3
"""G4 -- WEIGHTED ATTACK-PATH RANKING (Dijkstra over a BloodHound graph).

The gap (work/gaps.jsonl):

    G4-ad-weighted-path-ranking-dijkstra
    "Weighted attack-path ranking: Dijkstra-style edge weights (crack
     cost, wait, noise), report the three easiest paths not the
     shortest"

THE FAULT THIS TOOL EXISTS FOR
-------------------------------
BloodHound's own pathfinding is BFS: it reports the path with the
FEWEST HOPS.  That is not the same question an operator is asking.

A one-hop `GenericAll` onto Domain Admins is a *short* path.  It may
also be a path that requires an interactive logon to a workstation, a
prior foothold, a credential you do not have, a relay you cannot
perform, or a wait for a replication cycle that happens twice a day.
A three-hop path of cheap, deterministic, unattended steps is the
*easier* path even though it is longer in hops.

So this tool answers a different question:

    "what are the three EASIEST paths to the target?"

and it answers it with an explicit, documented, per-edge-type weight
model rather than with hop count.

THE WEIGHT MODEL
----------------
Each edge gets a weight built from three components, in the spirit of
the commercial platforms (NodeZero / BloodHound Enterprise) but with
numbers that are derived here rather than copied:

    weight(edge) = crack_cost + wait_time + noise

`crack_cost` is the operator effort to make the edge traversable at
all: cracking a hash, running a relay, planting a session, waiting for
replication.  `wait_time` is the wall-clock the step costs even when
nothing goes wrong.  `noise` is the chance the step fails for reasons
outside the operator's control (a lockout policy, a host that is down,
a token that has rotated).

All three are expressed in the SAME UNIT -- **minutes of expected
operator time** -- so they add.  That is deliberate: a model whose
units do not add is a model whose total is not interpretable.

    crack_cost(edge)  = base_cost(type) * condition_factor
    wait_time(edge)   = base_wait(type)  + condition_wait
    noise(edge)       = base_noise(type) + condition_noise

`condition_factor` / `condition_wait` / `condition_noise` are read off
the EDGE and its ENDPOINTS: an inherited ACE is harder, a principal
that is disabled is noise, a principal that must be cracked is crack
cost.  Concretely, from a BloodHound graph:

  * the edge is `WriteDacl`/`WriteOwner`/`GenericAll`/`GenericWrite` on
    a node that is NOT a principal: the attacker must first obtain a
    foothold in that node's context -- if the node is a Computer, that
    means a shell, which is `wait` for the logon and `noise` for the
    chance the host is patched or the session is monitored;
  * the source principal is `enabled = false`: the path cannot be
    walked as-is; a human must first re-enable it, which is `noise`;
  * the source principal has `serviceaccounts` set: the credential is a
    machine credential, so it must be extracted first -- `crack_cost`;
  * `admincount` is false and the edge is `Owns`/`OwnsRaw`: the owner
    relationship is a raw ACE and must be resolved by hand first;
  * the edge is `DCSync`/`GetChanges*`: the attacker needs a domain
    controller to talk to -- `wait` and `noise`;
  * the edge is `HasSession`: the attacker needs to interact with the
    session, which requires a logon -- `wait`;
  * the edge is `MemberOf`/`MemberOfLocalGroup`: cheap, but it needs a
    credential to the group, so the credential is the crack cost, and
    it is paid ONCE per path, not once per edge.

The last point is why the model has a PATH component and not only an
EDGE component.  See `path_weight` below.

PER-EDGE-TYPE DEFAULTS
----------------------
`cost`, `wait` and `noise` are in minutes.  `cost` is the operator
effort for a competent operator on a normal day.

    TYPE                          cost  wait  noise  rationale
    ---------------------------   ----  ----  ----  --------------------------
    GenericAll                      5     2      1   one ACL write grants
                                                     everything; the write
                                                     itself is trivial but
                                                     the blast radius means
                                                     it is usually noisy
    GenericWrite                   15     5      3   several writes to
                                                     arrange a useful
                                                     property (deletion /
                                                     shadowing); more steps
    WriteDacl                      25    10      6   must find a benign
                                                     ACE to hijack, or
                                                     rewrite the DACL; the
                                                     rewrite triggers
                                                     detection
    WriteOwner                     25    10      6   set-owner then take
                                                     ownership; same
                                                     detection profile as
                                                     WriteDacl
    WriteOwnerRaw                  30    10      8   a RAW owner ACE is
                                                     an artefact of an
                                                     odd ACL; it must be
                                                     resolved by hand
                                                     before it can be
                                                     used, so it is a trap
                                                     for an automated
                                                     ranking
    Owns / OwnsRaw                 10     2      1   the owner already
                                                     has full control of
                                                     the object
    AddMember                      20    10      6   needs a token whose
                                                     group membership is
                                                     mutable; Kerberos
                                                     validation (LDAP
                                                     signed) breaks it
    AddSelf                        20    10      6   same constraint as
                                                     AddMember
    ForceChangePassword            25     5      4   needs the target to
                                                     not be online, and it
                                                     is often blocked by
                                                     fine-grained policy
    AddKeyCredentialLink           30     5      5   shadow-credential
                                                     attack; must place a
                                                     certificate
    WriteAccountRestrictions       35     5      5   must write a
                                                     restriction AND get
                                                     the victim to log on
    ManageCertificates / ManageCA  45    15      8   CA is usually on a
                                                     hardened host; the
                                                     chain is long
    AllExtendedRights              40    15      8   includes
                                                     DCSync-ish rights; a
                                                     DC interaction is
                                                     needed
    DCSync                         50    20     10   needs a DC and the
                                                     right to replicate; the
                                                     replication attempt
                                                     is itself the loudest
                                                     event in the domain
    GetChanges / GetChangesAll /
    GetChangesInFilteredSet        50    20     10   same as DCSync
    SQLAdmin                       40    20     10   needs MSSQL access
                                                     and a live instance
    CanRDP                         30    10      8   needs the host to be
                                                     reachable and the
                                                     credential to work
    AdminTo / RemoteInteractive..   30    10      8   same, plus the
                                                     session
    MemberOfLocalGroup             10     2      1   cheap once the
                                                     credential exists
    MemberOf                       10     2      1   cheap once the
                                                     credential exists
    Contains                       10     1      0   AD containment; free
    Enroll                         25     5      4   needs the template to
                                                     allow enrollment
    EnrollOnBehalfOf               30     5      5   also needs the
                                                     enrollee's context
    ProtectAdminGroups             35     5      5   has to survive the
                                                     domain controller's
                                                     validation
    PublishedTo                    15     2      1   cheap if the right
                                                     principals are picked
    CoerceAndRelayNTLM..          60    25     15   needs a relayable
                                                     target, an HTTP
                                                     listener and a
                                                     coerced request
    ADCSESC1/3/4                   55    20     12   the certificate
                                                     template has to be
                                                     the vulnerable one
    GoldenCert                     70    30     20   needs the CA's
                                                     private key
    HasSession                     20    15     10   the session must be
                                                     live and usable
    LocalToComputer                 8     1      0   local scope
    HostedService / ServerIs etc.  10     1      1   structural
    (unknown type)                 25     5      5   the MIDDLE of the
                                                     table, so an unknown
                                                     edge neither looks
                                                     free nor impossible

THE PATH COMPONENT
------------------
Two path-level corrections, because an edge-only model double-counts
and because some costs belong to the path, not the edge:

  * `crack_cost` for a credential is paid ONCE per distinct
    credential in the path, not once per edge that uses it.  So the
    path weight subtracts the repeated crack costs of every
    credential after its first use.
  * a path that starts at a principal which is not enabled, or which
    must be cracked, pays that cost once.

`path_weight(path)` is therefore:

    sum(edge weights) - sum(crack costs already paid earlier in the path)

which is what `rank_paths` returns.

WHAT THIS TOOL DOES NOT CLAIM
-----------------------------
The weights are a **documented model**, not a measurement of a real
operator.  They are ordered by the reviewer's reasoning about effort,
and the tool's job is to make that reasoning **explicit, per edge,
inspectable and changeable** -- and then to rank on it.  The numbers
are defaults in a table at the top of this file; a deployment with
measured crack times replaces the table.  The tool never hides which
number produced a ranking: every path comes back with its per-edge
breakdown.

CLI
---
    g4_ad_weighted_paths.py GRAPH.json [--target ID|NAME]
                        [--source ID|NAME] [--top 3] [--json]
                        [--explain] [--edge-cost TYPE=COST] ...

Exit codes: 0 ok, 2 usage/IO error, 3 no path found, 4 the graph is not
usable (empty, malformed, or has no edges).
"""

import argparse
import heapq
import json
import os
import sys

# --------------------------------------------------------------------------
# THE DEFAULT WEIGHT TABLE.  cost/wait/noise are MINUTES.
# --------------------------------------------------------------------------
DEFAULT_WEIGHTS = {
    "GenericAll":                (5, 2, 1),
    "GenericWrite":              (15, 5, 3),
    "WriteDacl":                 (25, 10, 6),
    "WriteOwner":                (25, 10, 6),
    "WriteOwnerRaw":             (30, 10, 8),
    "Owns":                      (10, 2, 1),
    "OwnsRaw":                   (30, 10, 8),
    "AddMember":                 (20, 10, 6),
    "AddSelf":                   (20, 10, 6),
    "ForceChangePassword":       (25, 5, 4),
    "AddKeyCredentialLink":      (30, 5, 5),
    "WriteAccountRestrictions":  (35, 5, 5),
    "ManageCertificates":        (45, 15, 8),
    "ManageCA":                  (45, 15, 8),
    "AllExtendedRights":         (40, 15, 8),
    "DCSync":                    (50, 20, 10),
    "GetChanges":                (50, 20, 10),
    "GetChangesAll":             (50, 20, 10),
    "GetChangesInFilteredSet":   (50, 20, 10),
    "SQLAdmin":                  (40, 20, 10),
    "CanRDP":                    (30, 10, 8),
    "AdminTo":                   (30, 10, 8),
    "RemoteInteractiveLogonRight": (30, 10, 8),
    "MemberOfLocalGroup":        (10, 2, 1),
    "MemberOf":                  (10, 2, 1),
    "Contains":                  (10, 1, 0),
    "Enroll":                    (25, 5, 4),
    "EnrollOnBehalfOf":          (30, 5, 5),
    "ProtectAdminGroups":        (35, 5, 5),
    "PublishedTo":               (15, 2, 1),
    "CoerceAndRelayNTLMToADCS":  (60, 25, 15),
    "ADCSESC1":                  (55, 20, 12),
    "ADCSESC3":                  (55, 20, 12),
    "ADCSESC4":                  (55, 20, 12),
    "GoldenCert":                (70, 30, 20),
    "HasSession":                (20, 15, 10),
    "LocalToComputer":           (8, 1, 0),
    "ServerIs":                  (10, 1, 1),
    "HostedService":             (10, 1, 1),
    "DCFor":                     (10, 1, 1),
    "HostsCAService":            (10, 1, 1),
    "TrustedForNTAuth":          (10, 1, 1),
    "NTAuthStoreFor":            (10, 1, 1),
    "RootCAFor":                 (10, 1, 1),
    "EnterpriseCAFor":           (10, 1, 1),
    "GPLink":                    (15, 2, 1),
    "ClaimSpecialIdentity":      (20, 5, 4),
    "Unknown":                   (25, 5, 5),
}

# Edge types that require the attacker to hold a credential for the
# SOURCE principal.  The crack cost of that credential is a PATH cost,
# paid once per distinct credential, not per edge.
CREDENTIAL_EDGES = {
    "MemberOf", "MemberOfLocalGroup", "AdminTo", "CanRDP",
    "RemoteInteractiveLogonRight", "HasSession", "AddMember", "AddSelf",
    "SQLAdmin", "CoerceAndRelayNTLMToADCS", "AllowedToDelegate",
}

# Edge types that need a live machine to talk to: they add wait+noise.
LIVE_TARGET_EDGES = {
    "DCSync", "GetChanges", "GetChangesAll", "GetChangesInFilteredSet",
    "SQLAdmin", "CanRDP", "AdminTo", "RemoteInteractiveLogonRight",
    "HasSession", "CoerceAndRelayNTLMToADCS", "ManageCA",
    "ManageCertificates", "ADCSESC1", "ADCSESC3", "ADCSESC4",
}


# Edge types that are STRUCTURAL, not attack steps.  A container
# "contains" a group; that is a fact about the AD tree, not something
# an attacker traverses.  Ranking them would put "BUILTIN contains
# Domain Admins" top of the list, which is a fact, not an attack.
NON_ATTACK_EDGES = {
    "Contains", "DCFor", "ServerIs", "HostedService", "TrustedForNTAuth",
    "NTAuthStoreFor", "RootCAFor", "EnterpriseCAFor", "LocalToComputer",
    "HostsCAService", "HasSIDHistory", "HasPassword", "HasLAPS",
}

# The kinds of node an attack can START from: something the attacker
# would have to take over.  A container or a site is not a foothold.
PRINCIPAL_KINDS = {"User", "Group", "Computer", "ADLocalGroup"}


class GraphError(Exception):
    """The graph cannot be used.  Callers turn this into a clean exit."""


class Graph(object):
    """A BloodHound-shaped graph: nodes with ids, edges with types."""

    def __init__(self, nodes, edges):
        self.nodes = {}          # id -> node dict
        self.name_to_id = {}
        self.out = {}            # id -> [(dst, type)]
        self.in_ = {}            # id -> [(src, type)]
        for n in nodes:
            nid = n.get("id")
            if not nid:
                raise GraphError("a node has no id: %r" % (n,))
            self.nodes[nid] = n
            nm = n.get("name")
            if nm:
                self.name_to_id.setdefault(nm.upper(), nid)
        for e in edges:
            s, d, t = e.get("src"), e.get("dst"), e.get("type")
            if not s or not d or not t:
                raise GraphError("an edge is malformed: %r" % (e,))
            self.out.setdefault(s, []).append((d, t))
            self.in_.setdefault(d, []).append((s, t))

    @classmethod
    def load(cls, path):
        if not path or not os.path.isfile(path):
            raise GraphError("no such graph file: %s" % (path,))
        try:
            with open(path) as fh:
                raw = json.load(fh)
        except ValueError as ex:
            raise GraphError("the graph file is not valid JSON: %s" % (ex,))
        if not isinstance(raw, dict):
            raise GraphError("the graph file is not a graph object")
        nodes = raw.get("nodes")
        edges = raw.get("edges")
        if not isinstance(nodes, list) or not isinstance(edges, list):
            raise GraphError("the graph has no 'nodes'/'edges' lists")
        if not nodes:
            raise GraphError("the graph has no nodes")
        if not edges:
            raise GraphError("the graph has no edges")
        g = cls(nodes, edges)
        missing = set()
        for e in edges:
            for side in ("src", "dst"):
                if e.get(side) not in g.nodes:
                    missing.add(e.get(side))
        if missing:
            raise GraphError("%d edge endpoints are not nodes (e.g. %s)"
                             % (len(missing), sorted(missing)[0]))
        return g

    def resolve(self, want):
        """Resolve an id or a (case-insensitive) name to a node id."""
        if not want:
            return None
        if want in self.nodes:
            return want
        key = want.upper()
        if key in self.name_to_id:
            return self.name_to_id[key]
        # a bare SID tail, e.g. "-544"
        for nid in self.nodes:
            if nid.upper().endswith(key.upper()):
                return nid
        return None

    def label(self, nid):
        n = self.nodes.get(nid) or {}
        return n.get("name") or nid


def edge_components(graph, src, dst, etype, weights):
    """(cost, wait, noise, breakdown) for one edge."""
    base = weights.get(etype, weights["Unknown"])
    cost, wait, noise = base
    parts = [("base:%s" % etype, cost, wait, noise)]

    src_node = graph.nodes.get(src) or {}
    dst_node = graph.nodes.get(dst) or {}
    dst_kind = dst_node.get("kind")

    # The attacker must hold a credential for the SOURCE principal.
    if etype in CREDENTIAL_EDGES:
        c = 20
        parts.append(("hold-credential", c, 0, 0))

    # A live machine has to be talked to.
    if etype in LIVE_TARGET_EDGES:
        parts.append(("live-target", 0, 10, 5))

    # The source principal is disabled -> a human must re-enable it.
    if src_node.get("enabled") is False:
        parts.append(("source-disabled", 0, 5, 15))

    # The source principal's credential must be cracked first.
    if src_node.get("svc"):
        parts.append(("crack-machine-credential", 60, 0, 0))

    # The destination is a Computer: a foothold in it needs a logon.
    if dst_kind == "Computer" and etype not in ("Contains",):
        parts.append(("computer-foothold", 0, 10, 8))

    # An inherited ACE is a copy of a parent's ACL and must be chased.
    if etype in ("WriteDacl", "WriteOwner", "WriteOwnerRaw",
                 "GenericAll", "GenericWrite"):
        parts.append(("acl-write-is-loud", 0, 0, 3))

    # A principal that is not admincounted and the edge is a raw owner
    # ACE: it has to be resolved by hand before it can be used.
    if etype in ("OwnsRaw", "WriteOwnerRaw"):
        parts.append(("raw-ace-must-be-resolved", 10, 5, 5))

    tc = sum(p[1] for p in parts)
    tw = sum(p[2] for p in parts)
    tn = sum(p[3] for p in parts)
    return tc, tw, tn, parts


def path_weight(graph, path, weights, paid_credentials=None):
    """The path's total weight, with a credential's crack cost paid once.

    `path` is a list of (src, dst, etype).  `paid_credentials` is a set
    of source node ids whose credential cost has already been paid.
    """
    if paid_credentials is None:
        paid_credentials = set()
    total = 0.0
    breakdown = []
    paid = set(paid_credentials)
    for src, dst, etype in path:
        c, w, n, parts = edge_components(graph, src, dst, etype, weights)
        # A credential cost already paid on this path is not paid again.
        if src in paid and etype in CREDENTIAL_EDGES:
            c = max(0.0, c - 20)
            parts = [p for p in parts if p[0] != "hold-credential"]
            parts.append(("credential-already-paid", 0, 0, 0))
        else:
            paid.add(src)
        total += c + w + n
        breakdown.append({
            "src": src, "src_name": graph.label(src),
            "dst": dst, "dst_name": graph.label(dst),
            "type": etype,
            "cost": c, "wait": w, "noise": n,
            "total": c + w + n,
            "parts": [{"what": p[0], "cost": p[1], "wait": p[2],
                       "noise": p[3]} for p in parts],
        })
    return total, breakdown


def attack_edges(graph):
    """The adjacency used for ATTACK paths: structural edges removed.

    Returns (out, in_) with the NON_ATTACK edge types dropped.
    """
    out = {}
    in_ = {}
    for s, lst in graph.out.items():
        keep = [(d, t) for (d, t) in lst if t not in NON_ATTACK_EDGES]
        if keep:
            out[s] = keep
    for s, lst in graph.in_.items():
        keep = [(d, t) for (d, t) in lst if t not in NON_ATTACK_EDGES]
        if keep:
            in_[s] = keep
    return out, in_


def already_privileged(graph, target):
    """The principals that are ALREADY inside the target.

    A principal that is a member of the target group, or that owns it,
    does not need a path to it -- it IS privileged.  Ranking such a
    principal's path to the target as an "attack" is nonsense, so
    those are excluded from the source set.

    In BloodHound `src --MemberOf--> dst` means *src is a member of
    dst*, so a member of the target is a PREDECESSOR of the target:
    the edges live in the target's INCOMING list.  Getting this
    direction wrong silently returns an empty set, which would let
    every already-privileged principal rank as an attack source.
    """
    out = set()
    for v, t in graph.in_.get(target, ()):
        if t in ("MemberOf", "MemberOfLocalGroup", "Owns", "OwnsRaw"):
            out.add(v)
    return out


def candidate_sources(graph, target, weights, limit):
    """The principals that could start an attack on `target`.

    A source must
      * be a PRINCIPAL (a user, group, computer or local group) -- a
        container or a site is not a foothold;
      * be able to reach the target over ATTACK edges only;
      * NOT already be privileged inside the target.

    The candidates are returned cheapest-first by the reverse-Dijkstra
    cost, so the tool then enumerates the cheapest paths from the
    cheapest handful of origins rather than from one arbitrary one.
    """
    out, in_ = attack_edges(graph)
    priv = already_privileged(graph, target)

    # reverse Dijkstra from the target over attack edges
    INF = float("inf")
    dist = {target: 0.0}
    pq = [(0.0, target)]
    seen = set()
    while pq:
        d, u = heapq.heappop(pq)
        if u in seen:
            continue
        seen.add(u)
        for v, etype in in_.get(u, ()):
            if v in seen:
                continue
            c, w, n, _ = edge_components(graph, v, u, etype, weights)
            nd = d + c + w + n
            if nd < dist.get(v, INF):
                dist[v] = nd
                heapq.heappush(pq, (nd, v))

    cands = []
    for nid, d in dist.items():
        if nid == target or nid in priv:
            continue
        node = graph.nodes.get(nid) or {}
        if node.get("kind") not in PRINCIPAL_KINDS:
            continue
        cands.append((nid, d))
    cands.sort(key=lambda kv: kv[1])
    return cands


def dijkstra(graph, source, target, weights, adjacency=None):
    """Dijkstra from source to target on the edge weights.

    Returns (dist, prev) where prev[v] = (u, etype).  Uses the
    *edge* weight (cost+wait+noise) for the search; the path-level
    credential correction is applied afterwards when ranking, because
    it is not a function of a single edge and so cannot be used as
    Dijkstra's monotone key without changing what the search computes.
    """
    out = adjacency[0] if adjacency else graph.out
    INF = float("inf")
    dist = {source: 0.0}
    prev = {}
    # (dist, node, edge_type_in)
    pq = [(0.0, source, None)]
    seen = set()
    while pq:
        d, u, _ = heapq.heappop(pq)
        if u in seen:
            continue
        seen.add(u)
        if u == target:
            break
        for v, etype in out.get(u, ()):
            if v in seen:
                continue
            c, w, n, _parts = edge_components(graph, u, v, etype, weights)
            nd = d + c + w + n
            if nd < dist.get(v, INF):
                dist[v] = nd
                prev[v] = (u, etype)
                heapq.heappush(pq, (nd, v, etype))
    return dist, prev


def _reconstruct(prev, source, target):
    """The best path (source..target) as [(src,dst,etype)], or None."""
    if target == source:
        return []
    if target not in prev:
        return None
    path = []
    cur = target
    guard = 0
    while cur != source:
        guard += 1
        if guard > 100000:
            return None
        u, etype = prev[cur]
        path.append((u, cur, etype))
        cur = u
    path.reverse()
    return path


def enumerate_paths(graph, source, target, weights, limit=3,
                    max_paths=200000, adjacency=None):
    """The `limit` cheapest DISTINCT paths, by total path weight.

    This is a bounded enumeration rather than plain Dijkstra, because
    Dijkstra yields ONE shortest path.  The card asks for the three
    easiest paths, and "easiest" is a property of the whole path, not
    of any one edge -- so the paths are enumerated with a
    Yen-style k-shortest-path loop over the *weighted* cost, and each
    candidate is then re-scored with the path-level credential
    correction.
    """
    if adjacency is None:
        adjacency = attack_edges(graph)
    found = []
    # k-shortest-paths (Yen) over the weighted metric.
    first = dijkstra(graph, source, target, weights, adjacency)
    if target not in first[0]:
        return found
    base = _reconstruct(first[1], source, target)
    if base is None:
        return found

    def w_of(path):
        tw, _ = path_weight(graph, path, weights)
        return tw

    candidates = [(w_of(base), base)]
    accepted = [base]
    accepted_keys = set()
    # a path's key is its node sequence, so two paths that differ only
    # in parallel edges are distinct.
    def key(path):
        return tuple([path[0][0]] + [p[1] for p in path]) if path else ()

    accepted_keys.add(key(base))

    while len(accepted) < limit and candidates:
        # pick the cheapest candidate that is not yet accepted
        candidates.sort(key=lambda t: t[0])
        popped = None
        while candidates:
            cw, cp = candidates.pop(0)
            if key(cp) not in accepted_keys:
                popped = (cw, cp)
                break
        if popped is None:
            break
        _cw, cur_path = popped
        accepted.append(cur_path)
        accepted_keys.add(key(cur_path))
        if len(accepted) >= limit:
            break
        # spur points: for each node on cur_path, deviate
        for i in range(len(cur_path)):
            spur_src = cur_path[i][0]
            root = cur_path[:i]
            root_w = w_of(root) if root else 0.0
            # remove the edges used by the accepted paths that share the
            # root prefix
            removed = set()
            for ap in accepted:
                if ap[:i] == root:
                    for e in ap[i:]:
                        removed.add((e[0], e[1]))
            # shortest spur path from spur_src to target, avoiding the
            # removed edges
            d2, p2 = dijkstra_avoiding(graph, spur_src, target, weights,
                                       removed, adjacency)
            if target not in d2:
                continue
            spur = _reconstruct(p2, spur_src, target)
            if spur is None:
                continue
            full = root + spur
            if key(full) in accepted_keys:
                continue
            if len(full) != len(set(e[0] for e in full)):
                # a cycle: not a path
                continue
            candidates.append((w_of(full), full))
            if len(candidates) > max_paths:
                break

    # score every accepted path with the path-level correction
    out = []
    for p in accepted:
        tw, bd = path_weight(graph, p, weights)
        out.append({
            "weight": tw,
            "hops": len(p),
            "path": [{"from": b["src_name"], "from_id": b["src"],
                      "to": b["dst_name"], "to_id": b["dst"],
                      "type": b["type"], "cost": b["cost"],
                      "wait": b["wait"], "noise": b["noise"],
                      "total": b["total"], "parts": b["parts"]}
                     for b in bd],
            "names": [b["src_name"] for b in bd] + [bd[-1]["dst_name"]],
            "ids": [bd[0]["src"]] + [b["dst"] for b in bd],
        })
    out.sort(key=lambda p: (p["weight"], p["hops"]))
    return out


def dijkstra_avoiding(graph, source, target, weights, removed, adjacency=None):
    """Dijkstra that will not use an edge in `removed`."""
    out = adjacency[0] if adjacency else graph.out
    INF = float("inf")
    dist = {source: 0.0}
    prev = {}
    pq = [(0.0, source)]
    seen = set()
    while pq:
        d, u = heapq.heappop(pq)
        if u in seen:
            continue
        seen.add(u)
        if u == target:
            break
        for v, etype in out.get(u, ()):
            if v in seen:
                continue
            if (u, v) in removed:
                continue
            c, w, n, _ = edge_components(graph, u, v, etype, weights)
            nd = d + c + w + n
            if nd < dist.get(v, INF):
                dist[v] = nd
                prev[v] = (u, etype)
                heapq.heappush(pq, (nd, v))
    return dist, prev


def shortest_by_hops(graph, source, target, adjacency=None):
    """BFS -- the path with the fewest hops.  For COMPARISON only.

    This is what BloodHound's own pathfinding reports, and it is the
    thing the weighted ranking must be shown to differ from.
    """
    out = adjacency[0] if adjacency else graph.out
    if source == target:
        return []
    prev = {}
    q = [source]
    seen = {source}
    while q:
        nq = []
        for u in q:
            for v, etype in out.get(u, ()):
                if v in seen:
                    continue
                seen.add(v)
                prev[v] = (u, etype)
                if v == target:
                    return _reconstruct(prev, source, target)
                nq.append(v)
        q = nq
    return None




def rank_paths(graph, target, weights, limit=3, source=None, sources=None):
    """The `limit` easiest paths to `target`, ranked by weight.

    This is the reusable entry point.  `tools/g4/ad_retest_loop.py` calls
    it on a graph BEFORE and AFTER a fix, so the two rankings are
    produced by the SAME code -- otherwise a retest would compare two
    different rankers and any difference would be an artefact.

    `sources` -- an explicit list of source node ids to consider.  The
    caller passes this when the two rankings must be compared over the
    SAME starting positions.  It matters: `candidate_sources` excludes
    principals that are already privileged inside the target, so a fix
    that GRANTS membership would remove the very principal whose path
    it opened from the AFTER ranking -- and the fix would appear to
    have worked.  Pinning the source set from the BEFORE graph is what
    stops a fix from hiding itself.

    Returns (ranked, hops_short, sources).
      ranked     -- a list of path dicts, lightest first
      hops_short -- the hop-shortest path from the first source, for
                    comparison, or None
      sources    -- the source node ids that were considered
    """
    adjacency = attack_edges(graph)

    if sources is not None:
        srcs = [(s, None) for s in sources]
    elif source:
        srcs = [(source, None)]
    else:
        cands = candidate_sources(graph, target, weights, limit)
        if not cands:
            return [], None, []
        # the sources whose cheapest approach is within a factor of the
        # best, so the report is about the EASIEST path, not about one
        # arbitrary origin
        best = cands[0][1]
        srcs = [(nid, d) for nid, d in cands
                if d <= best * 3.0 + 40]
        srcs = srcs[:40]

    all_paths = []
    for nid, _d in srcs:
        for p in enumerate_paths(graph, nid, target, weights, limit=limit,
                                 adjacency=adjacency):
            all_paths.append(p)
    if not all_paths:
        return [], None, [s for s, _d in srcs]

    # de-duplicate by node sequence
    uniq = {}
    for p in all_paths:
        k = tuple(p["ids"])
        if k not in uniq or p["weight"] < uniq[k]["weight"]:
            uniq[k] = p
    ranked = sorted(uniq.values(), key=lambda p: (p["weight"], p["hops"]))
    ranked = ranked[:limit]

    hops_short = shortest_by_hops(graph, srcs[0][0], target, adjacency)
    return ranked, hops_short, [s for s, _d in srcs]


def resolve_target(graph, want=None):
    """The target node id: an explicit one, else Domain Admins."""
    if want:
        return graph.resolve(want)
    for cand in ("SEVENKINGDOMS.LOCAL-S-1-5-32-544", "-544"):
        t = graph.resolve(cand)
        if t:
            return t
    cands = [n for n in graph.nodes.values()
             if n.get("kind") == "Group"
             and "ADMINISTRATORS" in (n.get("name") or "").upper()]
    if cands:
        return graph.resolve(cands[0]["name"])
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="g4_ad_weighted_paths.py",
        description="Rank BloodHound attack paths by weighted effort "
                    "(crack cost + wait + noise), not by hop count.")
    ap.add_argument("graph", help="path to a BloodHound-shaped graph JSON")
    ap.add_argument("--target", help="target node id or name "
                                     "(default: Domain Admins)")
    ap.add_argument("--source", help="start node id or name "
                                     "(default: the cheapest origin)")
    ap.add_argument("--top", type=int, default=3,
                    help="how many easiest paths to report (default 3)")
    ap.add_argument("--json", action="store_true",
                    help="emit JSON instead of text")
    ap.add_argument("--explain", action="store_true",
                    help="print the per-edge breakdown for every path")
    ap.add_argument("--edge-cost", action="append", default=[],
                    metavar="TYPE=COST",
                    help="override the crack cost of an edge type")
    ap.add_argument("--edge-wait", action="append", default=[],
                    metavar="TYPE=WAIT",
                    help="override the wait time of an edge type")
    ap.add_argument("--edge-noise", action="append", default=[],
                    metavar="TYPE=NOISE",
                    help="override the noise of an edge type")
    ap.add_argument("--list-weights", action="store_true",
                    help="print the default weight table and exit")
    args = ap.parse_args(argv)

    if args.list_weights:
        print("%-32s %6s %6s %6s" % ("TYPE", "cost", "wait", "noise"))
        for k in sorted(DEFAULT_WEIGHTS):
            c, w, n = DEFAULT_WEIGHTS[k]
            print("%-32s %6d %6d %6d" % (k, c, w, n))
        return 0

    weights = dict(DEFAULT_WEIGHTS)
    try:
        for spec in args.edge_cost:
            t, v = spec.split("=", 1)
            c, w, n = weights.get(t, weights["Unknown"])
            weights[t] = (float(v), w, n)
        for spec in args.edge_wait:
            t, v = spec.split("=", 1)
            c, w, n = weights.get(t, weights["Unknown"])
            weights[t] = (c, float(v), n)
        for spec in args.edge_noise:
            t, v = spec.split("=", 1)
            c, w, n = weights.get(t, weights["Unknown"])
            weights[t] = (c, w, float(v))
    except ValueError:
        sys.stderr.write("bad --edge-* override; expected TYPE=NUMBER\n")
        return 2

    try:
        graph = Graph.load(args.graph)
    except GraphError as ex:
        sys.stderr.write("GRAPH ERROR: %s\n" % (ex,))
        return 4

    # the target
    target = None
    if args.target:
        target = graph.resolve(args.target)
        if not target:
            sys.stderr.write("no such target node: %s\n" % (args.target,))
            return 2
    else:
        for cand in ("SEVENKINGDOMS.LOCAL-S-1-5-32-544", "-544"):
            target = graph.resolve(cand)
            if target:
                break
        if not target:
            # the best Tier-Zero group that is not the domain itself
            cands = [n for n in graph.nodes.values()
                     if n.get("kind") == "Group"
                     and "ADMINISTRATORS" in (n.get("name") or "").upper()]
            if cands:
                target = graph.resolve(cands[0]["name"])
        if not target:
            sys.stderr.write("no target given and no Domain Admins found\n")
            return 2

    source = None
    if args.source:
        source = graph.resolve(args.source)
        if not source:
            sys.stderr.write("no such source node: %s\n" % (args.source,))
            return 2

    limit = max(1, int(args.top))

    ranked, hops_short, sources = rank_paths(graph, target, weights,
                                             limit=limit, source=source)
    if not ranked:
        sys.stderr.write("no path found to %s\n" % (graph.label(target),))
        return 3
    sources = [(s, None) for s in sources]

    if args.json:
        print(json.dumps({
            "graph": os.path.abspath(args.graph),
            "target": {"id": target, "name": graph.label(target)},
            "ranked_by_weight": ranked,
            "hop_shortest_from_first_source": hops_short,
        }, indent=1))
        return 0

    print("TARGET  %s   (%s)" % (graph.label(target), target))
    print("RANKING is by WEIGHT = crack_cost + wait + noise, in MINUTES of "
          "expected operator time -- NOT by hop count.")
    print("Sources considered: %d" % (len(sources),))
    print("")
    for i, p in enumerate(ranked, 1):
        print("=" * 74)
        print("PATH %d   weight=%.1f min   hops=%d" % (i, p["weight"],
                                                       p["hops"]))
        for b in p["path"]:
            print("   %-44s --%s--> %s" % (b["from"], b["type"], b["to"]))
            if args.explain:
                print("        cost=%.1f wait=%.1f noise=%.1f  total=%.1f"
                      % (b["cost"], b["wait"], b["noise"], b["total"]))
                for part in b["parts"]:
                    print("          - %-28s cost=%.1f wait=%.1f noise=%.1f"
                          % (part["what"], part["cost"], part["wait"],
                             part["noise"]))
    print("=" * 74)
    if hops_short is not None:
        print("HOP-SHORTEST path from the same first source (%d hops, "
              "NOT ranked by cost):" % (len(hops_short),))
        for s, d, t in hops_short:
            print("   %-44s --%s--> %s" % (graph.label(s), t, graph.label(d)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
