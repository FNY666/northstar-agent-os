"""Guard MatchClass keyword attrs (CVE-2026-149931 class blind spot)."""
import ast
DANGEROUS={"__class__","__mro__","__subclasses__","__globals__","__builtins__"}
def scan(src):
    tree=ast.parse(src)
    hits=[]
    for node in ast.walk(tree):
        if isinstance(node,ast.MatchClass):
            for a in node.kwd_attrs:
                if a in DANGEROUS: hits.append(a)
        if isinstance(node,ast.Attribute) and node.attr in DANGEROUS:
            hits.append(node.attr)
    return hits
