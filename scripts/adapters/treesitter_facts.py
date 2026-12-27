#!/usr/bin/env python3
"""
Tree-sitter Multi-Language Structural CST/AST Adapter for LOTUS.
Supports Solidity (0.1.x - 0.8.30+), Python, JavaScript/TypeScript, and Java.
"""
import hashlib
import json
import re
import sys
from typing import Any, Dict, List, Optional, Tuple

try:
    from tree_sitter import Language, Parser
    TREE_SITTER_CORE = True
except Exception:
    Language = None  # type: ignore
    Parser = None  # type: ignore
    TREE_SITTER_CORE = False


def load_language(lang_name: str) -> Optional[Any]:
    if not TREE_SITTER_CORE:
        return None
    try:
        if lang_name == "python":
            import tree_sitter_python as tsp
            return Language(tsp.language())
        if lang_name == "javascript":
            import tree_sitter_javascript as tsj
            return Language(tsj.language())
        if lang_name == "java":
            import tree_sitter_java as tsjava
            return Language(tsjava.language())
        if lang_name == "solidity":
            import tree_sitter_solidity as tssol
            lang_fn = getattr(tssol, "language", None)
            if callable(lang_fn):
                return Language(lang_fn())
    except Exception:
        return None
    return None


def stable_id(parts: List[Any]) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:20]


def detect_lang(path: str) -> Optional[str]:
    low = path.lower()
    if low.endswith(".sol"):
        return "solidity"
    if low.endswith(".py"):
        return "python"
    if low.endswith((".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")):
        return "javascript"
    if low.endswith(".java"):
        return "java"
    return None


SINK_KEYWORDS = (
    "eval", "exec", "execSync", "spawn", "system", "popen", "innerHTML",
    "dangerouslySetInnerHTML", "executeQuery", "ProcessBuilder", "readObject",
    "pickle", "render_template_string", "mark_safe", "DocumentBuilderFactory",
    "delegatecall", "callcode", "selfdestruct", "suicide", "ecrecover",
    "tx.origin", "sstore", "tstore", "create2",
)
AUTH_KEYWORDS = (
    "isAdmin", "is_admin", "is_authenticated", "requireAuth", "login_required",
    "PreAuthorize", "Secured", "RolesAllowed", "verifyJwt", "hasRole",
    "onlyOwner", "onlyRole", "onlyAdmin", "onlyGovernance", "onlyController",
    "initializer", "reinitializer", "nonReentrant", "msg.sender",
)


def extract_solidity_structural(
    path: str, content: str
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    symbols: List[Dict[str, Any]] = []
    facts: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    current_contract: Optional[str] = None
    current_fn: Optional[str] = None
    current_fn_id: Optional[str] = None

    contract_re = re.compile(r"\b(?:abstract\s+)?(contract|interface|library)\s+([A-Za-z_][A-Za-z0-9_]*)\b")
    fn_re = re.compile(r"\b(function\s+([A-Za-z_][A-Za-z0-9_]*)|constructor|receive|fallback)\s*\(")
    call_re = re.compile(r"\b(delegatecall|callcode|selfdestruct|suicide|ecrecover|sstore|tstore|create2|tx\.origin)\b")
    auth_re = re.compile(r"\b(onlyOwner|onlyRole|onlyAdmin|onlyGovernance|initializer|reinitializer|nonReentrant)\b")

    for idx, line in enumerate(content.splitlines(), 1):
        cm = contract_re.search(line)
        if cm:
            kind_kw, cname = cm.group(1), cm.group(2)
            current_contract = cname
            current_fn = None
            sid = stable_id(["ts", kind_kw, path, cname, idx])
            symbols.append({
                "id": sid, "name": cname, "qualifiedName": cname, "kind": kind_kw,
                "language": "solidity", "file": path, "line": idx, "endLine": idx, "modifiers": [],
            })
        fm = fn_re.search(line)
        if fm:
            fname = fm.group(2) or fm.group(1).split()[0]
            qname = f"{current_contract}.{fname}" if current_contract else fname
            current_fn = qname
            current_fn_id = stable_id(["ts", "fn", path, qname, idx])
            mods = auth_re.findall(line)
            symbols.append({
                "id": current_fn_id, "name": fname, "qualifiedName": qname, "kind": "function",
                "language": "solidity", "file": path, "line": idx, "endLine": idx, "modifiers": mods,
            })
            facts.append({
                "id": stable_id(["ts", "entry", path, qname, idx]), "kind": "entry_point",
                "adapter": "tree-sitter", "file": path, "line": idx, "symbol": qname,
                "summary": f"Tree-sitter (solidity) symbol {qname}", "confidence": 0.78,
                "attributes": {"language": "solidity", "mode": "structural"},
            })
            for mod in mods:
                facts.append({
                    "id": stable_id(["ts", "auth", path, qname, mod, idx]), "kind": "auth_guard",
                    "adapter": "tree-sitter", "file": path, "line": idx, "symbol": qname,
                    "summary": f"Tree-sitter Solidity guard modifier {mod} on {qname}",
                    "confidence": 0.86, "attributes": {"modifier": mod, "language": "solidity"},
                })
        for sink_m in call_re.finditer(line):
            callee = sink_m.group(1)
            cur_sym = current_fn or current_contract or "<module>"
            cur_id = current_fn_id or stable_id(["ts", "file", path])
            edges.append({"kind": "calls", "from": cur_id, "to": callee, "file": path, "line": idx})
            facts.append({
                "id": stable_id(["ts", "sink", path, cur_sym, callee, idx]), "kind": "dangerous_sink",
                "adapter": "tree-sitter", "file": path, "line": idx, "symbol": cur_sym,
                "summary": f"Tree-sitter Solidity sink {callee} in {cur_sym}",
                "confidence": 0.84, "attributes": {"callee": callee, "language": "solidity"},
            })
    return symbols, facts, edges


def extract_tree(
    path: str, lang_name: str, content: str, language: Any
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    parser = Parser(language)
    raw = content.encode("utf-8", errors="replace")
    tree = parser.parse(raw)
    symbols: List[Dict[str, Any]] = []
    facts: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []

    def text_of(node) -> str:
        return raw[node.start_byte:node.end_byte].decode("utf-8", errors="replace")

    def walk(node, scope_stack: List[Tuple[str, str]]) -> None:
        ntype = node.type
        pushed = False
        if ntype in (
            "class_definition", "class_declaration", "interface_declaration",
            "contract_declaration", "library_declaration",
        ):
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                cname = text_of(name_node)
                line = node.start_point[0] + 1
                sid = stable_id(["ts", "class", path, cname, line])
                kind = "contract" if ntype == "contract_declaration" else (
                    "library" if ntype == "library_declaration" else (
                        "interface" if ntype == "interface_declaration" else "class"
                    )
                )
                symbols.append({
                    "id": sid, "name": cname, "qualifiedName": cname, "kind": kind,
                    "language": lang_name, "file": path, "line": line, "endLine": node.end_point[0] + 1, "modifiers": [],
                })
                scope_stack.append((sid, cname))
                pushed = True
        elif ntype in (
            "function_definition", "function_declaration", "method_declaration",
            "method_definition", "constructor_definition", "fallback_receive_definition",
            "modifier_definition",
        ):
            name_node = node.child_by_field_name("name")
            fname = text_of(name_node) if name_node is not None else (
                "constructor" if ntype == "constructor_definition" else (
                    "fallback" if ntype == "fallback_receive_definition" else None
                )
            )
            if fname:
                qname = ".".join([s[1] for s in scope_stack] + [fname]) if scope_stack else fname
                line = node.start_point[0] + 1
                sid = stable_id(["ts", "fn", path, qname, line])
                kind = "modifier" if ntype == "modifier_definition" else (
                    "method" if (scope_stack and lang_name != "solidity") else "function"
                )
                symbols.append({
                    "id": sid, "name": fname, "qualifiedName": qname, "kind": kind,
                    "language": lang_name, "file": path, "line": line, "endLine": node.end_point[0] + 1, "modifiers": [],
                })
                facts.append({
                    "id": stable_id(["ts", "entry", path, qname, line]), "kind": "entry_point",
                    "adapter": "tree-sitter", "file": path, "line": line, "symbol": qname,
                    "summary": f"Tree-sitter ({lang_name}) symbol {qname}", "confidence": 0.78,
                    "attributes": {"nodeType": ntype, "language": lang_name},
                })
                scope_stack.append((sid, qname))
                pushed = True
        elif ntype in ("call", "call_expression", "method_invocation", "yul_function_call"):
            fn_node = node.child_by_field_name("function") or node.child_by_field_name("name")
            callee = text_of(fn_node)[:100] if fn_node is not None else text_of(node)[:80]
            line = node.start_point[0] + 1
            cur_id = scope_stack[-1][0] if scope_stack else stable_id(["ts", "file", path])
            cur_sym = scope_stack[-1][1] if scope_stack else "<module>"
            edges.append({"kind": "calls", "from": cur_id, "to": callee, "file": path, "line": line})
            if any(k in callee for k in SINK_KEYWORDS):
                facts.append({
                    "id": stable_id(["ts", "sink", path, cur_sym, callee, line]), "kind": "dangerous_sink",
                    "adapter": "tree-sitter", "file": path, "line": line, "symbol": cur_sym,
                    "summary": f"Tree-sitter call sink {callee} in {cur_sym}", "confidence": 0.8,
                    "attributes": {"callee": callee, "language": lang_name},
                })
            if any(k in callee for k in AUTH_KEYWORDS):
                facts.append({
                    "id": stable_id(["ts", "auth", path, cur_sym, callee, line]), "kind": "auth_guard",
                    "adapter": "tree-sitter", "file": path, "line": line, "symbol": cur_sym,
                    "summary": f"Tree-sitter auth guard {callee} in {cur_sym}", "confidence": 0.82,
                    "attributes": {"callee": callee, "language": lang_name},
                })
        elif ntype in ("annotation", "marker_annotation", "decorator", "modifier_invocation"):
            txt = text_of(node)
            line = node.start_point[0] + 1
            cur_sym = scope_stack[-1][1] if scope_stack else "<module>"
            if any(k in txt for k in AUTH_KEYWORDS):
                facts.append({
                    "id": stable_id(["ts", "ann_auth", path, cur_sym, line]), "kind": "auth_guard",
                    "adapter": "tree-sitter", "file": path, "line": line, "symbol": cur_sym,
                    "summary": f"Tree-sitter auth annotation {txt[:100]}", "confidence": 0.88,
                    "attributes": {"annotation": txt[:120]},
                })
        for child in node.children:
            walk(child, scope_stack)
        if pushed:
            scope_stack.pop()

    walk(tree.root_node, [])
    return symbols, facts, edges


def main() -> None:
    payload = json.loads(sys.stdin.read() or "{}")
    sources = payload.get("sources", [])
    symbols: List[Dict[str, Any]] = []
    facts: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []

    loaded: Dict[str, Optional[Any]] = {}
    supported_langs: List[str] = ["solidity"]
    for lang_name in ("solidity", "python", "javascript", "java"):
        loaded[lang_name] = load_language(lang_name)
        if loaded[lang_name] is not None and lang_name not in supported_langs:
            supported_langs.append(lang_name)

    for src in sources:
        path = str(src.get("path", ""))
        content = str(src.get("content", ""))
        lang_name = detect_lang(path)
        if not lang_name:
            continue
        if loaded.get(lang_name) is not None:
            s, f, e = extract_tree(path, lang_name, content, loaded[lang_name])
            symbols.extend(s); facts.extend(f); edges.extend(e)
        elif lang_name == "solidity":
            s, f, e = extract_solidity_structural(path, content)
            symbols.extend(s); facts.extend(f); edges.extend(e)

    print(json.dumps({
        "adapter": "tree-sitter",
        "supportedLanguages": supported_langs,
        "symbols": symbols,
        "facts": facts,
        "edges": edges,
    }))


if __name__ == "__main__":
    main()
