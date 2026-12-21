"""OASIS SARIF 2.1.0 serializer for Sledge security audit findings.

Maps Sledge's concrete-verified memory-safety & control-flow findings (plus
missing binary hardening flags from ``checksec``) to standard CWE identifiers
and produces a GitHub Code Scanning / VS Code SARIF Viewer compatible report.
"""

from __future__ import annotations

import os

from . import __version__

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_RULE_CATALOG: dict[str, dict] = {
    "heap_oob_write": {
        "id": "SLEDGE-CWE-787",
        "cwe": "CWE-787",
        "name": "HeapOutOfBoundsWrite",
        "level": "error",
        "short": "Verified heap out-of-bounds write",
    },
    "heap_oob_read": {
        "id": "SLEDGE-CWE-125",
        "cwe": "CWE-125",
        "name": "HeapOutOfBoundsRead",
        "level": "error",
        "short": "Verified heap out-of-bounds read",
    },
    "heap_uaf_write": {
        "id": "SLEDGE-CWE-416-W",
        "cwe": "CWE-416",
        "name": "HeapUseAfterFreeWrite",
        "level": "error",
        "short": "Verified heap use-after-free write",
    },
    "heap_uaf_read": {
        "id": "SLEDGE-CWE-416-R",
        "cwe": "CWE-416",
        "name": "HeapUseAfterFreeRead",
        "level": "error",
        "short": "Verified heap use-after-free read",
    },
    "heap_double_free": {
        "id": "SLEDGE-CWE-415",
        "cwe": "CWE-415",
        "name": "HeapDoubleFree",
        "level": "error",
        "short": "Verified heap double-free",
    },
    "heap_invalid_free": {
        "id": "SLEDGE-CWE-763",
        "cwe": "CWE-763",
        "name": "HeapInvalidFree",
        "level": "error",
        "short": "Verified invalid heap free",
    },
    "stack_canary_corrupted": {
        "id": "SLEDGE-CWE-121",
        "cwe": "CWE-121",
        "name": "StackBufferOverflow",
        "level": "error",
        "short": "Verified stack buffer overflow (stack canary corrupted)",
    },
    "assertion_failed": {
        "id": "SLEDGE-CWE-617",
        "cwe": "CWE-617",
        "name": "ReachableAssertion",
        "level": "warning",
        "short": "Verified reachable assertion / abort",
    },
    "arbitrary_pc_control": {
        "id": "SLEDGE-CWE-822",
        "cwe": "CWE-822",
        "name": "ControlFlowHijack",
        "level": "error",
        "short": "Verified input-controlled indirect control-flow transfer",
    },
    "hardening_no_nx": {
        "id": "SLEDGE-HARDENING-NX",
        "cwe": "CWE-693",
        "name": "MissingNXProtection",
        "level": "warning",
        "short": "Binary lacks non-executable stack/segment (NX) protection",
    },
    "hardening_no_pie": {
        "id": "SLEDGE-HARDENING-PIE",
        "cwe": "CWE-693",
        "name": "MissingPIEProtection",
        "level": "note",
        "short": "Binary is not compiled as Position-Independent Executable (PIE)",
    },
}


def _make_rule(spec: dict) -> dict:
    return {
        "id": spec["id"],
        "name": spec["name"],
        "shortDescription": {"text": spec["short"]},
        "defaultConfiguration": {"level": spec["level"]},
        "properties": {
            "tags": ["security", f"external/cwe/{spec['cwe'].lower()}"],
            "cwe": spec["cwe"],
        },
    }


def audit_to_sarif(audit_result: dict, include_hardening: bool = True) -> dict:
    """Convert :func:`sledge.audit.audit_binary` output to OASIS SARIF 2.1.0 JSON."""
    binary = audit_result.get("binary", "<binary>")
    rel_uri = os.path.relpath(binary) if os.path.isabs(binary) else binary
    cs = audit_result.get("checksec", {})

    rules_used: dict[str, dict] = {}
    results: list[dict] = []

    for finding in audit_result.get("findings", []):
        kind = finding.get("kind", "heap_oob_write")
        spec = _RULE_CATALOG.get(kind) or {
            "id": f"SLEDGE-{kind.upper()}",
            "cwe": "CWE-119",
            "name": kind,
            "level": "error",
            "short": f"Verified binary security finding ({kind})",
        }
        rules_used[spec["id"]] = _make_rule(spec)

        if finding.get("class") == "memory_safety":
            msg = (
                f"{spec['short']} ({spec['cwe']}): {finding.get('detail', '')}. "
                f"Verified minimal reproducer ({finding.get('minimal_len', 0)}B): "
                f"{finding.get('minimal_hex', '')}"
            )
            props = {
                "verified": bool(finding.get("verified")),
                "cwe": spec["cwe"],
                "minimal_hex": finding.get("minimal_hex", ""),
                "minimal_len": finding.get("minimal_len", 0),
                "arch": cs.get("arch", "unknown"),
            }
        else:
            msg = (
                f"{spec['short']} ({spec['cwe']}): input bytes "
                f"{finding.get('controlled_offsets', [])} control execution target. "
                f"Verified reproducer: {finding.get('input_hex', '')}"
            )
            props = {
                "verified": bool(finding.get("verified")),
                "cwe": spec["cwe"],
                "controlled_offsets": finding.get("controlled_offsets", []),
                "input_hex": finding.get("input_hex", ""),
                "arch": cs.get("arch", "unknown"),
            }

        results.append({
            "ruleId": spec["id"],
            "level": spec["level"],
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": rel_uri},
                },
            }],
            "properties": props,
        })

    if include_hardening and cs:
        if cs.get("nx") is False:
            spec = _RULE_CATALOG["hardening_no_nx"]
            rules_used[spec["id"]] = _make_rule(spec)
            results.append({
                "ruleId": spec["id"],
                "level": spec["level"],
                "message": {"text": f"{spec['short']} (arch={cs.get('arch')}, abi={cs.get('abi')})."},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}}}],
            })
        if cs.get("pie") is False:
            spec = _RULE_CATALOG["hardening_no_pie"]
            rules_used[spec["id"]] = _make_rule(spec)
            results.append({
                "ruleId": spec["id"],
                "level": spec["level"],
                "message": {"text": f"{spec['short']} (arch={cs.get('arch')}, abi={cs.get('abi')})."},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}}}],
            })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Sledge",
                    "version": __version__,
                    "informationUri": "https://github.com/watanabe-hsad/sledge",
                    "rules": list(rules_used.values()),
                },
            },
            "results": results,
        }],
    }
