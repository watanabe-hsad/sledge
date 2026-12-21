# Security Policy

## Scope & Intended Use

Sledge is a binary analysis, formal verification, and vulnerability-remediation workbench intended for defensive security auditing, software verification, and educational research on binaries you own or are authorized to analyze.

## Security Considerations When Running Sledge

- **MCP Server (`sledge mcp`)**: Always pass `--root <workspace_dir>` when exposing Sledge to an autonomous AI agent so all file reads and writes (`sledge_patch`, `sledge_report`, `sledge_audit --sarif`) are strictly confined to your target workspace.
- **Concrete Execution & Native Oracle (`sledge diff`)**: Sledge's built-in CPU interpreter runs in pure Python without executing host syscalls. However, `sledge diff` invokes the native binary directly (or via Docker); only run `sledge diff` on trusted or sandboxed test binaries.

## Reporting a Vulnerability

If you discover a security vulnerability in Sledge itself (e.g., command injection, path traversal in the MCP server, or sandbox escape), please report it privately via GitHub Security Advisories on `watanabe-hsad/sledge` rather than opening a public issue.
