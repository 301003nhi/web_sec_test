"""Gói công cụ bảo mật Kali — hai chế độ:

1. **MCP** (mặc định): ``build_mcp_registry()`` → kết nối Kali MCP Server qua
   giao thức MCP/SSE. Tool được định nghĩa JSON Schema trên server.

2. **Legacy HTTP**: ``build_registry()`` → gọi ``POST /api/command`` với lệnh
   shell thô. Giữ lại cho tương thích ngược.

Dùng:
    from analyzer.kali import build_mcp_registry
    reg = build_mcp_registry()             # KALI_URL từ môi trường
    reg.list()                             # liệt kê tool (từ MCP Server)
    reg.call("sqlmap", url="...", cookie="...")
"""
from analyzer.kali.registry import ToolRegistry
from analyzer.kali.recon_osint import register as register_recon_osint
from analyzer.kali.dns_web_discovery import register as register_dns_web_discovery
from analyzer.kali.web_crawling_content import register as register_web_crawling_content
from analyzer.kali.vuln_scanners import register as register_vuln_scanners
from analyzer.kali.exploitation_frameworks import register as register_exploitation_frameworks
from analyzer.kali.passwords_auth import register as register_passwords_auth
from analyzer.kali.ssl_tls import register as register_ssl_tls


def build_registry(client=None):
    """Registry nội bộ + client (MCP mặc định, fallback KaliClient HTTP)."""
    if client is None:
        try:
            from analyzer.kali.mcp_client import KaliMCPClient
            client = KaliMCPClient()
        except Exception:
            from analyzer.kali.client import KaliClient
            client = KaliClient()
    reg = ToolRegistry(client)
    register_recon_osint(reg, reg.client)
    register_dns_web_discovery(reg, reg.client)
    register_web_crawling_content(reg, reg.client)
    register_vuln_scanners(reg, reg.client)
    register_exploitation_frameworks(reg, reg.client)
    register_passwords_auth(reg, reg.client)
    register_ssl_tls(reg, reg.client)
    return reg


def build_mcp_registry(url=None):
    """MCP: kết nối Kali MCP Server, trả registry tương thích."""
    from analyzer.kali.mcp_client import KaliMCPClient, MCPToolRegistry
    client = KaliMCPClient(url=url)
    return MCPToolRegistry(client)
