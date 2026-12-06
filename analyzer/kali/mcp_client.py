"""MCP Client kết nối tới Kali MCP Server qua SSE transport.

Thay thế KaliClient (HTTP thô) bằng giao thức MCP chuẩn:
- ``list_tools()``  → liệt kê tool (JSON Schema)
- ``call_tool()``   → gọi tool theo tên + tham số có kiểu
- ``health()``      → kiểm tra kết nối

Django (sync) dùng được nhờ ``asyncio.run()`` wrapper.

Yêu cầu: ``pip install mcp httpx-sse``
"""
import asyncio
import json
import logging
import os
import threading

logger = logging.getLogger(__name__)

DEFAULT_URL = "http://127.0.0.1:5000"


def _resolve_url():
    try:
        from django.conf import settings
        url = getattr(settings, "KALI_MCP_URL", None) or getattr(settings, "KALI_URL", None)
        if url:
            return url
    except Exception:
        pass
    return os.environ.get("KALI_MCP_URL", os.environ.get("KALI_URL", DEFAULT_URL))


def _sync(coro):
    """Chạy coroutine từ sync context (safe khi chưa có event loop)."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    # Đang trong async context (hiếm với Django sync views) → chạy trong thread riêng
    result = [None]
    exc = [None]

    def _run():
        try:
            result[0] = asyncio.run(coro)
        except Exception as e:
            exc[0] = e

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    t.join(timeout=660)
    if exc[0]:
        raise exc[0]
    return result[0]


class KaliMCPClient:
    """Client MCP tới Kali VM, giao diện đồng bộ cho Django.

    Tương thích với KaliClient: có .run(command, timeout) và .base_url
    để pipeline checklist/orchestrator dùng được không cần sửa."""

    def __init__(self, url=None, timeout=300):
        self.url = (url or _resolve_url()).rstrip("/")
        self.base_url = self.url
        self.timeout = timeout
        self._tools_cache = None

    # ------------------------------------------------------------------
    # Async core (gọi qua MCP SDK)
    # ------------------------------------------------------------------

    async def _session(self):
        from mcp.client.sse import sse_client
        from mcp import ClientSession
        return sse_client(f"{self.url}/sse"), ClientSession

    async def _list_tools_async(self):
        from mcp.client.sse import sse_client
        from mcp import ClientSession
        async with sse_client(f"{self.url}/sse") as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.list_tools()
                return result.tools

    async def _call_tool_async(self, name: str, arguments: dict):
        from mcp.client.sse import sse_client
        from mcp import ClientSession
        async with sse_client(f"{self.url}/sse") as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool(name, arguments)
                return result

    async def _health_async(self):
        from mcp.client.sse import sse_client
        from mcp import ClientSession
        async with sse_client(f"{self.url}/sse") as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool("health", {})
                return result

    # ------------------------------------------------------------------
    # Sync interface cho Django
    # ------------------------------------------------------------------

    def health(self):
        """Kiểm tra kết nối tới Kali MCP Server."""
        try:
            result = _sync(self._health_async())
            if result.content:
                text = result.content[0].text
                return json.loads(text) if text.startswith("{") else {"status": "ok", "raw": text}
            return {"status": "ok"}
        except Exception as e:
            return {"error": str(e)}

    def list_tools(self):
        """Liệt kê tool trên Kali MCP Server (cached)."""
        if self._tools_cache is not None:
            return self._tools_cache
        try:
            tools = _sync(self._list_tools_async())
            self._tools_cache = [
                {
                    "name": t.name,
                    "description": t.description or "",
                    "inputSchema": t.inputSchema if hasattr(t, "inputSchema") else {},
                }
                for t in tools
            ]
            return self._tools_cache
        except Exception as e:
            logger.warning("Không thể list tools MCP: %s", e)
            return []

    def call_tool(self, name: str, **kwargs):
        """Gọi tool MCP theo tên, trả dict kết quả chuẩn hóa."""
        try:
            result = _sync(self._call_tool_async(name, kwargs))
            if not result.content:
                return {"tool": name, "success": False, "error": "Không có content"}
            text = result.content[0].text
            try:
                return json.loads(text)
            except (json.JSONDecodeError, TypeError):
                return {"tool": name, "success": True, "raw": text}
        except Exception as e:
            return {"tool": name, "success": False, "error": str(e),
                    "findings": []}

    def run(self, command, timeout=None):
        """Chạy lệnh shell trên Kali qua MCP tool run_command.

        Tương thích KaliClient.run(): trả dict {stdout, stderr, return_code,
        success, timed_out, command}."""
        t = int(timeout or self.timeout)
        try:
            result = _sync(self._call_tool_async("run_command", {
                "command": command, "timeout": t,
            }))
            if not result.content:
                return {"success": False, "stdout": "", "stderr": "No content",
                        "command": command, "return_code": -1}
            text = result.content[0].text
            try:
                data = json.loads(text)
                data.setdefault("command", command)
                return data
            except (json.JSONDecodeError, TypeError):
                return {"success": True, "stdout": text, "stderr": "",
                        "command": command, "return_code": 0}
        except Exception as e:
            return {"success": False, "stdout": "", "stderr": str(e),
                    "error": str(e), "command": command, "return_code": -1}

    def invalidate_cache(self):
        self._tools_cache = None


class MCPToolRegistry:
    """Registry tương thích với ToolRegistry cũ, nhưng gọi qua MCP.

    Drop-in replacement: ``reg.list()``, ``reg.call(name, **kw)``,
    ``reg.categories()`` hoạt động giống hệt.
    """

    CATEGORY_MAP = {
        "nmap": "recon_osint", "masscan": "recon_osint",
        "whois_lookup": "recon_osint",
        "whatweb": "dns_web_discovery", "gobuster": "dns_web_discovery",
        "nikto": "dns_web_discovery", "dirsearch": "dns_web_discovery",
        "wafw00f": "dns_web_discovery",
        "katana": "web_crawling_content", "hakrawler": "web_crawling_content",
        "arjun": "web_crawling_content",
        "nuclei": "vuln_scanners", "wpscan": "vuln_scanners",
        "sqlmap": "exploitation_frameworks", "dalfox": "exploitation_frameworks",
        "commix": "exploitation_frameworks", "searchsploit": "exploitation_frameworks",
        "sslscan": "ssl_tls", "testssl": "ssl_tls",
        "hydra": "passwords_auth",
    }

    def __init__(self, client: KaliMCPClient = None):
        self.client = client or KaliMCPClient()

    def list(self, category=None):
        tools = self.client.list_tools()
        out = []
        for t in tools:
            cat = self.CATEGORY_MAP.get(t["name"], "other")
            if category and cat != category:
                continue
            out.append({
                "name": t["name"],
                "title": t["name"].replace("_", " ").title(),
                "description": t["description"],
                "category": cat,
                "params": list((t.get("inputSchema") or {}).get("properties", {}).keys()),
            })
        return out

    def categories(self):
        tools = self.client.list_tools()
        return sorted({self.CATEGORY_MAP.get(t["name"], "other") for t in tools})

    def call(self, name, **kwargs):
        return self.client.call_tool(name, **kwargs)
