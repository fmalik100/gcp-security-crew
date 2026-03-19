"""GCP MCP server integration for the GCP Security Expert agent.

The GCP Security Expert gets all its GCP access through an MCP server, keeping
the agent decoupled from any specific GCP SDK version.

Supported transports
--------------------
stdio  — spawns a local MCP server process (default; works offline / with ADC)
sse    — connects to a remote MCP server over HTTP/SSE

Configuration via environment variables
----------------------------------------
GCP_MCP_TRANSPORT   "stdio" | "sse"                       (default: stdio)
GCP_MCP_COMMAND     executable to run for stdio transport  (default: uvx)
GCP_MCP_ARGS        space-separated args                   (default: gcp-mcp)
GCP_MCP_SERVER_URL  SSE endpoint URL                       (only for sse)
GCP_PROJECT_ID      passed to the MCP server as an env var
GCP_ORG_ID          optional org-level access
GCP_SERVICE_ACCOUNT_JSON  path to SA key file (if not using ADC)
"""
from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Generator

from mcp import StdioServerParameters
from crewai_tools import MCPServerAdapter


def _build_mcp_env() -> dict[str, str]:
    """Build the environment dict forwarded to the MCP server subprocess."""
    env: dict[str, str] = {k: v for k, v in os.environ.items()}
    # Ensure project/org are explicitly set for the server process
    if project := os.getenv("GCP_PROJECT_ID"):
        env["GOOGLE_CLOUD_PROJECT"] = project
        env["GCLOUD_PROJECT"] = project
    if org := os.getenv("GCP_ORG_ID"):
        env["GCP_ORG_ID"] = org
    if sa_json := os.getenv("GCP_SERVICE_ACCOUNT_JSON"):
        env["GOOGLE_APPLICATION_CREDENTIALS"] = sa_json
    return env


@contextmanager
def gcp_mcp_tools() -> Generator[list, None, None]:
    """Context manager that yields a list of CrewAI-compatible tools backed by the GCP MCP server.

    Usage::

        with gcp_mcp_tools() as tools:
            agent = Agent(tools=tools, ...)
            crew = Crew(agents=[agent], ...)
            crew.kickoff(...)
    """
    transport = os.getenv("GCP_MCP_TRANSPORT", "stdio").lower()

    if transport == "sse":
        server_url = os.getenv("GCP_MCP_SERVER_URL")
        if not server_url:
            raise ValueError(
                "GCP_MCP_SERVER_URL must be set when GCP_MCP_TRANSPORT=sse"
            )
        # SSE transport — connect to a running remote server
        from mcp.client.sse import SseServerParameters  # type: ignore[import]

        server_params = SseServerParameters(url=server_url)
        with MCPServerAdapter(server_params) as tools:
            yield tools

    else:
        # stdio transport (default) — spawn a local MCP server
        command = os.getenv("GCP_MCP_COMMAND", "uvx")
        raw_args = os.getenv("GCP_MCP_ARGS", "gcp-mcp")
        args = raw_args.split()

        server_params = StdioServerParameters(
            command=command,
            args=args,
            env=_build_mcp_env(),
        )
        with MCPServerAdapter(server_params) as tools:
            print(f"\n[MCP] Connected. {len(tools)} tools available:")
            for t in tools:
                print(f"  - {t.name}")
            print()
            yield tools
