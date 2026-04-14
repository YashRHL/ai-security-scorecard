from enum import Enum


class AssetType(str, Enum):
    MCP_SERVER = "mcp_server"
    MODEL = "model"
    AGENT_APP = "agent_app"
    GENAI_APP = "genai_app"
