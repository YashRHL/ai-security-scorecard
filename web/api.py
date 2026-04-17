"""FastAPI backend for the AI Security Scorecard UI."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel
from datetime import datetime

from scorecard.models.asset import AssetType
from scorecard.engine.yaml_runner import run_scorecard

app = FastAPI(title="AI Security Scorecard", version="2.0")


class ScanRequest(BaseModel):
    asset_type: str
    identifier: str


class PillarResult(BaseModel):
    pillar_id: str
    display_name: str
    weight: float
    raw_total: float
    max_total: float
    percentage: float
    check_count: int
    checks: list[dict]


class ScanResponse(BaseModel):
    identifier: str
    asset_type: str
    score: float
    grade: str
    evidence_coverage: float
    suppressed: bool
    auto_fail: bool
    auto_fail_reasons: list[str]
    pillars: list[PillarResult]
    top_positive: list[dict]
    top_negative: list[dict]
    reference_url: str = ""
    description: str = ""


@app.post("/api/scan", response_model=ScanResponse)
async def scan(req: ScanRequest):
    try:
        asset_type = AssetType(req.asset_type)
    except ValueError:
        raise HTTPException(400, f"Invalid asset type: {req.asset_type}")

    try:
        report = await run_scorecard(asset_type, req.identifier)
    except Exception as e:
        raise HTTPException(500, f"Scan failed: {str(e)}")

    c = report.composite
    pillars = []
    for ps in c.pillar_scores:
        checks = []
        for param in ps.parameter_scores:
            checks.append({
                "id": param.parameter_id,
                "name": param.name,
                "score": round(param.adjusted_score, 1),
                "max": param.max_points,
                "has_evidence": param.has_evidence,
                "passed": param.adjusted_score > 0,
                "reason": param.reason,
            })
        pillars.append(PillarResult(
            pillar_id=ps.pillar_id,
            display_name=ps.display_name,
            weight=ps.weight,
            raw_total=round(ps.raw_total, 1),
            max_total=ps.max_total,
            percentage=round(ps.percentage, 1),
            check_count=len(ps.parameter_scores),
            checks=checks,
        ))

    # Derive reference URL and description
    ident = report.identifier
    at = report.asset_type.value
    ref_url = ""
    desc = ""
    if at == "genai_app":
        ref_url = ident if ident.startswith("http") else f"https://{ident}"
        desc = f"GenAI application at {ident}"
    elif at == "agent_app":
        ref_url = f"https://github.com/{ident}" if "github.com" not in ident else ident
        desc = f"Agentic application repository"
    elif at == "model":
        ref_url = f"https://huggingface.co/{ident}"
        desc = f"AI model on HuggingFace"
    elif at == "mcp_server":
        ref_url = f"https://registry.modelcontextprotocol.io"
        desc = f"MCP server from the registry"

    # Check catalog for a better description
    for item in CATALOG:
        if item["id"] == ident:
            desc = item.get("desc", desc)
            break

    return ScanResponse(
        identifier=report.identifier,
        asset_type=report.asset_type.value,
        score=round(c.score, 1),
        grade=c.grade.value,
        evidence_coverage=round(c.evidence_coverage, 1),
        suppressed=c.suppressed,
        auto_fail=c.auto_fail,
        auto_fail_reasons=c.auto_fail_reasons,
        pillars=pillars,
        top_positive=[rc.model_dump() for rc in c.top_positive],
        top_negative=[rc.model_dump() for rc in c.top_negative],
        reference_url=ref_url,
        description=desc,
    )


@app.get("/api/health")
async def health():
    return {"status": "ok", "version": "2.0"}


@app.post("/api/pdf")
async def generate_pdf(req: ScanRequest):
    from fpdf import FPDF

    try:
        asset_type = AssetType(req.asset_type)
    except ValueError:
        raise HTTPException(400, f"Invalid asset type: {req.asset_type}")

    try:
        report = await run_scorecard(asset_type, req.identifier)
    except Exception as e:
        raise HTTPException(500, f"Scan failed: {str(e)}")

    c = report.composite
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    def sc(pct):
        if pct >= 70: return (16, 185, 129)
        if pct >= 40: return (245, 158, 11)
        return (239, 68, 68)

    def status(p):
        if not p.has_evidence: return "N/A"
        if p.adjusted_score > 0 and p.adjusted_score >= p.max_points * 0.8: return "No"
        if p.adjusted_score > 0: return "Partial"
        return "Yes"

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.add_page()
    pdf.set_fill_color(9, 9, 11)
    pdf.rect(0, 0, 210, 297, 'F')

    # Header
    pdf.set_fill_color(225, 29, 72)
    pdf.rect(10, 10, 5, 5, 'F')
    pdf.set_text_color(161, 161, 170)
    pdf.set_font("Helvetica", "B", 8)
    pdf.set_xy(18, 10)
    pdf.cell(0, 5, "REDHUNT LABS", ln=False)
    pdf.set_xy(150, 10)
    pdf.set_font("Helvetica", "", 7)
    pdf.set_text_color(82, 82, 91)
    pdf.cell(0, 5, now, align="R")

    pdf.set_xy(10, 18)
    pdf.set_font("Helvetica", "", 7)
    pdf.set_text_color(82, 82, 91)
    pdf.cell(0, 4, "AI SECURITY SCORECARD REPORT")

    # Divider
    pdf.set_draw_color(39, 39, 42)
    pdf.line(10, 24, 200, 24)

    # Asset info
    pdf.set_xy(10, 28)
    pdf.set_font("Helvetica", "", 7)
    pdf.set_text_color(113, 113, 122)
    type_label = TYPE_LABELS.get(report.asset_type.value, report.asset_type.value)
    pdf.cell(0, 4, type_label.upper())

    pdf.set_xy(10, 33)
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(228, 228, 231)
    pdf.cell(0, 10, report.identifier)

    total_checks = sum(len(ps.parameter_scores) for ps in c.pillar_scores)
    pdf.set_xy(10, 44)
    pdf.set_font("Helvetica", "", 8)
    pdf.set_text_color(113, 113, 122)
    pdf.cell(0, 5, f"{total_checks} checks / {c.evidence_coverage:.0f}% evidence")

    # Score (right side)
    score_rgb = sc(c.score * 10)
    pdf.set_xy(150, 28)
    pdf.set_font("Helvetica", "B", 36)
    pdf.set_text_color(*score_rgb)
    pdf.cell(50, 16, f"{c.score:.1f}", align="R")
    pdf.set_xy(150, 44)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(113, 113, 122)
    pdf.cell(50, 5, "/10", align="R")
    pdf.set_xy(150, 50)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(*score_rgb)
    pdf.cell(50, 6, f"Grade: {c.grade.value}", align="R")

    # Auto-fail / suppressed alerts
    y = 54
    if c.auto_fail:
        for r in c.auto_fail_reasons:
            y += 6
            pdf.set_xy(10, y)
            pdf.set_font("Helvetica", "B", 7)
            pdf.set_text_color(252, 165, 165)
            pdf.cell(0, 4, f"AUTO FAIL: {r}")
    if c.suppressed:
        y += 6
        pdf.set_xy(10, y)
        pdf.set_font("Helvetica", "", 7)
        pdf.set_text_color(252, 211, 77)
        pdf.cell(0, 4, f"Evidence coverage {c.evidence_coverage:.0f}%. Grade suppressed.")

    # Divider
    y += 8
    pdf.set_draw_color(39, 39, 42)
    pdf.line(10, y, 200, y)

    # Pillar breakdown
    y += 6
    pdf.set_xy(10, y)
    pdf.set_font("Helvetica", "B", 7)
    pdf.set_text_color(113, 113, 122)
    pdf.cell(0, 4, "PILLAR BREAKDOWN")
    y += 8

    for ps in c.pillar_scores:
        col = sc(ps.percentage)
        pdf.set_xy(10, y)
        pdf.set_font("Helvetica", "", 8)
        pdf.set_text_color(228, 228, 231)
        pdf.cell(60, 5, ps.display_name)

        # Bar background
        pdf.set_fill_color(39, 39, 42)
        pdf.rect(72, y + 1.5, 80, 2.5, 'F')
        # Bar fill
        fill_w = max(0.5, 80 * ps.percentage / 100)
        pdf.set_fill_color(*col)
        pdf.rect(72, y + 1.5, fill_w, 2.5, 'F')

        pdf.set_xy(155, y)
        pdf.set_font("Helvetica", "B", 8)
        pdf.set_text_color(*col)
        pdf.cell(15, 5, f"{ps.percentage:.0f}%", align="R")

        pdf.set_xy(172, y)
        pdf.set_font("Helvetica", "", 7)
        pdf.set_text_color(113, 113, 122)
        pdf.cell(28, 5, f"{ps.raw_total:.0f}/{ps.max_total:.0f} pts", align="R")

        y += 7

    # Divider
    y += 4
    pdf.set_draw_color(39, 39, 42)
    pdf.line(10, y, 200, y)

    # Security checks per pillar
    y += 6
    pdf.set_xy(10, y)
    pdf.set_font("Helvetica", "B", 7)
    pdf.set_text_color(113, 113, 122)
    pdf.cell(0, 4, "SECURITY CHECKS")
    y += 8

    for ps in c.pillar_scores:
        if y > 265:
            pdf.add_page()
            pdf.set_fill_color(9, 9, 11)
            pdf.rect(0, 0, 210, 297, 'F')
            y = 15

        pdf.set_xy(10, y)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(228, 228, 231)
        pdf.cell(0, 5, ps.display_name)
        y += 7

        for param in ps.parameter_scores:
            if y > 275:
                pdf.add_page()
                pdf.set_fill_color(9, 9, 11)
                pdf.rect(0, 0, 210, 297, 'F')
                y = 15

            st = status(param)

            # Left border for failures
            if st == "Yes":
                pdf.set_fill_color(225, 29, 72)
                pdf.rect(10, y, 1, 10, 'F')

            # Check name
            pdf.set_xy(13, y)
            pdf.set_font("Helvetica", "B", 8)
            if st == "Yes":
                pdf.set_text_color(248, 113, 113)
            else:
                pdf.set_text_color(228, 228, 231)
            pdf.cell(140, 4, param.name)

            # Status badge
            pdf.set_xy(170, y)
            pdf.set_font("Helvetica", "B", 7)
            if st == "Yes": pdf.set_text_color(248, 113, 113)
            elif st == "No": pdf.set_text_color(52, 211, 153)
            elif st == "Partial": pdf.set_text_color(251, 191, 36)
            else: pdf.set_text_color(113, 113, 122)
            pdf.cell(30, 4, st, align="R")

            # Description
            desc = "Evidence of existence not found" if not param.has_evidence else ("Check passed" if st == "No" else (f"scored {param.adjusted_score:.1f} of {param.max_points:.0f}" if st == "Yes" else "Partially met"))
            pdf.set_xy(13, y + 4.5)
            pdf.set_font("Helvetica", "", 6)
            pdf.set_text_color(113, 113, 122)
            pdf.cell(140, 3, desc)

            y += 11

        y += 3

    # Footer
    y = max(y + 5, 280)
    if y > 285:
        pdf.add_page()
        pdf.set_fill_color(9, 9, 11)
        pdf.rect(0, 0, 210, 297, 'F')
        y = 280
    pdf.set_draw_color(39, 39, 42)
    pdf.line(10, y, 200, y)
    pdf.set_xy(10, y + 3)
    pdf.set_font("Helvetica", "", 6)
    pdf.set_text_color(82, 82, 91)
    pdf.cell(95, 3, "RedHunt Labs AI Security Scorecard v2.0")
    pdf.cell(95, 3, "160 checks, metadata only", align="R")

    pdf_bytes = pdf.output()
    filename = f"scorecard_{report.identifier.replace('/', '-').replace(':', '').replace('https', '')}.pdf"
    return Response(content=bytes(pdf_bytes), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{filename}"'})


# ── Catalog: cross-type search index ─────────────────────────────────────────

CATALOG = [
    # GenAI Apps
    {"id": "https://claude.ai", "name": "Claude", "desc": "Anthropic's AI assistant", "type": "genai_app", "tags": ["anthropic", "assistant", "chat"]},
    {"id": "https://chat.openai.com", "name": "ChatGPT", "desc": "OpenAI's conversational AI", "type": "genai_app", "tags": ["openai", "chat", "gpt"]},
    {"id": "https://gemini.google.com", "name": "Gemini", "desc": "Google's AI assistant", "type": "genai_app", "tags": ["google", "assistant"]},
    {"id": "https://cursor.com", "name": "Cursor", "desc": "AI code editor", "type": "genai_app", "tags": ["coding", "editor", "ide"]},
    {"id": "https://copilot.microsoft.com", "name": "Microsoft Copilot", "desc": "AI assistant by Microsoft", "type": "genai_app", "tags": ["microsoft", "assistant"]},
    {"id": "https://perplexity.ai", "name": "Perplexity", "desc": "AI search engine", "type": "genai_app", "tags": ["search", "research"]},
    {"id": "https://midjourney.com", "name": "Midjourney", "desc": "AI image generation", "type": "genai_app", "tags": ["image", "creative", "art"]},
    {"id": "https://poe.com", "name": "Poe", "desc": "Multi-model AI chat by Quora", "type": "genai_app", "tags": ["quora", "multi-model", "chat"]},
    {"id": "https://you.com", "name": "You.com", "desc": "AI search and assistant", "type": "genai_app", "tags": ["search", "assistant"]},
    {"id": "https://huggingface.co/chat", "name": "HuggingChat", "desc": "Open source AI chat", "type": "genai_app", "tags": ["huggingface", "open-source", "chat"]},
    {"id": "https://deepseek.com", "name": "DeepSeek", "desc": "DeepSeek AI assistant", "type": "genai_app", "tags": ["deepseek", "chat", "coding"]},
    {"id": "https://v0.dev", "name": "v0 by Vercel", "desc": "AI UI generation", "type": "genai_app", "tags": ["vercel", "ui", "frontend"]},
    {"id": "https://bolt.new", "name": "Bolt", "desc": "AI full-stack app builder", "type": "genai_app", "tags": ["coding", "fullstack"]},
    {"id": "https://replit.com", "name": "Replit", "desc": "AI-powered coding platform", "type": "genai_app", "tags": ["coding", "ide", "cloud"]},
    {"id": "https://notion.so", "name": "Notion AI", "desc": "AI-powered workspace", "type": "genai_app", "tags": ["productivity", "writing", "docs"]},
    {"id": "https://firefly.adobe.com", "name": "Adobe Firefly", "desc": "AI image generation by Adobe", "type": "genai_app", "tags": ["adobe", "image", "creative"]},

    # AI Models
    {"id": "meta-llama/Llama-2-7b-chat-hf", "name": "Llama 2 7B Chat", "desc": "Meta's conversational LLM", "type": "model", "tags": ["meta", "chat", "7B"]},
    {"id": "meta-llama/Meta-Llama-3-8B", "name": "Llama 3 8B", "desc": "Meta's latest open LLM", "type": "model", "tags": ["meta", "llama3"]},
    {"id": "mistralai/Mistral-7B-v0.1", "name": "Mistral 7B", "desc": "Mistral AI foundation model", "type": "model", "tags": ["mistral", "foundation"]},
    {"id": "mistralai/Mixtral-8x7B-v0.1", "name": "Mixtral 8x7B", "desc": "Mistral's mixture of experts model", "type": "model", "tags": ["mistral", "moe"]},
    {"id": "google/gemma-2b", "name": "Gemma 2B", "desc": "Google's lightweight open model", "type": "model", "tags": ["google", "lightweight"]},
    {"id": "microsoft/phi-2", "name": "Phi 2", "desc": "Microsoft's small language model", "type": "model", "tags": ["microsoft", "small"]},
    {"id": "tiiuae/falcon-7b", "name": "Falcon 7B", "desc": "TII's open source LLM", "type": "model", "tags": ["tii", "open-source"]},
    {"id": "EleutherAI/gpt-neo-2.7B", "name": "GPT Neo 2.7B", "desc": "EleutherAI open GPT", "type": "model", "tags": ["eleutherai", "open-source"]},
    {"id": "deepseek-ai/deepseek-coder-6.7b-base", "name": "DeepSeek Coder 6.7B", "desc": "Code generation model", "type": "model", "tags": ["deepseek", "coding"]},
    {"id": "Qwen/Qwen2-7B", "name": "Qwen 2 7B", "desc": "Alibaba's multilingual LLM", "type": "model", "tags": ["alibaba", "multilingual"]},
    {"id": "stabilityai/stable-diffusion-xl-base-1.0", "name": "Stable Diffusion XL", "desc": "Stability AI image generation", "type": "model", "tags": ["stability", "image", "diffusion"]},
    {"id": "openai/whisper-large-v3", "name": "Whisper Large v3", "desc": "OpenAI speech recognition", "type": "model", "tags": ["openai", "speech", "audio"]},
    {"id": "anthropic/claude-3-opus", "name": "Claude 3 Opus", "desc": "Anthropic's most capable model", "type": "model", "tags": ["anthropic", "claude"]},
    {"id": "openai/gpt-4", "name": "GPT-4", "desc": "OpenAI's flagship model", "type": "model", "tags": ["openai", "gpt4"]},

    # Agent Apps
    {"id": "Significant-Gravitas/AutoGPT", "name": "AutoGPT", "desc": "Autonomous AI agent for task execution", "type": "agent_app", "tags": ["autonomous", "tasks"]},
    {"id": "All-Hands-AI/OpenHands", "name": "OpenHands", "desc": "AI software development agent", "type": "agent_app", "tags": ["coding", "development"]},
    {"id": "stitionai/devika", "name": "Devika", "desc": "AI software engineer agent", "type": "agent_app", "tags": ["coding", "agent"]},
    {"id": "gpt-engineer-org/gpt-engineer", "name": "GPT Engineer", "desc": "Generate codebases from prompts", "type": "agent_app", "tags": ["codegen", "engineering"]},
    {"id": "langchain-ai/langchain", "name": "LangChain", "desc": "Framework for LLM applications", "type": "agent_app", "tags": ["framework", "llm"]},
    {"id": "yoheinakajima/babyagi", "name": "BabyAGI", "desc": "AI task planning and execution", "type": "agent_app", "tags": ["planning", "autonomous"]},
    {"id": "microsoft/autogen", "name": "AutoGen", "desc": "Microsoft's multi-agent framework", "type": "agent_app", "tags": ["microsoft", "multi-agent"]},
    {"id": "crewAIInc/crewAI", "name": "CrewAI", "desc": "Role-based AI agent orchestration", "type": "agent_app", "tags": ["orchestration", "roles"]},
    {"id": "anthropics/claude-code", "name": "Claude Code", "desc": "Anthropic's CLI coding agent", "type": "agent_app", "tags": ["anthropic", "claude", "coding", "cli"]},
    {"id": "openai/swarm", "name": "Swarm", "desc": "OpenAI's multi-agent orchestration", "type": "agent_app", "tags": ["openai", "multi-agent"]},
    {"id": "phidatahq/phidata", "name": "Phidata", "desc": "Build AI assistants with memory", "type": "agent_app", "tags": ["assistant", "memory"]},
    {"id": "run-llama/llama-agents", "name": "Llama Agents", "desc": "LlamaIndex agent framework", "type": "agent_app", "tags": ["llamaindex", "framework"]},
    {"id": "huggingface/smolagents", "name": "SmolAgents", "desc": "HuggingFace lightweight agents", "type": "agent_app", "tags": ["huggingface", "lightweight"]},

    # MCP Servers
    {"id": "ai.agenttrust/mcp-server", "name": "AgentTrust MCP", "desc": "Trust verification for AI agents", "type": "mcp_server", "tags": ["security", "trust"]},
    {"id": "ai.autoblocks/contextlayer-mcp", "name": "ContextLayer MCP", "desc": "Context management for LLM apps", "type": "mcp_server", "tags": ["context", "llm"]},
    {"id": "agency.lona/trading", "name": "Lona Trading", "desc": "Trading automation MCP", "type": "mcp_server", "tags": ["finance", "automation"]},
    {"id": "ai.aliengiraffe/spotdb", "name": "SpotDB", "desc": "Database management MCP", "type": "mcp_server", "tags": ["database"]},
    {"id": "ai.auteng/mcp", "name": "Auteng MCP", "desc": "Automation engineering tools", "type": "mcp_server", "tags": ["automation"]},
    {"id": "ai.agentrapay/agentra", "name": "Agentra Pay", "desc": "Payment processing MCP", "type": "mcp_server", "tags": ["payments", "fintech"]},
]

TYPE_LABELS = {
    "mcp_server": "MCP Server",
    "model": "AI Model",
    "agent_app": "Agentic App",
    "genai_app": "GenAI App",
}


@app.get("/api/suggest")
async def suggest(q: str = "", type: str = ""):
    """Cross-type search. Returns up to 8 matching items."""
    if len(q) < 1:
        return {"items": []}
    q_lower = q.lower()
    results = []
    for item in CATALOG:
        if type and item["type"] != type:
            continue
        searchable = f"{item['id']} {item['name']} {item.get('desc','')} {' '.join(item.get('tags',[]))}".lower()
        if q_lower in searchable:
            results.append({
                **item,
                "type_label": TYPE_LABELS.get(item["type"], item["type"]),
            })
        if len(results) >= 8:
            break
    return {"items": results}


@app.get("/api/catalog/{asset_type}")
async def get_catalog(asset_type: str):
    items = [i for i in CATALOG if i["type"] == asset_type]
    return {"items": items[:6]}


# Serve frontend
_STATIC = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=str(_STATIC)), name="static")


@app.get("/")
async def index():
    return FileResponse(str(_STATIC / "index.html"))
