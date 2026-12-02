
import json
from typing import TypedDict

from dotenv import load_dotenv
from langchain_google_genai import ChatGoogleGenerativeAI
from langgraph.graph import StateGraph, START, END

load_dotenv()


class AgentState(TypedDict):
    alert: dict
    investigation: str
    severity: str
    recommendation: str
    status: str


# Real Gemini AI configuration
llm = ChatGoogleGenerativeAI(
    model="gemini-3.5-flash-lite",
    temperature=0,
    timeout=20,
    max_retries=1
)


def investigate_alert(state: AgentState):

    alert = state["alert"]

    prompt = f"""
You are a cybersecurity investigation assistant for MicroSOC.

Analyze this security alert using only the evidence provided.

Alert:
{json.dumps(alert, indent=2)}

Return a valid JSON object containing exactly these keys:
investigation, severity, recommendation.

severity must be one of:
Low, Medium, High, Critical.

Do not invent evidence.
"""

    # Call real Gemini AI
    response = llm.invoke(prompt)

    content = response.content

    # Convert Gemini response into plain text
    if isinstance(content, list):
        text_parts = []

        for item in content:
            if isinstance(item, str):
                text_parts.append(item)

            elif isinstance(item, dict) and "text" in item:
                text_parts.append(item["text"])

            elif hasattr(item, "text"):
                text_parts.append(item.text)

        content = "\n".join(text_parts)

    if not isinstance(content, str):
        raise TypeError("Gemini returned an unexpected response format.")

    content = content.strip()

    # Remove Markdown code fences if Gemini includes them
    if content.startswith("```"):
        lines = content.splitlines()
        content = "\n".join(
            line for line in lines
            if not line.strip().startswith("```")
        ).strip()

    # Parse actual Gemini JSON response
    result = json.loads(content)

    required_keys = {"investigation", "severity", "recommendation"}

    if not required_keys.issubset(result):
        raise ValueError("Gemini response is missing required fields.")

    if result["severity"] not in {"Low", "Medium", "High", "Critical"}:
        raise ValueError("Gemini returned an invalid severity.")

    return {
        "investigation": result["investigation"],
        "severity": result["severity"],
        "recommendation": result["recommendation"],
        "status": "Investigated"
    }


# Build LangGraph workflow
graph_builder = StateGraph(AgentState)

graph_builder.add_node("investigate", investigate_alert)

graph_builder.add_edge(START, "investigate")
graph_builder.add_edge("investigate", END)

agent_graph = graph_builder.compile()


def analyze_alert(alert: dict):

    initial_state = {
        "alert": alert,
        "investigation": "",
        "severity": "",
        "recommendation": "",
        "status": "Pending"
    }

    return agent_graph.invoke(initial_state)
