import json
import os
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


llm = ChatGoogleGenerativeAI(
    model= "gemini-3.8-flash",
    temperature=0
)

def investigate_alert(state: AgentState):
    alert = state["alert"]

    prompt = f"""
    You are a cybersecurity investigation assistant for MicroSOC.

    Analyze this security alert using only the evidence provided.

    Alert:
    {json.dumps(alert, indent=2)}

    Return a JSON object containing exactly these keys:
    investigation, severity, recommendation.

    severity must be one of:
    Low, Medium, High, Critical.
    """

    response = llm.invoke(prompt)
    content = response.content

    # Convert Gemini's content into plain text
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

    # Ensure content is a string
    if not isinstance(content, str):
        raise TypeError(f"Unexpected Gemini response type: {type(content)}")

    content = content.strip()

    # Remove Markdown fences if present
    if content.startswith("```"):
        lines = content.splitlines()
        content = "\n".join(
            line for line in lines
            if not line.strip().startswith("```")
        ).strip()

    # Parse the JSON response
    result = json.loads(content)

    return {
        "investigation": result["investigation"],
        "severity": result["severity"],
        "recommendation": result["recommendation"],
        "status": "Investigated"
    }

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