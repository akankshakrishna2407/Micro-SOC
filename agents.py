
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


# Gemini AI configuration
llm = ChatGoogleGenerativeAI(
    model="gemini-3.5-flash-lite",
    temperature=0,
    timeout=20,
    max_retries=1
)


def investigate_alert(state: AgentState):

    alert = state["alert"]

    prompt = f"""
You are an experienced cybersecurity analyst working for MicroSOC,
an AI-powered Security Operations Center.

Your task is to investigate the given security alert and provide
a useful, specific and actionable security recommendation.

ALERT DATA:
{json.dumps(alert, indent=2)}

INSTRUCTIONS:

1. INVESTIGATION:
- Identify the type of attack or suspicious activity.
- Explain the evidence found in the raw log.
- Mention relevant source IP, destination IP, timestamp,
  failed attempts, ports and protocol wherever available.
- Clearly mention when information is unknown.
- Never invent evidence or assume missing information.

2. SEVERITY:
Choose exactly one severity:
Low, Medium, High, Critical.

Consider the attack type, number of suspicious events,
confidence score and potential security impact.
Do not automatically copy the original severity.
Do not increase severity without supporting evidence.

3. RECOMMENDATION:
Give a SPECIFIC and ACTIONABLE recommendation based on the alert.

Examples:

For Brute Force Attack:
- Review authentication logs for repeated failed logins.
- Check whether the source IP has successfully logged in.
- Consider temporary IP restriction if the activity is confirmed malicious.

For Unusual Network Traffic:
- Examine traffic volume and destination details.
- Monitor the source IP for continued abnormal traffic.
- Check network logs for possible data exfiltration.

For Port Scanning:
- Identify targeted ports and affected systems.
- Review firewall logs for repeated connection attempts.

For Malware:
- Isolate the affected endpoint if infection is confirmed.
- Run an approved security scan and inspect related processes.

IMPORTANT:
- Do not return generic recommendations like "Investigate alert".
- Recommend only actions relevant to the available evidence.
- Do not claim that an action has already been performed.
- Do not claim that an IP has been blocked or a system isolated.
- If evidence is insufficient, recommend further investigation
  and monitoring.

OUTPUT FORMAT:

Return ONLY a valid JSON object with exactly these three keys:

{{
    "investigation": "Detailed investigation findings",
    "severity": "Low, Medium, High, or Critical",
    "recommendation": "Specific recommended security actions"
}}

Do not include Markdown code fences or additional text.
"""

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

    # Remove Markdown code fences if present
    if content.startswith("```"):
        lines = content.splitlines()
        content = "\n".join(
            line for line in lines
            if not line.strip().startswith("```")
        ).strip()

    # Parse Gemini JSON response
    result = json.loads(content)

    required_keys = {
        "investigation",
        "severity",
        "recommendation"
    }

    if not required_keys.issubset(result):
        raise ValueError("Gemini response is missing required fields.")

    if result["severity"] not in {
        "Low", "Medium", "High", "Critical"
    }:
        raise ValueError("Gemini returned an invalid severity.")

    if not isinstance(result["recommendation"], str):
        raise ValueError("Invalid recommendation format.")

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
