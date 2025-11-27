import os
import json
from collections import Counter, defaultdict
from typing import List, Dict, Any

import streamlit as st
from openai import OpenAI


LOG_FILE = "honeypot_logs.jsonl"


# ---------- LLM HELPERS ----------

def get_client() -> OpenAI:
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise RuntimeError("OPENAI_API_KEY environment variable not set")
    return OpenAI(api_key=api_key)


SYSTEM_PROMPT = """
You are a defensive cybersecurity analyst with expertise in honeypots and network attacks.

You will receive a JSON object with:
- a list of honeypot connection events
- pre-computed stats: top IPs, ports, payload samples

Each event has:
- timestamp_utc
- src_ip
- src_port
- dst_port
- payload (may be empty or partial)

Your job:
- Analyze attack patterns
- Infer attacker intent
- Identify repeated or notable IPs
- Guess possible tools or techniques (e.g., Nmap, masscan, sqlmap, brute-force tools)
- Suggest defensive actions and monitoring ideas

Important:
- If something is uncertain, say so (e.g., "likely", "possible", "unclear").
- Do NOT invent specific attributions (no guessing exact groups or countries).
- It's okay to say location is unknown unless logs clearly indicate internal/private vs external IPs.

Respond in clear Markdown with the following sections:

## High-Level Summary
- 2–5 bullet points summarizing what is happening.

## Attack Patterns
- Bullet list of observed behaviors (ports, timing, payload patterns, scanning behavior).

## Repeated / Notable IPs
- Mention IPs that appear often and what they seem to be doing.

## Likely Tools or Techniques
- Hypothesize which tools or techniques might be in use and why.

## Attacker Intent
- Short paragraph on what the attacker seems to be trying to achieve.

## Recommended Defenses
- Concrete, actionable steps: firewall rules, alert rules, log sources to monitor, etc.

## Ideas for Detection Content
- Suggestions for SIEM/IDS signatures or analytics based on patterns.
"""


def call_llm_analysis(events: List[Dict[str, Any]], stats: Dict[str, Any], model_name: str) -> str:
    client = get_client()

    max_events = 200
    sample_events = events[:max_events]

    payload = {
        "sampled_events": sample_events,
        "stats": stats,
    }

    response = client.chat.completions.create(
        model=model_name,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(payload)},
        ],
        temperature=0.2,
    )

    content = response.choices[0].message.content.strip()
    return content


# ---------- LOG LOADING & STATS ----------

def load_events(log_file: str) -> List[Dict[str, Any]]:
    if not os.path.exists(log_file):
        return []
    events = []
    with open(log_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                events.append(obj)
            except json.JSONDecodeError:
                continue
    return events


def compute_stats(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    ip_counter = Counter()
    port_counter = Counter()
    ip_ports = defaultdict(set)
    payload_samples = []

    for ev in events:
        ip = ev.get("src_ip", "unknown")
        port = ev.get("dst_port", "unknown")

        ip_counter[ip] += 1
        port_counter[port] += 1
        ip_ports[ip].add(port)

        payload = (ev.get("payload") or "").strip()
        if payload and len(payload_samples) < 20:
            payload_samples.append(payload[:200])

    top_ips = ip_counter.most_common(10)
    top_ports = port_counter.most_common(10)

    stats = {
        "total_events": len(events),
        "unique_ips": len(ip_counter),
        "top_ips": [
            {"ip": ip, "count": count, "ports": sorted(list(ip_ports[ip]))}
            for ip, count in top_ips
        ],
        "top_ports": [{"port": port, "count": count} for port, count in top_ports],
        "payload_samples": payload_samples,
    }
    return stats


# ---------- STREAMLIT APP ----------

def main():
    st.set_page_config(
        page_title="AI Honeypot Log Analyzer",
        page_icon="🕳️",
        layout="wide",
    )

    st.title("🕳️ AI-Based Honeypot Log Analyzer")
    st.caption("Analyze honeypot_logs.jsonl with AI: attack patterns, intent, repeated IPs, and more.")

    st.markdown(
        """
        This tool expects logs from `honeypot_server.py` in JSON Lines format.

        Each event:
        ```json
        {
          "timestamp_utc": "...",
          "src_ip": "...",
          "src_port": 12345,
          "dst_port": 2222,
          "payload": "..."
        }
        ```
        """
    )

    model_name = st.selectbox(
        "OpenAI model",
        ["gpt-4.1-mini", "gpt-4.1"],
        help="Pick a model you have access to.",
    )

    log_path = st.text_input(
        "Log file path",
        value=LOG_FILE,
        help="Path to honeypot JSONL log file.",
    )

    events = load_events(log_path)
    if not events:
        st.warning(f"No events found in {log_path}. Make sure the honeypot is running and has logged some traffic.")
        return

    stats = compute_stats(events)

    st.subheader("📊 Basic Statistics")
    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("Total events", stats["total_events"])
    with col2:
        st.metric("Unique source IPs", stats["unique_ips"])
    with col3:
        st.metric("Log file", os.path.basename(log_path))

    st.markdown("### Top Source IPs")
    if stats["top_ips"]:
        for item in stats["top_ips"]:
            st.write(
                f"- `{item['ip']}` – {item['count']} events, ports: {item['ports']}"
            )
    else:
        st.info("No IPs found.")

    st.markdown("### Top Destination Ports (honeypot services)")
    if stats["top_ports"]:
        for item in stats["top_ports"]:
            st.write(f"- Port `{item['port']}` – {item['count']} events")
    else:
        st.info("No ports found.")

    with st.expander("📄 Sample Payloads"):
        if stats["payload_samples"]:
            for i, p in enumerate(stats["payload_samples"], start=1):
                st.code(p, language="text")
        else:
            st.info("No payloads captured yet.")

    st.markdown("---")

    if st.button("🤖 Run AI Analysis", type="primary", use_container_width=True):
        with st.spinner("Calling AI model to analyze attack behavior..."):
            try:
                analysis_md = call_llm_analysis(events, stats, model_name)
            except Exception as e:
                st.error(f"Error during AI analysis: {e}")
                return

        st.subheader("🧠 AI Analysis")
        st.markdown(analysis_md)

        st.download_button(
            "📥 Download Analysis as Markdown",
            data=analysis_md,
            file_name="honeypot_ai_analysis.md",
            mime="text/markdown",
            use_container_width=True,
        )


if __name__ == "__main__":
    main()
