"""
Secure Campus Network with Firewall, VLANs and IDS
Group 08 - Information Security - Submitted to Engineer Abdul Razaque

Run with: streamlit run app.py

Serves the self-contained Evidence Dashboard (evidence-dashboard-deploy.html)
-- interactive attack simulations plus real evidence captured from the
Cisco Packet Tracer build (project of IS.pkt).
"""

from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components

st.set_page_config(
    page_title="Secure Campus Network - Evidence Dashboard",
    layout="wide",
    page_icon="\U0001F6E1",
)

# Strip Streamlit's own padding/header so the dashboard can use the full width.
st.markdown(
    """
    <style>
      .block-container {padding: 0 !important; max-width: 100% !important;}
      header[data-testid="stHeader"] {display: none;}
      #MainMenu {visibility: hidden;}
      footer {visibility: hidden;}
    </style>
    """,
    unsafe_allow_html=True,
)

html_path = Path(__file__).parent / "evidence-dashboard-deploy.html"
html = html_path.read_text(encoding="utf-8")
components.html(html, height=8000, scrolling=False)
