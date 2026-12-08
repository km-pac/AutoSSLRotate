"""
Local web GUI for AutoSSLRotate.

    streamlit run gui_app.py

Runs only on http://127.0.0.1:8501 (see .streamlit/config.toml).

- Login with an AWS profile (recommended, incl. SSO) or with access keys.
  Keys are kept in this app's memory for the session only. They are never written to disk or logs.
- Dashboard of the ACM certificates in the selected region and the ALB listeners using them.
- Runs the renewal with the same logic as the Lambda (lambda_function.lambda_handler),
  with the region and DRY_RUN chosen in the UI. Output is streamed live.
"""

import contextlib
import html
import threading
import types
from datetime import datetime, timezone

import boto3
import pandas as pd
import streamlit as st
import botocore.loaders
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound

import lambda_function

st.set_page_config(page_title="AutoSSLRotate", page_icon="🔐", layout="wide", initial_sidebar_state="expanded")

# Fixed footer on every screen. Static text only, no user input in this HTML
FOOTER_TEXT = "Development mode and for PGC Internal Use Only"
st.markdown(
    f"""
    <style>
      .pgc-footer {{
        position: fixed; left: 0; right: 0; bottom: 0; z-index: 999999;
        padding: 6px 12px; text-align: center; font-size: 0.85rem; font-weight: 600;
        background: #7a1f2b; color: #ffffff; border-top: 1px solid #5c1620;
      }}
      /* Keep page content clear of the footer */
      .block-container {{ padding-top: 2rem; padding-bottom: 3.5rem; max-width: 1400px; }}

      /* System font stack (no external font downloads) */
      html, body, .stApp, button, input, textarea, select {{
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, "Helvetica Neue", Arial, sans-serif;
      }}
      h1, h2, h3, h4 {{ letter-spacing: -0.01em; font-weight: 650; }}

      /* Hide the colored strip at the top and soften the header bar */
      [data-testid="stDecoration"] {{ display: none; }}
      header[data-testid="stHeader"] {{ background: transparent; }}

      /* Page header */
      .app-header {{
        display: flex; align-items: center; justify-content: space-between; gap: 1rem; flex-wrap: wrap;
        padding: 1rem 1.25rem; margin-bottom: 1.25rem; border-radius: 0.9rem;
        background: linear-gradient(135deg, #1a1f29 0%, #141821 100%);
        border: 1px solid #272d39; box-shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
      }}
      .app-header .title {{ font-size: 1.35rem; font-weight: 700; color: #f2f4f8; }}
      .app-header .subtitle {{ font-size: 0.85rem; color: #9aa3b2; margin-top: 0.15rem; }}

      /* Main header box with the AWS region and mode controls (same look as .app-header) */
      .st-key-rotation_header {{
        padding: 0.9rem 1rem; margin-bottom: 0.75rem; border-radius: 0.9rem; gap: 0.6rem;
        background: linear-gradient(135deg, #1a1f29 0%, #141821 100%);
        border: 1px solid #272d39; box-shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
      }}
      .st-key-rotation_header .title {{ font-size: 1.1rem; font-weight: 700; color: #f2f4f8; }}
      .st-key-rotation_header .subtitle {{ font-size: 0.85rem; color: #9aa3b2; margin-top: 0.15rem; }}
      .st-key-rotation_header [data-testid="stWidgetLabel"] p, .st-key-rotation_header .mode-label {{
        font-size: 0.75rem; font-weight: 600; color: #9aa3b2; text-transform: uppercase; letter-spacing: 0.04em;
      }}
      .st-key-rotation_header .mode-label {{ margin-bottom: 0.25rem; }}
      .st-key-rotation_header [data-testid="stMarkdownContainer"] p {{ margin-bottom: 0; }}

      /* Mode button: a pill badge you click to switch between DRY RUN and LIVE. Colors are set per mode */
      .st-key-mode_button button {{
        border-radius: 999px !important; border: 1px solid transparent; font-weight: 700;
        min-height: 2.5rem; transition: background 0.15s ease, border-color 0.15s ease;
      }}
      .st-key-mode_button button p {{ color: inherit; }}
      .badges {{ display: flex; gap: 0.5rem; flex-wrap: wrap; }}
      .badge {{
        display: inline-flex; align-items: center; gap: 0.35rem; padding: 0.3rem 0.7rem; border-radius: 999px;
        font-size: 0.8rem; font-weight: 600; border: 1px solid transparent; white-space: nowrap;
      }}
      .badge.neutral {{ background: #232935; color: #cfd4dd; border-color: #2f3644; }}
      .badge.safe {{ background: rgba(34, 197, 94, 0.14); color: #7ee2a8; border-color: rgba(34, 197, 94, 0.35); }}
      .badge.live {{ background: rgba(244, 63, 94, 0.14); color: #fda4b4; border-color: rgba(244, 63, 94, 0.40); }}

      /* Metric cards */
      [data-testid="stMetric"] {{
        background: #161a22; border: 1px solid #272d39; border-radius: 0.9rem;
        padding: 0.9rem 1rem; box-shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
      }}
      [data-testid="stMetricLabel"] {{ color: #9aa3b2; }}

      /* Pill tabs */
      .stTabs [data-baseweb="tab-list"] {{
        gap: 0.25rem; padding: 0.25rem; background: #141821; border: 1px solid #222834;
        border-radius: 0.8rem; width: fit-content;
      }}
      /* Streamlit sets its own tab padding, so the pill size uses !important to take effect */
      .stTabs [data-baseweb="tab"] {{
        display: inline-flex !important; align-items: center !important; justify-content: center !important;
        height: 2.4rem !important; min-height: 2.4rem !important;
        padding: 0 1.1rem !important; margin: 0 !important;
        border-radius: 0.6rem !important; background: transparent;
        border: 1px solid transparent; transition: background 0.15s ease, color 0.15s ease;
      }}
      .stTabs [data-baseweb="tab"] p {{ margin: 0 !important; line-height: 1 !important; }}
      /* Unselected: muted text. Streamlit colors tab text itself, so the text element is styled too */
      .stTabs [data-baseweb="tab"], .stTabs [data-baseweb="tab"] p {{ color: #9aa3b2; }}
      .stTabs [data-baseweb="tab"]:hover {{ background: #1b2029; }}
      .stTabs [data-baseweb="tab"]:hover, .stTabs [data-baseweb="tab"]:hover p {{ color: #e6e9ef; }}
      /* Selected: raised surface with white text, like the white pill in light mode */
      .stTabs [aria-selected="true"] {{
        background: #252b36; border-color: rgba(255, 255, 255, 0.06);
        box-shadow: 0 1px 2px rgba(0, 0, 0, 0.45), inset 0 1px 0 rgba(255, 255, 255, 0.04);
      }}
      .stTabs [aria-selected="true"], .stTabs [aria-selected="true"] p {{ color: #f5f7fa; font-weight: 600; }}
      .stTabs [aria-selected="true"]:hover {{ background: #252b36; }}
      .stTabs [data-baseweb="tab"]:focus-visible {{ outline: 2px solid #d03e58; outline-offset: 1px; }}
      .stTabs [data-baseweb="tab-highlight"], .stTabs [data-baseweb="tab-border"] {{ display: none; }}

      /* Tables, expanders, code blocks */
      [data-testid="stDataFrame"] {{ border-radius: 0.8rem; overflow: hidden; }}
      [data-testid="stExpander"] details {{ border-radius: 0.8rem; background: #161a22; }}
      [data-testid="stCode"] pre {{ border-radius: 0.6rem; }}

      /* Buttons */
      .stButton button, .stFormSubmitButton button {{ font-weight: 600; transition: transform 0.05s ease; }}
      .stButton button:active, .stFormSubmitButton button:active {{ transform: translateY(1px); }}

      /* Sidebar is always open: hide the collapse and expand buttons */
      [data-testid="stSidebarCollapseButton"], [data-testid="stExpandSidebarButton"] {{ display: none !important; }}

      /* Fixed, slightly wider sidebar (Streamlit's default is about 336px). The drag handle is hidden so it stays put */
      section[data-testid="stSidebar"] {{
        width: 380px !important; min-width: 380px !important; max-width: 380px !important;
      }}
      [data-testid="stSidebarResizeHandle"] {{ display: none !important; }}

      /* Sidebar */
      section[data-testid="stSidebar"] h1 {{ font-size: 1.25rem; }}
      section[data-testid="stSidebar"] hr {{ margin: 0.75rem 0; }}
    </style>
    <div class="pgc-footer">⚠️ {FOOTER_TEXT}</div>
    """,
    unsafe_allow_html=True,
)


# ---------- DNS rebinding protection ----------
# A malicious site can point its own domain at 127.0.0.1 so the browser connects to this app.
# The browser then sends that domain as the Host (and Origin) header. Only requests addressed
# to this machine by name are allowed. Everything else stops before any page code runs.
PORT = st.get_option("server.port")
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
ALLOWED_ORIGINS = {f"http://{host}" for host in ALLOWED_HOSTS}


LOOPBACK_ADDRESSES = {"127.0.0.1", "::1", "localhost"}


def request_is_local():
    # The connection itself must come from this machine. Headers can be forged by non-browser clients,
    # the socket address can't. Streamlit reports loopback connections (127.0.0.1 / ::1) as None,
    # and any other client by its IP address
    client_ip = (getattr(st.context, "ip_address", None) or "").strip().lower()
    if client_ip and client_ip.removeprefix("::ffff:") not in LOOPBACK_ADDRESSES:
        return False
    headers = st.context.headers
    host = (headers.get("Host") or "").strip().lower()
    origin = (headers.get("Origin") or "").strip().lower()
    if host not in ALLOWED_HOSTS:
        return False
    # Browsers send Origin on the WebSocket that carries all app interaction
    if origin and origin not in ALLOWED_ORIGINS:
        return False
    return True


# The server must listen on loopback only. Streamlit listens on all interfaces when server.address is unset
# (for example if .streamlit/config.toml is missing), so refuse to run in that case
if (st.get_option("server.address") or "").strip().lower() not in LOOPBACK_ADDRESSES:
    st.error("Blocked: run the app bound to this machine only, e.g. `streamlit run gui_app.py --server.address 127.0.0.1`.")
    st.stop()

if not request_is_local():
    st.error(f"Blocked: this app only accepts requests from this machine to http://127.0.0.1:{PORT} or http://localhost:{PORT}.")
    st.stop()


# Only one renewal at a time: the run temporarily points lambda_function's AWS calls at the logged-in session
RUN_LOCK = threading.Lock()

DEFAULT_REGION = "ap-southeast-1"
RED_DAYS = lambda_function.THRESHOLD_DAYS   # renewed by the code
AMBER_DAYS = 45                             # inside ACM's default expiry-event window


# ---------- Login ----------

def verify_session(session):
    identity = session.client("sts").get_caller_identity()
    return identity["Account"], identity["Arn"]


def account_alias(session):
    # IAM account alias (needs iam:ListAccountAliases). None if the account has no alias or access is denied
    try:
        aliases = session.client("iam").list_account_aliases()["AccountAliases"]
        return aliases[0] if aliases else None
    except (ClientError, BotoCoreError):
        return None


# Region names from botocore's endpoint data, e.g. "ap-southeast-1" -> "Asia Pacific (Singapore)"
def region_names():
    try:
        data = botocore.loaders.create_loader().load_data("endpoints")
        return {code: info.get("description", "") for partition in data["partitions"]
                for code, info in partition["regions"].items()}
    except Exception:
        return {}


REGION_NAMES = region_names()


def region_label(code):
    # "ap-southeast-1 (Singapore)". Generic names like "Canada (Central)" keep the country: "(Canada Central)"
    name = REGION_NAMES.get(code, "")
    if "(" in name and name.endswith(")"):
        prefix, place = name[:-1].split("(", 1)
        place = place.strip()
        if place in ("Central", "Gov", "US-East", "US-West"):
            place = f"{prefix.strip()} {place}"
        return f"{code} ({place})"
    return f"{code} ({name})" if name else code


def page_header(title, subtitle, badges=()):
    # badges: [(text, "neutral" | "safe" | "live")]. All values are escaped before going into the HTML
    chips = "".join(f'<span class="badge {kind}">{html.escape(text)}</span>' for text, kind in badges)
    st.markdown(
        f'<div class="app-header"><div><div class="title">{html.escape(title)}</div>'
        f'<div class="subtitle">{html.escape(subtitle)}</div></div>'
        f'<div class="badges">{chips}</div></div>',
        unsafe_allow_html=True,
    )


def login_view():
    _, center, _ = st.columns([1, 2, 1])
    with center:
        login_form()


def login_form():
    page_header("🔐 AutoSSLRotate", "Sign in to AWS to manage ALB certificates",
                [("Local only", "neutral"), ("Credentials never saved", "safe")])

    tab_profile, tab_keys = st.tabs(["AWS profile (recommended)", "Access keys"])

    with tab_profile:
        st.write("Uses `~/.aws/config`. No secret is typed here. "
                 "For SSO, run `aws sso login --profile <name>` in a terminal first.")
        profiles = boto3.session.Session().available_profiles
        if not profiles:
            st.info("No profiles found. Run `aws configure` or `aws configure sso`, or use access keys.")
        else:
            with st.form("profile_login"):
                profile = st.selectbox("Profile", sorted(profiles))
                if st.form_submit_button("Log in", type="primary"):
                    try:
                        session = boto3.Session(profile_name=profile)
                        account, arn = verify_session(session)
                        start_session(session, account, arn, f"profile: {profile}")
                    except (ClientError, BotoCoreError, NoCredentialsError, ProfileNotFound) as e:
                        st.error(f"Login failed: {type(e).__name__}. "
                                 "If this is an SSO profile, run `aws sso login --profile "
                                 f"{profile}` and try again.")

    with tab_keys:
        st.write("Prefer short-lived keys (with a session token) over long-term access keys.")
        # clear_on_submit removes the values from the form as soon as it is submitted
        with st.form("keys_login", clear_on_submit=True):
            access_key = st.text_input("Access key ID", type="password", autocomplete="new-password")
            secret_key = st.text_input("Secret access key", type="password", autocomplete="new-password")
            token = st.text_input("Session token (optional)", type="password", autocomplete="new-password")
            if st.form_submit_button("Log in", type="primary"):
                if not access_key or not secret_key:
                    st.error("Access key ID and secret access key are required.")
                else:
                    try:
                        session = boto3.Session(
                            aws_access_key_id=access_key.strip(),
                            aws_secret_access_key=secret_key.strip(),
                            aws_session_token=token.strip() or None,
                        )
                        account, arn = verify_session(session)
                        start_session(session, account, arn, "access keys")
                    except (ClientError, BotoCoreError) as e:
                        # Only the error type is shown, never the values
                        st.error(f"Login failed: {type(e).__name__}. Check the keys and try again.")
                    finally:
                        del access_key, secret_key, token


def start_session(session, account, arn, method):
    st.session_state.aws = {"session": session, "account": account, "alias": account_alias(session),
                            "arn": arn, "method": method}
    st.session_state.pop("certs", None)
    st.rerun()


def logout():
    # Drops the boto3 session (and any keys inside it) and everything else this user had
    for key in list(st.session_state.keys()):
        del st.session_state[key]
    st.rerun()


# ---------- Dashboard data ----------

def load_certs(session, region):
    acm = session.client("acm", region_name=region)
    elbv2 = session.client("elbv2", region_name=region)

    # Which listeners use which cert: {cert_arn: [{"lb", "port", "protocol", "default", "arn"}, ...]}
    usage = {}
    for page in elbv2.get_paginator("describe_load_balancers").paginate():
        for lb in page["LoadBalancers"]:
            for listener in elbv2.describe_listeners(LoadBalancerArn=lb["LoadBalancerArn"])["Listeners"]:
                default_arns = {c["CertificateArn"] for c in listener.get("Certificates", [])}
                if listener.get("Protocol") not in ("HTTPS", "TLS"):
                    continue
                certs = elbv2.describe_listener_certificates(ListenerArn=listener["ListenerArn"]).get("Certificates", [])
                for cert in certs:
                    entry = {
                        "lb": lb["LoadBalancerName"],
                        "port": listener["Port"],
                        "protocol": listener["Protocol"],
                        "default": cert["CertificateArn"] in default_arns or bool(cert.get("IsDefault")),
                        "arn": listener["ListenerArn"],
                    }
                    entries = usage.setdefault(cert["CertificateArn"], [])
                    if not any(e["arn"] == entry["arn"] for e in entries):
                        entries.append(entry)

    # All key types, otherwise ACM only lists RSA_2048 certs
    key_types = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]
    rows = []
    now = datetime.now(timezone.utc)
    for page in acm.get_paginator("list_certificates").paginate(Includes={"keyTypes": key_types}):
        for summary in page["CertificateSummaryList"]:
            arn = summary["CertificateArn"]
            cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
            not_after = cert.get("NotAfter")
            days_left = (not_after - now).days if not_after else None
            domain = cert.get("DomainName", "")
            rows.append({
                "Domain": domain,
                "Days left": days_left,
                "Expires": not_after.strftime("%Y-%m-%d %H:%M UTC") if not_after else "",
                "Status": cert.get("Status", ""),
                "Type": cert.get("Type", ""),
                "In DOMAIN_CONFIG": lambda_function.find_config_key(domain.lower()) is not None,
                "Listeners": (f"{len(usage[arn])} listener(s)" if usage.get(arn) else "not attached"),
                "ARN": arn,
                "_listeners": usage.get(arn, []),  # details for the per-domain list, not shown in the table
            })
    rows.sort(key=lambda r: (r["Days left"] is None, r["Days left"] or 0))
    return rows, now


def health(days_left, status):
    if status == "EXPIRED" or (days_left is not None and days_left < 0):
        return "🔴 Expired"
    if days_left is not None and days_left <= RED_DAYS:
        return "🟠 RENEW NOW"
    if days_left is not None and days_left <= AMBER_DAYS:
        return "🟠 Expiring soon"
    return "🟢 OK"


def dashboard(session, region):
    top = st.columns([4, 1])
    top[0].subheader(f"SSL certificates in {region_label(region)}")
    if top[1].button("🔄 Refresh", use_container_width=True) or st.session_state.get("certs_region") != region:
        try:
            with st.spinner("Loading certificates and listeners..."):
                st.session_state.certs, st.session_state.certs_time = load_certs(session, region)
                st.session_state.certs_region = region
        except (ClientError, BotoCoreError) as e:
            st.session_state.pop("certs", None)
            st.error(f"Could not load certificates: {type(e).__name__}: {e}")
            return

    rows = st.session_state.get("certs", [])
    if not rows:
        st.info("No ACM certificates in this region.")
        return

    # Metrics always count every cert in the region. The filters below only narrow the table and the listener list
    all_health = [health(r["Days left"], r["Status"]) for r in rows]
    m = st.columns(4)
    m[0].metric("Certificates", len(rows))
    m[1].metric("Expired", all_health.count(EXPIRED_LABEL))
    m[2].metric(f"≤ {RED_DAYS} days", all_health.count(RENEW_LABEL))
    m[3].metric(f"≤ {AMBER_DAYS} days", all_health.count(SOON_LABEL))

    # Filter bar
    f1, f2, f3, f4 = st.columns([3, 2.2, 1.5, 1.4], vertical_alignment="bottom")
    query = f1.text_input("Search", key="cert_search", placeholder="Domain, ARN, load balancer, port, status...",
                          help="Matches any part of the text. With several words, all of them must match.")
    health_filter = f2.multiselect("Health", HEALTH_LABELS, key="cert_health", placeholder="All")
    config_only = f3.toggle("In DOMAIN_CONFIG", key="cert_config_only", help="Only certs this tool can renew")
    attached_only = f4.toggle("Attached only", key="cert_attached_only", help="Only certs used by a listener")
    terms = query.lower().split()

    def keep(row):
        if health_filter and health(row["Days left"], row["Status"]) not in health_filter:
            return False
        if config_only and not row["In DOMAIN_CONFIG"]:
            return False
        if attached_only and not row.get("_listeners"):
            return False
        text = cert_search_text(row) + " " + " ".join(listener_search_text(l) for l in row.get("_listeners", []))
        return all(term in text for term in terms)

    shown = [row for row in rows if keep(row)]
    filtered = bool(terms or health_filter or config_only or attached_only)
    if not shown:
        st.info("No certificates match the filters.")
        return
    if filtered:
        st.caption(f"Showing {len(shown)} of {len(rows)} certificates")

    df = pd.DataFrame(shown).drop(columns=["_listeners"], errors="ignore")
    df.insert(0, "Health", [health(d, s) for d, s in zip(df["Days left"], df["Status"])])

    st.dataframe(
        df,
        hide_index=True,
        use_container_width=True,
        # Fixed pixel widths: the full ARN fits, and the table scrolls sideways when it is wider than the page
        column_config={
            "Health": st.column_config.TextColumn(width=140),
            "Domain": st.column_config.TextColumn(width=220),
            "Days left": st.column_config.NumberColumn(format="%d", width=90),
            "Expires": st.column_config.TextColumn(width=160),
            "Status": st.column_config.TextColumn(width=110),
            "Type": st.column_config.TextColumn(width=100),
            "In DOMAIN_CONFIG": st.column_config.CheckboxColumn(help="Can be renewed by this tool", width=140),
            "Listeners": st.column_config.TextColumn(width=130, help="See Listeners by domain below the table"),
            "ARN": st.column_config.TextColumn(width=720, help="Select a cell and press Cmd+C to copy"),
        },
    )
    st.caption(f"Loaded {st.session_state.certs_time.strftime('%Y-%m-%d %H:%M:%S UTC')}")

    listeners_by_domain(shown, terms)


# Health labels in display order, taken from health() so they always match it
EXPIRED_LABEL = health(-1, "EXPIRED")
RENEW_LABEL = health(RED_DAYS, "ISSUED")
SOON_LABEL = health(AMBER_DAYS, "ISSUED")
OK_LABEL = health(AMBER_DAYS + 1, "ISSUED")
HEALTH_LABELS = [EXPIRED_LABEL, RENEW_LABEL, SOON_LABEL, OK_LABEL]


def cert_search_text(row):
    # Everything about the cert itself that the search box matches against
    return " ".join(str(v) for v in (row["Domain"], row["ARN"], row["Status"], row["Type"], row["Expires"],
                                       health(row["Days left"], row["Status"]))).lower()


def listener_search_text(listener):
    return f'{listener["lb"]}:{listener["port"]} {listener["protocol"]} {listener["arn"]}'.lower()


def listeners_by_domain(rows, terms=()):
    st.markdown("#### Listeners by domain")

    # {domain: [(cert row, listener), ...]}
    by_domain = {}
    for row in rows:
        by_domain.setdefault(row["Domain"], [])
        for listener in row.get("_listeners", []):
            # With a search, keep the listener only if the search matches this cert plus this listener.
            # Searching a load balancer name then lists only that load balancer's listeners
            if terms:
                text = cert_search_text(row) + " " + listener_search_text(listener)
                if not all(term in text for term in terms):
                    continue
            by_domain[row["Domain"]].append((row, listener))

    for domain in sorted(by_domain):
        # Group by load balancer, then listener: {lb: {listener_arn: {"listener": ..., "certs": [row, ...]}}}
        tree = {}
        for row, listener in by_domain[domain]:
            entry = tree.setdefault(listener["lb"], {}).setdefault(listener["arn"], {"listener": listener, "certs": []})
            entry["certs"].append((row, listener["default"]))

        lb_count = len(tree)
        listener_count = sum(len(listeners) for listeners in tree.values())
        label = (f"{domain.replace('*', chr(92) + '*')}  ·  {lb_count} load balancer(s)  ·  "
                 f"{listener_count} listener(s)")

        with st.expander(label):
            if not tree:
                st.write("Not attached to any listener.")
                continue

            lines, arn_lines = [], []
            for lb_number, lb in enumerate(sorted(tree), start=1):
                listeners = sorted(tree[lb].values(), key=lambda e: e["listener"]["port"])
                lines.append(f"{lb_number}. **{lb}** · {len(listeners)} listener(s)")
                arn_lines.append(f"{lb_number}. {lb}")
                for entry in listeners:
                    listener = entry["listener"]
                    lines.append(f"    - Port **{listener['port']}** · {listener['protocol']}")
                    arn_lines.append(f"     :{listener['port']:<6} {listener['arn']}")
                    # Default cert first, then the newest
                    for row, is_default in sorted(entry["certs"], key=lambda c: (not c[1], -(c[0]["Days left"] or 0))):
                        role = "**default cert**" if is_default else "additional cert"
                        lines.append(
                            f"        - {role} · {health(row['Days left'], row['Status'])}, "
                            f"{row['Days left']} days left · cert `…{row['ARN'][-12:]}`"
                        )
            st.markdown("\n".join(lines))
            st.caption("Listener ARNs")
            st.code("\n".join(arn_lines), language=None)


# ---------- Renewal run ----------

class LiveLog:
    """File-like object: everything print()ed by lambda_function is shown live in the page."""
    def __init__(self, placeholder):
        self.placeholder = placeholder
        self.text = ""

    def write(self, s):
        self.text += s
        self.placeholder.code(self.text or " ", language=None)
        return len(s)

    def flush(self):
        pass


def run_renewal(session, region, domain, dry_run, pem=None):
    if not RUN_LOCK.acquire(blocking=False):
        st.warning("Another run is in progress. Try again when it finishes.")
        return

    # Point lambda_function at this session and the chosen settings, then restore them
    saved = (lambda_function.boto3, lambda_function.TARGET_REGION, lambda_function.DRY_RUN, lambda_function.DOMAIN_CONFIG)
    result, error = None, None
    try:
        lambda_function.boto3 = types.SimpleNamespace(client=session.client)
        lambda_function.TARGET_REGION = region
        lambda_function.DRY_RUN = dry_run
        if pem:
            # Uploaded cert.pem: same as a [None, key, cert] entry in DOMAIN_CONFIG, for this run only.
            # The private key stays the one in the domain's entry (its Secrets Manager secret)
            lambda_function.DOMAIN_CONFIG = {**saved[3], domain: [None, saved[3][domain][1], pem["cert"], pem["chain"]]}

        with st.status(f"{'Dry run' if dry_run else 'LIVE run'} for {domain} in {region}...", expanded=True) as status:
            log = LiveLog(st.empty())
            with contextlib.redirect_stdout(log):
                try:
                    result = lambda_function.lambda_handler({"DOMAIN_NAME": domain}, None)
                except Exception as e:  # shown in the page, the run itself already stopped
                    error = e
            if error:
                status.update(label=f"Failed: {domain}", state="error")
            elif result.get("status") == "ignored":
                status.update(label=f"Ignored: {domain} is not in DOMAIN_CONFIG", state="error")
            else:
                status.update(label=f"Finished: {result['status']} for {domain}", state="complete")
    finally:
        lambda_function.boto3, lambda_function.TARGET_REGION, lambda_function.DRY_RUN, lambda_function.DOMAIN_CONFIG = saved
        RUN_LOCK.release()

    if error:
        st.error(f"{type(error).__name__}: {error}")
    else:
        st.write("**Result**")
        st.json(result)
        if not dry_run:
            # Listener certs may have changed
            st.session_state.pop("certs_region", None)


def run_panel(session, region, dry_run):
    st.subheader("Run renewal")
    domains = list(lambda_function.DOMAIN_CONFIG)

    # Latest cert per DOMAIN_CONFIG domain (the one with the most days left), from the dashboard data of this region
    latest = {}
    if st.session_state.get("certs_region") == region:
        for row in st.session_state.get("certs", []):
            key = lambda_function.find_config_key(row["Domain"].lower())
            if key and row["Days left"] is not None:
                latest[key] = max(latest.get(key, row["Days left"]), row["Days left"])

    def label(domain):
        days = latest.get(domain)
        if days is None:
            return f"{domain}    (no cert in {region})"
        return f"{domain}    ({health(days, '')}, {days} days left)"

    domain = st.selectbox("DOMAIN_NAME", domains, format_func=label,
                          help="Passed to the renewal as DOMAIN_NAME, same as in acm-ssl-import.py")
    st.caption(f'Runs with `{{"DOMAIN_NAME": "{domain}"}}`')

    source = st.radio("Certificate source", ["GoDaddy (DOMAIN_CONFIG)", "Provide cert.pem"], horizontal=True,
                      help="Paste or upload cert.pem to import a cert you already have, instead of downloading from GoDaddy")
    pem = None
    if source == "Provide cert.pem":
        key_item = lambda_function.DOMAIN_CONFIG[domain][1]
        key_label = "the pasted key in DOMAIN_CONFIG" if key_item.lstrip().startswith("-----BEGIN") else f"Secrets Manager: `{key_item}`"
        st.caption(f"Private key: {key_label}. The cert must be issued for that key.")

        method = st.radio("PEM input", ["Paste", "Upload"], horizontal=True, label_visibility="collapsed")

        def pem_input(label, key, placeholder):
            if method == "Paste":
                return st.text_area(label, height=200, key=f"{key}_text", placeholder=placeholder).strip() or None
            uploaded = st.file_uploader(label, type=["pem", "crt", "cer"], key=f"{key}_file")
            if not uploaded:
                return None
            try:
                return uploaded.getvalue().decode("utf-8").strip() or None
            except UnicodeDecodeError:
                st.error(f"{label}: must be PEM text, not a binary (DER) file.")
                return None

        cols = st.columns(2)
        with cols[0]:
            cert_text = pem_input("cert.pem (your domain's certificate)", "cert_pem",
                                  "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----")
        with cols[1]:
            chain_text = pem_input("Chain (optional, e.g. gd_bundle-g2-g1.crt)", "chain_pem",
                                   "-----BEGIN CERTIFICATE-----\n(intermediate)\n-----END CERTIFICATE-----\n...")

        problems = []
        if cert_text:
            if "PRIVATE KEY" in cert_text:
                problems.append("cert.pem contains a private key. Provide only the certificate.")
            elif cert_text.count("-----BEGIN CERTIFICATE-----") != 1 or not cert_text.endswith("-----END CERTIFICATE-----"):
                problems.append("cert.pem must contain exactly one certificate (the leaf cert). "
                                "Put the intermediates in the Chain field.")
        if chain_text:
            if "PRIVATE KEY" in chain_text:
                problems.append("The chain contains a private key. Provide only certificates.")
            elif "-----BEGIN CERTIFICATE-----" not in chain_text or not chain_text.endswith("-----END CERTIFICATE-----"):
                problems.append("The chain must be one or more PEM certificates.")
            elif cert_text and cert_text in chain_text:
                problems.append("The chain contains your domain's certificate. Use only the intermediates (the bundle).")
        for problem in problems:
            st.error(problem)

        if not cert_text:
            st.info(f"{method} cert.pem to run.")
        elif not problems:
            pem = {"cert": cert_text, "chain": chain_text}
            if chain_text:
                st.success(f"cert.pem and chain loaded ({chain_text.count('-----BEGIN CERTIFICATE-----')} chain certificate(s)).")
            else:
                st.warning("cert.pem loaded without a chain. Fine for a self-signed test cert. "
                           "For a CA-issued cert, add the chain so clients can verify it.")

    if dry_run:
        st.info("DRY_RUN = True: nothing is changed in AWS. Write calls are only printed.")
        confirmed = True
    else:
        st.error("DRY_RUN = False: this run imports certificates into ACM and changes ALB listeners.")
        confirmed = st.checkbox(f"I understand this makes real changes for {domain} in {region}")

    needs_pem = source == "Provide cert.pem" and pem is None
    if st.button("▶ Run", type="primary", disabled=not confirmed or needs_pem):
        run_renewal(session, region, domain, dry_run, pem)


# ---------- Page ----------

def toggle_dry_run():
    st.session_state.dry_run_mode = not st.session_state.dry_run_mode


def rotation_header(session, aws):
    # Header box with the run settings: title on the left, AWS region and the DRY RUN / LIVE mode button on the right
    regions = sorted(session.get_available_regions("acm"))
    default = session.region_name if session.region_name in regions else DEFAULT_REGION
    if "dry_run_mode" not in st.session_state:
        st.session_state.dry_run_mode = True  # always start in dry run
    dry_run = st.session_state.dry_run_mode

    # Mode button colors follow the current mode (static CSS, no user input)
    if dry_run:
        mode_css = "background: rgba(34, 197, 94, 0.14); color: #7ee2a8; border-color: rgba(34, 197, 94, 0.40);"
        mode_hover = "background: rgba(34, 197, 94, 0.22); border-color: rgba(34, 197, 94, 0.60);"
    else:
        mode_css = "background: rgba(244, 63, 94, 0.16); color: #fda4b4; border-color: rgba(244, 63, 94, 0.50);"
        mode_hover = "background: rgba(244, 63, 94, 0.26); border-color: rgba(244, 63, 94, 0.70);"
    st.markdown(
        f"<style>.st-key-mode_button button {{ {mode_css} }} "
        f".st-key-mode_button button:hover {{ {mode_hover} }}</style>",
        unsafe_allow_html=True,
    )

    # Stacked layout for the left pane: title and account, then AWS region, then the mode button
    with st.container(key="rotation_header"):
        st.markdown(
            '<div class="title">SSL Certificate Rotation</div>'
            f'<div class="subtitle">{html.escape(aws["alias"] or "no alias")} ({html.escape(aws["account"])})</div>',
            unsafe_allow_html=True,
        )
        region = st.selectbox("AWS region", regions, key="region", format_func=region_label,
                              index=regions.index(default) if default in regions else 0)
        st.markdown('<div class="mode-label">Mode</div>', unsafe_allow_html=True)
        st.button(
            "🟢 DRY RUN: no changes" if dry_run else "🔴 LIVE: real changes",
            key="mode_button", on_click=toggle_dry_run, use_container_width=True,
            help=("Click to switch to LIVE (real changes)" if dry_run
                  else "Click to switch back to DRY RUN (no changes)"),
        )
    return region, dry_run


def main():
    aws = st.session_state.get("aws")
    if not aws:
        login_view()
        return

    session = aws["session"]
    with st.sidebar:
        st.markdown("# 🔐 AutoSSLRotate")
        region, dry_run = rotation_header(session, aws)
        st.caption(f"{aws['arn']}\n\nLogged in with {aws['method']}")
        if st.button("Log out", use_container_width=True):
            logout()

    tab_dash, tab_run = st.tabs(["📊 Dashboard", "▶ Run renewal"])
    with tab_dash:
        dashboard(session, region)
    with tab_run:
        run_panel(session, region, dry_run)


main()
