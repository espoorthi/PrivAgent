# import os
# import sys
# from pathlib import Path

# import pandas as pd
# import plotly.express as px
# import psycopg2
# from psycopg2 import sql
# import streamlit as st

# # ---------- Cloud secrets to environment variables ----------
# try:
#     for secret_name in (
#         "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD",
#         "DB_SSLMODE", "GEMINI_API_KEY", "GEMINI_MODEL",
#     ):
#         if secret_name in st.secrets:
#             os.environ[secret_name] = str(st.secrets[secret_name])
# except Exception:
#     # st.secrets may not exist during local development.
#     pass

# # ---------- Project Paths and Backend Imports ----------
# PROJECT_ROOT = Path(__file__).resolve().parent.parent
# BACKEND_DIR = PROJECT_ROOT / "backend"

# for folder in (PROJECT_ROOT, BACKEND_DIR):
#     folder_text = str(folder)
#     if folder_text not in sys.path:
#         sys.path.insert(0, folder_text)

# import auth
# import privacy
# from backend.ai_analysis import analyze_incident
# from backend.schema_metadata import DATABASE_FIELDS
# from backend.task_agent import analyze_task

# # ---------- Page Configuration ----------
# st.set_page_config(page_title="PrivAgent", page_icon="🛡️", layout="wide")
# st.markdown(
#     """
#     <style>
#     .stApp { background-color: #0b1220; color: #f1f5f9; }
#     [data-testid="stSidebar"] { background-color: #111c2e; }
#     .metric-card {
#         background: #17243a; padding: 20px; border-radius: 12px;
#         border: 1px solid #263852;
#     }
#     </style>
#     """,
#     unsafe_allow_html=True,
# )

# # ---------- Database Configuration ----------
# DB_HOST = os.getenv("DB_HOST", "")
# DB_PORT = int(os.getenv("DB_PORT", "5432"))
# DB_NAME = os.getenv("DB_NAME", "")
# DB_USER = os.getenv("DB_USER", "")
# DB_SSLMODE = os.getenv("DB_SSLMODE", "require")

# ALLOWED_EVENT_IDS = {
#     "4624", "4625", "4634", "4648", "4672",
#     "4688", "4719", "4720", "4726", "4732", "4733",
# }
# ALLOWED_FIELDS = set(DATABASE_FIELDS)


# def get_db_connection(password=None):
#     """Connect using deployment secrets/environment variables."""
#     password = password or os.getenv("DB_PASSWORD")
#     missing = [
#         name for name, value in {
#             "DB_HOST": DB_HOST,
#             "DB_NAME": DB_NAME,
#             "DB_USER": DB_USER,
#             "DB_PASSWORD": password,
#         }.items() if not value
#     ]
#     if missing:
#         raise ValueError(
#             "Database configuration is incomplete. Missing: "
#             + ", ".join(missing)
#         )

#     return psycopg2.connect(
#         host=DB_HOST,
#         port=DB_PORT,
#         dbname=DB_NAME,
#         user=DB_USER,
#         password=password,
#         sslmode=DB_SSLMODE,
#         connect_timeout=10,
#     )

# @st.cache_data(ttl=60, show_spinner=False)
# def load_data(password):
#     """Load records for the dashboard and event explorer."""
#     connection = get_db_connection(password)
#     try:
#         with connection.cursor() as cursor:
#             cursor.execute("SELECT * FROM security_events")
#             rows = cursor.fetchall()
#             columns = [description[0] for description in cursor.description]
#         return pd.DataFrame(rows, columns=columns)
#     finally:
#         connection.close()


# def load_investigation_events(password, event_ids, selected_fields):
#     """Retrieve only allowlisted Event IDs and database columns."""
#     valid_event_ids = list(dict.fromkeys(
#         str(event_id)
#         for event_id in event_ids
#         if str(event_id) in ALLOWED_EVENT_IDS
#     ))
#     valid_fields = list(dict.fromkeys(
#         field
#         for field in selected_fields
#         if isinstance(field, str) and field in ALLOWED_FIELDS
#     ))

#     if not valid_event_ids:
#         raise ValueError("The task agent did not select valid Event IDs.")
#     if not valid_fields:
#         raise ValueError("The task agent did not select valid database fields.")
#     if not {"EventID", "Timestamp"}.issubset(valid_fields):
#         raise ValueError("The selected fields must include EventID and Timestamp.")

#     connection = get_db_connection(password)
#     try:
#         with connection.cursor() as cursor:
#             selected_columns = sql.SQL(", ").join(
#                 sql.Identifier(field) for field in valid_fields
#             )
#             query = sql.SQL(
#                 """
#                 SELECT {columns}
#                 FROM security_events
#                 WHERE "EventID" = ANY(%s)
#                 ORDER BY "Timestamp" DESC
#                 """
#             ).format(columns=selected_columns)
#             cursor.execute(query, (valid_event_ids,))
#             rows = cursor.fetchall()
#             columns = [description[0] for description in cursor.description]
#         return pd.DataFrame(rows, columns=columns)
#     finally:
#         connection.close()


# def ensure_audit_table(password):
#     """Create the audit table if it does not already exist."""
#     connection = get_db_connection(password)
#     try:
#         with connection.cursor() as cursor:
#             cursor.execute(
#                 """
#                 CREATE TABLE IF NOT EXISTS privagent_audit_logs (
#                     audit_id BIGSERIAL PRIMARY KEY,
#                     username VARCHAR(100) NOT NULL,
#                     user_role VARCHAR(20) NOT NULL,
#                     action VARCHAR(80) NOT NULL,
#                     investigation_query TEXT,
#                     event_ids TEXT,
#                     selected_fields TEXT,
#                     record_count INTEGER,
#                     excluded_fields TEXT,
#                     masked_fields TEXT,
#                     status VARCHAR(30) NOT NULL,
#                     details TEXT,
#                     created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
#                 )
#                 """
#             )
#         connection.commit()
#     finally:
#         connection.close()


# def write_audit_log(password, user, action, status, details="",
#                     investigation_query="", event_ids=None,
#                     selected_fields=None, record_count=None,
#                     excluded_fields=None, masked_fields=None):
#     """Store investigation metadata only; never store raw event values or API keys."""
#     ensure_audit_table(password)
#     connection = get_db_connection(password)
#     try:
#         with connection.cursor() as cursor:
#             cursor.execute(
#                 """
#                 INSERT INTO privagent_audit_logs
#                 (username, user_role, action, investigation_query, event_ids,
#                  selected_fields, record_count, excluded_fields, masked_fields,
#                  status, details)
#                 VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
#                 """,
#                 (
#                     str(user.get("username", "Unknown")),
#                     str(user.get("role", "Unknown")),
#                     action,
#                     investigation_query or None,
#                     ", ".join(event_ids or []) or None,
#                     ", ".join(selected_fields or []) or None,
#                     record_count,
#                     ", ".join(excluded_fields or []) or None,
#                     ", ".join(masked_fields or []) or None,
#                     status,
#                     details or None,
#                 ),
#             )
#         connection.commit()
#     finally:
#         connection.close()


# def load_audit_logs(password, limit=500):
#     """Return recent audit metadata, newest first."""
#     ensure_audit_table(password)
#     connection = get_db_connection(password)
#     try:
#         with connection.cursor() as cursor:
#             cursor.execute(
#                 """
#                 SELECT audit_id, username, user_role, action,
#                        investigation_query, event_ids, selected_fields,
#                        record_count, excluded_fields, masked_fields,
#                        status, details, created_at
#                 FROM privagent_audit_logs
#                 ORDER BY created_at DESC, audit_id DESC
#                 LIMIT %s
#                 """,
#                 (limit,),
#             )
#             rows = cursor.fetchall()
#             columns = [description[0] for description in cursor.description]
#         return pd.DataFrame(rows, columns=columns)
#     finally:
#         connection.close()


# # ---------- Session State ----------
# if "user" not in st.session_state:
#     st.session_state.user = None
# if "protected_investigation_data" not in st.session_state:
#     st.session_state.protected_investigation_data = None
# if "raw_investigation_data" not in st.session_state:
#     st.session_state.raw_investigation_data = None
# if "incident_analysis_report" not in st.session_state:
#     st.session_state.incident_analysis_report = None
# if "last_investigation_details" not in st.session_state:
#     st.session_state.last_investigation_details = None

# # ---------- Authentication ----------
# if st.session_state.user is None:
#     st.title("🛡️ PrivAgent")
#     st.subheader("Secure Login")
#     st.write(
#         "Sign in to access the Privacy-Aware "
#         "Cybersecurity Analysis System."
#     )
#     with st.form("login_form"):
#         username = st.text_input("Username")
#         login_password = st.text_input("Password", type="password")
#         login_button = st.form_submit_button("Login")

#     if login_button:
#         try:
#             user = auth.login_user(username.strip(), login_password)
#             if user:
#                 st.session_state.user = user
#                 st.success("Login successful.")
#                 st.rerun()
#             else:
#                 st.error("Invalid username or password.")
#         except Exception as exc:
#             st.error(f"Login failed: {exc}")
#     st.stop()

# # ---------- Logged-in User ----------
# logged_in_user = st.session_state.user
# st.sidebar.success(f"Logged in: {logged_in_user.get('username', 'User')}")
# st.sidebar.caption(f"Role: {logged_in_user.get('role', 'Unknown')}")

# if st.sidebar.button("Logout"):
#     st.session_state.user = None
#     st.session_state.protected_investigation_data = None
#     st.session_state.raw_investigation_data = None
#     st.session_state.incident_analysis_report = None
#     st.session_state.last_investigation_details = None
#     st.rerun()

# # ---------- Sidebar and Database Connection ----------
# st.sidebar.title("🛡️ PrivAgent")
# st.sidebar.caption("Privacy-Aware Cybersecurity Analysis")
# # Database credentials come from deployment secrets or local environment variables.
# db_password = os.getenv("DB_PASSWORD")

# df = pd.DataFrame()
# db_connected = False
# if db_password and DB_HOST and DB_NAME and DB_USER:
#     try:
#         with st.spinner("Connecting to the PrivAgent database..."):
#             df = load_data(db_password)
#         db_connected = True
#         st.sidebar.success("Database connected.")
#         st.sidebar.caption(f"{len(df):,} events loaded.")
#     except Exception as exc:
#         st.sidebar.error("Database connection failed.")
#         st.sidebar.caption(str(exc))
# else:
#     st.sidebar.warning(
#         "Database is not configured. Add DB_HOST, DB_NAME, DB_USER "
#         "and DB_PASSWORD to the deployment secrets."
#     )

# # ---------- Role-Based Navigation ----------
# user_role = logged_in_user.get("role")
# if user_role == "Admin":
#     available_pages = [
#         "Dashboard", "Investigation", "Before Privacy Enforcement",
#         "After Privacy Enforcement", "Module 4 - Incident Analysis",
#         "Event Explorer", "Audit & Reports",
#     ]
# elif user_role == "Analyst":
#     available_pages = [
#         "Dashboard", "Investigation", "Event Explorer",
#     ]
# else:
#     st.error("Unauthorized user role.")
#     st.stop()

# page = st.sidebar.radio("Navigation", available_pages)
# st.sidebar.divider()
# st.sidebar.caption("PrivAgent | Major Project")

# # ==================================================
# # DASHBOARD
# # ==================================================
# if page == "Dashboard":
#     st.title("Security Operations Dashboard")
#     st.caption("Overview of Windows Security Events")
#     if not db_connected:
#         st.warning("Configure the database connection in the deployment secrets.")
#     elif df.empty:
#         st.warning("No security events found in the database.")
#     else:
#         dashboard_df = df.copy()
#         dashboard_df["EventID"] = pd.to_numeric(
#             dashboard_df["EventID"], errors="coerce"
#         )
#         total = len(dashboard_df)
#         failed = int((dashboard_df["EventID"] == 4625).sum())
#         successful = int((dashboard_df["EventID"] == 4624).sum())
#         processes = int((dashboard_df["EventID"] == 4688).sum())

#         col1, col2, col3, col4 = st.columns(4)
#         col1.metric("Total Events", f"{total:,}")
#         col2.metric("Failed Logins", f"{failed:,}")
#         col3.metric("Successful Logins", f"{successful:,}")
#         col4.metric("Process Events", f"{processes:,}")

#         st.subheader("Event Distribution")
#         counts = (
#             dashboard_df["EventID"].value_counts().sort_index()
#             .rename_axis("Event ID").reset_index(name="Count")
#         )
#         fig = px.bar(
#             counts, x="Event ID", y="Count", color="Count",
#             template="plotly_dark",
#             title="Windows Security Event Distribution",
#         )
#         st.plotly_chart(fig, use_container_width=True)
#         st.subheader("Recent Collected Events")
#         st.dataframe(dashboard_df.head(20), use_container_width=True)

# # ==================================================
# # MODULE 2 AND MODULE 3: TASK ANALYSIS AND PRIVACY
# # ==================================================
# elif page == "Investigation":
#     st.title("Incident Investigation")
#     st.caption(
#         "Gemini-based task understanding and "
#         "Task-Aware Data Minimization Engine (TADME)"
#     )
#     query_text = st.text_area(
#         "Investigation Request",
#         placeholder="Example: Identify repeated failed login attempts...",
#         key="investigation_query",
#     )

#     if st.button("Analyze Incident", type="primary", key="analyze_incident"):
#         st.session_state.raw_investigation_data = None
#         st.session_state.protected_investigation_data = None
#         st.session_state.incident_analysis_report = None
#         st.session_state.last_investigation_details = None

#         if not query_text.strip():
#             st.warning("Please enter an investigation request.")
#         elif not db_connected:
#             st.error(
#                 "Database not connected. Enter the database password "
#                 "in the sidebar."
#             )
#         else:
#             try:
#                 # Gemini receives the task and schema metadata, not event rows.
#                 with st.spinner("Gemini is understanding your investigation..."):
#                     agent_result = analyze_task(query_text.strip())

#                 if not isinstance(agent_result, dict):
#                     raise ValueError("Gemini returned an invalid response format.")

#                 task_name = agent_result.get("investigation_type", "Unknown")
#                 understanding = agent_result.get("task_understanding", "")
#                 event_ids = agent_result.get("selected_event_ids", [])
#                 selected_fields = agent_result.get("selected_fields", [])
#                 reason = agent_result.get("selection_reason", "")
#                 needs_clarification = agent_result.get(
#                     "clarification_needed", False
#                 )
#                 clarification = agent_result.get("clarification_question", "")

#                 if needs_clarification:
#                     st.warning(
#                         clarification
#                         or "Please provide more details for this investigation."
#                     )
#                 else:
#                     if not isinstance(event_ids, list):
#                         raise ValueError("Gemini returned invalid Event IDs.")
#                     if not isinstance(selected_fields, list):
#                         raise ValueError("Gemini returned invalid field selections.")

#                     # Enforce allowlists before constructing any database query.
#                     valid_event_ids = list(dict.fromkeys(
#                         str(item) for item in event_ids
#                         if str(item) in ALLOWED_EVENT_IDS
#                     ))
#                     valid_fields = list(dict.fromkeys(
#                         item for item in selected_fields
#                         if isinstance(item, str) and item in ALLOWED_FIELDS
#                     ))

#                     if not valid_event_ids:
#                         raise ValueError(
#                             "Gemini did not select valid Event IDs "
#                             "from the available dataset."
#                         )
#                     if "EventID" not in valid_fields:
#                         valid_fields.insert(0, "EventID")
#                     if "Timestamp" not in valid_fields:
#                         valid_fields.insert(1, "Timestamp")

#                     # TADME retrieves only the selected records and columns.
#                     with st.spinner("TADME is retrieving selected event fields..."):
#                         retrieved_data = load_investigation_events(
#                             db_password, valid_event_ids, valid_fields
#                         )

#                     if retrieved_data.empty:
#                         st.warning(
#                             "No matching security events were found "
#                             "for the selected Event IDs."
#                         )
#                         st.session_state.protected_investigation_data = None
#                         st.session_state.raw_investigation_data = None
#                         st.session_state.incident_analysis_report = None
#                         st.session_state.last_investigation_details = None
#                     else:
#                         # Minimize fields, then mask sensitive values.
#                         minimized_data, _ = privacy.minimize_data(
#                             retrieved_data, valid_fields
#                         )
#                         excluded_fields = [
#                             field for field in DATABASE_FIELDS
#                             if field not in minimized_data.columns
#                         ]
#                         protected_data, masked_fields = (
#                             privacy.apply_privacy_rules(minimized_data)
#                         )

#                         # Module 4 runs separately from its own Admin-only page.
#                         # Only protected_data is retained for the later Gemini call.

#                         # Retain original records for the Admin-only page.
#                         st.session_state.raw_investigation_data = retrieved_data.copy()
#                         st.session_state.protected_investigation_data = protected_data
#                         st.session_state.incident_analysis_report = None
#                         st.session_state.last_investigation_details = {
#                             "query": query_text.strip(),
#                             "task": task_name,
#                             "task_understanding": understanding,
#                             "event_ids": valid_event_ids,
#                             "selected_fields": list(minimized_data.columns),
#                             "excluded_fields": excluded_fields,
#                             "selection_reason": reason,
#                             "record_count": len(protected_data),
#                             "masked_fields": masked_fields,
#                         }

#                         try:
#                             write_audit_log(
#                                 db_password, logged_in_user,
#                                 action="Investigation and privacy enforcement",
#                                 status="SUCCESS",
#                                 details="Task analysis, selective retrieval, minimization and masking completed.",
#                                 investigation_query=query_text.strip(),
#                                 event_ids=valid_event_ids,
#                                 selected_fields=list(minimized_data.columns),
#                                 record_count=len(protected_data),
#                                 excluded_fields=excluded_fields,
#                                 masked_fields=masked_fields,
#                             )
#                         except Exception as audit_exc:
#                             st.warning(f"Investigation completed, but audit logging failed: {audit_exc}")

#                         st.subheader("Gemini Task Understanding")
#                         st.write(f"**Investigation type:** {task_name}")
#                         if understanding:
#                             st.write(understanding)
#                         if reason:
#                             st.caption(f"Selection reason: {reason}")

#                         st.subheader("Selected Event IDs")
#                         st.write(", ".join(valid_event_ids))
#                         st.subheader("Selected Database Fields")
#                         st.write(list(minimized_data.columns))

#                         st.subheader("Data Minimization Results")
#                         metric1, metric2, metric3 = st.columns(3)
#                         metric1.metric("Fields Retrieved", len(minimized_data.columns))
#                         metric2.metric("Fields Excluded", len(excluded_fields))
#                         metric3.metric("Matching Events", f"{len(minimized_data):,}")
#                         with st.expander("View excluded database fields"):
#                             st.write(excluded_fields)

#                         st.info(
#                             "Original selected records are available only to Admins "
#                             "on 'Before Privacy Enforcement'. The protected records "
#                             "are available on 'After Privacy Enforcement'. Run Module 4 "
#                             "separately from its own page when ready."
#                         )
#                         st.subheader("Privacy Enforcement Results")
#                         st.write("Fields in which masking was applied:")
#                         st.write(masked_fields)
#                         st.metric("Fields Masked", len(masked_fields))
#                         st.success(
#                             "Task analysis, selective retrieval, data minimization "
#                             "and privacy masking completed. Module 4 can now be run separately."
#                         )
#             except Exception as exc:
#                 st.error(f"Investigation failed: {exc}")

# # ==================================================
# # BEFORE PRIVACY ENFORCEMENT (ADMIN ONLY)
# # ==================================================
# elif page == "Before Privacy Enforcement":
#     # Server-side role check as well as Admin-only navigation.
#     if logged_in_user.get("role") != "Admin":
#         st.error("Access denied. This page is available to Admin users only.")
#         st.stop()

#     st.title("Before Privacy Enforcement")
#     st.caption(
#         "Original selected security-event records before minimization and masking. "
#         "These records remain in the local application and are not sent to Gemini."
#     )

#     raw_data = st.session_state.raw_investigation_data
#     details = st.session_state.last_investigation_details

#     if raw_data is not None and details is not None:
#         st.write(f"**Investigation:** {details['query']}")
#         st.write(f"**Selected Event IDs:** {', '.join(details['event_ids'])}")
#         st.metric("Original matching records", f"{len(raw_data):,}")
#         st.warning(
#             "This page contains unmasked security-event information. "
#             "It is restricted to Admin users. Do not share screenshots or exports "
#             "containing usernames, computer names, or IP addresses."
#         )
#         st.dataframe(raw_data, use_container_width=True)
#     else:
#         st.info("Run an investigation to view its original selected records here.")

# # ==================================================
# # AFTER PRIVACY ENFORCEMENT
# # ==================================================
# elif page == "After Privacy Enforcement":
#     if logged_in_user.get("role") != "Admin":
#         st.error("Access denied. This page is available to Admin users only.")
#         st.stop()

#     st.title("After Privacy Enforcement")
#     st.caption(
#         "Minimized and masked security events supplied to Gemini for incident analysis."
#     )

#     protected_data = st.session_state.protected_investigation_data
#     details = st.session_state.last_investigation_details

#     if protected_data is not None and details is not None:
#         st.subheader("Privacy Enforcement Summary")
#         col1, col2, col3 = st.columns(3)
#         col1.metric("Protected records", f"{len(protected_data):,}")
#         col2.metric("Fields excluded", len(details["excluded_fields"]))
#         col3.metric("Fields masked", len(details["masked_fields"]))

#         st.write("**Selected fields:**")
#         st.write(details["selected_fields"])
#         st.write("**Excluded fields:**")
#         st.write(details["excluded_fields"])
#         st.write("**Fields where masking was applied:**")
#         st.write(details["masked_fields"])

#         st.subheader("Privacy-Protected Security Events")
#         st.dataframe(protected_data, use_container_width=True)

#     else:
#         st.info("Run an investigation to generate privacy-protected records.")

# # ==================================================
# # MODULE 4: SEPARATE GEMINI INCIDENT ANALYSIS (ADMIN ONLY)
# # ==================================================
# elif page == "Module 4 - Incident Analysis":
#     if logged_in_user.get("role") != "Admin":
#         st.error("Access denied. Module 4 is available to Admin users only.")
#         st.stop()

#     st.title("Module 4 - Privacy-Aware AI Incident Analysis")
#     st.caption(
#         "Gemini analyzes only the minimized and masked records produced by Module 3."
#     )
#     protected_data = st.session_state.protected_investigation_data
#     details = st.session_state.last_investigation_details

#     if protected_data is None or details is None:
#         st.info("Complete an investigation first. Module 4 requires protected data from Module 3.")
#     else:
#         st.subheader("Input Provided to Gemini")
#         st.write("**Investigation query:**", details["query"])
#         st.write("**Selected Event IDs:**", ", ".join(details["event_ids"]))
#         st.write("**Protected fields sent:**", details["selected_fields"])
#         st.write("**Number of protected records:**", len(protected_data))
#         st.write("**Fields masked before sending:**", details["masked_fields"])
#         st.write("**Input format:** JSON records converted from the protected DataFrame")
#         st.info("The original retrieved records and unmasked values are not passed to Gemini.")

#         if st.button("Run Module 4 - Generate Incident Report", type="primary"):
#             try:
#                 with st.spinner("Gemini is analyzing privacy-protected security events..."):
#                     report = analyze_incident(protected_data.copy(), details["query"])
#                 st.session_state.incident_analysis_report = report
#                 try:
#                     write_audit_log(
#                         db_password, logged_in_user,
#                         action="Gemini incident analysis",
#                         status="SUCCESS",
#                         details="Gemini generated an incident analysis report using privacy-protected records.",
#                         investigation_query=details["query"],
#                         event_ids=details["event_ids"],
#                         selected_fields=details["selected_fields"],
#                         record_count=len(protected_data),
#                         excluded_fields=details["excluded_fields"],
#                         masked_fields=details["masked_fields"],
#                     )
#                 except Exception as audit_exc:
#                     st.warning(f"Report generated, but audit logging failed: {audit_exc}")
#                 st.success("Module 4 analysis completed successfully.")
#             except Exception as exc:
#                 st.session_state.incident_analysis_report = None
#                 try:
#                     write_audit_log(
#                         db_password, logged_in_user,
#                         action="Gemini incident analysis",
#                         status="FAILED",
#                         details=str(exc)[:1000],
#                         investigation_query=details["query"],
#                         event_ids=details["event_ids"],
#                         selected_fields=details["selected_fields"],
#                         record_count=len(protected_data),
#                         excluded_fields=details["excluded_fields"],
#                         masked_fields=details["masked_fields"],
#                     )
#                 except Exception:
#                     pass
#                 st.error(f"Module 4 analysis failed: {exc}")

#         report = st.session_state.incident_analysis_report
#         if report:
#             st.divider()
#             st.subheader("Gemini Incident Analysis Result")
#             st.markdown(report)
#         else:
#             st.caption("No Module 4 report has been generated for this investigation yet.")

# # ==================================================
# # EVENT EXPLORER
# # ==================================================
# elif page == "Event Explorer":
#     st.title("Windows Event Explorer")
#     if not db_connected:
#         st.warning("Configure the database connection in the deployment secrets.")
#     else:
#         explorer_df = df.copy()
#         explorer_df["EventID"] = pd.to_numeric(
#             explorer_df["EventID"], errors="coerce"
#         )
#         event_ids_in_data = sorted(
#             explorer_df["EventID"].dropna().unique().tolist()
#         )
#         selected = st.multiselect(
#             "Filter by Event ID",
#             event_ids_in_data,
#             default=event_ids_in_data,
#         )
#         filtered = explorer_df[explorer_df["EventID"].isin(selected)]
#         st.write(f"Records found: {len(filtered):,}")
#         st.dataframe(filtered, use_container_width=True, height=500)
#         st.download_button(
#             "Download Filtered Events",
#             filtered.to_csv(index=False),
#             file_name="PrivAgent_Filtered_Events.csv",
#             mime="text/csv",
#         )

# # ==================================================
# # AUDIT AND REPORTS
# # ==================================================
# elif page == "Audit & Reports":
#     if logged_in_user.get("role") != "Admin":
#         st.error("Access denied. Audit Logs & Reports is available to Admin users only.")
#         st.stop()

#     st.title("Module 5 - Audit Logging & Reports")
#     st.caption(
#         "Review investigation activity, privacy operations and Gemini analysis history."
#     )

#     if not db_connected:
#         st.warning("Configure the database connection in the deployment secrets to view audit logs.")
#     else:
#         try:
#             audit_df = load_audit_logs(db_password, limit=500)
#             if audit_df.empty:
#                 st.info("No audit records are available yet. Run an investigation first.")
#             else:
#                 st.subheader("Audit Activity Summary")
#                 total_logs = len(audit_df)
#                 successful_logs = int((audit_df["status"] == "SUCCESS").sum())
#                 failed_logs = int((audit_df["status"] == "FAILED").sum())
#                 col1, col2, col3 = st.columns(3)
#                 col1.metric("Audit Records", total_logs)
#                 col2.metric("Successful Actions", successful_logs)
#                 col3.metric("Failed Actions", failed_logs)

#                 st.subheader("Audit Log Records")
#                 st.dataframe(audit_df, use_container_width=True, hide_index=True)

#                 csv_bytes = audit_df.to_csv(index=False).encode("utf-8")
#                 st.download_button(
#                     "Download Audit Logs (CSV)",
#                     data=csv_bytes,
#                     file_name="PrivAgent_Audit_Logs.csv",
#                     mime="text/csv",
#                 )

#                 st.divider()
#                 st.subheader("Latest Incident Report")
#                 latest_report = st.session_state.get("incident_analysis_report")
#                 latest_details = st.session_state.get("last_investigation_details")
#                 if latest_report and latest_details:
#                     st.write(f"**Investigation:** {latest_details['query']}")
#                     st.write(f"**Event IDs:** {', '.join(latest_details['event_ids'])}")
#                     st.markdown(latest_report)
#                     st.download_button(
#                         "Download Latest Incident Report",
#                         data=latest_report.encode("utf-8"),
#                         file_name="PrivAgent_Incident_Report.txt",
#                         mime="text/plain",
#                     )
#                 else:
#                     st.info("Run Module 4 to generate an incident report for download.")
#         except Exception as exc:
#             st.error(f"Could not load audit logs: {exc}")





import os
import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import psycopg2
from psycopg2 import sql
import streamlit as st

# ---------- Cloud secrets to environment variables ----------
try:
    for secret_name in (
        "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD",
        "DB_SSLMODE", "GEMINI_API_KEY", "GEMINI_MODEL",
    ):
        if secret_name in st.secrets:
            os.environ[secret_name] = str(st.secrets[secret_name])
except Exception:
    # st.secrets may not exist during local development.
    pass

# ---------- Project Paths and Backend Imports ----------
PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"

for folder in (PROJECT_ROOT, BACKEND_DIR):
    folder_text = str(folder)
    if folder_text not in sys.path:
        sys.path.insert(0, folder_text)

import auth
import privacy
from backend.ai_analysis import analyze_incident
from backend.schema_metadata import DATABASE_FIELDS
from backend.task_agent import analyze_task

# ---------- Page Configuration ----------
st.set_page_config(page_title="PrivAgent", page_icon="🛡️", layout="wide")
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap');

    :root {
        --pa-bg: #08111f;
        --pa-panel: #101d30;
        --pa-panel-2: #14243a;
        --pa-border: #263a55;
        --pa-text: #e8f0fa;
        --pa-muted: #91a4bc;
        --pa-blue: #38bdf8;
        --pa-cyan: #22d3ee;
        --pa-green: #34d399;
    }
    html, body, [class*="css"] { font-family: 'DM Sans', sans-serif; }
    .stApp {
        background:
          radial-gradient(ellipse at 15% 0%, rgba(14, 116, 144, .13), transparent 34%),
          linear-gradient(145deg, #08111f 0%, #0a1525 55%, #0b1728 100%);
        color: var(--pa-text);
    }
    [data-testid="stHeader"] { background: rgba(8,17,31,.88); }
    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0d1a2b 0%, #0a1422 100%);
        border-right: 1px solid var(--pa-border);
    }
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p {
        color: #b8c8da;
    }
    h1, h2, h3 {
        font-family: 'Space Grotesk', sans-serif !important;
        letter-spacing: -.035em;
        color: #f3f8ff !important;
    }
    h1 { font-size: 2.15rem !important; font-weight: 700 !important; }
    h2 { font-size: 1.48rem !important; font-weight: 600 !important; }
    h3 { font-size: 1.12rem !important; font-weight: 600 !important; }
    p, label, li { color: #d5e1ef; }
    [data-testid="stMetric"] {
        background: linear-gradient(145deg, #14243a, #101d30);
        border: 1px solid #2a405e;
        border-radius: 14px;
        padding: 17px 18px;
        box-shadow: 0 8px 22px rgba(0,0,0,.13);
    }
    [data-testid="stMetricLabel"] { color: #9db1c9 !important; font-weight: 600; }
    [data-testid="stMetricValue"] { color: #f3f8ff !important; font-family: 'Space Grotesk',sans-serif; }
    div.stButton > button, div.stFormSubmitButton > button {
        border: 1px solid #1687b7;
        border-radius: 9px;
        background: linear-gradient(110deg, #087eae, #1463a6);
        color: white;
        font-weight: 700;
        min-height: 2.65rem;
        transition: all .18s ease;
    }
    div.stButton > button:hover, div.stFormSubmitButton > button:hover {
        border-color: #67e8f9;
        color: white;
        box-shadow: 0 0 0 3px rgba(34,211,238,.12);
        transform: translateY(-1px);
    }
    [data-testid="stTextInput"] input, [data-testid="stTextArea"] textarea,
    [data-testid="stSelectbox"] div[data-baseweb="select"] > div,
    [data-testid="stMultiSelect"] div[data-baseweb="select"] > div {
        background: #0d1a2b !important;
        border-color: #304763 !important;
        border-radius: 9px !important;
        color: #edf6ff !important;
    }
    [data-testid="stDataFrame"], [data-testid="stTable"] {
        border: 1px solid #263a55;
        border-radius: 12px;
        overflow: hidden;
    }
    [data-testid="stAlert"] { border-radius: 10px; }
    [data-testid="stExpander"] {
        border: 1px solid #263a55;
        border-radius: 10px;
        background: rgba(16,29,48,.55);
    }
    hr { border-color: #263a55 !important; }
    .pa-brand {
        display:flex; align-items:center; gap:12px;
        padding: 12px 4px 18px 4px;
        border-bottom: 1px solid #263a55;
        margin-bottom: 18px;
    }
    .pa-brand-mark {
        width:42px; height:42px; border-radius:12px;
        display:flex; align-items:center; justify-content:center;
        background:linear-gradient(145deg,#0e7490,#1d4ed8);
        color:white; font-size:22px; font-weight:700;
        box-shadow:0 7px 20px rgba(14,116,144,.28);
    }
    .pa-brand-name { color:#f1f7ff; font:700 19px 'Space Grotesk',sans-serif; }
    .pa-brand-sub { color:#8ea5bf; font-size:10px; letter-spacing:.13em; text-transform:uppercase; }
    .pa-topline {
        display:flex; justify-content:space-between; align-items:center;
        gap:12px; padding:10px 14px; margin:0 0 18px 0;
        border:1px solid #263a55; border-radius:12px;
        background:rgba(16,29,48,.78);
    }
    .pa-eyebrow { color:#67d5f2; font-size:10px; font-weight:700; letter-spacing:.16em; text-transform:uppercase; }
    .pa-top-title { color:#f1f7ff; font:600 15px 'Space Grotesk',sans-serif; }
    .pa-pill {
        border:1px solid #28516b; border-radius:999px; padding:5px 10px;
        color:#a9e8f7; background:rgba(8,145,178,.12); font-size:11px; font-weight:600;
    }
    .pa-login-wrap {
        max-width:760px; margin:5vh auto 0 auto; padding:34px;
        border:1px solid #29425f; border-radius:20px;
        background:linear-gradient(145deg,rgba(19,38,61,.96),rgba(10,23,40,.96));
        box-shadow:0 22px 65px rgba(0,0,0,.28);
    }
    .pa-login-kicker { color:#67e8f9; font-size:11px; letter-spacing:.18em; font-weight:700; }
    .pa-login-title { color:#f5f9ff; font:700 34px 'Space Grotesk',sans-serif; margin:8px 0; }
    .pa-login-copy { color:#9db1c9; font-size:14px; line-height:1.65; }
    .pa-login-feature {
        padding:13px 15px; border:1px solid #29425f; border-radius:12px;
        background:rgba(8,17,31,.48); margin-top:10px;
        color:#c9d9e9; font-size:13px;
    }
    .pa-hero {
        position:relative; overflow:hidden; padding:25px 28px; margin:4px 0 22px;
        border:1px solid #294967; border-radius:18px;
        background:linear-gradient(115deg,rgba(12,42,66,.98),rgba(13,27,48,.96) 58%,rgba(10,61,78,.72));
        box-shadow:0 18px 48px rgba(0,0,0,.22);
    }
    .pa-hero:after {
        content:""; position:absolute; width:260px; height:260px; right:-75px; top:-125px;
        border:1px solid rgba(103,232,249,.20); border-radius:50%;
        box-shadow:0 0 0 22px rgba(34,211,238,.035),0 0 0 48px rgba(34,211,238,.025);
    }
    .pa-hero-kicker { color:#67e8f9; font-size:10px; letter-spacing:.2em; font-weight:700; }
    .pa-hero-title { color:#f4f9ff; font:700 29px 'Space Grotesk',sans-serif; margin:7px 0 4px; }
    .pa-hero-copy { color:#a9bdd3; font-size:13px; max-width:720px; }
    .pa-section-label { color:#6ddcf3; font-size:10px; letter-spacing:.17em; font-weight:700; margin:12px 0 8px; }
    .pa-stage {
        background:linear-gradient(145deg,#142941,#0e1d30);
        border:1px solid #29425f; border-radius:13px; padding:14px 15px; min-height:105px;
    }
    .pa-stage-num { color:#60d5f4; font:700 11px 'Space Grotesk',sans-serif; letter-spacing:.12em; }
    .pa-stage-title { color:#f2f7ff; font:600 14px 'Space Grotesk',sans-serif; margin:7px 0 4px; }
    .pa-stage-copy { color:#9bb0c8; font-size:11px; line-height:1.45; }
    .pa-stage-state { color:#6ee7b7; font-size:10px; font-weight:700; margin-top:9px; }
    .pa-panel {
        border:1px solid #29425f; border-radius:14px; padding:16px 18px;
        background:linear-gradient(145deg,rgba(19,37,59,.94),rgba(13,26,44,.94));
    }
    .pa-panel-kicker { color:#7dd3fc; font-size:10px; letter-spacing:.15em; font-weight:700; }
    .pa-panel-title { color:#f2f7ff; font:600 17px 'Space Grotesk',sans-serif; margin:5px 0; }
    .pa-panel-copy { color:#9db1c9; font-size:12px; line-height:1.55; }
    .pa-stat-number { color:#f4f9ff; font:700 25px 'Space Grotesk',sans-serif; }
    /* Compact, viewport-fitted login screen */
    [data-testid="stAppViewContainer"] .main .block-container {
        max-width: 1320px;
        padding-top: .65rem !important;
        padding-bottom: .35rem !important;
    }
    [data-testid="stHeader"] { height: 2.2rem; }
    .pa-login-layout {
        display:grid; grid-template-columns:1.08fr .92fr; gap:16px;
        max-width:1240px; margin:1.2vh auto 0;
    }
    .pa-login-visual {
        min-height:0; height: min(68vh, 510px); box-sizing:border-box;
        border:1px solid #294967; border-radius:18px;
        padding:25px; display:flex; flex-direction:column; justify-content:space-between;
        background:
          radial-gradient(circle at 75% 35%,rgba(34,211,238,.20),transparent 28%),
          linear-gradient(145deg,#102d49,#091827 72%);
        box-shadow:0 22px 65px rgba(0,0,0,.25);
    }
    .pa-login-symbol {
        width:58px; height:58px; display:flex; align-items:center; justify-content:center;
        border:1px solid rgba(103,232,249,.45); border-radius:22px;
        background:rgba(8,145,178,.15); color:#67e8f9; font-size:37px;
        box-shadow:0 0 45px rgba(34,211,238,.12);
    }
    .pa-login-visual-title { color:#f5faff; font:700 29px 'Space Grotesk',sans-serif; line-height:1.12; max-width:390px; }
    .pa-login-visual-copy { color:#a8bed4; font-size:13px; line-height:1.7; max-width:390px; }
    .pa-login-form {
        border:1px solid #29425f; border-radius:20px; padding:30px 26px;
        background:linear-gradient(145deg,#14243a,#0d1a2b);
        box-shadow:0 22px 65px rgba(0,0,0,.25);
    }
    .pa-login-right {
        border:1px solid #294967; border-radius:20px; padding:30px 28px;
        min-height:0; height:auto; padding:22px 24px 18px;
        background:
          radial-gradient(circle at 100% 0%,rgba(14,165,233,.13),transparent 35%),
          linear-gradient(150deg,#12243a,#0b1728);
        box-shadow:0 22px 65px rgba(0,0,0,.25);
    }
    [data-testid="stForm"] {
        margin-top: -1px !important;
        border:1px solid #294967 !important;
        border-top:0 !important;
        border-radius:0 0 18px 18px !important;
        padding:2px 24px 18px !important;
        background:linear-gradient(150deg,#12243a,#0b1728) !important;
        box-shadow:0 18px 48px rgba(0,0,0,.22);
    }
    [data-testid="stForm"] [data-testid="stWidgetLabel"] p {font-size:12px;}
    [data-testid="stForm"] input {min-height:2.45rem !important;}
    [data-testid="stForm"] button {min-height:2.55rem !important;}
    .pa-login-brandline {
        display:flex; align-items:center; gap:10px; color:#eaf6ff;
        font:700 14px 'Space Grotesk',sans-serif; letter-spacing:.04em;
    }
    .pa-login-branddot {
        width:30px;height:30px;border-radius:9px;display:flex;align-items:center;
        justify-content:center;background:linear-gradient(140deg,#0891b2,#2563eb);
        color:white;font-size:17px;box-shadow:0 0 22px rgba(34,211,238,.2);
    }
    .pa-login-divider {height:1px;background:linear-gradient(90deg,#2b526f,transparent);margin:13px 0;}
    .pa-login-trust {display:flex;gap:8px;align-items:center;color:#89a4bf;font-size:11px;margin-top:22px;}
    .pa-login-trust-dot {width:7px;height:7px;border-radius:50%;background:#34d399;box-shadow:0 0 10px rgba(52,211,153,.65);}
    .pa-login-visual-grid {
        display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-top:17px;
    }
    .pa-login-mini {
        border:1px solid rgba(103,232,249,.17);border-radius:10px;padding:9px;
        background:rgba(5,17,31,.42);color:#b9cfe2;font-size:11px;line-height:1.4;
    }
    .pa-login-mini strong {display:block;color:#67e8f9;font:600 12px 'Space Grotesk',sans-serif;margin-bottom:4px;}
    @media (max-width: 800px) {
        .pa-login-layout { grid-template-columns:1fr; margin-top:1vh; }
        .pa-login-visual { height:auto; min-height:0; padding:22px; }
        .pa-login-right { padding:20px; }
        [data-testid="stForm"] { padding:2px 20px 16px !important; }
    }
    @media (min-height: 850px) {
        .pa-login-visual { height: min(62vh, 540px); }
    }
    @media (max-width: 700px) {
        .pa-login-wrap { padding:20px; margin-top:2vh; }
        .pa-login-title { font-size:27px; }
        h1 { font-size:1.7rem !important; }
        .pa-hero { padding:20px; }
        .pa-hero-title { font-size:24px; }
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------- Database Configuration ----------
DB_HOST = os.getenv("DB_HOST", "")
DB_PORT = int(os.getenv("DB_PORT", "5432"))
DB_NAME = os.getenv("DB_NAME", "")
DB_USER = os.getenv("DB_USER", "")
DB_SSLMODE = os.getenv("DB_SSLMODE", "require")

ALLOWED_EVENT_IDS = {
    "4624", "4625", "4634", "4648", "4672",
    "4688", "4719", "4720", "4726", "4732", "4733",
}
ALLOWED_FIELDS = set(DATABASE_FIELDS)


def get_db_connection(password=None):
    """Connect using deployment secrets/environment variables."""
    password = password or os.getenv("DB_PASSWORD")
    missing = [
        name for name, value in {
            "DB_HOST": DB_HOST,
            "DB_NAME": DB_NAME,
            "DB_USER": DB_USER,
            "DB_PASSWORD": password,
        }.items() if not value
    ]
    if missing:
        raise ValueError(
            "Database configuration is incomplete. Missing: "
            + ", ".join(missing)
        )

    return psycopg2.connect(
        host=DB_HOST,
        port=DB_PORT,
        dbname=DB_NAME,
        user=DB_USER,
        password=password,
        sslmode=DB_SSLMODE,
        connect_timeout=10,
    )

@st.cache_data(ttl=60, show_spinner=False)
def load_data(password):
    """Load records for the dashboard and event explorer."""
    connection = get_db_connection(password)
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM security_events")
            rows = cursor.fetchall()
            columns = [description[0] for description in cursor.description]
        return pd.DataFrame(rows, columns=columns)
    finally:
        connection.close()


def get_database_event_count(password):
    """Return an aggregate count without exposing event rows."""
    connection = get_db_connection(password)
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT COUNT(*) FROM security_events")
            return int(cursor.fetchone()[0])
    finally:
        connection.close()


def load_event_summary(password):
    """Return aggregate Event ID counts for the Analyst dashboard."""
    connection = get_db_connection(password)
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                'SELECT "EventID", COUNT(*) FROM security_events '
                'GROUP BY "EventID" ORDER BY "EventID"'
            )
            rows = cursor.fetchall()
        return pd.DataFrame(rows, columns=["EventID", "Count"])
    finally:
        connection.close()


def load_analyst_explorer_events(password, event_ids, limit=500):
    """Fetch bounded event fields and mask them before Analyst display."""
    safe_fields = [
        "EventID", "Timestamp", "Computer", "RecordID",
        "EventData_NewProcessName", "EventData_ParentProcessName",
        "EventData_CommandLine", "EventData_ProcessId",
        "EventData_SubjectUserName", "EventData_TargetUserName",
        "EventData_IpAddress", "EventData_WorkstationName",
        "EventData_LogonType", "EventData_Status", "EventData_SubStatus",
    ]
    safe_fields = [field for field in safe_fields if field in ALLOWED_FIELDS]
    valid_ids = [str(value) for value in event_ids
                 if str(value) in ALLOWED_EVENT_IDS]
    if not valid_ids:
        return pd.DataFrame(columns=safe_fields)

    connection = get_db_connection(password)
    try:
        with connection.cursor() as cursor:
            columns = sql.SQL(", ").join(sql.Identifier(field) for field in safe_fields)
            query = sql.SQL(
                'SELECT {columns} FROM security_events '
                'WHERE "EventID" = ANY(%s) '
                'ORDER BY "Timestamp" DESC LIMIT %s'
            ).format(columns=columns)
            cursor.execute(query, (valid_ids, limit))
            rows = cursor.fetchall()
        return pd.DataFrame(rows, columns=safe_fields)
    finally:
        connection.close()


def load_investigation_events(password, event_ids, selected_fields):
    """Retrieve only allowlisted Event IDs and database columns."""
    valid_event_ids = list(dict.fromkeys(
        str(event_id)
        for event_id in event_ids
        if str(event_id) in ALLOWED_EVENT_IDS
    ))
    valid_fields = list(dict.fromkeys(
        field
        for field in selected_fields
        if isinstance(field, str) and field in ALLOWED_FIELDS
    ))

    if not valid_event_ids:
        raise ValueError("The task agent did not select valid Event IDs.")
    if not valid_fields:
        raise ValueError("The task agent did not select valid database fields.")
    if not {"EventID", "Timestamp"}.issubset(valid_fields):
        raise ValueError("The selected fields must include EventID and Timestamp.")

    connection = get_db_connection(password)
    try:
        with connection.cursor() as cursor:
            selected_columns = sql.SQL(", ").join(
                sql.Identifier(field) for field in valid_fields
            )
            query = sql.SQL(
                """
                SELECT {columns}
                FROM security_events
                WHERE "EventID" = ANY(%s)
                ORDER BY "Timestamp" DESC
                LIMIT 500
                """
            ).format(columns=selected_columns)
            cursor.execute(query, (valid_event_ids,))
            rows = cursor.fetchall()
            columns = [description[0] for description in cursor.description]
        return pd.DataFrame(rows, columns=columns)
    finally:
        connection.close()


def ensure_audit_table(password):
    """Create the audit table if it does not already exist."""
    connection = get_db_connection(password)
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS privagent_audit_logs (
                    audit_id BIGSERIAL PRIMARY KEY,
                    username VARCHAR(100) NOT NULL,
                    user_role VARCHAR(20) NOT NULL,
                    action VARCHAR(80) NOT NULL,
                    investigation_query TEXT,
                    event_ids TEXT,
                    selected_fields TEXT,
                    record_count INTEGER,
                    excluded_fields TEXT,
                    masked_fields TEXT,
                    status VARCHAR(30) NOT NULL,
                    details TEXT,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        connection.commit()
    finally:
        connection.close()


def write_audit_log(password, user, action, status, details="",
                    investigation_query="", event_ids=None,
                    selected_fields=None, record_count=None,
                    excluded_fields=None, masked_fields=None):
    """Store investigation metadata only; never store raw event values or API keys."""
    ensure_audit_table(password)
    connection = get_db_connection(password)
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO privagent_audit_logs
                (username, user_role, action, investigation_query, event_ids,
                 selected_fields, record_count, excluded_fields, masked_fields,
                 status, details)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    str(user.get("username", "Unknown")),
                    str(user.get("role", "Unknown")),
                    action,
                    investigation_query or None,
                    ", ".join(event_ids or []) or None,
                    ", ".join(selected_fields or []) or None,
                    record_count,
                    ", ".join(excluded_fields or []) or None,
                    ", ".join(masked_fields or []) or None,
                    status,
                    details or None,
                ),
            )
        connection.commit()
    finally:
        connection.close()


def load_audit_logs(password, limit=500):
    """Return recent audit metadata, newest first."""
    ensure_audit_table(password)
    connection = get_db_connection(password)
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT audit_id, username, user_role, action,
                       investigation_query, event_ids, selected_fields,
                       record_count, excluded_fields, masked_fields,
                       status, details, created_at
                FROM privagent_audit_logs
                ORDER BY created_at DESC, audit_id DESC
                LIMIT %s
                """,
                (limit,),
            )
            rows = cursor.fetchall()
            columns = [description[0] for description in cursor.description]
        return pd.DataFrame(rows, columns=columns)
    finally:
        connection.close()


# ---------- Session State ----------
if "user" not in st.session_state:
    st.session_state.user = None
if "protected_investigation_data" not in st.session_state:
    st.session_state.protected_investigation_data = None
if "raw_investigation_data" not in st.session_state:
    st.session_state.raw_investigation_data = None
if "incident_analysis_report" not in st.session_state:
    st.session_state.incident_analysis_report = None
if "last_investigation_details" not in st.session_state:
    st.session_state.last_investigation_details = None

# ---------- Authentication ----------
if st.session_state.user is None:
    # Login-only layout: two real Streamlit columns keep the form inside its card.
    st.markdown(
        """
        <div style="max-width:1240px;margin:.5vh auto 7px;text-align:center">
          <div class="pa-eyebrow">PRIVACY-AWARE SECURITY OPERATIONS PLATFORM</div>
          <div style="font:700 13px 'Space Grotesk',sans-serif;color:#8fa9c3;letter-spacing:.22em;margin-top:8px">
            PRIVAGENT <span style="color:#38bdf8">/</span> SECURE ACCESS
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    left, right = st.columns([1.08, 0.92], gap="large")

    with left:
        st.markdown(
            """
            <div class="pa-login-visual">
              <div>
                <div class="pa-login-symbol">⌘</div>
                <div class="pa-eyebrow" style="margin-top:18px">AI-POWERED SECURITY INTELLIGENCE</div>
                <div class="pa-login-visual-title">
                  Investigate threats.<br>
                  <span style="color:#67e8f9">Protect privacy.</span>
                </div>
                <div class="pa-login-visual-copy" style="margin-top:9px;line-height:1.55">
                  Turn Windows security events into meaningful investigation evidence.
                  PrivAgent selects relevant data, minimizes unnecessary exposure and
                  enables AI analysis using privacy-protected records.
                </div>
                <div class="pa-login-visual-grid">
                  <div class="pa-login-mini"><strong>01 / UNDERSTAND</strong>AI task-aware event selection</div>
                  <div class="pa-login-mini"><strong>02 / MINIMIZE</strong>Relevant fields, less exposure</div>
                  <div class="pa-login-mini"><strong>03 / PROTECT</strong>Mask sensitive identifiers</div>
                  <div class="pa-login-mini"><strong>04 / INVESTIGATE</strong>AI analysis of protected evidence</div>
                </div>
              </div>
              <div style="display:flex;gap:7px;flex-wrap:wrap;margin-top:15px">
                <span class="pa-pill">TASK-AWARE ANALYSIS</span>
                <span class="pa-pill">TADME ENGINE</span>
                <span class="pa-pill">PRIVACY-FIRST AI</span>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with right:
        st.markdown(
            """
            <div class="pa-login-right">
              <div class="pa-login-brandline">
                <span class="pa-login-branddot">P</span>
                PRIVAGENT WORKSPACE
              </div>
              <div class="pa-login-divider"></div>
              <div class="pa-login-kicker">AUTHENTICATED ACCESS</div>
              <div class="pa-login-title" style="font-size:30px;margin-top:10px">Welcome back.</div>
              <div class="pa-login-copy" style="margin:8px 0 20px">
                Sign in to continue to your secure cybersecurity investigation workspace.
              </div>
            """,
            unsafe_allow_html=True,
        )
        with st.form("login_form"):
            username = st.text_input("Username", placeholder="Your username")
            login_password = st.text_input(
                "Password", type="password", placeholder="Your password"
            )
            login_button = st.form_submit_button(
                "Sign in to PrivAgent  →", use_container_width=True
            )

        if login_button:
            try:
                user = auth.login_user(username.strip(), login_password)
                if user:
                    st.session_state.user = user
                    st.success("Login successful.")
                    st.rerun()
                else:
                    st.error("Invalid username or password.")
            except Exception as exc:
                st.error(f"Login failed: {exc}")

        st.markdown(
            """
              <div class="pa-login-trust" style="margin-top:12px">
                <span class="pa-login-trust-dot"></span>
                Secure application access
              </div>
              <div style="color:#7189a4;font-size:10px;line-height:1.6;margin-top:18px">
                PRIVAGENT · PRIVACY-AWARE CYBERSECURITY INCIDENT ANALYSIS
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.stop()

# ---------- Logged-in User ----------
logged_in_user = st.session_state.user
st.sidebar.success(f"Logged in: {logged_in_user.get('username', 'User')}")
st.sidebar.caption(f"Role: {logged_in_user.get('role', 'Unknown')}")

if st.sidebar.button("Logout"):
    st.session_state.user = None
    st.session_state.protected_investigation_data = None
    st.session_state.raw_investigation_data = None
    st.session_state.incident_analysis_report = None
    st.session_state.last_investigation_details = None
    st.rerun()

# ---------- Sidebar and Database Connection ----------
st.sidebar.markdown(
    """
    <div class="pa-brand">
      <div class="pa-brand-mark">P</div>
      <div>
        <div class="pa-brand-name">PrivAgent</div>
        <div class="pa-brand-sub">Security Intelligence</div>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)
st.sidebar.caption("PRIVACY-AWARE CYBERSECURITY")
# Database credentials come from deployment secrets or local environment variables.
db_password = os.getenv("DB_PASSWORD")

df = pd.DataFrame()
event_summary = pd.DataFrame()
database_event_count = 0
db_connected = False
if db_password and DB_HOST and DB_NAME and DB_USER:
    try:
        with st.spinner("Connecting to the PrivAgent database..."):
            if logged_in_user.get("role") == "Admin":
                df = load_data(db_password)
                database_event_count = len(df)
            else:
                # Analysts receive aggregate counts, never a full-table load.
                database_event_count = get_database_event_count(db_password)
                event_summary = load_event_summary(db_password)
        db_connected = True
        st.sidebar.success("Database connected.")
        st.sidebar.caption(f"{database_event_count:,} events in database.")
    except Exception as exc:
        st.sidebar.error("Database connection failed.")
        st.sidebar.caption(str(exc))
else:
    st.sidebar.warning(
        "Database is not configured. Add DB_HOST, DB_NAME, DB_USER "
        "and DB_PASSWORD to the deployment secrets."
    )

# ---------- Role-Based Navigation ----------
user_role = logged_in_user.get("role")
if user_role == "Admin":
    available_pages = [
        "Dashboard", "Investigation", "Before Privacy Enforcement",
        "After Privacy Enforcement", "Module 4 - Incident Analysis",
        "Event Explorer", "Audit & Reports",
    ]
elif user_role == "Analyst":
    available_pages = [
        "Dashboard", "Investigation", "After Privacy Enforcement",
        "Event Explorer",
    ]
else:
    st.error("Unauthorized user role.")
    st.stop()

page = st.sidebar.radio("Navigation", available_pages)
st.markdown(
    f"""
    <div class="pa-topline">
      <div>
        <div class="pa-eyebrow">SECURITY OPERATIONS WORKSPACE</div>
        <div class="pa-top-title">PrivAgent &nbsp; / &nbsp; {page}</div>
      </div>
      <div class="pa-pill">{user_role.upper()} ACCESS</div>
    </div>
    """,
    unsafe_allow_html=True,
)
st.sidebar.divider()
st.sidebar.caption("PrivAgent | Major Project")

# ==================================================
# DASHBOARD
# ==================================================
if page == "Dashboard":
    st.markdown(
        """
        <div class="pa-hero">
          <div class="pa-hero-kicker">SECURITY OPERATIONS / OVERVIEW</div>
          <div class="pa-hero-title">Security Intelligence Center</div>
          <div class="pa-hero-copy">
            Monitor Windows security telemetry, understand event patterns and
            launch privacy-aware investigations from one workspace.
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown('<div class="pa-section-label">ENVIRONMENT SNAPSHOT</div>', unsafe_allow_html=True)
    if not db_connected:
        st.warning("Configure the database connection in the deployment secrets.")
    elif logged_in_user.get("role") == "Analyst":
        if event_summary.empty:
            st.info("No event summary is available.")
        else:
            counts = event_summary.copy()
            counts["EventID"] = pd.to_numeric(counts["EventID"], errors="coerce")
            total = int(counts["Count"].sum())
            count_for = lambda event_id: int(
                counts.loc[counts["EventID"] == event_id, "Count"].sum()
            )
            col1, col2, col3, col4 = st.columns(4)
            col1.metric("Total Events", f"{total:,}")
            col2.metric("Failed Logins", f"{count_for(4625):,}")
            col3.metric("Successful Logins", f"{count_for(4624):,}")
            col4.metric("Process Events", f"{count_for(4688):,}")
            st.subheader("Event Distribution")
            fig = px.bar(
                counts, x="EventID", y="Count", color="Count",
                template="plotly_dark",
                title="Windows Security Event Distribution",
            )
            st.plotly_chart(fig, use_container_width=True)
            st.info(
                "Analyst dashboard displays aggregate statistics only. "
                "Individual event records are available through privacy-protected investigation."
            )
    elif df.empty:
        st.warning("No security events found in the database.")
    else:
        dashboard_df = df.copy()
        dashboard_df["EventID"] = pd.to_numeric(
            dashboard_df["EventID"], errors="coerce"
        )
        total = len(dashboard_df)
        failed = int((dashboard_df["EventID"] == 4625).sum())
        successful = int((dashboard_df["EventID"] == 4624).sum())
        processes = int((dashboard_df["EventID"] == 4688).sum())

        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Total Events", f"{total:,}")
        col2.metric("Failed Logins", f"{failed:,}")
        col3.metric("Successful Logins", f"{successful:,}")
        col4.metric("Process Events", f"{processes:,}")

        st.subheader("Event Distribution")
        counts = (
            dashboard_df["EventID"].value_counts().sort_index()
            .rename_axis("Event ID").reset_index(name="Count")
        )
        fig = px.bar(
            counts, x="Event ID", y="Count", color="Count",
            template="plotly_dark",
            title="Windows Security Event Distribution",
        )
        st.plotly_chart(fig, use_container_width=True)
        st.subheader("Recent Collected Events")
        st.dataframe(dashboard_df.head(20), use_container_width=True)

# ==================================================
# MODULE 2 AND MODULE 3: TASK ANALYSIS AND PRIVACY
# ==================================================
elif page == "Investigation":
    st.markdown(
        """
        <div class="pa-hero">
          <div class="pa-hero-kicker">AI INVESTIGATION WORKSPACE</div>
          <div class="pa-hero-title">Investigate with evidence. Protect by design.</div>
          <div class="pa-hero-copy">
            Describe a security concern. PrivAgent identifies the relevant telemetry,
            minimizes exposure and analyzes only privacy-protected event records.
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown('<div class="pa-section-label">INVESTIGATION PIPELINE</div>', unsafe_allow_html=True)
    stage_cols = st.columns(4)
    stages = [
        ("01", "TASK ANALYSIS", "Understand the request and select event fields."),
        ("02", "TADME", "Retrieve only relevant security evidence."),
        ("03", "PRIVACY SHIELD", "Exclude unnecessary fields and mask identifiers."),
        ("04", "AI ANALYSIS", "Analyze protected records and report findings."),
    ]
    for col, (num, title, desc) in zip(stage_cols, stages):
        col.markdown(
            f'<div class="pa-stage"><div class="pa-stage-num">{num} / MODULE</div>'
            f'<div class="pa-stage-title">{title}</div><div class="pa-stage-copy">{desc}</div></div>',
            unsafe_allow_html=True,
        )
    st.markdown('<div class="pa-section-label">NEW INVESTIGATION</div>', unsafe_allow_html=True)
    query_text = st.text_area(
        "Investigation Request",
        placeholder="Example: Identify repeated failed login attempts...",
        key="investigation_query",
    )

    if st.button("▶  Run Privacy-Aware Investigation", type="primary", key="analyze_incident", use_container_width=True):
        st.session_state.raw_investigation_data = None
        st.session_state.protected_investigation_data = None
        st.session_state.incident_analysis_report = None
        st.session_state.last_investigation_details = None

        if not query_text.strip():
            st.warning("Please enter an investigation request.")
        elif not db_connected:
            st.error(
                "Database not connected. Check the deployment database secrets."
            )
        else:
            try:
                # Gemini receives the task and schema metadata, not event rows.
                with st.spinner("Gemini is understanding your investigation..."):
                    agent_result = analyze_task(query_text.strip())

                if not isinstance(agent_result, dict):
                    raise ValueError("Gemini returned an invalid response format.")

                task_name = agent_result.get("investigation_type", "Unknown")
                understanding = agent_result.get("task_understanding", "")
                event_ids = agent_result.get("selected_event_ids", [])
                selected_fields = agent_result.get("selected_fields", [])
                reason = agent_result.get("selection_reason", "")
                needs_clarification = agent_result.get(
                    "clarification_needed", False
                )
                clarification = agent_result.get("clarification_question", "")

                if needs_clarification:
                    st.warning(
                        clarification
                        or "Please provide more details for this investigation."
                    )
                else:
                    if not isinstance(event_ids, list):
                        raise ValueError("Gemini returned invalid Event IDs.")
                    if not isinstance(selected_fields, list):
                        raise ValueError("Gemini returned invalid field selections.")

                    # Enforce allowlists before constructing any database query.
                    valid_event_ids = list(dict.fromkeys(
                        str(item) for item in event_ids
                        if str(item) in ALLOWED_EVENT_IDS
                    ))
                    valid_fields = list(dict.fromkeys(
                        item for item in selected_fields
                        if isinstance(item, str) and item in ALLOWED_FIELDS
                    ))

                    if not valid_event_ids:
                        raise ValueError(
                            "Gemini did not select valid Event IDs "
                            "from the available dataset."
                        )
                    if "EventID" not in valid_fields:
                        valid_fields.insert(0, "EventID")
                    if "Timestamp" not in valid_fields:
                        valid_fields.insert(1, "Timestamp")

                    # TADME retrieves only the selected records and columns.
                    with st.spinner("TADME is retrieving selected event fields..."):
                        retrieved_data = load_investigation_events(
                            db_password, valid_event_ids, valid_fields
                        )

                    if retrieved_data.empty:
                        st.warning(
                            "No matching security events were found "
                            "for the selected Event IDs."
                        )
                        st.session_state.protected_investigation_data = None
                        st.session_state.raw_investigation_data = None
                        st.session_state.incident_analysis_report = None
                        st.session_state.last_investigation_details = None
                    else:
                        # Minimize fields, then mask sensitive values.
                        minimized_data, _ = privacy.minimize_data(
                            retrieved_data, valid_fields
                        )
                        excluded_fields = [
                            field for field in DATABASE_FIELDS
                            if field not in minimized_data.columns
                        ]
                        protected_data, masked_fields = (
                            privacy.apply_privacy_rules(minimized_data)
                        )

                        # Retain original records only for the Admin-only inspection page.
                        # Analysts are shown only minimized and masked records.
                        st.session_state.raw_investigation_data = (
                            retrieved_data.copy()
                            if logged_in_user.get("role") == "Admin"
                            else None
                        )
                        st.session_state.protected_investigation_data = protected_data
                        st.session_state.incident_analysis_report = None
                        st.session_state.last_investigation_details = {
                            "query": query_text.strip(),
                            "task": task_name,
                            "task_understanding": understanding,
                            "event_ids": valid_event_ids,
                            "selected_fields": list(minimized_data.columns),
                            "excluded_fields": excluded_fields,
                            "selection_reason": reason,
                            "record_count": len(protected_data),
                            "masked_fields": masked_fields,
                        }

                        try:
                            write_audit_log(
                                db_password, logged_in_user,
                                action="Investigation and privacy enforcement",
                                status="SUCCESS",
                                details="Task analysis, selective retrieval, minimization and masking completed.",
                                investigation_query=query_text.strip(),
                                event_ids=valid_event_ids,
                                selected_fields=list(minimized_data.columns),
                                record_count=len(protected_data),
                                excluded_fields=excluded_fields,
                                masked_fields=masked_fields,
                            )
                        except Exception as audit_exc:
                            st.warning(f"Investigation completed, but audit logging failed: {audit_exc}")

                        st.subheader("Gemini Task Understanding")
                        st.write(f"**Investigation type:** {task_name}")
                        if understanding:
                            st.write(understanding)
                        if reason:
                            st.caption(f"Selection reason: {reason}")

                        st.subheader("Selected Event IDs")
                        st.write(", ".join(valid_event_ids))
                        st.subheader("Selected Database Fields")
                        st.write(list(minimized_data.columns))

                        st.subheader("Data Minimization Results")
                        metric1, metric2, metric3 = st.columns(3)
                        metric1.metric("Fields Retrieved", len(minimized_data.columns))
                        metric2.metric("Fields Excluded", len(excluded_fields))
                        metric3.metric("Matching Events", f"{len(minimized_data):,}")
                        with st.expander("View excluded database fields"):
                            st.write(excluded_fields)

                        st.subheader("Privacy Enforcement Results")
                        st.write("Fields in which masking was applied:")
                        st.write(masked_fields)
                        st.metric("Fields Masked", len(masked_fields))
                        st.success(
                            "Task analysis, selective retrieval, minimization and masking completed."
                        )

                        # Present the protected-data stage before Module 4.
                        st.divider()
                        st.header("After Privacy Enforcement")
                        st.caption(
                            "These are the minimized and privacy-protected event records. "
                            "The same protected records shown here are passed to Module 4."
                        )
                        st.subheader("Privacy-Protected Security Events")
                        st.dataframe(
                            protected_data,
                            use_container_width=True,
                            hide_index=True,
                        )

                        # MODULE 4 automatically analyzes the exact protected records above.
                        st.divider()
                        st.header("Module 4 - Privacy-Aware AI Incident Analysis")
                        st.caption(
                            "Gemini receives the protected records shown above, "
                            "not the original unmasked database records."
                        )
                        try:
                            with st.spinner(
                                "Module 4: Gemini is analyzing the protected security events..."
                            ):
                                report = analyze_incident(
                                    protected_data.copy(), query_text.strip()
                                )
                            st.session_state.incident_analysis_report = report
                            write_audit_log(
                                db_password, logged_in_user,
                                action="Gemini incident analysis",
                                status="SUCCESS",
                                details=(
                                    "Module 4 automatically analyzed minimized "
                                    "and privacy-protected event records."
                                ),
                                investigation_query=query_text.strip(),
                                event_ids=valid_event_ids,
                                selected_fields=list(minimized_data.columns),
                                record_count=len(protected_data),
                                excluded_fields=excluded_fields,
                                masked_fields=masked_fields,
                            )
                            st.subheader("AI Incident Analysis Report")
                            st.markdown(report)
                        except Exception as analysis_exc:
                            st.session_state.incident_analysis_report = None
                            try:
                                write_audit_log(
                                    db_password, logged_in_user,
                                    action="Gemini incident analysis",
                                    status="FAILED",
                                    details=str(analysis_exc)[:1000],
                                    investigation_query=query_text.strip(),
                                    event_ids=valid_event_ids,
                                    selected_fields=list(minimized_data.columns),
                                    record_count=len(protected_data),
                                    excluded_fields=excluded_fields,
                                    masked_fields=masked_fields,
                                )
                            except Exception:
                                pass
                            st.error(
                                "Privacy enforcement completed, but Module 4 analysis failed: "
                                + str(analysis_exc)
                            )
            except Exception as exc:
                st.error(f"Investigation failed: {exc}")

# ==================================================
# BEFORE PRIVACY ENFORCEMENT (ADMIN ONLY)
# ==================================================
elif page == "Before Privacy Enforcement":
    # Server-side role check as well as Admin-only navigation.
    if logged_in_user.get("role") != "Admin":
        st.error("Access denied. This page is available to Admin users only.")
        st.stop()

    st.title("Before Privacy Enforcement")
    st.caption(
        "Original selected security-event records before minimization and masking. "
        "These records remain in the local application and are not sent to Gemini."
    )

    raw_data = st.session_state.raw_investigation_data
    details = st.session_state.last_investigation_details

    if raw_data is not None and details is not None:
        st.write(f"**Investigation:** {details['query']}")
        st.write(f"**Selected Event IDs:** {', '.join(details['event_ids'])}")
        st.metric("Original matching records", f"{len(raw_data):,}")
        st.warning(
            "This page contains unmasked security-event information. "
            "It is restricted to Admin users. Do not share screenshots or exports "
            "containing usernames, computer names, or IP addresses."
        )
        st.dataframe(raw_data, use_container_width=True)
    else:
        st.info("Run an investigation to view its original selected records here.")

# ==================================================
# AFTER PRIVACY ENFORCEMENT
# ==================================================
elif page == "After Privacy Enforcement":
    if logged_in_user.get("role") not in ("Admin", "Analyst"):
        st.error("Access denied.")
        st.stop()

    st.markdown(
        """
        <div class="pa-hero">
          <div class="pa-hero-kicker">PRIVACY CONTROL / PROTECTED EVIDENCE</div>
          <div class="pa-hero-title">After Privacy Enforcement</div>
          <div class="pa-hero-copy">
            Inspect the minimized security evidence prepared for AI analysis.
            Module 4 consumes this protected dataset, never the original raw records.
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    protected_data = st.session_state.protected_investigation_data
    details = st.session_state.last_investigation_details

    if protected_data is not None and details is not None:
        st.markdown('<div class="pa-section-label">PRIVACY TRANSFORMATION SUMMARY</div>', unsafe_allow_html=True)
        col1, col2, col3 = st.columns(3)
        col1.metric("Protected records", f"{len(protected_data):,}")
        col2.metric("Fields excluded", len(details["excluded_fields"]))
        col3.metric("Fields masked", len(details["masked_fields"]))

        st.write("**Selected fields:**")
        st.write(details["selected_fields"])
        st.write("**Excluded fields:**")
        st.write(details["excluded_fields"])
        st.write("**Fields where masking was applied:**")
        st.write(details["masked_fields"])

        st.subheader("Privacy-Protected Security Events")
        st.dataframe(protected_data, use_container_width=True)

    else:
        st.info("Run an investigation to generate privacy-protected records.")

# ==================================================
# MODULE 4: SEPARATE GEMINI INCIDENT ANALYSIS (ADMIN ONLY)
# ==================================================
elif page == "Module 4 - Incident Analysis":
    if logged_in_user.get("role") != "Admin":
        st.error("Access denied. Module 4 is available to Admin users only.")
        st.stop()

    st.title("Module 4 - Privacy-Aware AI Incident Analysis")
    st.caption(
        "Admin verification page: Module 4 normally runs automatically during an investigation."
    )
    protected_data = st.session_state.protected_investigation_data
    details = st.session_state.last_investigation_details

    if protected_data is None or details is None:
        st.info("Complete an investigation first. Module 4 requires protected data from Module 3.")
    else:
        st.subheader("Input Provided to Gemini")
        st.write("**Investigation query:**", details["query"])
        st.write("**Selected Event IDs:**", ", ".join(details["event_ids"]))
        st.write("**Protected fields sent:**", details["selected_fields"])
        st.write("**Number of protected records:**", len(protected_data))
        st.write("**Fields masked before sending:**", details["masked_fields"])
        st.write("**Input format:** JSON records converted from the protected DataFrame")
        st.info("The original retrieved records and unmasked values are not passed to Gemini.")

        if st.button("Run Module 4 - Generate Incident Report", type="primary"):
            try:
                with st.spinner("Gemini is analyzing privacy-protected security events..."):
                    report = analyze_incident(protected_data.copy(), details["query"])
                st.session_state.incident_analysis_report = report
                try:
                    write_audit_log(
                        db_password, logged_in_user,
                        action="Gemini incident analysis",
                        status="SUCCESS",
                        details="Gemini generated an incident analysis report using privacy-protected records.",
                        investigation_query=details["query"],
                        event_ids=details["event_ids"],
                        selected_fields=details["selected_fields"],
                        record_count=len(protected_data),
                        excluded_fields=details["excluded_fields"],
                        masked_fields=details["masked_fields"],
                    )
                except Exception as audit_exc:
                    st.warning(f"Report generated, but audit logging failed: {audit_exc}")
                st.success("Module 4 analysis completed successfully.")
            except Exception as exc:
                st.session_state.incident_analysis_report = None
                try:
                    write_audit_log(
                        db_password, logged_in_user,
                        action="Gemini incident analysis",
                        status="FAILED",
                        details=str(exc)[:1000],
                        investigation_query=details["query"],
                        event_ids=details["event_ids"],
                        selected_fields=details["selected_fields"],
                        record_count=len(protected_data),
                        excluded_fields=details["excluded_fields"],
                        masked_fields=details["masked_fields"],
                    )
                except Exception:
                    pass
                st.error(f"Module 4 analysis failed: {exc}")

        report = st.session_state.incident_analysis_report
        if report:
            st.divider()
            st.subheader("Gemini Incident Analysis Result")
            st.markdown(report)
        else:
            st.caption("No Module 4 report has been generated for this investigation yet.")

# ==================================================
# EVENT EXPLORER
# ==================================================
elif page == "Event Explorer":
    st.title("Windows Event Explorer")
    if not db_connected:
        st.warning("Configure the database connection in the deployment secrets.")
    else:
        if logged_in_user.get("role") == "Analyst":
            st.caption(
                "Analyst view: limited event fields, maximum 500 records, "
                "with privacy masking applied before display."
            )
            selected = st.multiselect(
                "Filter by Event ID",
                sorted(ALLOWED_EVENT_IDS, key=int),
                default=["4624", "4625", "4688"],
            )
            if selected:
                try:
                    explorer_df = load_analyst_explorer_events(
                        db_password, selected, limit=500
                    )
                    if not explorer_df.empty:
                        explorer_df, _ = privacy.apply_privacy_rules(explorer_df)
                    st.write(f"Privacy-protected records displayed: {len(explorer_df):,}")
                    st.dataframe(explorer_df, use_container_width=True, height=500)
                    st.info(
                        "Unrestricted raw-event downloads are disabled for Analyst accounts."
                    )
                except Exception as exc:
                    st.error(f"Could not load protected events: {exc}")
            else:
                st.info("Select at least one Event ID.")
        else:
            explorer_df = df.copy()
            explorer_df["EventID"] = pd.to_numeric(
                explorer_df["EventID"], errors="coerce"
            )
            event_ids_in_data = sorted(
                explorer_df["EventID"].dropna().unique().tolist()
            )
            selected = st.multiselect(
                "Filter by Event ID",
                event_ids_in_data,
                default=event_ids_in_data,
            )
            filtered = explorer_df[explorer_df["EventID"].isin(selected)]
            st.write(f"Records found: {len(filtered):,}")
            st.dataframe(filtered, use_container_width=True, height=500)
            st.download_button(
                "Download Filtered Events",
                filtered.to_csv(index=False),
                file_name="PrivAgent_Filtered_Events.csv",
                mime="text/csv",
            )

# ==================================================
# AUDIT AND REPORTS
# ==================================================
elif page == "Audit & Reports":
    if logged_in_user.get("role") != "Admin":
        st.error("Access denied. Audit Logs & Reports is available to Admin users only.")
        st.stop()

    st.title("Module 5 - Audit Logging & Reports")
    st.caption(
        "Review investigation activity, privacy operations and Gemini analysis history."
    )

    if not db_connected:
        st.warning("Configure the database connection in the deployment secrets to view audit logs.")
    else:
        try:
            audit_df = load_audit_logs(db_password, limit=500)
            if audit_df.empty:
                st.info("No audit records are available yet. Run an investigation first.")
            else:
                st.subheader("Audit Activity Summary")
                total_logs = len(audit_df)
                successful_logs = int((audit_df["status"] == "SUCCESS").sum())
                failed_logs = int((audit_df["status"] == "FAILED").sum())
                col1, col2, col3 = st.columns(3)
                col1.metric("Audit Records", total_logs)
                col2.metric("Successful Actions", successful_logs)
                col3.metric("Failed Actions", failed_logs)

                st.subheader("Audit Log Records")
                st.dataframe(audit_df, use_container_width=True, hide_index=True)

                csv_bytes = audit_df.to_csv(index=False).encode("utf-8")
                st.download_button(
                    "Download Audit Logs (CSV)",
                    data=csv_bytes,
                    file_name="PrivAgent_Audit_Logs.csv",
                    mime="text/csv",
                )

                st.divider()
                st.subheader("Latest Incident Report")
                latest_report = st.session_state.get("incident_analysis_report")
                latest_details = st.session_state.get("last_investigation_details")
                if latest_report and latest_details:
                    st.write(f"**Investigation:** {latest_details['query']}")
                    st.write(f"**Event IDs:** {', '.join(latest_details['event_ids'])}")
                    st.markdown(latest_report)
                    st.download_button(
                        "Download Latest Incident Report",
                        data=latest_report.encode("utf-8"),
                        file_name="PrivAgent_Incident_Report.txt",
                        mime="text/plain",
                    )
                else:
                    st.info("Run an investigation to generate an incident report for download.")
        except Exception as exc:
            st.error(f"Could not load audit logs: {exc}")
