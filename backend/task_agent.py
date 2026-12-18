
import os
import json
import time
from pathlib import Path

from dotenv import load_dotenv
from google import genai

from backend.schema_metadata import get_schema_metadata


PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


def generate_with_retry(client, prompt, config=None):
    """Retry temporary Gemini API errors and optionally use a fallback model."""

    primary_model = os.getenv(
        "GEMINI_MODEL",
        "gemini-2.5-flash-lite"
    )

    fallback_model = os.getenv("GEMINI_FALLBACK_MODEL", "").strip()

    models = [primary_model]

    if fallback_model and fallback_model != primary_model:
        models.append(fallback_model)

    last_error = None

    for model in models:
        for attempt in range(3):
            try:
                response = client.models.generate_content(
                    model=model,
                    contents=prompt,
                    config=config
                )

                if not response.text or not response.text.strip():
                    raise RuntimeError(
                        "Gemini returned an empty response."
                    )

                return response.text

            except Exception as exc:
                error_message = str(exc).lower()

                temporary_error = any(
                    code in error_message
                    for code in ["429", "500", "502", "503", "504"]
                ) or any(
                    word in error_message
                    for word in [
                        "unavailable",
                        "overloaded",
                        "temporarily",
                        "deadline exceeded"
                    ]
                )

                last_error = exc

                if not temporary_error:
                    raise RuntimeError(
                        f"Gemini API error using {model}: {exc}"
                    ) from exc

                if attempt < 2:
                    time.sleep(2 ** (attempt + 1))

    raise RuntimeError(
        "Gemini is temporarily unavailable. "
        "Please try again after some time. "
        f"Last error: {last_error}"
    )


def analyze_task(investigation_query):
    """
    Understand the investigation request and select
    relevant Windows Event IDs and database fields.

    This function accesses schema metadata only.
    It does not retrieve security event records.
    """

    api_key = os.getenv("GEMINI_API_KEY")

    if not api_key:
        raise ValueError(
            "Gemini API key not found in environment settings."
        )

    if not investigation_query or not investigation_query.strip():
        raise ValueError("Please enter an investigation request.")

    schema = get_schema_metadata()
    schema_json = json.dumps(schema, indent=2)

    client = genai.Client(api_key=api_key)

    prompt = f"""
You are the task-understanding component of PrivAgent,
a privacy-preserving cybersecurity AI agent.

Your responsibility is to understand the user's investigation
request and identify only the necessary Windows Security
Event IDs and database fields.

DATABASE SCHEMA METADATA:
{schema_json}

USER INVESTIGATION REQUEST:
{investigation_query}

RULES:
1. Select Event IDs only from the supplied event_types.
2. Select fields only from the supplied available_fields.
3. Include EventID and Timestamp in the selected fields.
4. Select the minimum fields necessary for the investigation.
5. Do not request all database fields unnecessarily.
6. Do not request RawEventData unless genuinely necessary.
7. Never invent field names or Event IDs.
8. Do not generate SQL queries.
9. Do not claim that an incident has occurred.
10. If the request is unclear, explain what clarification is needed.

Return ONLY valid JSON in this format:

{{
    "investigation_type": "Short investigation category",
    "task_understanding": "Brief explanation of the request",
    "selected_event_ids": ["4625"],
    "selected_fields": [
        "EventID",
        "Timestamp",
        "EventData_TargetUserName"
    ],
    "selection_reason": "Why these events and fields are required",
    "clarification_needed": false,
    "clarification_question": ""
}}
"""

    response_text = generate_with_retry(
        client,
        prompt,
        config={
            "response_mime_type": "application/json"
        }
    )

    try:
        result = json.loads(response_text)
    except (json.JSONDecodeError, TypeError):
        raise ValueError(
            "Gemini returned an invalid JSON response."
        )

    if not isinstance(result, dict):
        raise ValueError("Gemini returned an invalid task response.")

    valid_event_ids = set(schema["event_types"].keys())
    valid_fields = set(schema["available_fields"])

    selected_ids = result.get("selected_event_ids", [])
    selected_fields = result.get("selected_fields", [])

    if not isinstance(selected_ids, list) or not isinstance(selected_fields, list):
        raise ValueError("Agent returned invalid selection formats.")

    if not all(
        isinstance(item, str)
        for item in selected_ids + selected_fields
    ):
        raise ValueError("Agent selections must contain strings.")

    if not set(selected_ids).issubset(valid_event_ids):
        raise ValueError("Agent selected an invalid Event ID.")

    if not set(selected_fields).issubset(valid_fields):
        raise ValueError("Agent selected an invalid database field.")

    if result.get("clarification_needed") is True:
        return result

    if not selected_ids or not selected_fields:
        raise ValueError(
            "Agent did not select the required investigation data."
        )

    if "EventID" not in selected_fields or "Timestamp" not in selected_fields:
        raise ValueError(
            "Required fields EventID and Timestamp are missing."
        )

    result["selected_event_ids"] = selected_ids
    result["selected_fields"] = selected_fields

    return result
