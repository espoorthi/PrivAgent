
import pandas as pd
import re
import json


def mask_value(value):
    """Mask sensitive values while preserving empty values."""

    if pd.isna(value) or str(value).strip() in ["", "-"]:
        return value

    return "[MASKED]"





def apply_privacy_rules(data):
    """Mask sensitive identifiers and Windows user-profile paths."""

    refined_data = data.copy()
    masked_fields = []

    sensitive_columns = [
        "Computer",
        "EventData_TargetUserName",
        "EventData_SubjectUserName",
        "EventData_AccountName",
        "EventData_IpAddress",
        "EventData_SourceAddress"
    ]

    # Mask known sensitive columns
    for column in sensitive_columns:
        if column in refined_data.columns:
            original = refined_data[column].copy()
            refined_data[column] = refined_data[column].apply(mask_value)

            if not refined_data[column].equals(original):
                masked_fields.append(column)

    # Mask Windows user-profile names in remaining text columns
    for column in refined_data.select_dtypes(include=["object"]).columns:

        if column in sensitive_columns:
            continue

        original = refined_data[column].copy()

        def mask_text(value):
            if pd.isna(value):
                return value

            text = str(value)

            text = re.sub(
                r'(?i)(C:\\Users\\)[^\\/"\s]+',
                r'\1[MASKED]',
                text
            )

            text = re.sub(
                r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
                '[MASKED_IP]',
                text
            )

            return text

        refined_data[column] = refined_data[column].apply(mask_text)

        if not refined_data[column].equals(original):
            masked_fields.append(column)

    return refined_data, masked_fields




def minimize_data(data, required_fields):
    """
    Retain only the fields required for the investigation.
    """

    available_fields = [
        field for field in required_fields
        if field in data.columns
    ]

    minimized_data = data[available_fields].copy()

    removed_fields = [
        field for field in data.columns
        if field not in available_fields
    ]

    return minimized_data, removed_fields
