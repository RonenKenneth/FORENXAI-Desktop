from __future__ import annotations

# ============================================================
# IMPORTS
# ============================================================

from pathlib import Path
from typing import Any

import os
import csv

import numpy as np
import pandas as pd

from app.services.logging_service import (
    logger,
)


# The previous sixteen-class model is no longer an inference option. Existing
# saved analyses are still read from their own stored results and provenance.
_cached_bundle: dict[str, Any] | None = None


def _model_variant() -> str:
    variant = os.environ.get('FORENXAI_MODEL_VARIANT', '').strip().lower()
    if variant in ('', 'exploratory-five'):
        return 'exploratory-five'
    raise ValueError(
        f'Unknown FORENXAI_MODEL_VARIANT: {variant!r}. '
        'Only the exploratory-five research model is supported.'
    )


def load_model_bundle() -> dict[str, Any]:
    """Load the hash-pinned five-class research bundle; never fall back."""
    global _cached_bundle
    _model_variant()  # Reject obsolete and misspelled variants even when cached.
    if _cached_bundle is None:
        from app.services.five_class_bundle import load_five_class_bundle
        _cached_bundle = load_five_class_bundle()
        logger.warning('Using experimental five-class research model; extraction and labels are unverified.')
    return _cached_bundle


# ============================================================
# COMPATIBILITY ALIAS
# ============================================================

def load_bundle() -> dict[str, Any]:
    """
    Compatibility alias for other FORENXAI services.
    """

    return load_model_bundle()


# ============================================================
# GET BUNDLE
# ============================================================

def get_model_bundle() -> dict[str, Any]:
    """
    Public helper for SHAP or other services.
    """

    return load_model_bundle()


# ============================================================
# GET EXPECTED FEATURES
# ============================================================

def get_expected_features() -> list[str]:
    """
    Return the selected model's frozen feature schema.
    """

    bundle = load_model_bundle()

    return list(
        bundle["features"]
    )


# ============================================================
# NORMALIZE CSV COLUMN NAMES
# ============================================================

def _normalize_columns(
    dataframe: pd.DataFrame
) -> pd.DataFrame:
    """
    Remove accidental whitespace/BOM characters from CSV headers.
    """

    dataframe = dataframe.copy()

    dataframe.columns = [
        str(column)
        .replace("\ufeff", "")
        .strip()
        for column
        in dataframe.columns
    ]

    return dataframe


# ============================================================
# SCHEMA VALIDATION
# ============================================================

def validate_model_schema(
    dataframe: pd.DataFrame
) -> list[str]:
    """
    Return required model features missing from a CICFlowMeter CSV.
    """

    expected_features = (
        get_expected_features()
    )

    available_columns = set(
        dataframe.columns
    )

    missing_features = [
        feature
        for feature
        in expected_features
        if feature not in available_columns
    ]

    return missing_features


# ============================================================
# SANITIZE MODEL FEATURES
# ============================================================

def sanitize_model_input(
    feature_frame: pd.DataFrame
) -> pd.DataFrame:
    """
    Convert the selected model features to numeric values and
    replace NaN / +Infinity / -Infinity before model inference.
    """

    cleaned = feature_frame.copy()

    # Convert every selected feature to numeric.
    for column in cleaned.columns:
        cleaned[column] = pd.to_numeric(
            cleaned[column],
            errors="coerce"
        )

    # Inspect invalid values before cleaning.
    raw_values = cleaned.to_numpy(
        dtype=np.float64,
        copy=True
    )

    invalid_mask = ~np.isfinite(
        raw_values
    )

    invalid_count = int(
        invalid_mask.sum()
    )

    if invalid_count > 0:

        print(
            f"[FORENXAI] Found "
            f"{invalid_count} invalid numeric "
            f"value(s) before model inference.",
            flush=True
        )

        logger.warning(
            "Model input contained invalid numeric values | "
            "Count: %s | Action: sanitize before inference",
            invalid_count,
        )

        row_indexes, column_indexes = np.where(
            invalid_mask
        )

        for row_index, column_index in zip(
            row_indexes,
            column_indexes
        ):

            feature_name = cleaned.columns[
                column_index
            ]

            bad_value = cleaned.iloc[
                row_index,
                column_index
            ]

            print(
                f"[FORENXAI] Sanitizing flow "
                f"{row_index + 1}, "
                f"feature '{feature_name}', "
                f"value={bad_value}",
                flush=True
            )

    # Replace +/- infinity with NaN.
    cleaned.replace(
        [
            np.inf,
            -np.inf
        ],
        np.nan,
        inplace=True
    )

    # Replace all remaining NaN values.
    cleaned.fillna(
        0.0,
        inplace=True
    )

    cleaned = cleaned.astype(
        np.float64
    )

    # Final safety validation.
    final_values = cleaned.to_numpy(
        dtype=np.float64,
        copy=False
    )

    remaining_invalid = int(
        (
            ~np.isfinite(
                final_values
            )
        ).sum()
    )

    if remaining_invalid > 0:
        raise ValueError(
            "Model input still contains "
            f"{remaining_invalid} invalid numeric "
            "value(s) after sanitization."
        )

    print(
        "[FORENXAI] Numeric model input "
        "validated successfully.",
        flush=True
    )

    return cleaned


# ============================================================
# PREPARE MODEL INPUT
# ============================================================

def prepare_model_input(
    dataframe: pd.DataFrame
) -> tuple[
    pd.DataFrame,
    np.ndarray
]:
    """
    Select the selected model's frozen features and apply its
    training-time preprocessing.

    Returns:
        raw_feature_frame
        scaled_matrix
    """

    bundle = load_model_bundle()

    scaler = bundle["scaler"]

    expected_features = list(
        bundle["features"]
    )


    dataframe = _normalize_columns(
        dataframe
    )

    if bundle.get('imputer') is not None:
        duplicates = [name for name in expected_features if list(dataframe.columns).count(name) > 1]
        if duplicates:
            raise ValueError('Duplicate required research model features: ' + ', '.join(duplicates))


    # --------------------------------------------------------
    # Verify required columns
    # --------------------------------------------------------

    missing_features = [
        feature
        for feature
        in expected_features
        if feature not in dataframe.columns
    ]


    if missing_features:

        logger.error(
            "Model schema validation failed | Missing count: %s | "
            "Missing features: %s",
            len(missing_features),
            ", ".join(missing_features),
        )

        raise ValueError(
            "CICFlowMeter output is missing "
            f"{len(missing_features)} required "
            "model feature(s):\n\n"
            + "\n".join(
                missing_features
            )
        )


    # --------------------------------------------------------
    # CRITICAL:
    # Preserve the exact feature order recorded in the model bundle.
    # --------------------------------------------------------

    feature_frame = dataframe[
        expected_features
    ].copy()

    if bundle.get('imputer') is not None:
        # Match training exactly: median imputation, then the saved scaler,
        # finally float32. Missing columns are rejected above, never imputed.
        numeric = feature_frame.apply(pd.to_numeric, errors='raise').replace([np.inf, -np.inf], np.nan)
        matrix = np.asarray(bundle['scaler'].transform(bundle['imputer'].transform(numeric)), dtype=np.float32)
        if matrix.shape != (len(dataframe), len(expected_features)) or not np.isfinite(matrix).all():
            raise ValueError('Five-class preprocessing produced an invalid model matrix.')
        return numeric, matrix


    # --------------------------------------------------------
    # SANITIZE BEFORE validation/scaling
    # --------------------------------------------------------

    feature_frame = sanitize_model_input(
        feature_frame
    )


    if list(
        feature_frame.columns
    ) != expected_features:

        raise RuntimeError(
            "Model feature order changed unexpectedly."
        )


    # --------------------------------------------------------
    # Scale using the scaler from training
    # --------------------------------------------------------

    scaled_matrix = scaler.transform(
        feature_frame
    )


    scaled_matrix = np.asarray(
        scaled_matrix,
        dtype=np.float64
    )


    # --------------------------------------------------------
    # Validate scaled matrix too
    # --------------------------------------------------------

    scaled_invalid_count = int(
        (
            ~np.isfinite(
                scaled_matrix
            )
        ).sum()
    )


    if scaled_invalid_count > 0:

        raise ValueError(
            "Scaled model input contains "
            f"{scaled_invalid_count} invalid "
            "numeric value(s)."
        )


    print(
        "[FORENXAI] Model input scaling complete.",
        flush=True
    )


    return (
        feature_frame,
        scaled_matrix
    )


# ============================================================
# METADATA VALUE HELPERS
# ============================================================

def _safe_string(
    value: Any
) -> str:

    if value is None:
        return ""

    try:

        if pd.isna(value):
            return ""

    except Exception:
        pass

    return str(value)


def _safe_int(
    value: Any
) -> int:

    try:

        if pd.isna(value):
            return 0

        return int(
            float(value)
        )

    except (
        TypeError,
        ValueError
    ):

        return 0


def _json_number(
    value: Any
) -> float | int | None:
    """
    Convert a numeric value into a JSON-safe finite number.
    """

    try:

        number = float(
            value
        )

    except (
        TypeError,
        ValueError
    ):

        return None


    if not np.isfinite(
        number
    ):

        return None


    if number.is_integer():

        return int(
            number
        )


    return number


# ============================================================
# EXTRACT FLOW METADATA
# ============================================================

def _extract_metadata(
    row: pd.Series
) -> dict[str, Any]:

    return {
        "Flow ID": _safe_string(
            row.get(
                "Flow ID",
                ""
            )
        ),

        "Src IP": _safe_string(
            row.get(
                "Src IP",
                ""
            )
        ),

        "Src Port": _safe_int(
            row.get(
                "Src Port",
                0
            )
        ),

        "Dst IP": _safe_string(
            row.get(
                "Dst IP",
                ""
            )
        ),

        "Dst Port": _safe_int(
            row.get(
                "Dst Port",
                0
            )
        ),

        "Protocol": _safe_int(
            row.get(
                "Protocol",
                0
            )
        ),

        "Timestamp": _safe_string(
            row.get(
                "Timestamp",
                ""
            )
        ),
    }


# ============================================================
# CLASSIFY DATAFRAME
# ============================================================

def classify_dataframe(
    dataframe: pd.DataFrame
) -> dict[str, Any]:
    """
    Run the selected FORENXAI XGBoost classifier on a
    CICFlowMeter dataframe.
    """

    if dataframe is None:

        raise ValueError(
            "No flow dataframe was provided."
        )


    if dataframe.empty:

        raise ValueError(
            "CICFlowMeter produced no flow rows."
        )


    dataframe = _normalize_columns(
        dataframe
    )


    bundle = load_model_bundle()

    model = bundle["model"]
    label_encoder = bundle[
        "label_encoder"
    ]
    class_names = [
        str(value)
        for value
        in bundle["classes"]
    ]


    # --------------------------------------------------------
    # Prepare / sanitize / scale
    # --------------------------------------------------------

    (
        feature_frame,
        scaled_matrix
    ) = prepare_model_input(
        dataframe
    )


    # --------------------------------------------------------
    # Prediction
    # --------------------------------------------------------

    print(
        "[FORENXAI] Running XGBoost prediction...",
        flush=True
    )


    encoded_predictions = model.predict(
        scaled_matrix
    )


    encoded_predictions = np.asarray(
        encoded_predictions
    )


    # XGBoost multiclass normally returns integer class ids.
    encoded_predictions = (
        encoded_predictions
        .astype(int)
    )


    predicted_classes = (
        label_encoder
        .inverse_transform(
            encoded_predictions
        )
    )


    # --------------------------------------------------------
    # Probabilities
    # --------------------------------------------------------

    probabilities = model.predict_proba(
        scaled_matrix
    )


    probabilities = np.asarray(
        probabilities,
        dtype=np.float64
    )


    if probabilities.ndim != 2:

        raise RuntimeError(
            "XGBoost probability output "
            "has an unexpected shape."
        )


    if probabilities.shape[0] != len(
        dataframe
    ):

        raise RuntimeError(
            "Prediction row count does not "
            "match CICFlowMeter row count."
        )


    if probabilities.shape[1] != len(
        class_names
    ):

        raise RuntimeError(
            "XGBoost probability class count "
            "does not match the model class order."
        )


    if not np.isfinite(
        probabilities
    ).all():

        raise ValueError(
            "XGBoost returned invalid "
            "probability values."
        )


    # --------------------------------------------------------
    # Build per-flow findings
    # --------------------------------------------------------

    findings: list[
        dict[str, Any]
    ] = []


    class_counts: dict[
        str,
        int
    ] = {}


    benign_flows = 0
    threat_flows = 0


    for row_index in range(
        len(dataframe)
    ):

        predicted_class = str(
            predicted_classes[
                row_index
            ]
        )


        encoded_class = int(
            encoded_predictions[
                row_index
            ]
        )


        confidence = float(
            probabilities[
                row_index,
                encoded_class
            ]
        )


        is_threat = (
            predicted_class
            .strip()
            .lower()
            != "benign"
        )


        if is_threat:
            threat_flows += 1
        else:
            benign_flows += 1


        class_counts[
            predicted_class
        ] = (
            class_counts.get(
                predicted_class,
                0
            )
            + 1
        )


        probability_map = {
            class_names[class_index]:
                float(
                    probabilities[
                        row_index,
                        class_index
                    ]
                )

            for class_index
            in range(
                len(class_names)
            )
        }


        metadata = _extract_metadata(
            dataframe.iloc[
                row_index
            ]
        )


        findings.append(
            {
                "flow_index": row_index,

                "predicted_class":
                    predicted_class,

                "confidence":
                    confidence,

                "is_threat":
                    is_threat,

                "probabilities":
                    probability_map,

                "metadata":
                    metadata,
            }
        )


    total_flows = len(
        findings
    )


    if total_flows > 0:

        threat_percentage = (
            threat_flows
            / total_flows
            * 100.0
        )

    else:

        threat_percentage = 0.0


    # --------------------------------------------------------
    # Summary
    # --------------------------------------------------------

    summary = {
        "total_flows":
            total_flows,

        "benign_flows":
            benign_flows,

        "threat_flows":
            threat_flows,

        "threat_percentage":
            round(
                threat_percentage,
                2
            ),

        "class_counts":
            class_counts,
    }

    model_info = bundle['model_info']
    summary['model_info'] = model_info


    print(
        "[FORENXAI] XGBoost classification complete.",
        flush=True
    )

    print(
        f"[FORENXAI] ML flows: {total_flows}",
        flush=True
    )

    print(
        f"[FORENXAI] Benign: {benign_flows}",
        flush=True
    )

    print(
        f"[FORENXAI] Threats: {threat_flows}",
        flush=True
    )

    print(
        "[FORENXAI] Threat percentage: "
        f"{threat_percentage:.2f}%",
        flush=True
    )


    return {
        "summary": summary,
        "findings": findings,
        "model_info": model_info,
        "_model_bundle": bundle,

        # Internal values used by SHAP.
        # These objects are NOT intended to be JSON serialized.
        "_feature_frame":
            feature_frame,

        "_scaled_matrix":
            scaled_matrix,
    }


# ============================================================
# CLASSIFY CICFLOWMETER CSV
# ============================================================

def _classify_flow_csv_impl(
    flow_csv: Path | str
) -> dict[str, Any]:
    """
    Read a CICFlowMeter CSV and classify all flows.

    This is the main entry point recommended for analysis.py.
    """

    flow_csv = Path(
        flow_csv
    ).resolve()


    if not flow_csv.exists():

        raise FileNotFoundError(
            "CICFlowMeter CSV was not found:\n"
            f"{flow_csv}"
        )


    if not flow_csv.is_file():

        raise ValueError(
            "CICFlowMeter path is not a file:\n"
            f"{flow_csv}"
        )


    if flow_csv.stat().st_size <= 0:

        raise ValueError(
            "CICFlowMeter CSV is empty:\n"
            f"{flow_csv}"
        )


    print(
        "[FORENXAI] Reading CICFlowMeter CSV...",
        flush=True
    )

    print(
        f"[FORENXAI] Flow CSV: {flow_csv}",
        flush=True
    )


    if _model_variant() == 'exploratory-five':
        with flow_csv.open('r', encoding='utf-8-sig', newline='') as source:
            header = [name.strip() for name in next(csv.reader(source))]
        duplicates = [name for name in get_expected_features() if header.count(name) > 1]
        if duplicates:
            raise ValueError('Duplicate required research model features: ' + ', '.join(duplicates))

    dataframe = pd.read_csv(
        flow_csv,
        low_memory=False
    )


    dataframe = _normalize_columns(
        dataframe
    )


    print(
        "[FORENXAI] CICFlowMeter rows: "
        f"{len(dataframe)}",
        flush=True
    )

    print(
        "[FORENXAI] CICFlowMeter columns: "
        f"{len(dataframe.columns)}",
        flush=True
    )


    result = classify_dataframe(
        dataframe
    )

    # Store the CSV path as JSON-friendly text.
    result["flow_csv"] = str(
        flow_csv
    )


    return result


# ============================================================
# PUBLIC LOGGED CLASSIFICATION ENTRY POINT
# ============================================================

def classify_flow_csv(
    flow_csv: Path | str
) -> dict[str, Any]:
    """
    Classify a CICFlowMeter CSV with centralized
    FORENXAI production logging.
    """

    flow_path = Path(
        flow_csv
    ).resolve()

    logger.info(
        "XGBoost classification started | CSV: %s",
        flow_path,
    )

    try:
        result = _classify_flow_csv_impl(
            flow_path
        )

    except Exception as error:
        logger.exception(
            "XGBoost classification failed | CSV: %s | "
            "Error: %s: %s",
            flow_path,
            type(error).__name__,
            error,
        )
        raise

    summary = result.get(
        "summary",
        {}
    )

    logger.info(
        "XGBoost classification completed | CSV: %s | "
        "Total flows: %s | Benign: %s | Threats: %s | "
        "Threat percentage: %s%%",
        flow_path,
        summary.get("total_flows", 0),
        summary.get("benign_flows", 0),
        summary.get("threat_flows", 0),
        summary.get("threat_percentage", 0),
    )

    return result


# ============================================================
# BACKWARD-COMPATIBLE ENTRY POINTS
# ============================================================

def classify_csv(
    flow_csv: Path | str
) -> dict[str, Any]:

    return classify_flow_csv(
        flow_csv
    )


def run_classification(
    flow_csv: Path | str
) -> dict[str, Any]:

    return classify_flow_csv(
        flow_csv
    )


def predict_flow_csv(
    flow_csv: Path | str
) -> dict[str, Any]:

    return classify_flow_csv(
        flow_csv
    )


# ============================================================
# JSON-SAFE RESULT
# ============================================================

def make_json_safe_result(
    result: dict[str, Any]
) -> dict[str, Any]:
    """
    Remove internal pandas/NumPy objects before analysis.json
    serialization.

    SHAP should consume the internal matrix before this function
    is called.
    """

    return {
        key: value
        for key, value
        in result.items()
        if not key.startswith("_")
    }
