from pathlib import Path

import numpy as np
import pandas as pd
import shap

from app.services.logging_service import (
    logger,
)

from app.services.model_service import (
    load_model_bundle
)


DEFAULT_TOP_FEATURES = 10

_explainer = None

# ==================================
# SHAP EXPLAINER
# ==================================

def _generate_shap_explanations_impl(
    ml_result: dict,
    top_n: int = 5
) -> dict:
    """
    Generate TreeSHAP explanations for each classified flow.

    Expected ml_result structure:
        ml_result["_feature_frame"]
        ml_result["_scaled_matrix"]
        ml_result["findings"]

    Returns:
        {
            "total_flows": ...,
            "top_features_per_flow": ...,
            "explanations": [...]
        }
    """

    if not isinstance(top_n, int) or isinstance(top_n, bool) or top_n < 1:
        raise ValueError("top_n must be a positive integer.")

    if ml_result is None:
        raise ValueError(
            "ML result was not provided to SHAP."
        )

    if "_feature_frame" not in ml_result:
        raise ValueError(
            "ML result does not contain "
            "'_feature_frame'."
        )

    if "_scaled_matrix" not in ml_result:
        raise ValueError(
            "ML result does not contain "
            "'_scaled_matrix'."
        )

    if "findings" not in ml_result:
        raise ValueError(
            "ML result does not contain "
            "'findings'."
        )

    # ==================================
    # LOAD MODEL BUNDLE
    # ==================================

    # Explain the exact bundle that produced this result, even if selection
    # changes between classification and explanation.
    bundle = ml_result.get('_model_bundle') or load_model_bundle()

    model = bundle["model"]
    scaler = bundle["scaler"]
    label_encoder = bundle["label_encoder"]
    features = list(
        bundle["features"]
    )
    classes = [
        str(value)
        for value in bundle["classes"]
    ]

    # These are intentionally retained here because
    # SHAP must explain the same model/scaler/schema
    # used for classification.
    _ = scaler
    _ = label_encoder

    # ==================================
    # GET MODEL INPUT
    # ==================================

    feature_frame = ml_result[
        "_feature_frame"
    ]

    scaled_matrix = ml_result[
        "_scaled_matrix"
    ]

    findings = ml_result[
        "findings"
    ]

    if feature_frame is None:
        raise ValueError(
            "SHAP feature frame is missing."
        )

    if scaled_matrix is None:
        raise ValueError(
            "SHAP scaled matrix is missing."
        )

    scaled_matrix = np.asarray(
        scaled_matrix,
        dtype=np.float64
    )

    # ==================================
    # VALIDATE MATRIX
    # ==================================

    if scaled_matrix.ndim != 2:
        raise ValueError(
            "SHAP expected a 2-D model input "
            f"but received shape "
            f"{scaled_matrix.shape}."
        )

    if scaled_matrix.shape[1] != len(
        features
    ):
        raise ValueError(
            "SHAP feature count mismatch.\n"
            f"Model expects {len(features)} "
            f"features but matrix contains "
            f"{scaled_matrix.shape[1]}."
        )

    if scaled_matrix.shape[0] != len(
        findings
    ):
        raise ValueError(
            "SHAP row count does not match "
            "ML finding count."
        )

    if not np.isfinite(
        scaled_matrix
    ).all():
        raise ValueError(
            "SHAP model input contains "
            "NaN or Infinity values."
        )

    # ==================================
    # CREATE TREE EXPLAINER
    # ==================================

    print(
        "[FORENXAI] Building TreeSHAP explainer...",
        flush=True
    )

    logger.info(
        "TreeSHAP explainer initialization started | "
        "Rows: %s | Features: %s | Classes: %s",
        scaled_matrix.shape[0],
        len(features),
        len(classes),
    )

    explainer = shap.TreeExplainer(
        model,
        feature_perturbation=
            "tree_path_dependent"
    )

    # ==================================
    # CALCULATE SHAP VALUES
    # ==================================

    print(
        "[FORENXAI] Calculating SHAP values...",
        flush=True
    )

    shap_output = explainer(
        scaled_matrix
    )

    logger.info(
        "TreeSHAP value calculation completed | Rows: %s",
        scaled_matrix.shape[0],
    )

    shap_values = np.asarray(
        shap_output.values
    )

    base_values = np.asarray(
        shap_output.base_values
    )

    print(
        "[FORENXAI] SHAP values shape: "
        f"{shap_values.shape}",
        flush=True
    )

    print(
        "[FORENXAI] SHAP base values shape: "
        f"{base_values.shape}",
        flush=True
    )

    # ==================================
    # NORMALIZE MULTICLASS SHAP SHAPE
    # ==================================

    #
    # Current expected XGBoost multiclass format:
    #
    #     samples x features x classes
    #
    # Example:
    #
    #     (8, 74, 16)
    #
    # Older SHAP releases can return other layouts,
    # so handle the known alternatives explicitly.
    #

    number_of_rows = scaled_matrix.shape[0]
    number_of_features = len(
        features
    )
    number_of_classes = len(
        classes
    )

    normalized_values = None

    if (
        shap_values.ndim == 3
        and shap_values.shape
        == (
            number_of_rows,
            number_of_features,
            number_of_classes
        )
    ):
        normalized_values = shap_values

    elif (
        shap_values.ndim == 3
        and shap_values.shape
        == (
            number_of_classes,
            number_of_rows,
            number_of_features
        )
    ):
        normalized_values = np.transpose(
            shap_values,
            (
                1,
                2,
                0
            )
        )

    elif (
        shap_values.ndim == 2
        and number_of_classes == 1
    ):
        normalized_values = (
            shap_values[
                :,
                :,
                np.newaxis
            ]
        )

    else:
        raise ValueError(
            "Unsupported SHAP output shape.\n"
            f"Received: {shap_values.shape}\n"
            "Expected either "
            "(samples, features, classes) "
            "or "
            "(classes, samples, features)."
        )

    # ==================================
    # NORMALIZE BASE VALUES
    # ==================================

    if base_values.ndim == 1:

        if (
            len(base_values)
            == number_of_classes
        ):
            normalized_base_values = np.tile(
                base_values,
                (
                    number_of_rows,
                    1
                )
            )

        elif (
            len(base_values)
            == number_of_rows
            and number_of_classes == 1
        ):
            normalized_base_values = (
                base_values.reshape(
                    -1,
                    1
                )
            )

        else:
            normalized_base_values = None

    elif (
        base_values.ndim == 2
        and base_values.shape
        == (
            number_of_rows,
            number_of_classes
        )
    ):
        normalized_base_values = (
            base_values
        )

    else:
        normalized_base_values = None

    if normalized_base_values is None:
        raise ValueError("Unsupported SHAP base-value shape; cannot reconstruct class scores.")
    if not np.isfinite(normalized_values).all() or not np.isfinite(normalized_base_values).all():
        raise ValueError("SHAP returned non-finite contributions or base values.")

    # Check all classes, not only the class selected for display. The current
    # desktop bundle is XGBoost: TreeSHAP's additive space is its raw margin,
    # while the displayed confidence is a softmax probability. A future model
    # family must provide and validate its own explanation contract rather
    # than being silently interpreted as XGBoost margins.
    margins = np.asarray(model.predict(scaled_matrix, output_margin=True), dtype=np.float64)
    expected_shape = (number_of_rows, number_of_classes)
    if margins.shape != expected_shape or not np.isfinite(margins).all():
        raise ValueError("Model returned invalid multiclass raw margins for SHAP verification.")
    reconstructed = normalized_base_values + normalized_values.sum(axis=1)
    if not np.allclose(reconstructed, margins, rtol=5e-4, atol=5e-5):
        raise ValueError("SHAP contributions do not reconstruct the model's class margins.")
    max_additivity_error = float(np.max(np.abs(reconstructed - margins))) if margins.size else 0.0

    # ==================================
    # BUILD FLOW EXPLANATIONS
    # ==================================

    explanations = []

    top_features_per_flow = {}

    for row_index, finding in enumerate(
        findings
    ):

        predicted_class = str(
            finding.get(
                "predicted_class",
                ""
            )
        )

        confidence = float(
            finding.get(
                "confidence",
                0.0
            )
        )

        flow_index = int(
            finding.get(
                "flow_index",
                row_index
            )
        )

        metadata = finding.get(
            "metadata",
            {}
        )

        flow_id = str(
            metadata.get(
                "Flow ID",
                ""
            )
        )

        # ==================================
        # FIND PREDICTED CLASS INDEX
        # ==================================

        if predicted_class not in classes:
            raise ValueError(
                "Predicted class returned by "
                "XGBoost does not exist in "
                "label_encoder classes:\n"
                f"{predicted_class}"
            )

        class_index = classes.index(
            predicted_class
        )

        # ==================================
        # GET SHAP VALUES FOR THIS FLOW
        # AND THIS PREDICTED CLASS
        # ==================================

        flow_shap_values = (
            normalized_values[
                row_index,
                :,
                class_index
            ]
        )

        if len(
            flow_shap_values
        ) != number_of_features:
            raise ValueError(
                "SHAP feature vector length "
                "does not match the model "
                "feature schema."
            )

        # ==================================
        # GET RAW FEATURE VALUES
        # ==================================

        raw_feature_values = (
            feature_frame
            .iloc[
                row_index
            ]
        )

        # ==================================
        # BUILD ALL CONTRIBUTORS
        # ==================================

        contributors = []

        for feature_index, feature_name in enumerate(
            features
        ):

            shap_value = float(
                flow_shap_values[
                    feature_index
                ]
            )

            raw_value = (
                raw_feature_values[
                    feature_name
                ]
            )
            imputed = False

            # Convert raw value to JSON-safe number.
            try:
                raw_value = float(
                    raw_value
                )

                if not np.isfinite(
                    raw_value
                ):
                    imputed = bundle.get('imputer') is not None
                    raw_value = float(bundle['imputer'].statistics_[feature_index]) if imputed else 0.0

            except (
                TypeError,
                ValueError
            ):
                imputed = bundle.get('imputer') is not None
                raw_value = float(bundle['imputer'].statistics_[feature_index]) if imputed else 0.0

            # ==================================
            # DIRECTION
            # ==================================

            if shap_value > 0:
                direction = (
                    "supports_prediction"
                )

            elif shap_value < 0:
                direction = (
                    "opposes_prediction"
                )

            else:
                direction = "neutral"

            contributors.append(
                {
                    "feature":
                        feature_name,

                    "raw_value":
                        raw_value,

                    "input_was_imputed": imputed,

                    "shap_value":
                        shap_value,

                    "direction":
                        direction,
                }
            )

        # ==================================
        # SORT BY ABSOLUTE SHAP MAGNITUDE
        # ==================================

        contributors.sort(
            key=lambda item: abs(
                item["shap_value"]
            ),
            reverse=True
        )

        top_contributors = (
            contributors[
                :top_n
            ]
        )

        # Add rank after sorting.
        ranked_contributors = []

        for rank, contributor in enumerate(
            top_contributors,
            start=1
        ):

            ranked_contributors.append(
                {
                    "rank":
                        rank,

                    "feature":
                        contributor[
                            "feature"
                        ],

                    "raw_value":
                        contributor[
                            "raw_value"
                        ],

                    "input_was_imputed": contributor["input_was_imputed"],

                    "shap_value":
                        contributor[
                            "shap_value"
                        ],

                    "direction":
                        contributor[
                            "direction"
                        ],
                }
            )

        # ==================================
        # OPTIONAL BASE VALUE
        # ==================================

        base_value = None

        if (
            normalized_base_values
            is not None
        ):

            try:

                base_value = float(
                    normalized_base_values[
                        row_index,
                        class_index
                    ]
                )

                if not np.isfinite(
                    base_value
                ):
                    base_value = None

            except (
                IndexError,
                TypeError,
                ValueError
            ):
                base_value = None

        # ==================================
        # SAVE EXPLANATION
        # ==================================

        explanation = {
            "flow_index":
                flow_index,

            "flow_id":
                flow_id,

            "predicted_class":
                predicted_class,

            "confidence":
                confidence,

            "contributors":
                ranked_contributors,
            # The UI shows only the largest contributions. This total includes
            # every feature and can be added to the base to recover the margin.
            "all_feature_contributions_sum": float(np.sum(flow_shap_values)),
            "predicted_class_raw_score": float(base_value + np.sum(flow_shap_values)),
        }

        if base_value is not None:
            explanation[
                "base_value"
            ] = base_value

        explanations.append(
            explanation
        )

        top_features_per_flow[
            str(flow_index)
        ] = ranked_contributors

    # ==================================
    # COMPLETE
    # ==================================

    print(
        "[FORENXAI] SHAP explanations generated "
        f"for {len(explanations)} flow(s).",
        flush=True
    )

    return {
        "explanation_method": "TreeSHAP, tree-path-dependent background",
        "output_space": "raw class score (margin), not probability",
        "max_additivity_error": max_additivity_error,
        "interpretation": "Contributions change the predicted class raw score relative to its base value; they do not establish causation. Only the top contributors are displayed.",
        "total_flows":
            len(explanations),

        "top_features_per_flow":
            top_features_per_flow,

        "explanations":
            explanations,
    }


# ==================================
# PUBLIC LOGGED SHAP ENTRY POINT
# ==================================

def generate_shap_explanations(
    ml_result: dict,
    top_n: int = 5
) -> dict:
    """
    Generate TreeSHAP explanations with centralized
    FORENXAI production logging.
    """

    findings = []

    if isinstance(
        ml_result,
        dict
    ):
        findings = ml_result.get(
            "findings",
            []
        )

    flow_count = (
        len(findings)
        if isinstance(findings, list)
        else 0
    )

    logger.info(
        "SHAP explanation generation started | "
        "Flows: %s | Top contributors per flow: %s",
        flow_count,
        top_n,
    )

    try:
        result = _generate_shap_explanations_impl(
            ml_result=ml_result,
            top_n=top_n,
        )

    except Exception as error:
        logger.exception(
            "SHAP explanation generation failed | "
            "Flows: %s | Error: %s: %s",
            flow_count,
            type(error).__name__,
            error,
        )
        raise

    logger.info(
        "SHAP explanation generation completed | "
        "Explained flows: %s | Top contributors per flow: %s",
        result.get("total_flows", 0),
        top_n,
    )

    return result


# ==================================
# COMPATIBILITY ALIAS
# ==================================

def explain_predictions(
    ml_result: dict,
    top_n: int = 5
) -> dict:
    """
    Compatibility alias.
    """

    return generate_shap_explanations(
        ml_result=ml_result,
        top_n=top_n
    )
    
# ==================================
# ANALYSIS.PY COMPATIBILITY ENTRY
# ==================================

def explain_flow_csv(
    ml_result: dict,
    top_n: int = 5
) -> dict:
    """
    Compatibility entry point used by analysis.py.

    Delegates to the main SHAP explanation function.
    """

    return generate_shap_explanations(
        ml_result=ml_result,
        top_n=top_n
    )
