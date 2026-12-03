from app.services.incident_service import build_incidents
from app.services.analysis_attempt_service import acquire_case, begin_attempt, finish_attempt, read_attempt, update_stage
from app.services.packet_verification import verify_packet_reference
from pathlib import Path
from hashlib import sha256
import json
import os
import re
from uuid import uuid4

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.services.pcap_service import extract_packets
from app.services.flow_service import build_flows
from app.services.cicflowmeter_service import generate_flow_csv
from app.services.model_service import classify_flow_csv
from app.services.shap_service import explain_flow_csv
from app.services.recommendation_service import get_recommendation, build_case_recommendations
from app.services.suricata_service import analyze_capture as analyze_suricata, public_result as public_suricata_result
from app.services.recommendation_rag_service import generate_case_rag

from app.services.logging_service import (
    logger,
)

from app.services.narration_service import (
    generate_flow_narration
)

from app.services.review_service import (
    save_investigator_review,
    load_investigator_reviews,
    current_analysis_id,
)

from app.services.report_service import (
    build_case_report
)

from app.analysis.traffic_analysis import (
    build_traffic_summary
)
from app.utils.runtime_paths import (
    get_backend_directory,
    get_cases_directory,
)


router = APIRouter(
    prefix="/analysis",
    tags=["Analysis"]
)


def _record_stage(case_directory, attempt, stage):
    """Progress reporting is best-effort and must not interrupt analysis."""
    try:
        return update_stage(case_directory, attempt, stage)
    except Exception:
        logger.exception('Unable to update analysis progress for %s', case_directory)
        return attempt


# ============================================================
# REQUEST MODELS
# ============================================================

class AnalysisRequest(BaseModel):
    case_id: str
    file_name: str


class InvestigatorReviewRequest(BaseModel):
    flow_index: int
    decision: str
    notes: str = ""
    analysis_id: str | None = None

# ============================================================
# SHA-256
# ============================================================

def calculate_sha256(
    file_path: Path
) -> str:

    hasher = sha256()

    with file_path.open(
        "rb"
    ) as file:

        while True:

            chunk = file.read(
                1024 * 1024
            )

            if not chunk:
                break

            hasher.update(
                chunk
            )

    return hasher.hexdigest().upper()


# ============================================================
# START ANALYSIS
# ============================================================

@router.post("/start")
def start_analysis(
    request: AnalysisRequest
):

    case_lock = None
    attempt = None
    case_directory = None

    print(
        "\n==============================",
        flush=True
    )

    print(
        "[FORENXAI] ANALYSIS STARTED",
        flush=True
    )

    print(
        f"[FORENXAI] Case ID: "
        f"{request.case_id}",
        flush=True
    )

    print(
        f"[FORENXAI] File: "
        f"{request.file_name}",
        flush=True
    )


    logger.info(
        "Analysis started | Case ID: %s | Evidence: %s",
        request.case_id,
        request.file_name,
    )


    try:

        # =====================================================
        # VALIDATE CASE ID
        # =====================================================

        if not re.fullmatch(
            r"FX-\d{8}-\d{6}",
            request.case_id
        ):

            raise HTTPException(
                status_code=400,
                detail="Invalid case ID."
            )


        # =====================================================
        # SECURE FILENAME
        # =====================================================

        safe_file_name = Path(
            request.file_name
        ).name


        if (
            safe_file_name
            != request.file_name
        ):

            raise HTTPException(
                status_code=400,
                detail="Invalid evidence filename."
            )


        # =====================================================
        # LOCATE BACKEND
        # =====================================================

        backend_directory = (
            get_backend_directory()
        )


        print(
            f"[FORENXAI] Backend: "
            f"{backend_directory}",
            flush=True
        )


        # =====================================================
        # LOCATE CASE
        # =====================================================

        case_directory = (
            get_cases_directory()
            / request.case_id
        )


        evidence_file = (
            case_directory
            / "evidence"
            / safe_file_name
        )


        print(
            f"[FORENXAI] Case directory: "
            f"{case_directory}",
            flush=True
        )


        print(
            f"[FORENXAI] Evidence: "
            f"{evidence_file}",
            flush=True
        )


        if not case_directory.exists():

            raise HTTPException(
                status_code=404,
                detail="Case directory not found."
            )

        # Analysis writes shared artifacts within a case. Keep attempts in this
        # backend process from racing or overwriting one another's status.
        case_lock = acquire_case(case_directory)
        if case_lock is None:
            raise HTTPException(status_code=409, detail='Analysis is already running for this case.')


        if not evidence_file.exists():

            raise HTTPException(
                status_code=404,
                detail="Evidence file not found."
            )


        # =====================================================
        # VALIDATE FILE EXTENSION
        # =====================================================

        if (
            evidence_file
            .suffix
            .lower()
            not in [
                ".pcap",
                ".pcapng"
            ]
        ):

            raise HTTPException(
                status_code=400,
                detail="Unsupported evidence format."
            )


        attempt = begin_attempt(case_directory, safe_file_name)
        attempt = _record_stage(case_directory, attempt, 'Verifying evidence integrity')


        # =====================================================
        # EVIDENCE HASH / SIZE
        # =====================================================

        print(
            "[FORENXAI] Calculating SHA-256...",
            flush=True
        )


        file_hash = calculate_sha256(
            evidence_file
        )


        file_size = (
            evidence_file
            .stat()
            .st_size
        )


        # =====================================================
        # READ PCAP
        # =====================================================

        print(
            "[FORENXAI] Reading PCAP...",
            flush=True
        )


        attempt = _record_stage(case_directory, attempt, 'Reading captured packets')
        packets = extract_packets(
            evidence_file
        )


        print(
            f"[FORENXAI] Extracted "
            f"{len(packets)} IP packets.",
            flush=True
        )


        # =====================================================
        # TRAFFIC SUMMARY
        # =====================================================

        print(
            "[FORENXAI] Building "
            "traffic summary...",
            flush=True
        )


        traffic_summary = (
            build_traffic_summary(
                packets
            )
        )


        # =====================================================
        # CUSTOM FORENSIC FLOWS
        # =====================================================

        print(
            "[FORENXAI] Building "
            "network flows...",
            flush=True
        )


        flows = build_flows(
            packets
        )


        print(
            f"[FORENXAI] Extracted "
            f"{len(flows)} flows.",
            flush=True
        )


        # =====================================================
        # CICFLOWMETER EXTRACTION
        # =====================================================

        print(
            "[FORENXAI] Generating "
            "CICFlowMeter features...",
            flush=True
        )


        attempt = _record_stage(case_directory, attempt, 'Extracting network flow features')
        cicflowmeter_csv = (
            generate_flow_csv(
                evidence_file=evidence_file,
                case_id=request.case_id
            )
        )


        print(
            "[FORENXAI] CICFlowMeter "
            "feature extraction complete.",
            flush=True
        )


        # =====================================================
        # XGBOOST CLASSIFICATION
        # =====================================================

        print(
            "[FORENXAI] Running "
            "XGBoost classification...",
            flush=True
        )


        attempt = _record_stage(case_directory, attempt, 'Classifying network flows')
        ml_result = (
            classify_flow_csv(
                cicflowmeter_csv
            )
        )


        ml_summary = (
            ml_result[
                "summary"
            ]
        )


        print(
            f"[FORENXAI] ML flows: "
            f"{ml_summary['total_flows']}",
            flush=True
        )


        print(
            f"[FORENXAI] Benign: "
            f"{ml_summary['benign_flows']}",
            flush=True
        )


        print(
            f"[FORENXAI] Threats: "
            f"{ml_summary['threat_flows']}",
            flush=True
        )


        print(
            "[FORENXAI] ML "
            "classification complete.",
            flush=True
        )


        logger.info(
            "ML classification complete | Case ID: %s | "
            "ML flows: %s | Benign: %s | Threats: %s | "
            "Threat percentage: %.2f%%",
            request.case_id,
            ml_summary["total_flows"],
            ml_summary["benign_flows"],
            ml_summary["threat_flows"],
            ml_summary["threat_percentage"],
        )


        # =====================================================
        # PHASE 15.3
        # ATTACH RESPONSE RECOMMENDATIONS
        # =====================================================

        print(
            "[FORENXAI] Attaching "
            "response recommendations...",
            flush=True
        )


        ml_findings = (
            ml_result.get(
                "findings",
                []
            )
        )


        if not isinstance(
            ml_findings,
            list
        ):

            raise RuntimeError(
                "ML findings are not "
                "in the expected list format."
            )

        for finding in ml_findings:

            if not isinstance(
                finding,
                dict
            ):

                raise RuntimeError(
                    "An ML finding is not "
                    "in the expected object format."
                )


            predicted_class = (
                finding.get(
                    "predicted_class"
                )
            )


            if not predicted_class:

                raise RuntimeError(
                    "ML finding is missing "
                    "'predicted_class'."
                )


            recommendation = (
                get_recommendation(
                    predicted_class
                )
            )


            finding[
                "recommendation"
            ] = recommendation


        print(
            f"[FORENXAI] Recommendations "
            f"attached to "
            f"{len(ml_findings)} flows.",
            flush=True
        )


        print(
            "[FORENXAI] Recommendation "
            "mapping complete.",
            flush=True
        )


        # =====================================================
        # SHAP EXPLAINABILITY
        # =====================================================

        print(
            "[FORENXAI] Generating "
            "SHAP explanations...",
            flush=True
        )


        attempt = _record_stage(case_directory, attempt, 'Generating SHAP explanations')
        shap_result = (
            explain_flow_csv(
                ml_result,
                top_n=10
            )
        )


        print(
            f"[FORENXAI] SHAP explanations: "
            f"{shap_result['total_flows']}",
            flush=True
        )


        print(
            "[FORENXAI] SHAP "
            "explainability complete.",
            flush=True
        )


        # Optional signature analysis; alerts are separate from model predictions.
        attempt = _record_stage(case_directory, attempt, 'Checking optional Suricata analysis')
        suricata_result = analyze_suricata(evidence_file)
        if (suricata_result.get('status') == 'completed' and
                suricata_result.get('capture_sha256', '').lower() != file_hash.lower()):
            raise RuntimeError('Suricata analyzed a copy that does not match the case evidence.')
        incidents = build_incidents(ml_findings, packets, file_hash)
        case_recommendations = build_case_recommendations(ml_findings, incidents, file_hash)
        rag_enabled = os.environ.get('FORENXAI_RAG_ENABLED', '').strip().lower() in ('1', 'true', 'yes')
        if rag_enabled:
            attempt = _record_stage(case_directory, attempt, 'Generating optional source-grounded suggestions')
        case_recommendations = generate_case_rag(case_recommendations, enabled=rag_enabled)

        # Recheck the original capture after extraction: packet digests and the
        # case hash must refer to the same unchanged evidence file.
        attempt = _record_stage(case_directory, attempt, 'Verifying and saving results')
        if calculate_sha256(evidence_file) != file_hash:
            raise RuntimeError("Evidence capture changed during analysis; results were not saved.")

        # =====================================================
        # CONSTRUCT ANALYSIS JSON
        # =====================================================

        analysis_result = {

            "analysis_id": uuid4().hex,

            "case_id":
                request.case_id,

            "file_name":
                safe_file_name,

            "sha256":
                file_hash,

            "file_size":
                file_size,


            "traffic_summary":
                traffic_summary,


            "flow_summary": {

                "total_flows":
                    len(flows)

            },


            "flows":
                flows,


            "ml_analysis": {

                "flow_csv":
                    str(
                        cicflowmeter_csv
                    ),

                "summary":
                    ml_result[
                        "summary"
                    ],

                "model_info": ml_result.get("model_info"),

                "findings":
                    ml_findings
            },

            "flow_extraction": (json.loads(cicflowmeter_csv.with_suffix(".metadata.json").read_text(encoding="utf-8"))
                                if cicflowmeter_csv.with_suffix(".metadata.json").exists() else None),



            "shap_analysis": {
                "explanation_method": shap_result.get("explanation_method"),
                "output_space": shap_result.get("output_space"),
                "interpretation": shap_result.get("interpretation"),

                "total_flows":
                    shap_result[
                        "total_flows"
                    ],

                "top_features_per_flow":
                    shap_result[
                        "top_features_per_flow"
                    ],

                "explanations":
                    shap_result[
                        "explanations"
                    ]
            },


            "packets":
                packets,

            "incident_analysis": incidents,
            "case_recommendations": case_recommendations,
            "suricata_analysis": suricata_result
        }


        # =====================================================
        # WRITE ANALYSIS SAFELY
        # =====================================================

        analysis_file = (
            case_directory
            / "analysis.json"
        )


        temporary_file = (
            case_directory
            / "analysis.tmp"
        )


        print(
            f"[FORENXAI] Writing analysis to: "
            f"{analysis_file}",
            flush=True
        )


        with temporary_file.open(
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                analysis_result,
                file,
                indent=4,
                ensure_ascii=False
            )


        os.replace(
            temporary_file,
            analysis_file
        )

        # =====================================================
        # VERIFY ANALYSIS FILE
        # =====================================================

        if not analysis_file.exists():

            raise RuntimeError(
                "analysis.json was not created."
            )


        json_size = (
            analysis_file
            .stat()
            .st_size
        )


        print(
            f"[FORENXAI] analysis.json size: "
            f"{json_size} bytes",
            flush=True
        )


        if json_size == 0:

            raise RuntimeError(
                "analysis.json was created "
                "but contains 0 bytes."
            )

        # The result is now committed. A bookkeeping error must not turn a
        # successful analysis into a failed one or overwrite the saved result.
        attempt_record_warning = None
        try:
            attempt = finish_attempt(case_directory, attempt)
        except Exception:
            attempt_record_warning = 'The result was saved, but the last-attempt record could not be updated.'
            logger.exception('Analysis saved but attempt record update failed | Case ID: %s', request.case_id)


        print(
            "[FORENXAI] ANALYSIS COMPLETE",
            flush=True
        )


        print(
            "==============================\n",
            flush=True
        )


        logger.info(
            "Analysis completed successfully | Case ID: %s | "
            "Evidence: %s | Packets: %s | Forensic flows: %s | "
            "ML flows: %s | Threats: %s",
            request.case_id,
            safe_file_name,
            traffic_summary["total_packets"],
            len(flows),
            ml_summary["total_flows"],
            ml_summary["threat_flows"],
        )


        # =====================================================
        # RETURN SUMMARY TO FRONTEND
        # =====================================================

        return {

            "status":
                "analysis_complete",

            "attempt_record_warning": attempt_record_warning,

            "case_id":
                request.case_id,

            "file_name":
                safe_file_name,

            "file_size":
                file_size,

            "sha256":
                file_hash,

            "total_packets":
                traffic_summary[
                    "total_packets"
                ],

            "total_flows":
                len(flows),

            "ml_total_flows":
                ml_summary[
                    "total_flows"
                ],

            "benign_flows":
                ml_summary[
                    "benign_flows"
                ],

            "threat_flows":
                ml_summary[
                    "threat_flows"
                ],

            "threat_percentage":
                ml_summary[
                    "threat_percentage"
                ],

            "class_counts":
                ml_summary[
                    "class_counts"
                ],


            "shap_explanations":
                shap_result[
                    "total_flows"
                ],

            "recommendations":
                len(
                    ml_findings
                ),

            "total_bytes":
                traffic_summary[
                    "total_bytes"
                ],

            "protocols":
                traffic_summary[
                    "protocols"
                ],

            "message":
                (
                    "PCAP analysis, ML "
                    "classification, SHAP "
                    "explainability, and "
                    "response recommendations "
                    "completed successfully."
                )
        }


    except HTTPException as error:

        if attempt is not None and attempt.get('status') == 'running':
            try:
                finish_attempt(case_directory, attempt, error.detail)
            except Exception:
                logger.exception('Could not record failed analysis attempt | Case ID: %s', request.case_id)

        logger.warning(
            "Analysis request rejected | Case ID: %s | "
            "Evidence: %s | HTTP %s | %s",
            request.case_id,
            request.file_name,
            error.status_code,
            error.detail,
        )

        raise


    except Exception as error:

        if attempt is not None and attempt.get('status') == 'running':
            try:
                finish_attempt(case_directory, attempt, error)
            except Exception:
                logger.exception('Could not record failed analysis attempt | Case ID: %s', request.case_id)

        print(
            f"[FORENXAI ERROR] "
            f"{type(error).__name__}: "
            f"{error}",
            flush=True
        )


        logger.exception(
            "Analysis failed | Case ID: %s | Evidence: %s | "
            "Error: %s: %s",
            request.case_id,
            request.file_name,
            type(error).__name__,
            error,
        )


        raise HTTPException(
            status_code=500,
            detail=(
                f"{type(error).__name__}: "
                f"{error}"
            )
        )

    finally:
        if case_lock is not None:
            case_lock.release()


# ============================================================
# PHASE 16
# SAVE INVESTIGATOR REVIEW
# ============================================================

@router.post("/{case_id}/review")
def save_review(
    case_id: str,
    request: InvestigatorReviewRequest
):
    if not re.fullmatch(r"FX-\d{8}-\d{6}", case_id):
        raise HTTPException(status_code=400, detail="Invalid case ID.")
    case_lock = acquire_case(get_cases_directory() / case_id)
    if case_lock is None:
        raise HTTPException(status_code=409, detail="Analysis or review is already running for this case.")
    try:
        return _save_review_locked(case_id, request)
    finally:
        case_lock.release()


def _save_review_locked(
    case_id: str,
    request: InvestigatorReviewRequest
):

    # ========================================================
    # VALIDATE CASE ID
    # ========================================================

    if not re.fullmatch(
        r"FX-\d{8}-\d{6}",
        case_id
    ):

        logger.warning(
            "Review request rejected | Case ID: %s | Flow: %s | "
            "HTTP 400 | Invalid case ID.",
            case_id,
            request.flow_index,
        )

        raise HTTPException(
            status_code=400,
            detail="Invalid case ID."
        )


    # ========================================================
    # VALIDATE FLOW INDEX
    # ========================================================

    if request.flow_index < 0:

        logger.warning(
            "Review request rejected | Case ID: %s | Flow: %s | "
            "HTTP 400 | Flow index cannot be negative.",
            case_id,
            request.flow_index,
        )

        raise HTTPException(
            status_code=400,
            detail="Flow index cannot be negative."
        )


    # ========================================================
    # LOCATE CASE
    # ========================================================

    case_directory = (
        get_cases_directory()
        / case_id
    )


    analysis_file = (
        case_directory
        / "analysis.json"
    )


    if not case_directory.exists():

        logger.warning(
            "Review request rejected | Case ID: %s | Flow: %s | "
            "HTTP 404 | Case directory not found.",
            case_id,
            request.flow_index,
        )

        raise HTTPException(
            status_code=404,
            detail="Case directory not found."
        )


    if not analysis_file.exists():

        logger.warning(
            "Review request rejected | Case ID: %s | Flow: %s | "
            "HTTP 404 | analysis.json not found.",
            case_id,
            request.flow_index,
        )

        raise HTTPException(
            status_code=404,
            detail="analysis.json not found."
        )


    if analysis_file.stat().st_size == 0:

        logger.error(
            "Review request failed | Case ID: %s | Flow: %s | "
            "HTTP 500 | analysis.json is empty.",
            case_id,
            request.flow_index,
        )

        raise HTTPException(
            status_code=500,
            detail="analysis.json is empty."
        )


    # ========================================================
    # READ ANALYSIS
    # ========================================================

    try:

        with analysis_file.open(
            "r",
            encoding="utf-8"
        ) as file:

            analysis_data = json.load(
                file
            )


    except json.JSONDecodeError as error:

        logger.error(
            "Review request failed because analysis data is invalid | "
            "Case ID: %s | Flow: %s | HTTP 500 | %s",
            case_id,
            request.flow_index,
            error,
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "analysis.json contains "
                "invalid JSON: "
                f"{error}"
            )
        )


    # A flow index is meaningful only within the result shown to the user.
    analysis_id = analysis_data.get("analysis_id")
    if request.analysis_id != analysis_id:
        raise HTTPException(
            status_code=409,
            detail="The case analysis changed. Reload the case before saving this review."
        )

    # ========================================================
    # FIND ML FINDING
    # ========================================================

    findings = (
        analysis_data
        .get(
            "ml_analysis",
            {}
        )
        .get(
            "findings",
            []
        )
    )


    if not isinstance(
        findings,
        list
    ):

        logger.error(
            "Review request failed | Case ID: %s | Flow: %s | "
            "HTTP 500 | ML findings are not in the expected format.",
            case_id,
            request.flow_index,
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "ML findings are not "
                "in the expected format."
            )
        )


    selected_finding = None


    for finding in findings:

        if not isinstance(
            finding,
            dict
        ):
            continue


        if (
            finding.get(
                "flow_index"
            )
            == request.flow_index
        ):

            selected_finding = (
                finding
            )

            break


    if selected_finding is None:

        logger.warning(
            "Review request rejected | Case ID: %s | Flow: %s | "
            "HTTP 404 | ML finding not found.",
            case_id,
            request.flow_index,
        )

        raise HTTPException(
            status_code=404,
            detail=(
                f"Flow "
                f"{request.flow_index} "
                f"was not found in this case."
            )
        )


    # ========================================================
    # GET PREDICTED CLASS
    # ========================================================

    predicted_class = (
        selected_finding.get(
            "predicted_class"
        )
        or selected_finding.get(
            "prediction"
        )
        or selected_finding.get(
            "class"
        )
        or ""
    )


    if not predicted_class:

        logger.error(
            "Review request failed | Case ID: %s | Flow: %s | "
            "HTTP 500 | Predicted class missing.",
            case_id,
            request.flow_index,
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "The selected finding does not "
                "contain a predicted class."
            )
        )


    # ========================================================
    # SAVE REVIEW
    # ========================================================

    try:

        review = (
            save_investigator_review(
                case_directory=
                    case_directory,

                case_id=
                    case_id,

                flow_index=
                    request.flow_index,

                predicted_class=
                    predicted_class,

                decision=
                    request.decision,

                notes=
                    request.notes,

                analysis_id=analysis_id
            )
        )


    except ValueError as error:

        logger.warning(
            "Review request rejected | Case ID: %s | Flow: %s | "
            "HTTP 400 | %s",
            case_id,
            request.flow_index,
            error,
        )

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


    except FileNotFoundError as error:

        logger.warning(
            "Review request rejected | Case ID: %s | Flow: %s | "
            "HTTP 404 | %s",
            case_id,
            request.flow_index,
            error,
        )

        raise HTTPException(
            status_code=404,
            detail=str(error)
        )


    except Exception as error:

        print(
            "[FORENXAI REVIEW ERROR] "
            f"{type(error).__name__}: "
            f"{error}",
            flush=True
        )

        logger.exception(
            "Review save failed | Case ID: %s | Flow: %s | "
            "Error: %s: %s",
            case_id,
            request.flow_index,
            type(error).__name__,
            error,
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Could not save "
                "investigator review: "
                f"{type(error).__name__}: "
                f"{error}"
            )
        )


    print(
        f"[FORENXAI] Investigator "
        f"review saved: "
        f"{case_id} / "
        f"Flow {request.flow_index} / "
        f"{request.decision}",
        flush=True
    )


    return {

        "status":
            "review_saved",

        "review":
            review
    }
# ============================================================
# PHASE 16
# GET INVESTIGATOR REVIEWS
# ============================================================

@router.get("/{case_id}/reviews")
def get_investigator_reviews(
    case_id: str
):

    # ========================================================
    # VALIDATE CASE ID
    # ========================================================

    if not re.fullmatch(
        r"FX-\d{8}-\d{6}",
        case_id
    ):

        raise HTTPException(
            status_code=400,
            detail="Invalid case ID."
        )


    # ========================================================
    # LOCATE CASE
    # ========================================================

    case_directory = (
        get_cases_directory()
        / case_id
    )


    if not case_directory.exists():

        raise HTTPException(
            status_code=404,
            detail="Case directory not found."
        )


    # ========================================================
    # LOAD REVIEWS
    # ========================================================

    try:

        analysis_id = current_analysis_id(case_directory)
        reviews = (
            load_investigator_reviews(
                case_directory, analysis_id
            )
        )


    except FileNotFoundError as error:

        raise HTTPException(
            status_code=404,
            detail=str(error)
        )


    except ValueError as error:

        raise HTTPException(
            status_code=500,
            detail=str(error)
        )


    except Exception as error:

        raise HTTPException(
            status_code=500,
            detail=(
                "Could not load "
                "investigator reviews: "
                f"{error}"
            )
        )


    return {

        "case_id":
            case_id,

        "analysis_id": analysis_id,

        "total_reviews":
            len(reviews),

        "reviews":
            reviews
    }


# ============================================================
# PHASE 17
# GET FORENSIC REPORT DATA
# ============================================================

@router.get("/{case_id}/report")
def get_case_report(
    case_id: str
):

    # ========================================================
    # VALIDATE CASE ID
    # ========================================================

    if not re.fullmatch(
        r"FX-\d{8}-\d{6}",
        case_id
    ):

        raise HTTPException(
            status_code=400,
            detail="Invalid case ID."
        )


    # ========================================================
    # LOCATE BACKEND / CASE
    # ========================================================

    case_directory = (
        get_cases_directory()
        / case_id
    )


    if not case_directory.exists():

        raise HTTPException(
            status_code=404,
            detail="Case directory not found."
        )


    # ========================================================
    # BUILD FORENSIC REPORT
    # ========================================================

    try:

        report = (
            build_case_report(
                case_directory
            )
        )


    except FileNotFoundError as error:

        raise HTTPException(
            status_code=404,
            detail=str(error)
        )


    except ValueError as error:

        raise HTTPException(
            status_code=500,
            detail=str(error)
        )


    except Exception as error:

        raise HTTPException(
            status_code=500,
            detail=(
                "Could not build "
                "forensic report: "
                f"{error}"
            )
        )


    # ========================================================
    # COMPLETE
    # ========================================================

    print(
        f"[FORENXAI] Forensic report "
        f"generated for {case_id}.",
        flush=True
    )


    return report

# ============================================================
# PHASE 18A
# GENERATE LOCAL QWEN XAI NARRATION
# ============================================================

@router.get(
    "/{case_id}/narration/{flow_index}"
)
def get_flow_narration(
    case_id: str,
    flow_index: int
):

    # ========================================================
    # VALIDATE CASE ID
    # ========================================================

    if not re.fullmatch(
        r"FX-\d{8}-\d{6}",
        case_id
    ):

        logger.warning(
            "Narration request rejected | Case ID: %s | Flow: %s | "
            "HTTP 400 | Invalid case ID.",
            case_id,
            flow_index,
        )

        raise HTTPException(
            status_code=400,
            detail="Invalid case ID."
        )


    if flow_index < 0:

        logger.warning(
            "Narration request rejected | Case ID: %s | Flow: %s | "
            "HTTP 400 | Flow index cannot be negative.",
            case_id,
            flow_index,
        )

        raise HTTPException(
            status_code=400,
            detail="Flow index cannot be negative."
        )


    # ========================================================
    # LOCATE CASE
    # ========================================================

    case_directory = (
        get_cases_directory()
        / case_id
    )


    analysis_file = (
        case_directory
        / "analysis.json"
    )


    if not case_directory.exists():

        logger.warning(
            "Narration request rejected | Case ID: %s | Flow: %s | "
            "HTTP 404 | Case directory not found.",
            case_id,
            flow_index,
        )

        raise HTTPException(
            status_code=404,
            detail="Case directory not found."
        )


    if not analysis_file.exists():

        logger.warning(
            "Narration request rejected | Case ID: %s | Flow: %s | "
            "HTTP 404 | analysis.json not found.",
            case_id,
            flow_index,
        )

        raise HTTPException(
            status_code=404,
            detail="analysis.json not found."
        )


    # ========================================================
    # READ ANALYSIS
    # ========================================================

    try:

        with analysis_file.open(
            "r",
            encoding="utf-8"
        ) as file:

            analysis_data = json.load(
                file
            )


    except json.JSONDecodeError as error:

        logger.error(
            "Narration request failed because analysis data is invalid | "
            "Case ID: %s | Flow: %s | HTTP 500 | %s",
            case_id,
            flow_index,
            error,
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "analysis.json contains invalid JSON: "
                f"{error}"
            )
        )


    # ========================================================
    # GET ML FINDINGS
    # ========================================================

    ml_findings = (
        analysis_data
        .get(
            "ml_analysis",
            {}
        )
        .get(
            "findings",
            []
        )
    )


    # ========================================================
    # GET SHAP EXPLANATIONS
    # ========================================================

    shap_explanations = (
        analysis_data
        .get(
            "shap_analysis",
            {}
        )
        .get(
            "explanations",
            []
        )
    )


    # ========================================================
    # FIND MATCHING ML FINDING
    # ========================================================

    selected_finding = None


    for finding in ml_findings:

        if not isinstance(
            finding,
            dict
        ):
            continue


        if (
            finding.get(
                "flow_index"
            )
            == flow_index
        ):

            selected_finding = finding

            break


    if selected_finding is None:

        logger.warning(
            "Narration request rejected | Case ID: %s | Flow: %s | "
            "HTTP 404 | ML finding not found.",
            case_id,
            flow_index,
        )

        raise HTTPException(
            status_code=404,
            detail=(
                f"ML finding for flow "
                f"{flow_index} was not found."
            )
        )


    # ========================================================
    # FIND MATCHING SHAP EXPLANATION
    # ========================================================

    selected_shap = None


    for explanation in shap_explanations:

        if not isinstance(
            explanation,
            dict
        ):
            continue


        if (
            explanation.get(
                "flow_index"
            )
            == flow_index
        ):

            selected_shap = explanation

            break


    if selected_shap is None:

        logger.warning(
            "Narration request rejected | Case ID: %s | Flow: %s | "
            "HTTP 404 | SHAP explanation not found.",
            case_id,
            flow_index,
        )

        raise HTTPException(
            status_code=404,
            detail=(
                f"SHAP explanation for flow "
                f"{flow_index} was not found."
            )
        )


    # ========================================================
    # GENERATE QWEN NARRATION
    # ========================================================

    print(
        f"[FORENXAI] Generating Qwen narration "
        f"for {case_id} / Flow {flow_index}...",
        flush=True
    )


    try:

        narration = (
            generate_flow_narration(
                selected_finding,
                selected_shap
            )
        )


    except Exception as error:

        print(
            "[FORENXAI LLM ERROR] "
            f"{type(error).__name__}: "
            f"{error}",
            flush=True
        )

        logger.exception(
            "Narration generation failed | Case ID: %s | Flow: %s | "
            "Error: %s: %s",
            case_id,
            flow_index,
            type(error).__name__,
            error,
        )


        raise HTTPException(
            status_code=500,
            detail=(
                f"{type(error).__name__}: "
                f"{error}"
            )
        )


    # ========================================================
    # RETURN RESULT
    # ========================================================

    return {

        "case_id":
            case_id,

        "flow_index":
            flow_index,

        "predicted_class":
            selected_finding.get(
                "predicted_class"
            ),

        "narration":
            narration
    }
    
# ============================================================
# GET ANALYSIS
# ============================================================

@router.get("/{case_id}/packets/{packet_number}/verify")
def verify_saved_packet(case_id: str, packet_number: int):
    if not re.fullmatch(r"FX-\d{8}-\d{6}", case_id) or packet_number < 1:
        raise HTTPException(status_code=400, detail="Invalid case ID or packet number.")
    case_dir = get_cases_directory() / case_id
    analysis_file = case_dir / "analysis.json"
    if not analysis_file.is_file():
        raise HTTPException(status_code=404, detail="Case analysis not found.")
    try:
        with analysis_file.open("r", encoding="utf-8") as f:
            saved = json.load(f)
        name = saved.get("file_name", "")
        if not isinstance(name, str) or not name or Path(name).name != name:
            raise HTTPException(status_code=400, detail="Invalid saved evidence filename.")
        evidence_dir = (case_dir / "evidence").resolve()
        evidence_file = (evidence_dir / name).resolve()
        if evidence_file.parent != evidence_dir:
            raise HTTPException(status_code=400, detail="Invalid evidence location.")
        packet = next((p for p in saved.get("packets", []) if p.get("packet_number") == packet_number), None)
        if packet is None:
            raise HTTPException(status_code=404, detail="Packet is not recorded in this case.")
        return verify_packet_reference(evidence_file, saved.get("sha256"), packet)
    except HTTPException:
        raise
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Evidence capture not found.")
    except (ValueError, json.JSONDecodeError):
        raise HTTPException(status_code=500, detail="Case analysis could not be read.")
    except Exception:
        logger.exception("Packet verification failed | Case ID: %s", case_id)
        raise HTTPException(status_code=500, detail="Packet verification failed.")


@router.get("/{case_id}/progress")
def analysis_progress(case_id: str):
    """Return the most recent attempt and its current real processing stage."""
    if not re.fullmatch(r"FX-\d{8}-\d{6}", case_id):
        raise HTTPException(status_code=400, detail="Invalid case ID.")
    case_directory = get_cases_directory() / case_id
    if not case_directory.is_dir():
        raise HTTPException(status_code=404, detail="Case directory not found.")
    return read_attempt(case_directory) or {'status': 'not_started'}


@router.get("/{case_id}")
def get_analysis(
    case_id: str
):

    # ========================================================
    # VALIDATE CASE ID
    # ========================================================

    if not re.fullmatch(
        r"FX-\d{8}-\d{6}",
        case_id
    ):

        raise HTTPException(
            status_code=400,
            detail="Invalid case ID."
        )


    # ========================================================
    # LOCATE CASE
    # ========================================================

    case_directory = (
        get_cases_directory()
        / case_id
    )


    analysis_file = (
        case_directory
        / "analysis.json"
    )


    # ========================================================
    # VALIDATE CASE
    # ========================================================

    if not case_directory.exists():

        raise HTTPException(
            status_code=404,
            detail="Case directory not found."
        )


    if not analysis_file.exists():

        raise HTTPException(
            status_code=404,
            detail="analysis.json not found."
        )


    if (
        analysis_file
        .stat()
        .st_size
        == 0
    ):

        raise HTTPException(
            status_code=500,
            detail="analysis.json is empty."
        )


    # ========================================================
    # READ ANALYSIS JSON
    # ========================================================

    try:

        with analysis_file.open(
            "r",
            encoding="utf-8"
        ) as file:

            analysis_data = (
                json.load(
                    file
                )
            )


    except json.JSONDecodeError as error:

        raise HTTPException(
            status_code=500,
            detail=(
                "analysis.json contains "
                "invalid JSON: "
                f"{error}"
            )
        )


    # Older analyses may contain binary research fields. Hide those fields in
    # the active multiclass view without changing the saved evidence record.
    analysis_data.pop("research_analysis", None)
    for finding in analysis_data.get("ml_analysis", {}).get("findings", []):
        if isinstance(finding, dict):
            finding.pop("research_blend", None)

    # Recompute for presentation so historical binary flags do not affect triage.
    # The original saved evidence and analysis remain unchanged.
    analysis_data["incident_analysis"] = build_incidents(
        analysis_data.get("ml_analysis", {}).get("findings", []),
        analysis_data.get("packets", []), analysis_data.get("sha256", ""))
    if "case_recommendations" not in analysis_data:
        analysis_data["case_recommendations"] = build_case_recommendations(
            analysis_data.get("ml_analysis", {}).get("findings", []),
            analysis_data["incident_analysis"], analysis_data.get("sha256", ""))
    analysis_data["suricata_analysis"] = public_suricata_result(analysis_data.get("suricata_analysis"))

    return analysis_data
