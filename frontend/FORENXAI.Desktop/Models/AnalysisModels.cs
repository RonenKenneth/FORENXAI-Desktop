using System.Collections.Generic;
using System.Text.Json.Serialization;
using System.Text.Json;

namespace FORENXAI.Desktop.Models;


// ============================================================
// ROOT ANALYSIS DOCUMENT
// ============================================================

public class AnalysisDocument
{
    [JsonPropertyName("analysis_id")]
    public string? AnalysisId { get; set; }

    [JsonPropertyName("case_id")]
    public string CaseId { get; set; } = string.Empty;

    [JsonPropertyName("file_name")]
    public string FileName { get; set; } = string.Empty;

    [JsonPropertyName("sha256")]
    public string Sha256 { get; set; } = string.Empty;

    [JsonPropertyName("file_size")]
    public long FileSize { get; set; }

    [JsonPropertyName("traffic_summary")]
    public TrafficSummary? TrafficSummary { get; set; }

    [JsonPropertyName("flow_summary")]
    public FlowSummary? FlowSummary { get; set; }

    [JsonPropertyName("ml_analysis")]
    public MlAnalysis? MlAnalysis { get; set; }

    [JsonPropertyName("shap_analysis")]
    public ShapAnalysis? ShapAnalysis { get; set; }

    [JsonPropertyName("incident_analysis")]
    public IncidentAnalysis? IncidentAnalysis { get; set; }

    [JsonPropertyName("case_recommendations")] public CaseRecommendations? CaseRecommendations { get; set; }
    [JsonPropertyName("suricata_analysis")] public SuricataAnalysis? SuricataAnalysis { get; set; }
}

// ============================================================
// TRAFFIC SUMMARY
// ============================================================

public class TrafficSummary
{
    [JsonPropertyName("total_packets")]
    public int TotalPackets { get; set; }

    [JsonPropertyName("total_bytes")]
    public long TotalBytes { get; set; }

    [JsonPropertyName("protocols")]
    public Dictionary<string, int> Protocols { get; set; } = new();
}


// ============================================================
// FLOW SUMMARY
// ============================================================

public class FlowSummary
{
    [JsonPropertyName("total_flows")]
    public int TotalFlows { get; set; }
}


// ============================================================
// MACHINE LEARNING ANALYSIS
// ============================================================

public class MlAnalysis
{
    [JsonPropertyName("flow_csv")]
    public string FlowCsv { get; set; } = string.Empty;

    [JsonPropertyName("summary")]
    public MlSummary? Summary { get; set; }

    [JsonPropertyName("findings")]
    public List<MlFinding> Findings { get; set; } = new();
}


// ============================================================
// MACHINE LEARNING SUMMARY
// ============================================================

public class MlSummary
{
    [JsonPropertyName("total_flows")]
    public int TotalFlows { get; set; }

    [JsonPropertyName("benign_flows")]
    public int BenignFlows { get; set; }

    [JsonPropertyName("threat_flows")]
    public int ThreatFlows { get; set; }

    [JsonPropertyName("threat_percentage")]
    public double ThreatPercentage { get; set; }

    [JsonPropertyName("class_counts")]
    public Dictionary<string, int> ClassCounts { get; set; } = new();
}


// ============================================================
// INDIVIDUAL MACHINE LEARNING FINDING
// ============================================================

public class MlFinding
{
    [JsonPropertyName("flow_index")]
    public int FlowIndex { get; set; }

    [JsonPropertyName("predicted_class")]
    public string PredictedClass { get; set; } = string.Empty;

    [JsonPropertyName("confidence")]
    public double Confidence { get; set; }

    [JsonPropertyName("is_threat")]
    public bool IsThreat { get; set; }

    [JsonPropertyName("probabilities")]
    public Dictionary<string, double> Probabilities { get; set; } = new();

    [JsonPropertyName("metadata")]
    public FlowMetadata Metadata { get; set; } = new();

    // ========================================================
    // PHASE 15.3 - RECOMMENDATION
    // ========================================================

    [JsonPropertyName("recommendation")]
    public RecommendationData? Recommendation { get; set; }
}


// ============================================================
// FLOW METADATA
// ============================================================

public class FlowMetadata
{
    [JsonPropertyName("Flow ID")]
    public string FlowId { get; set; } = string.Empty;

    [JsonPropertyName("Src IP")]
    public string SrcIp { get; set; } = string.Empty;

    [JsonPropertyName("Src Port")]
    public int SrcPort { get; set; }

    [JsonPropertyName("Dst IP")]
    public string DstIp { get; set; } = string.Empty;

    [JsonPropertyName("Dst Port")]
    public int DstPort { get; set; }

    [JsonPropertyName("Protocol")]
    public int Protocol { get; set; }

    [JsonPropertyName("Timestamp")]
    public string Timestamp { get; set; } = string.Empty;
}


// ============================================================
// PHASE 15.3 - RECOMMENDATION DATA
// ============================================================

public class RecommendationData
{
    [JsonPropertyName("predicted_class")]
    public string PredictedClass { get; set; } = string.Empty;

    [JsonPropertyName("summary")]
    public string Summary { get; set; } = string.Empty;

    [JsonPropertyName("actions")]
    public List<string> Actions { get; set; } = new();
}


// ============================================================
// SHAP ANALYSIS
// ============================================================

public class ShapAnalysis
{
    [JsonPropertyName("total_flows")]
    public int TotalFlows { get; set; }

    [JsonPropertyName("top_features_per_flow")]
    public Dictionary<string, List<ShapContributor>>
        TopFeaturesPerFlow { get; set; } = new();

    [JsonPropertyName("explanations")]
    public List<ShapExplanation> Explanations { get; set; } = new();
}


// ============================================================
// SHAP EXPLANATION
// ============================================================

public class ShapExplanation
{
    [JsonPropertyName("flow_index")]
    public int FlowIndex { get; set; }

    [JsonPropertyName("flow_id")]
    public string FlowId { get; set; } = string.Empty;

    [JsonPropertyName("predicted_class")]
    public string PredictedClass { get; set; } = string.Empty;

    [JsonPropertyName("confidence")]
    public double Confidence { get; set; }

    [JsonPropertyName("base_value")]
    public double? BaseValue { get; set; }

    [JsonPropertyName("contributors")]
    public List<ShapContributor> Contributors { get; set; } = new();
}


// ============================================================
// SHAP CONTRIBUTOR
// ============================================================

public class ShapContributor
{
    [JsonPropertyName("rank")]
    public int Rank { get; set; }

    [JsonPropertyName("feature")]
    public string Feature { get; set; } = string.Empty;

    [JsonPropertyName("raw_value")]
    public double RawValue { get; set; }

    [JsonPropertyName("shap_value")]
    public double ShapValue { get; set; }

    [JsonPropertyName("direction")]
    public string Direction { get; set; } = string.Empty;
}

// ============================================================
// PHASE 22 - CASE MANAGEMENT
// ============================================================

public class CaseListResponse
{
    [JsonPropertyName("total_cases")]
    public int TotalCases { get; set; }

    [JsonPropertyName("cases")]
    public List<CaseSummary> Cases { get; set; } = new();
}


public class CaseSummary
{
    [JsonPropertyName("case_id")]
    public string CaseId { get; set; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; set; } = string.Empty;

    private string? _statusDisplay;

    [JsonPropertyName("status_display")]
    public string StatusDisplay
    {
        get => _statusDisplay ?? Status;
        set => _statusDisplay = value;
    }

    [JsonPropertyName("evidence_file")]
    public string? EvidenceFile { get; set; }

    [JsonPropertyName("total_packets")]
    public int? TotalPackets { get; set; }

    [JsonPropertyName("total_flows")]
    public int? TotalFlows { get; set; }

    [JsonPropertyName("ml_total_flows")]
    public int? MlTotalFlows { get; set; }

    [JsonPropertyName("benign_flows")]
    public int? BenignFlows { get; set; }

    [JsonPropertyName("threat_flows")]
    public int? ThreatFlows { get; set; }

    [JsonPropertyName("threat_percentage")]
    public double? ThreatPercentage { get; set; }

    [JsonPropertyName("has_reviews")]
    public bool HasReviews { get; set; }

    [JsonPropertyName("analysis_exists")]
    public bool AnalysisExists { get; set; }
}


public class CaseDetailsResponse
{
    [JsonPropertyName("case_id")]
    public string CaseId { get; set; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; set; } = string.Empty;

    [JsonPropertyName("evidence_file")]
    public string? EvidenceFile { get; set; }

    [JsonPropertyName("analysis_exists")]
    public bool AnalysisExists { get; set; }

    [JsonPropertyName("has_reviews")]
    public bool HasReviews { get; set; }

    [JsonPropertyName("total_reviews")]
    public int TotalReviews { get; set; }

    [JsonPropertyName("analysis")]
    public AnalysisDocument? Analysis { get; set; }
}


public class IncidentAnalysis
{
    [JsonPropertyName("incident_count")] public int IncidentCount { get; set; }
    [JsonPropertyName("review_flow_count")] public int ReviewFlowCount { get; set; }
    [JsonPropertyName("limitations")] public string Limitations { get; set; } = string.Empty;
    [JsonPropertyName("incidents")] public List<IncidentCandidate> Incidents { get; set; } = new();
}

public class IncidentCandidate
{
    [JsonPropertyName("incident_id")] public string IncidentId { get; set; } = string.Empty;
    [JsonPropertyName("source_ip")] public string SourceIp { get; set; } = string.Empty;
    [JsonPropertyName("flow_count")] public int FlowCount { get; set; }
    [JsonPropertyName("review_count")] public int ReviewCount { get; set; }
    [JsonPropertyName("priority_score")] public int PriorityScore { get; set; }
    [JsonPropertyName("priority_reason")] public string PriorityReason { get; set; } = string.Empty;
    [JsonPropertyName("timeline")] public List<IncidentEvent> Timeline { get; set; } = new();
    public string Display => $"{IncidentId} | source {SourceIp} | {FlowCount} flows | {ReviewCount} need review | priority {PriorityScore}/100";
}

public class IncidentEvent
{
    [JsonPropertyName("flow_index")] public JsonElement? FlowIndex { get; set; }
    [JsonPropertyName("timestamp")] public JsonElement? Timestamp { get; set; }
    [JsonPropertyName("source_ip")] public JsonElement? SourceIp { get; set; }
    [JsonPropertyName("source_port")] public JsonElement? SourcePort { get; set; }
    [JsonPropertyName("destination_ip")] public JsonElement? DestinationIp { get; set; }
    [JsonPropertyName("destination_port")] public JsonElement? DestinationPort { get; set; }
    [JsonPropertyName("predicted_class")] public string PredictedClass { get; set; } = string.Empty;
    [JsonPropertyName("confidence")] public double? Confidence { get; set; }
    [JsonPropertyName("review_required")] public bool ReviewRequired { get; set; }
    [JsonPropertyName("review_reasons")] public List<string> ReviewReasons { get; set; } = new();
    [JsonPropertyName("candidate_packet_numbers")] public List<int> CandidatePacketNumbers { get; set; } = new();
    [JsonPropertyName("candidate_packet_count")] public int CandidatePacketCount { get; set; }
    public string Display => $"{Timestamp} | flow {FlowIndex} | {SourceIp}:{SourcePort} → {DestinationIp}:{DestinationPort} | model: {PredictedClass} ({(Confidence.HasValue ? Confidence.Value.ToString("P1") : "unavailable")})\n" +
        $"{(ReviewRequired ? "Needs review: " + string.Join(", ", ReviewReasons) : "No review flag")} | Candidate packet numbers ({CandidatePacketCount} total): {string.Join(", ", CandidatePacketNumbers)}";
}


public class CaseRecommendations
{
    [JsonPropertyName("method")] public string Method { get; set; } = string.Empty;
    [JsonPropertyName("limitations")] public string Limitations { get; set; } = string.Empty;
    [JsonPropertyName("recommendations")] public List<CaseRecommendation> Recommendations { get; set; } = new();
}

public class CaseRecommendation
{
    [JsonPropertyName("predicted_class")] public string PredictedClass { get; set; } = string.Empty;
    [JsonPropertyName("summary")] public string Summary { get; set; } = string.Empty;
    [JsonPropertyName("actions")] public List<string> Actions { get; set; } = new();
    [JsonPropertyName("sources")] public List<RecommendationSource> Sources { get; set; } = new();
    [JsonPropertyName("source_coverage")] public string SourceCoverage { get; set; } = string.Empty;
    [JsonPropertyName("source_limitations")] public string SourceLimitations { get; set; } = string.Empty;
    [JsonPropertyName("flow_count")] public int FlowCount { get; set; }
    [JsonPropertyName("flow_references")] public List<RecommendationFlowReference> FlowReferences { get; set; } = new();
    [JsonPropertyName("omitted_flow_references")] public int OmittedFlowReferences { get; set; }
    [JsonPropertyName("rag")] public RagResult? Rag { get; set; }
}

public class RagResult
{
    [JsonPropertyName("status")] public string Status { get; set; } = string.Empty;
    [JsonPropertyName("suggestions")] public List<RagSuggestion> Suggestions { get; set; } = new();
    [JsonPropertyName("sources")] public List<RagSource> Sources { get; set; } = new();
    [JsonPropertyName("limitations")] public string Limitations { get; set; } = string.Empty;
}

public class RagSuggestion
{
    [JsonPropertyName("text")] public string Text { get; set; } = string.Empty;
    [JsonPropertyName("citations")] public List<string> Citations { get; set; } = new();
}

public class RagSource
{
    [JsonPropertyName("id")] public string Id { get; set; } = string.Empty;
    [JsonPropertyName("title")] public string Title { get; set; } = string.Empty;
    [JsonPropertyName("url")] public string Url { get; set; } = string.Empty;
    [JsonPropertyName("passage")] public string Passage { get; set; } = string.Empty;
}

public class RecommendationSource
{
    [JsonPropertyName("id")] public string Id { get; set; } = string.Empty;
    [JsonPropertyName("title")] public string Title { get; set; } = string.Empty;
    [JsonPropertyName("url")] public string Url { get; set; } = string.Empty;
    [JsonPropertyName("relevance")] public string Relevance { get; set; } = string.Empty;
    [JsonPropertyName("scope")] public string Scope { get; set; } = string.Empty;
}

public class RecommendationFlowReference
{
    [JsonPropertyName("flow_index")] public JsonElement? FlowIndex { get; set; }
    [JsonPropertyName("incident_id")] public string? IncidentId { get; set; }
    [JsonPropertyName("timestamp")] public JsonElement? Timestamp { get; set; }
    [JsonPropertyName("source_ip")] public JsonElement? SourceIp { get; set; }
    [JsonPropertyName("source_port")] public JsonElement? SourcePort { get; set; }
    [JsonPropertyName("destination_ip")] public JsonElement? DestinationIp { get; set; }
    [JsonPropertyName("destination_port")] public JsonElement? DestinationPort { get; set; }
    [JsonPropertyName("protocol")] public JsonElement? Protocol { get; set; }
    [JsonPropertyName("candidate_packet_numbers")] public List<int> CandidatePacketNumbers { get; set; } = new();
    [JsonPropertyName("candidate_packet_count")] public int? CandidatePacketCount { get; set; }
    [JsonPropertyName("packet_reference_status")] public string PacketReferenceStatus { get; set; } = string.Empty;
    [JsonPropertyName("candidate_packet_list_truncated")] public bool CandidatePacketListTruncated { get; set; }
    public string Display => $"Flow {FlowIndex} | {Timestamp} | {SourceIp}:{SourcePort} → {DestinationIp}:{DestinationPort} | protocol {Protocol} | {IncidentId ?? "no incident"}\nCandidate packets: {(CandidatePacketNumbers.Count == 0 ? "none available" : string.Join(", ", CandidatePacketNumbers))} ({PacketReferenceStatus}; {(CandidatePacketListTruncated ? "list truncated" : "list not truncated")})";
}

public class SuricataAnalysis
{
    [JsonPropertyName("mode")] public string? Mode { get; set; }
    [JsonPropertyName("status")] public string Status { get; set; } = string.Empty;
    [JsonPropertyName("reason")] public string? Reason { get; set; }
    [JsonPropertyName("event_counts")] public Dictionary<string, int>? EventCounts { get; set; }
    [JsonPropertyName("alert_count")] public int AlertCount { get; set; }
    [JsonPropertyName("alerts_truncated")] public bool AlertsTruncated { get; set; }
    [JsonPropertyName("rules_sha256")] public string? RulesSha256 { get; set; }
    [JsonPropertyName("alerts")] public List<SuricataAlert> Alerts { get; set; } = new();
}

public class SuricataAlert
{
    [JsonPropertyName("timestamp")] public string? Timestamp { get; set; }
    [JsonPropertyName("signature")] public string? Signature { get; set; }
    [JsonPropertyName("signature_id")] public int SignatureId { get; set; }
    [JsonPropertyName("src_ip")] public string? SourceIp { get; set; }
    [JsonPropertyName("src_port")] public int? SourcePort { get; set; }
    [JsonPropertyName("dest_ip")] public string? DestinationIp { get; set; }
    [JsonPropertyName("dest_port")] public int? DestinationPort { get; set; }
    [JsonPropertyName("severity")] public int? Severity { get; set; }
}
