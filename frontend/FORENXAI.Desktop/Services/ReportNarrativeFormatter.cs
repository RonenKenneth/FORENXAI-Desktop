using System.Text;
using FORENXAI.Desktop.Models;

namespace FORENXAI.Desktop.Services;

// Shared by the on-screen report and PDF, so both describe the same evidence.
public static class ReportNarrativeFormatter
{
    public static string FormatSuricata(SuricataAnalysis? suricata)
    {
        var text = new StringBuilder();
        if (suricata == null)
            return "Status: not available. This analysis did not include Suricata.";
        text.AppendLine($"Status: {suricata.Status}{(string.IsNullOrWhiteSpace(suricata.Reason) ? "" : " — " + suricata.Reason)}");
        if (suricata.Status != "completed") return text.ToString().TrimEnd();
        if (suricata.Mode != "signature-detection-v1")
            return text.Append("This result was produced by a previous or unsupported Suricata mode.").ToString();
        if (suricata.EventCounts is { Count: > 0 } counts)
            text.AppendLine("Event counts: " + string.Join(", ", counts.Select(kv => $"{kv.Key}: {kv.Value}")));
        text.AppendLine($"Signature alerts: {suricata.AlertCount}");
        if (!string.IsNullOrWhiteSpace(suricata.RulesSha256)) text.AppendLine($"Rules SHA-256: {suricata.RulesSha256}");
        foreach (var alert in suricata.Alerts ?? new())
            text.AppendLine($"{alert.Timestamp} | {alert.Signature} (SID {alert.SignatureId}) | {alert.SourceIp}:{alert.SourcePort} → {alert.DestinationIp}:{alert.DestinationPort} | severity {alert.Severity}");
        if (suricata.AlertsTruncated) text.AppendLine("Alert list truncated.");
        return text.ToString().TrimEnd();
    }

    public static string Format(CaseReportResponse report)
    {
        var text = new StringBuilder();
        text.AppendLine("SURICATA");
        text.AppendLine(FormatSuricata(report.SuricataAnalysis));
        text.AppendLine();
        text.AppendLine("RANKED INCIDENT CANDIDATES");
        if (report.IncidentAnalysis?.Incidents is not { Count: > 0 } incidents)
            text.AppendLine("No incident candidates are available.");
        else
        {
            foreach (var incident in incidents)
            {
                text.AppendLine(incident.Display);
                if (!string.IsNullOrWhiteSpace(incident.PriorityReason)) text.AppendLine(incident.PriorityReason);
                foreach (var entry in incident.Timeline) text.AppendLine(entry.Display);
                text.AppendLine();
            }
            text.AppendLine(report.IncidentAnalysis?.Limitations);
        }
        text.AppendLine();
        text.AppendLine("CASE RECOMMENDATIONS");
        var caseRecommendations = report.CaseRecommendations;
        if (caseRecommendations == null)
        {
            text.AppendLine("No case recommendations are available for this report.");
            return text.ToString();
        }
        text.AppendLine(caseRecommendations.Method);
        if (caseRecommendations.Recommendations.Count == 0)
            text.AppendLine("No non-benign classifications were recorded; this does not establish that the capture is safe.");
        foreach (var item in caseRecommendations.Recommendations)
        {
            text.AppendLine();
            text.AppendLine($"{item.PredictedClass}: {item.FlowCount} predicted flow(s)");
            text.AppendLine(item.Summary);
            foreach (var action in item.Actions) text.AppendLine($"• {action}");
            foreach (var reference in item.FlowReferences) text.AppendLine(reference.Display);
            if (item.OmittedFlowReferences > 0) text.AppendLine($"{item.OmittedFlowReferences} additional flow references omitted.");
            text.AppendLine($"Source coverage: {item.SourceCoverage}");
            foreach (var source in item.Sources)
                text.AppendLine($"{source.Id}: {source.Title} — {source.Url}\n{source.Relevance} ({source.Scope})");
            text.AppendLine(item.SourceLimitations);
            if (item.Rag?.Status == "generated")
            {
                text.AppendLine("Generated suggestions (review against the cited references):");
                foreach (var suggestion in item.Rag.Suggestions)
                    text.AppendLine($"• {suggestion.Text} [{string.Join(", ", suggestion.Citations)}]");
                foreach (var source in item.Rag.Sources)
                    text.AppendLine($"[{source.Id}] {source.Title} — {source.Url}");
                text.AppendLine(item.Rag.Limitations);
            }
            else if (item.Rag != null)
                text.AppendLine($"Optional generated suggestions: {item.Rag.Status}; curated guidance shown above.");
        }
        text.AppendLine();
        text.AppendLine(caseRecommendations.Limitations);
        return text.ToString();
    }
}
