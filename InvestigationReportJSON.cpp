#include "InvestigationReport.h"
#include "CorrelationReport.h"
#include "TlsReport.h"

#include <nlohmann/json.hpp>

#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace {

using nlohmann::json;

std::string utcTimestamp(std::chrono::system_clock::time_point time) {
    const auto seconds = std::chrono::system_clock::to_time_t(time);
    std::tm utc{};
    char timestamp[32];
    if (!::gmtime_r(&seconds, &utc) ||
        std::strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%SZ", &utc) == 0) {
        throw std::runtime_error("Cannot format investigation report timestamp");
    }
    return timestamp;
}

json notice(const char* code, const char* message) {
    return {{"code", code}, {"message", message}};
}

json evidenceSource(const EvidenceRecord& evidence) {
    json snapshot = nullptr;
    json warnings = json::array();
    if (evidence.snapshot) {
        const auto& metadata = *evidence.snapshot;
        snapshot = {
            {"id", metadata.id},
            {"size_bytes", metadata.sizeBytes},
            {"capture_started_at_utc", utcTimestamp(metadata.captureStarted)},
            {"capture_finished_at_utc", utcTimestamp(metadata.captureFinished)}
        };
        if (metadata.sourceChangeObserved) {
            warnings.push_back(notice(
                "source_changed_during_capture",
                "Source changed during capture. Captured bytes may span different moments."
            ));
        }
        if (metadata.sourcePathUnavailable) {
            warnings.push_back(notice(
                "source_path_unavailable",
                "Source path could not be checked after capture."
            ));
        }
    } else {
        warnings.push_back(notice(
            "snapshot_metadata_missing", "No snapshot metadata supplied for this evidence."
        ));
    }
    return {
        {"filename", evidence.filename},
        {"sha256", evidence.sha256},
        {"imported_records", evidence.importedRecords},
        {"snapshot", std::move(snapshot)},
        {"integrity_warnings", std::move(warnings)}
    };
}

json dnsSection(const DnsAnalysis& dns) {
    const auto& settings = dns.settings;
    json observations = json::array(), findings = json::array();
    for (const auto& row : dns.observations) {
        observations.push_back({
            {"line", row.line}, {"timestamp", row.timestamp}, {"time_utc", formatUtcTimestamp(row.time)},
            {"source_ip", row.source}, {"resolver_ip", row.resolver}, {"query", row.query}, {"domain", row.domain},
            {"query_type", row.type}, {"response_code", row.response}, {"answers", row.answers}, {"ttls_seconds", row.ttls}
        });
    }
    for (const auto& finding : dns.findings) {
        findings.push_back({
            {"rule", finding.rule}, {"source_ip", finding.source}, {"resolver_ip", finding.resolver}, {"domain", finding.domain},
            {"metric", finding.metric}, {"value", finding.value}, {"threshold", finding.threshold},
            {"first_seen_utc", formatUtcTimestamp(finding.first)}, {"last_seen_utc", formatUtcTimestamp(finding.last)},
            {"lines", finding.lines}, {"benign_explanation", finding.benign}
        });
    }
    return {
        {"source_index", 0}, {"total_records", dns.observations.size()},
        {"host_counts", dns.hosts}, {"response_counts", dns.responses},
        {"domain_counts", dns.domains}, {"query_type_counts", dns.types},
        {"settings", {
            {"window_seconds", settings.window}, {"query_rate", settings.rate}, {"failures", settings.failures},
            {"distinct_subdomains", settings.subdomains}, {"label_length", settings.labelLength},
            {"label_digits", settings.labelDigits}, {"low_ttl_seconds", settings.lowTtl},
            {"changing_addresses", settings.changingAddresses}, {"txt_queries", settings.txt}
        }},
        {"observations", std::move(observations)}, {"findings", std::move(findings)}
    };
}

template <typename Number>
json optionalNumber(const std::optional<Number>& value) {
    return value ? json(*value) : json(nullptr);
}

json bodyLength(const std::optional<std::uint64_t>& value) {
    return value ? json(std::to_string(*value)) : json(nullptr);
}

json bodyStats(const HttpBodyStats& stats) {
    return {{"bytes", std::to_string(stats.bytes)}, {"known", stats.known},
            {"missing", stats.missing}, {"zero", stats.zero}};
}

json httpSection(const HttpAnalysis& http) {
    const auto& settings = http.settings;
    json observations = json::array(), findings = json::array(), minutes = json::array();
    for (const auto& row : http.observations) {
        observations.push_back({
            {"line", row.line}, {"timestamp", row.timestamp}, {"time_utc", formatUtcTimestamp(row.time)}, {"uid", row.uid},
            {"source_ip", row.source}, {"destination_ip", row.destination},
            {"source_port", optionalNumber(row.sourcePort)}, {"destination_port", optionalNumber(row.destinationPort)},
            {"method", row.method}, {"host", row.host}, {"domain", row.domain}, {"uri", row.uri},
            {"referrer", row.referrer}, {"user_agent", row.userAgent}, {"status_code", optionalNumber(row.status)},
            {"request_body_bytes", bodyLength(row.requestBytes)}, {"response_body_bytes", bodyLength(row.responseBytes)},
            {"request_mime_types", row.requestMime}, {"response_mime_types", row.responseMime}
        });
    }
    for (const auto& finding : http.findings) {
        findings.push_back({
            {"rule", finding.rule}, {"source_ip", finding.source}, {"target", finding.target}, {"uri", finding.uri},
            {"user_agent", finding.agent}, {"metric", finding.metric}, {"comparison", finding.comparison},
            {"value", std::to_string(finding.value)}, {"threshold", std::to_string(finding.threshold)},
            {"first_seen_utc", formatUtcTimestamp(finding.first)}, {"last_seen_utc", formatUtcTimestamp(finding.last)},
            {"lines", finding.lines}, {"limitation", finding.limitation}, {"benign_explanation", finding.benign}
        });
    }
    for (const auto& [time, count] : http.minutes) {
        minutes.push_back({{"minute_utc", formatUtcTimestamp(time)}, {"records", count}});
    }
    return {
        {"source_index", 0}, {"total_records", http.observations.size()},
        {"method_counts", http.methods}, {"status_counts", http.statuses}, {"user_agent_counts", http.agents},
        {"domain_counts", http.domains}, {"uri_counts", http.uris}, {"host_counts", http.hosts},
        {"requests_per_minute", std::move(minutes)}, {"request_bodies", bodyStats(http.request)},
        {"response_bodies", bodyStats(http.response)}, {"limitations", httpLimitations},
        {"settings", {
            {"window_seconds", settings.window}, {"rate", settings.rate}, {"errors", settings.errors},
            {"rare_user_agent", settings.rareAgent}, {"minimum_user_agents", settings.agentBaseline},
            {"repeat", settings.repeat}, {"periodic", settings.periodic}, {"period_tolerance_ms", settings.toleranceMs},
            {"large_body_bytes", settings.largeBody}, {"distinct_paths", settings.distinctPaths}
        }},
        {"observations", std::move(observations)}, {"findings", std::move(findings)}
    };
}

} // namespace

void InvestigationReport::exportJSON(
    const std::string& filename,
    const NetworkAnalyzer& analyzer,
    const std::vector<PortScanAlert>& alerts,
    const GeoAnalyzer& geoAnalyzer,
    const std::vector<EvidenceRecord>& evidenceRecords,
    const InvestigationReportOptions& options
) const {
    const auto totalRecords = analyzer.connectionCount();
    std::size_t importedRecords = 0;
    json sources = json::array();
    for (const auto& evidence : evidenceRecords) {
        std::error_code error;
        if (filename == evidence.filename ||
            std::filesystem::equivalent(filename, evidence.filename, error)) {
            throw std::runtime_error("JSON report destination is an evidence file: " + filename);
        }
        sources.push_back(evidenceSource(evidence));
        importedRecords += evidence.importedRecords;
    }

    json portCounts = json::array();
    for (const auto& [port, count] : analyzer.destinationPortCounts()) {
        portCounts.push_back({{"port", port}, {"records", count}});
    }

    json scanAlerts = json::array();
    for (const auto& alert : alerts) {
        json entry = {
            {"source_ip", alert.sourceIP},
            {"destination_ip", alert.destinationIP},
            {"distinct_ports", alert.uniquePorts},
            {"first_seen", alert.firstSeen},
            {"last_seen", alert.lastSeen}
        };
        if (!alert.firstSeenUtc.empty()) entry["first_seen_utc"] = alert.firstSeenUtc;
        if (!alert.lastSeenUtc.empty()) entry["last_seen_utc"] = alert.lastSeenUtc;
        scanAlerts.push_back(std::move(entry));
    }

    std::size_t mappedRecords = 0;
    json geographicTraffic = json::array();
    const bool syntheticGeography = options.geography == ReportGeography::Synthetic;
    if (syntheticGeography) {
        for (const auto& summary : geoAnalyzer.aggregateTraffic(analyzer.getConnections())) {
            geographicTraffic.push_back({
                {"source_ip", summary.sourceIP},
                {"destination_ip", summary.destinationIP},
                {"records", summary.connectionCount},
                {"bytes", summary.totalBytes}
            });
            mappedRecords += summary.connectionCount;
        }
    }

    json dataQualityWarnings = json::array();
    if (importedRecords != totalRecords + options.protocolRecords()) {
        dataQualityWarnings.push_back(notice(
            "evidence_record_count_mismatch",
            "Evidence record counts do not match the analyzer's record count."
        ));
    }
    if (mappedRecords != totalRecords) {
        dataQualityWarnings.push_back(notice(
            "geographic_coverage_incomplete",
            "Geographic summaries exclude records without two located endpoints."
        ));
    }

    json report = {
        {"schema_version", 1},
        {"generated_at_utc", utcTimestamp(std::chrono::system_clock::now())},
        {"timestamp_policy", {
            {"detection_timezone", "UTC"},
            {"csv_naive_timezone", "UTC"},
            {"zeek_time_basis", "unix_epoch_seconds"},
            {"fractional_precision_digits", 9}
        }},
        {"evidence", {
            {"sources", std::move(sources)},
            {"total_imported_records", importedRecords}
        }},
        {"traffic", {
            {"total_records", totalRecords},
            {"total_bytes", analyzer.totalBytes()},
            {"protocol_counts", analyzer.protocolCounts()},
            {"source_ip_counts", analyzer.sourceIPCounts()},
            {"destination_port_counts", std::move(portCounts)}
        }},
        {"port_scan_alerts", std::move(scanAlerts)},
        {"geography", {
            {"coordinates_are_synthetic", syntheticGeography},
            {"unmapped_records", totalRecords - mappedRecords},
            {"traffic_summaries", std::move(geographicTraffic)}
        }},
        {"data_quality_warnings", std::move(dataQualityWarnings)},
        {"forensic_limitations", json::array({
            notice("overlapping_observations",
                   "CSV and Zeek observations may overlap. Duplicate evidence has not been reconciled."),
            notice("possible_port_scans",
                   "Alerts indicate patterns requiring investigation, not confirmed malicious activity."),
            syntheticGeography
                ? notice("synthetic_geography",
                         "Geographic coordinates are synthetic and do not represent verified IP locations.")
                : notice("geolocation_unavailable",
                         "Locations are unknown. No geolocation data was supplied."),
            notice("live_source_capture",
                   "Source-change detection is best effort. A live file can change during capture."),
            notice("observation_time_basis",
                   "Detection compares UTC instants. CSV timestamps without a zone use UTC. "
                   "Alert source strings are preserved alongside normalized UTC times.")
        })}
    };

    if (!syntheticGeography) {
        report["geography"]["status"] = "unknown";
    }
    if (options.scanSettings) {
        report["analysis_settings"] = {
            {"port_threshold", options.scanSettings->portThreshold},
            {"window_seconds", options.scanSettings->windowSeconds}
        };
    }

    if (options.dns) report["dns"] = dnsSection(*options.dns);
    if (options.http) report["http"] = httpSection(*options.http);
    if (options.tls) addTlsReport(report, *options.tls);
    if (options.correlation) {
        report["correlation"] = correlationJson(*options.correlation);
        auto& manifest = report["correlation"]["manifest"];
        for (std::size_t i = 0; i < manifest.size(); ++i) {
            manifest[i]["evidence"] = report["evidence"]["sources"][i];
        }
    }

    // Encode first so invalid UTF-8 cannot truncate a previously generated report.
    std::string encoded;
    try {
        encoded = report.dump(2);
    } catch (const json::type_error& error) {
        throw std::runtime_error(
            "Cannot encode investigation JSON report " + filename + ": " + error.what()
        );
    }

    std::ofstream file(filename, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Cannot create investigation JSON report: " + filename);
    }
    file << encoded << '\n';
    file.close();
    if (!file) {
        throw std::runtime_error("Cannot write investigation JSON report: " + filename);
    }
}
