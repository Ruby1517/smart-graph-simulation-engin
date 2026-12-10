
#include "InvestigationReport.h"
#include "CorrelationReport.h"
#include "TlsReport.h"

#include <ctime>
#include <fstream>
#include <iomanip>
#include <stdexcept>

namespace {

void writeCaptureTime(
    std::ostream& output, std::chrono::system_clock::time_point time
) {
    const auto seconds = std::chrono::system_clock::to_time_t(time);
    std::tm utc{};
    if (::gmtime_r(&seconds, &utc)) {
        output << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ");
    } else {
        output << "unavailable";
    }
    output << '\n';
}

void writeDnsSummary(std::ostream& file, const DnsAnalysis& dns) {
    const auto& settings = dns.settings;
    file << "\nDNS INVESTIGATION\n"
         << "Observations: " << dns.observations.size() << '\n'
         << "Source: first entry in Evidence Sources. References are physical line numbers.\n"
         << "Inclusive UTC window (seconds): " << settings.window << '\n'
         << "Thresholds - rate: " << settings.rate << ", failures: " << settings.failures
         << ", subdomains: " << settings.subdomains << ", TXT: " << settings.txt
         << ", DGA label length: " << settings.labelLength << ", DGA label digits: " << settings.labelDigits
         << ", max low TTL seconds: " << settings.lowTtl << ", changing IPs: " << settings.changingAddresses << '\n'
         << "Response codes:\n";
    for (const auto& [response, count] : dns.responses) file << "  " << response << ": " << count << '\n';
    file << "Query types:\n";
    for (const auto& [type, count] : dns.types) file << "  " << type << ": " << count << '\n';
    file << "Repeated query names:\n";
    for (const auto& [domain, count] : dns.domains) {
        if (count > 1) file << "  " << domain << ": " << count << '\n';
    }
    file << "Originator activity:\n";
    for (const auto& [host, count] : dns.hosts) file << "  " << host << ": " << count << '\n';
    file << "Investigative indicators: " << dns.findings.size() << '\n';
    for (const auto& finding : dns.findings) {
        file << "  " << finding.rule << " | " << finding.source;
        if (!finding.resolver.empty()) file << " -> " << finding.resolver;
        if (!finding.domain.empty()) file << " | " << finding.domain;
        file << " | " << finding.value << ' ' << finding.metric << " (threshold " << finding.threshold << ")\n"
             << "    UTC: " << formatUtcTimestamp(finding.first) << " to " << formatUtcTimestamp(finding.last)
             << " | Example source lines:";
        for (const auto line : finding.lines) file << ' ' << line;
        file << "\n    Possible benign explanation: " << finding.benign << '\n';
    }
}

void writeHttpSummary(std::ostream& file, const HttpAnalysis& http) {
    const auto& settings = http.settings;
    file << "\nHTTP INVESTIGATION\n"
         << "Observations: " << http.observations.size() << '\n'
         << "Source: first entry in Evidence Sources. References are physical line numbers.\n"
         << "Inclusive UTC window (seconds): " << settings.window << '\n'
         << "User-Agent baseline (known values): " << settings.agentBaseline << '\n'
         << "Period tolerance (milliseconds): " << settings.toleranceMs << '\n';
    for (const auto& [label, counts] : {
        std::pair{"Methods", &http.methods}, std::pair{"Status codes", &http.statuses},
        std::pair{"User-Agents", &http.agents}, std::pair{"Domains", &http.domains},
        std::pair{"URIs", &http.uris}, std::pair{"Originators", &http.hosts}
    }) {
        file << label << ":\n";
        for (const auto& [name, count] : *counts) file << "  " << name << ": " << count << '\n';
    }
    for (const auto& [label, stats] : {std::pair{"Request", &http.request}, std::pair{"Response", &http.response}}) {
        file << label << " body bytes: " << stats->bytes << " (" << stats->known << " known, " << stats->zero
             << " zero, " << stats->missing << " unavailable)\n";
    }
    file << "Requests per UTC minute:\n";
    for (const auto& [time, count] : http.minutes) file << "  " << formatUtcTimestamp(time) << ": " << count << '\n';
    file << "Investigative indicators: " << http.findings.size() << '\n' << httpLimitations << '\n';
    for (const auto& finding : http.findings) {
        file << "  " << finding.rule << " | Originator " << finding.source;
        if (!finding.target.empty()) file << " | " << finding.target;
        if (!finding.uri.empty()) file << " | " << finding.uri;
        if (!finding.agent.empty()) file << " | " << finding.agent;
        file << " | " << finding.value << ' ' << finding.metric << " (threshold " << finding.comparison << ' '
             << finding.threshold << ")\n"
             << "    UTC: " << formatUtcTimestamp(finding.first) << " to " << formatUtcTimestamp(finding.last)
             << " | Example source lines:";
        for (const auto line : finding.lines) file << ' ' << line;
        file << "\n    Limitation: " << finding.limitation
             << "\n    Possible benign explanation: " << finding.benign << '\n';
    }
    file << "Zeek UIDs by source line:\n";
    for (const auto& row : http.observations) {
        if (!row.uid.empty()) file << "  " << row.line << ": " << row.uid << '\n';
    }
}

} // namespace

void InvestigationReport::exportText(
    const std::string& filename,
    const NetworkAnalyzer& analyzer,
    const std::vector<PortScanAlert>& alerts,
    const GeoAnalyzer& geoAnalyzer,
    const std::vector<EvidenceRecord>& evidence,
    const InvestigationReportOptions& options
) const {
    std::ofstream file(filename);

    if (!file) {
        throw std::runtime_error(
            "Cannot create investigation report: " + filename
        );
    }

    file << "SMART GRAPH NETWORK FORENSICS REPORT\n";
    file << "===================================\n\n";
    file << "Observation time policy: UTC. CSV timestamps without an offset use UTC. "
            "Zeek timestamps are Unix epoch seconds.\n\n";

    if (options.scanSettings) {
        file << "Distinct port threshold: " << options.scanSettings->portThreshold << '\n'
             << "Observation window (seconds): " << options.scanSettings->windowSeconds << "\n\n";
    }

    file << "TRAFFIC SUMMARY\n";
    file << "---------------\n";
    file << "Records: " << analyzer.connectionCount() << '\n';
    file << "Total bytes: " << analyzer.totalBytes() << "\n\n";

    file << "PROTOCOL COUNTS\n";
    file << "---------------\n";

    for (const auto& [protocol, count] :
         analyzer.protocolCounts()) {
        file << protocol << ": " << count << '\n';
    }

    file << "\nSOURCE IP COUNTS\n";
    file << "----------------\n";

    for (const auto& [ip, count] :
         analyzer.sourceIPCounts()) {
        file << ip << ": " << count << '\n';
    }

    file << "\nDESTINATION PORT COUNTS\n";
    file << "-----------------------\n";

    for (const auto& [port, count] :
         analyzer.destinationPortCounts()) {
        file << port << ": " << count << '\n';
    }

    file << "\nPOSSIBLE PORT SCAN ALERTS\n";
    file << "-------------------------\n";

    if (alerts.empty()) {
        file << "No alerts detected.\n";
    }

    for (const auto& alert : alerts) {
        file << "Source: " << alert.sourceIP << '\n';
        file << "Destination: " << alert.destinationIP << '\n';
        file << "Unique ports: " << alert.uniquePorts << '\n';
        if (!alert.firstSeenUtc.empty()) file << "First seen (UTC): " << alert.firstSeenUtc << '\n';
        if (!alert.lastSeenUtc.empty()) file << "Last seen (UTC): " << alert.lastSeenUtc << '\n';
        file << "Original first seen: " << alert.firstSeen << '\n';
        file << "Original last seen: " << alert.lastSeen << "\n\n";
    }

    file << "\nGEOGRAPHIC TRAFFIC SUMMARY\n";
    file << "--------------------------\n";

    if (options.geography == ReportGeography::Unknown) {
        file << "Locations unknown. No geolocation data was supplied.\n";
    } else {
        for (const auto& summary : geoAnalyzer.aggregateTraffic(analyzer.getConnections())) {
            file << summary.sourceIP
                 << " -> " << summary.destinationIP
                 << " | Records: " << summary.connectionCount
                 << " | Bytes: " << summary.totalBytes
                 << '\n';
        }
    }

    file << "\nEVIDENCE SOURCES\n";
    file << "----------------\n";

    std::size_t totalImported = 0;

    for (const auto& item : evidence) {
        file << "Filename: " << item.filename << '\n';
        file << "SHA-256: " << item.sha256 << '\n';
        file << "Imported records: "
             << item.importedRecords << '\n';

        if (item.snapshot) {
            const auto& snapshot = *item.snapshot;
            file << "Snapshot ID: " << snapshot.id << '\n';
            file << "Snapshot size (bytes): " << snapshot.sizeBytes << '\n';
            file << "Capture started (UTC): ";
            writeCaptureTime(file, snapshot.captureStarted);
            file << "Capture finished (UTC): ";
            writeCaptureTime(file, snapshot.captureFinished);
            if (snapshot.sourceChangeObserved) {
                file << "WARNING: Source changed during capture. Captured bytes "
                        "may include content from different moments.\n";
            }
            if (snapshot.sourcePathUnavailable) {
                file << "WARNING: Source path could not be checked after capture.\n";
            }
        } else {
            file << "WARNING: No snapshot metadata supplied for this evidence.\n";
        }
        file << '\n';

        totalImported += item.importedRecords;
    }

    file << "Total imported evidence records: "
         << totalImported << '\n';

    if (totalImported != analyzer.connectionCount() + options.protocolRecords()) {
        file << "WARNING: Evidence record counts do not match "
             << "the analyzer's record count.\n";
    }

    if (options.dns) writeDnsSummary(file, *options.dns);
    if (options.http) writeHttpSummary(file, *options.http);
    if (options.tls && (options.tls->hasSessions || options.tls->hasCertificates)) writeTlsReport(file, *options.tls);
    if (options.correlation) writeCorrelationText(file, *options.correlation);

    file << "\nANALYSIS NOTES\n";
    file << "--------------\n";
    file << "Alerts indicate patterns requiring investigation, "
         << "not confirmed malicious activity.\n";
    if (options.geography == ReportGeography::Synthetic) {
        file << "Geographic locations in this demonstration are "
             << "synthetic and do not represent verified IP locations.\n";
    }
    file << "CSV and Zeek observations may overlap; "
         << "duplicate evidence has not been reconciled.\n";

    if (options.scanSettings || options.dns || options.http) {
        file << "Source-change detection is best effort. A live file can change during capture.\n";
    }
    file.close();
    if (!file) {
        throw std::runtime_error(
            "Failed to write investigation report"
        );
    }
}
