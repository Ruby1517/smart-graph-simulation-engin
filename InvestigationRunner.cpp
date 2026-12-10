#include "InvestigationRunner.h"

#include "EvidenceSnapshot.h"
#include "TrafficCSVReader.h"
#include "ZeekLogReader.h"
#include "ZeekTsv.h"
#include "ProtocolUtils.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <set>
#include <string>
#include <tuple>
#include <system_error>
#include <utility>
#include <vector>

#include <unistd.h>

namespace {

namespace fs = std::filesystem;
using InputPaths = std::vector<fs::path>;

std::runtime_error outputExists(const fs::path& path) {
    return std::runtime_error(
        "Output already exists: " + path.string() + ". Use --overwrite to replace it."
    );
}

void checkOutput(const fs::path& output, bool overwrite, const InputPaths& inputs) {
    std::error_code error;
    const auto status = fs::symlink_status(output, error);
    if (error && error != std::errc::no_such_file_or_directory) {
        throw std::system_error(error, "Cannot check output " + output.string());
    }
    for (const auto& input : inputs) {
        std::error_code aliasError;
        if (output == input || fs::equivalent(output, input, aliasError)) {
            throw std::runtime_error("Output refers to an evidence file: " + output.string());
        }
    }
    if (!fs::exists(status)) {
        return;
    }
    if (!overwrite) {
        throw outputExists(output);
    }
    if (!fs::is_regular_file(status)) {
        throw std::runtime_error("Output must be a regular file: " + output.string());
    }
}

class StagedOutput {
public:
    explicit StagedOutput(const fs::path& output)
        : directory_(((output.has_parent_path() ? output.parent_path() : fs::path(".")) /
                      ".graph-output-XXXXXX").string()) {
        if (!::mkdtemp(directory_.data())) {
            const auto error = errno;
            throw std::system_error(error, std::generic_category(),
                                    "Cannot stage output " + output.string());
        }
        try {
            filename_ = directory_ + "/report";
        } catch (...) {
            ::rmdir(directory_.c_str());
            throw;
        }
    }

    ~StagedOutput() {
        ::unlink(filename_.c_str());
        ::rmdir(directory_.c_str());
    }

    StagedOutput(const StagedOutput&) = delete;
    StagedOutput& operator=(const StagedOutput&) = delete;

    const std::string& filename() const { return filename_; }

private:
    std::string directory_;
    std::string filename_;
};

template <typename Writer>
void writeOutput(const fs::path& output, bool overwrite, const InputPaths& inputs, Writer writer) {
    const StagedOutput staged(output);
    writer(staged.filename());
    checkOutput(output, overwrite, inputs);

    // The staged file is on the destination filesystem. link fails if a concurrent
    // writer creates the destination first, and rename replaces the entry atomically.
    const int result = overwrite ? ::rename(staged.filename().c_str(), output.c_str())
                                 : ::link(staged.filename().c_str(), output.c_str());
    if (result != 0) {
        const auto error = errno;
        if (!overwrite && error == EEXIST) {
            throw outputExists(output);
        }
        throw std::system_error(error, std::generic_category(),
                                "Cannot publish output " + output.string());
    }
}

EvidenceRecord importEvidence(const fs::path& path, EvidenceFormat format, NetworkAnalyzer& analyzer) {
    const EvidenceSnapshot snapshot(path.string());
    auto records = format == EvidenceFormat::CSV ? TrafficCSVReader{}.readSnapshot(snapshot)
                                                  : ZeekLogReader{}.readSnapshot(snapshot);
    const auto count = records.size();
    analyzer.addConnections(std::move(records));
    return {snapshot.filename(), snapshot.sha256(), count, snapshot.metadata()};
}

std::vector<PortScanAlert> detect(const NetworkAnalyzer& analyzer, const PortScanSettings& settings) {
    return PortScanDetector(settings.portThreshold, settings.windowSeconds)
        .detect(analyzer.getConnections());
}

void writeReport(
    const fs::path& path, ReportFormat format, bool overwrite, const InputPaths& inputs,
    const NetworkAnalyzer& analyzer, const std::vector<PortScanAlert>& alerts,
    const GeoAnalyzer& geo, const std::vector<EvidenceRecord>& evidence,
    const InvestigationReportOptions& options
) {
    writeOutput(path, overwrite, inputs, [&](const std::string& filename) {
        const InvestigationReport report;
        if (format == ReportFormat::JSON) {
            report.exportJSON(filename, analyzer, alerts, geo, evidence, options);
        } else {
            report.exportText(filename, analyzer, alerts, geo, evidence, options);
        }
    });
}

GeoAnalyzer demoGeography() {
    GeoAnalyzer geo;
    geo.addLocation({"192.168.1.10", "United States", "Fresno", 36.7378, -119.7871, true});
    geo.addLocation({"192.168.1.20", "United States", "San Francisco", 37.7749, -122.4194, true});
    geo.addLocation({"192.168.1.30", "United States", "Los Angeles", 34.0522, -118.2437, true});
    geo.addLocation({"192.168.1.40", "United States", "Sacramento", 38.5816, -121.4944, true});
    geo.addLocation({"192.168.1.50", "", "", 0.0, 0.0, false});
    return geo;
}

template <typename Counts>
void printCounts(const char* heading, const Counts& counts) {
    std::cout << '\n' << heading << '\n';
    for (const auto& [key, count] : counts) {
        std::cout << key << ": " << count << '\n';
    }
}

} // namespace

void InvestigationRunner::analyze(const AnalysisOptions& options) const {
    const InputPaths inputs = {options.input};
    checkOutput(options.output, options.overwrite, inputs);
    NetworkAnalyzer analyzer;
    const auto publishProtocol = [&](const EvidenceSnapshot& snapshot, const char* protocol,
                                     std::size_t findings, const InvestigationReportOptions& reportOptions) {
        const auto count = reportOptions.protocolRecords();
        const std::vector<EvidenceRecord> evidence = {
            {snapshot.filename(), snapshot.sha256(), count, snapshot.metadata()}
        };
        writeReport(options.output, options.reportFormat, options.overwrite, inputs, analyzer, {},
                    GeoAnalyzer{}, evidence, reportOptions);
        std::cout << "Analyzed " << count << ' ' << protocol << " records, "
                  << findings << " investigative indicators.\n"
                  << "Report written to " << options.output.string() << '\n';
    };
    if (options.evidenceFormat == EvidenceFormat::ZeekDns) {
        const EvidenceSnapshot snapshot(options.input.string());
        const auto dns = analyzeDns(readDnsSnapshot(snapshot), options.dnsSettings);
        publishProtocol(snapshot, "DNS", dns.findings.size(), {ReportGeography::Unknown, std::nullopt, &dns});
        return;
    }
    if (options.evidenceFormat == EvidenceFormat::ZeekHttp) {
        const EvidenceSnapshot snapshot(options.input.string());
        const auto http = analyzeHttp(readHttpSnapshot(snapshot), options.httpSettings);
        publishProtocol(snapshot, "HTTP", http.findings.size(), {ReportGeography::Unknown, std::nullopt, nullptr, &http});
        return;
    }
    if (options.evidenceFormat == EvidenceFormat::ZeekTls || options.evidenceFormat == EvidenceFormat::ZeekX509) {
        const EvidenceSnapshot snapshot(options.input.string());
        TlsAnalysis input;
        input.settings = options.tlsSettings;
        input.hasSessions = options.evidenceFormat == EvidenceFormat::ZeekTls;
        input.hasCertificates = !input.hasSessions;
        if (input.hasSessions) input.sessions = readTlsSnapshot(snapshot);
        else input.certificates = readX509Snapshot(snapshot);
        const auto profile = analyzeTls(std::move(input), {""});
        InvestigationReportOptions reportOptions{ReportGeography::Unknown, std::nullopt};
        reportOptions.tls = &profile;
        publishProtocol(snapshot, profile.hasSessions ? "TLS" : "X.509", profile.findings.size(), reportOptions);
        return;
    }
    const std::vector<EvidenceRecord> evidence = {
        importEvidence(options.input, options.evidenceFormat, analyzer)
    };
    const auto alerts = detect(analyzer, options.scanSettings);
    writeReport(options.output, options.reportFormat, options.overwrite, inputs, analyzer, alerts,
                GeoAnalyzer{}, evidence, {ReportGeography::Unknown, options.scanSettings});

    std::cout << "Analyzed " << analyzer.connectionCount() << " records, "
              << alerts.size() << " possible port-scan alerts.\n"
              << "Report written to " << options.output.string() << '\n';
}

void InvestigationRunner::demo(const fs::path& outputDirectory, bool overwrite) const {
    const InputPaths inputs = {"data/network_traffic.csv", "data/sample_conn.log"};
    const auto text = outputDirectory / "investigation_report.txt";
    const auto json = outputDirectory / "investigation_report.json";
    const auto locations = outputDirectory / "network_locations.geojson";
    const auto aggregated = outputDirectory / "network_aggregated.geojson";
    const auto communications = outputDirectory / "network_communications.geojson";
    for (const auto& path : {text, json, locations, aggregated, communications}) {
        checkOutput(path, overwrite, inputs);
    }

    NetworkAnalyzer analyzer;
    const std::vector<EvidenceRecord> evidence = {
        importEvidence(inputs[0], EvidenceFormat::CSV, analyzer),
        importEvidence(inputs[1], EvidenceFormat::Zeek, analyzer)
    };
    const PortScanSettings settings{5, 60};
    const auto alerts = detect(analyzer, settings);
    const auto geo = demoGeography();

    writeOutput(locations, overwrite, inputs, [&](const std::string& path) {
        geo.exportGeoJSON(path);
    });
    writeOutput(aggregated, overwrite, inputs, [&](const std::string& path) {
        geo.exportAggregatedGeoJSON(path, analyzer.getConnections());
    });
    writeOutput(communications, overwrite, inputs, [&](const std::string& path) {
        geo.exportCommunicationGeoJSON(path, analyzer.getConnections());
    });
    const InvestigationReportOptions reportOptions{ReportGeography::Synthetic, settings};
    writeReport(text, ReportFormat::Text, overwrite, inputs, analyzer, alerts, geo, evidence, reportOptions);
    writeReport(json, ReportFormat::JSON, overwrite, inputs, analyzer, alerts, geo, evidence, reportOptions);

    std::cout << "CSV records: " << evidence[0].importedRecords << '\n'
              << "Zeek records: " << evidence[1].importedRecords << '\n'
              << "Total records: " << analyzer.connectionCount() << '\n'
              << "Total bytes: " << analyzer.totalBytes() << '\n'
              << "Possible port-scan alerts: " << alerts.size() << '\n';
    for (const auto& alert : alerts) {
        std::cout << alert.sourceIP << " -> " << alert.destinationIP
                  << " | Unique ports: " << alert.uniquePorts
                  << " | First seen (UTC): " << alert.firstSeenUtc
                  << " | Last seen (UTC): " << alert.lastSeenUtc << '\n';
    }
    std::cout << "\nGeographic traffic summary\n";
    for (const auto& summary : geo.aggregateTraffic(analyzer.getConnections())) {
        std::cout << summary.sourceIP << " -> " << summary.destinationIP
                  << " | Records: " << summary.connectionCount
                  << " | Bytes: " << summary.totalBytes << '\n';
    }
    std::cout << "\nCommunication graph\n";
    analyzer.printNetworkGraph();
    printCounts("Protocol counts", analyzer.protocolCounts());
    printCounts("Source IP counts", analyzer.sourceIPCounts());
    printCounts("Destination port counts", analyzer.destinationPortCounts());
    std::cout << "\nReports and synthetic GeoJSON written to " << outputDirectory.string() << '\n';
}

void InvestigationRunner::analyzeCorrelated(const CorrelationOptions& options) const {
    if (options.sources.size() < 2 || options.sources.size() > maxCorrelationSources) {
        throw std::invalid_argument("Supply two to nine evidence sources");
    }
    InputPaths paths;
    for (const auto& source : options.sources) {
        if (!validCaptureIdentifier(source.sensor) || !validCaptureIdentifier(source.capture)) {
            throw std::invalid_argument("Invalid sensor or capture identifier");
        }
        paths.push_back(source.path);
    }
    checkOutput(options.output, options.overwrite, paths);

    std::vector<EvidenceRecord> evidence;
    std::vector<CorrelationEvent> events;
    std::vector<PortScanAlert> alerts;
    std::vector<std::string> warnings;
    std::set<std::tuple<std::string, std::string, std::string, std::string>> digests;
    NetworkAnalyzer analyzer;
    auto bytesRemaining = maxCorrelationTotalBytes;
    auto recordsRemaining = maxCorrelationRecords;
    std::size_t protocolRecords = 0;
    TlsAnalysis tls;
    tls.settings = options.tlsSettings;
    for (std::size_t sourceIndex = 0; sourceIndex < options.sources.size(); ++sourceIndex) {
        const auto& source = options.sources[sourceIndex];
        const EvidenceSnapshot snapshot(source.path.string(), std::min(bytesRemaining, maxCorrelationFileBytes));
        bytesRemaining -= snapshot.metadata().sizeBytes;
        std::size_t count = 0;
        const auto emit = [&](CorrelationEvent event) {
            event.source = sourceIndex;
            events.push_back(std::move(event));
        };
        if (source.format == CorrelationFormat::Connection) {
            auto rows = ZeekLogReader{}.readSnapshot(snapshot, recordsRemaining);
            count = rows.size();
            for (auto& row : rows) {
                for (const auto* value : {&row.zeekUid, &row.protocol, &row.connectionState}) {
                    if (!std::all_of(value->begin(), value->end(), [](unsigned char c) { return c >= 32 && c <= 126; })) {
                        throw std::runtime_error("Zeek connection evidence contains a non-ASCII field at line " +
                                                 std::to_string(row.sourceLine));
                    }
                }
                row.sourceIP = zeekAddress(row.sourceIP);
                row.destinationIP = zeekAddress(row.destinationIP);
                CorrelationEvent event;
                event.type = "connection";
                event.line = row.sourceLine;
                event.time = *row.timestampUtc;
                event.timestamp = row.timestamp;
                event.uid = row.zeekUid;
                event.origin = row.sourceIP;
                event.responder = row.destinationIP;
                event.originPort = row.sourcePort;
                event.responderPort = row.destinationPort;
                event.protocol = event.transport = normalizeProtocol(row.protocol);
                event.detail = row.connectionState;
                emit(std::move(event));
            }
            auto findings = PortScanDetector(options.scanSettings.portThreshold, options.scanSettings.windowSeconds)
                .detect(rows, true);
            for (const auto& finding : findings) {
                CorrelationEvent event;
                event.type = "port_scan_finding";
                event.time = parseZeekTimestamp(finding.firstSeen);
                event.timestamp = finding.firstSeen;
                event.lastUtc = finding.lastSeenUtc;
                event.origin = finding.sourceIP;
                event.responder = finding.destinationIP;
                event.detail = std::to_string(finding.uniquePorts) + " distinct destination ports";
                event.supportingLines = finding.sourceLines;
                event.limitation = "Calculated within this connection evidence file.";
                event.benign = "Service inventory and authorized monitoring can contact multiple ports.";
                emit(std::move(event));
            }
            alerts.insert(alerts.end(), findings.begin(), findings.end());
            analyzer.addConnections(std::move(rows));
        } else if (source.format == CorrelationFormat::Dns) {
            const auto dns = analyzeDns(readDnsSnapshot(snapshot, recordsRemaining));
            count = dns.observations.size();
            for (const auto& row : dns.observations) {
                CorrelationEvent event;
                event.type = "dns_query";
                event.line = row.line;
                event.time = row.time;
                event.timestamp = row.timestamp;
                event.uid = row.uid;
                event.origin = row.source;
                event.responder = row.resolver;
                event.originPort = row.sourcePort;
                event.responderPort = row.resolverPort;
                event.protocol = "DNS";
                event.transport = normalizeProtocol(row.transport);
                event.domain = row.domain;
                event.detail = row.response;
                event.answers = row.answers;
                event.ttls = row.ttls;
                if (row.response != "NO_RESPONSE_CODE" || !row.answers.empty()) {
                    if (row.responseDelay) {
                        const auto nanos = static_cast<std::int64_t>(row.time.nanoseconds) + row.responseDelay->nanoseconds;
                        event.answerTime = UtcInstant{row.time.seconds + row.responseDelay->seconds + nanos / 1000000000,
                                                     static_cast<std::int32_t>(nanos % 1000000000)};
                    }
                    auto response = event;
                    response.type = "dns_response";
                    response.time = event.answerTime.value_or(row.time);
                    response.limitation = event.answerTime
                        ? "Response UTC is estimated from the logged query timestamp plus RTT."
                        : "The logged timestamp is the query timestamp. Separate response timing is unavailable.";
                    emit(std::move(response));
                }
                emit(std::move(event));
            }
            for (const auto& finding : dns.findings) {
                CorrelationEvent event;
                event.type = "dns_finding";
                event.time = finding.first;
                event.lastUtc = formatUtcTimestamp(finding.last);
                event.origin = finding.source;
                event.responder = finding.resolver;
                event.protocol = "DNS";
                event.domain = finding.domain;
                event.detail = finding.rule + " · " + std::to_string(finding.value) + " " + finding.metric +
                               " (threshold " + std::to_string(finding.threshold) + ")";
                event.supportingLines = finding.lines;
                event.limitation = "Calculated within this DNS evidence file.";
                event.benign = finding.benign;
                emit(std::move(event));
            }
            protocolRecords += count;
        } else if (source.format == CorrelationFormat::Http) {
            const auto http = analyzeHttp(readHttpSnapshot(snapshot, recordsRemaining));
            count = http.observations.size();
            for (const auto& row : http.observations) {
                CorrelationEvent event;
                event.type = "http_request";
                event.line = row.line;
                event.time = row.time;
                event.timestamp = row.timestamp;
                event.uid = row.uid;
                event.origin = row.source;
                event.responder = row.destination;
                event.originPort = row.sourcePort;
                event.responderPort = row.destinationPort;
                event.protocol = "HTTP";
                event.domain = row.domain;
                event.detail = row.method + " " + row.uri;
                if (row.status) event.detail += " · " + std::to_string(*row.status);
                emit(std::move(event));
            }
            for (const auto& finding : http.findings) {
                CorrelationEvent event;
                event.type = "http_finding";
                event.time = finding.first;
                event.lastUtc = formatUtcTimestamp(finding.last);
                event.origin = finding.source;
                event.protocol = "HTTP";
                event.domain = finding.target;
                event.detail = finding.rule + " · " + std::to_string(finding.value) + " " + finding.metric +
                               " (" + finding.comparison + " " + std::to_string(finding.threshold) + ")";
                event.supportingLines = finding.lines;
                event.limitation = finding.limitation;
                event.benign = finding.benign;
                emit(std::move(event));
            }
            protocolRecords += count;
        } else if (source.format == CorrelationFormat::Tls) {
            tls.hasSessions = true;
            auto rows = readTlsSnapshot(snapshot, recordsRemaining);
            count = rows.size();
            for (auto& row : rows) row.ref.source = sourceIndex;
            tls.sessions.insert(tls.sessions.end(), std::make_move_iterator(rows.begin()), std::make_move_iterator(rows.end()));
        } else {
            tls.hasCertificates = true;
            auto rows = readX509Snapshot(snapshot, recordsRemaining);
            count = rows.size();
            for (auto& row : rows) row.ref.source = sourceIndex;
            tls.certificates.insert(tls.certificates.end(), std::make_move_iterator(rows.begin()), std::make_move_iterator(rows.end()));
        }
        recordsRemaining -= count;
        if (!count) warnings.push_back("Source " + std::to_string(sourceIndex + 1) + " contained no records.");
        if (!digests.emplace(source.sensor, source.capture, correlationFormatName(source.format), snapshot.sha256()).second) {
            warnings.push_back("Source " + std::to_string(sourceIndex + 1) + " repeats evidence bytes in the same scope and format.");
        }
        evidence.push_back({snapshot.filename(), snapshot.sha256(), count, snapshot.metadata()});
    }

    std::vector<std::string> scopes;
    for (const auto& source : options.sources) scopes.push_back(source.sensor + '\0' + source.capture);
    tls = analyzeTls(std::move(tls), scopes);
    for (const auto& row : tls.sessions) {
        CorrelationEvent event;
        event.source = row.ref.source;
        event.line = row.ref.line;
        event.time = row.time;
        event.type = "tls_session";
        event.timestamp = row.timestamp;
        event.uid = row.uid;
        event.origin = row.origin;
        event.responder = row.responder;
        event.originPort = row.originPort;
        event.responderPort = row.responderPort;
        event.protocol = "TLS";
        event.domain = row.serverNameKey;
        event.detail = row.version + " " + row.cipher;
        events.push_back(std::move(event));
    }
    for (const auto& row : tls.certificates) {
        CorrelationEvent event;
        event.source = row.ref.source;
        event.line = row.ref.line;
        event.time = row.time;
        event.type = "x509_certificate";
        event.timestamp = row.timestamp;
        event.uid = row.uid;
        event.protocol = "X509";
        event.detail = row.subject.empty() ? row.fingerprint : row.subject;
        events.push_back(std::move(event));
    }
    for (const auto& finding : tls.findings) {
        CorrelationEvent event;
        event.source = finding.references.front().source;
        event.time = finding.first;
        event.lastUtc = formatUtcTimestamp(finding.last);
        event.type = "tls_finding";
        event.protocol = "TLS";
        event.detail = finding.rule + " · " + finding.entity + " · " + std::to_string(finding.value) +
                       " " + finding.metric + " (" + finding.comparison + " " + std::to_string(finding.threshold) + ")";
        for (const auto ref : finding.references) {
            if (ref.source == event.source) event.supportingLines.push_back(ref.line);
        }
        event.limitation = finding.limitation;
        event.benign = finding.benign;
        events.push_back(std::move(event));
    }
    auto result = correlate(std::move(events), options.sources, options.window);
    result.warnings.insert(result.warnings.end(), warnings.begin(), warnings.end());
    if (!tls.links.empty()) {
        std::map<std::pair<std::size_t, std::size_t>, std::size_t> eventIds;
        for (std::size_t i = 0; i < result.events.size(); ++i) {
            const auto& event = result.events[i];
            if (event.type == "tls_session" || event.type == "x509_certificate") {
                eventIds.emplace(std::make_pair(event.source, event.line), i);
            }
        }
        for (const auto& link : tls.links) {
            std::vector<std::size_t> candidates;
            for (const auto ref : link.certificates) candidates.push_back(eventIds.at({ref.source, ref.line}));
            result.links.push_back({eventIds.at({link.session.source, link.session.line}), link.method, link.confidence,
                "Same-scope logged certificate identifier. This links metadata without verifying the chain or inspecting payloads.",
                std::move(candidates), link.candidates, link.role});
        }
        std::stable_sort(result.links.begin(), result.links.end(), [](const auto& a, const auto& b) {
            return std::tie(a.anchor, a.method) < std::tie(b.anchor, b.method);
        });
    }
    writeReport(options.output, options.reportFormat, options.overwrite, paths, analyzer, alerts, GeoAnalyzer{}, evidence,
                {ReportGeography::Unknown, options.scanSettings, nullptr, nullptr, &result, protocolRecords, &tls});
    std::cout << "Correlated " << maxCorrelationRecords - recordsRemaining << " records across " << evidence.size()
              << " evidence sources.\nReport written to " << options.output.string() << '\n';
}
