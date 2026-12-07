#include "InvestigationRunner.h"

#include "EvidenceSnapshot.h"
#include "TrafficCSVReader.h"
#include "ZeekLogReader.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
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
    if (options.evidenceFormat == EvidenceFormat::ZeekDns) {
        const EvidenceSnapshot snapshot(options.input.string());
        const auto dns = analyzeDns(readDnsSnapshot(snapshot), options.dnsSettings);
        const std::vector<EvidenceRecord> evidence = {
            {snapshot.filename(), snapshot.sha256(), dns.observations.size(), snapshot.metadata()}
        };
        writeReport(options.output, options.reportFormat, options.overwrite, inputs, analyzer, {},
                    GeoAnalyzer{}, evidence, {ReportGeography::Unknown, std::nullopt, &dns});
        std::cout << "Analyzed " << dns.observations.size() << " DNS records, "
                  << dns.findings.size() << " investigative indicators.\n"
                  << "Report written to " << options.output.string() << '\n';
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
