#include "EvidenceSnapshot.h"
#include "InvestigationReport.h"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <regex>
#include <stdexcept>
#include <string>
#include <system_error>

#include <unistd.h>

namespace {

namespace fs = std::filesystem;
using nlohmann::json;

class Workspace {
public:
    Workspace() : name_((fs::temp_directory_path() / "graph-json-test-XXXXXX").string()) {
        if (!::mkdtemp(name_.data())) {
            throw std::runtime_error("Cannot create JSON test workspace");
        }
    }

    ~Workspace() {
        std::error_code error;
        fs::remove_all(name_, error);
    }

    fs::path path() const { return name_; }

private:
    std::string name_;
};

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::string readFile(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    require(static_cast<bool>(file), "Cannot read test output");
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

bool isUtcTimestamp(const json& value) {
    static const std::regex utc(R"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)");
    return std::regex_match(value.get<std::string>(), utc);
}

bool hasNotice(const json& notices, const std::string& code) {
    for (const auto& notice : notices) {
        if (notice.at("code") == code && !notice.at("message").get<std::string>().empty()) {
            return true;
        }
    }
    return false;
}

void checkEmptyReport(const fs::path& directory) {
    const auto path = directory / "empty.json";
    InvestigationReport{}.exportJSON(path.string(), NetworkAnalyzer{}, {}, GeoAnalyzer{}, {});
    const auto report = json::parse(readFile(path));
    require(report.at("schema_version") == 1 && isUtcTimestamp(report.at("generated_at_utc")),
            "Invalid report version or UTC generation timestamp");
    require(report.at("evidence") ==
                json{{"sources", json::array()}, {"total_imported_records", 0}},
            "Empty evidence section is incorrect");
    require(report.at("traffic") == json{
                {"total_records", 0}, {"total_bytes", 0},
                {"protocol_counts", json::object()}, {"source_ip_counts", json::object()},
                {"destination_port_counts", json::array()}
            }, "Empty traffic section is incorrect");
    require(report.at("port_scan_alerts") == json::array(), "Expected an empty alert array");
    require(report.at("geography") == json{
                {"coordinates_are_synthetic", true}, {"unmapped_records", 0},
                {"traffic_summaries", json::array()}
            }, "Empty geographic section is incorrect");
    require(report.at("data_quality_warnings") == json::array(), "Unexpected data-quality warnings");
    require(hasNotice(report.at("forensic_limitations"), "overlapping_observations"),
            "Missing forensic limitations");
}

void checkPopulatedReport(const fs::path& directory) {
    const auto source = directory / u8"ev\"idence\\\n-é.csv";
    const std::string input = "abc";
    {
        std::ofstream file(source, std::ios::binary);
        file << input;
        file.close();
        require(static_cast<bool>(file), "Cannot write evidence fixture");
    }
    const auto originalWriteTime = fs::last_write_time(source);
    const EvidenceSnapshot snapshot(source.string());
    auto metadata = snapshot.metadata();
    metadata.sourceChangeObserved = true;
    metadata.sourcePathUnavailable = true;
    const std::vector<EvidenceRecord> evidence = {
        {snapshot.filename(), snapshot.sha256(), 1, metadata},
        {"legacy.csv", snapshot.sha256(), 0}
    };

    NetworkAnalyzer analyzer;
    std::string src = u8"192.0.2.1\"\\\t-é";
    src.push_back('\0');
    const std::string dst = "192.0.2.2";
    constexpr std::uint64_t mappedBytes = 9007199254740993ULL;
    analyzer.addConnection({"2026-11-04 10:30:00", src, dst, 51524, 443, "tcp", mappedBytes});
    analyzer.addConnection({"2026-11-04 10:30:01", dst, "192.0.2.3", 51525, 53, "udp", 5});
    GeoAnalyzer geo;
    geo.addLocation({src, "US", "Fresno", 36.7378, -119.7871, true});
    geo.addLocation({dst, "US", "San Francisco", 37.7749, -122.4194, true});
    const std::vector<PortScanAlert> alerts = {
        {src, dst, 5, "2026-11-04 10:30:00", "2026-11-04 10:30:05"}
    };

    const auto jsonPath = directory / "report.json";
    const auto textPath = directory / "report.txt";
    const InvestigationReport writer;
    writer.exportJSON(jsonPath.string(), analyzer, alerts, geo, evidence);
    writer.exportText(textPath.string(), analyzer, alerts, geo, evidence);
    const auto encoded = readFile(jsonPath);
    const auto report = json::parse(encoded);
    const auto text = readFile(textPath);

    const auto& exportedSources = report.at("evidence").at("sources");
    const auto& exported = exportedSources.at(0);
    const auto& capture = exported.at("snapshot");
    require(exported.at("filename") == source.string() && exported.at("imported_records") == 1,
            "Evidence filename or imported count is incorrect");
    require(exported.at("sha256") ==
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "Incorrect captured SHA-256");
    require(capture.at("id") == metadata.id && capture.at("size_bytes") == 3 &&
            isUtcTimestamp(capture.at("capture_started_at_utc")) &&
            isUtcTimestamp(capture.at("capture_finished_at_utc")), "Incorrect snapshot metadata");
    require(hasNotice(exported.at("integrity_warnings"), "source_changed_during_capture") &&
            hasNotice(exported.at("integrity_warnings"), "source_path_unavailable"),
            "Missing source integrity warnings");
    require(exportedSources.at(1).at("snapshot").is_null() &&
            hasNotice(exportedSources.at(1).at("integrity_warnings"), "snapshot_metadata_missing"),
            "Missing snapshot metadata should be reported");
    require(report.at("evidence").at("total_imported_records") == 1, "Incorrect evidence total");

    const auto& traffic = report.at("traffic");
    require(traffic.at("total_records") == 2 &&
            traffic.at("total_bytes").is_number_unsigned() &&
            traffic.at("total_bytes").get<std::uint64_t>() == mappedBytes + 5,
            "Incorrect traffic totals or integer precision");
    require(traffic.at("protocol_counts") == json{{"TCP", 1}, {"UDP", 1}} &&
            traffic.at("source_ip_counts") == json{{src, 1}, {dst, 1}} &&
            traffic.at("destination_port_counts") ==
                json::array({{{"port", 53}, {"records", 1}}, {{"port", 443}, {"records", 1}}}),
            "Incorrect traffic breakdown");
    require(report.at("port_scan_alerts") == json::array({{
                {"source_ip", src}, {"destination_ip", dst}, {"distinct_ports", 5},
                {"first_seen", alerts.front().firstSeen}, {"last_seen", alerts.front().lastSeen}
            }}), "Incorrect alert fields or escaped source IP");
    require(report.at("geography") == json{
                {"coordinates_are_synthetic", true}, {"unmapped_records", 1},
                {"traffic_summaries", json::array({{
                    {"source_ip", src}, {"destination_ip", dst}, {"records", 1}, {"bytes", mappedBytes}
                }})}
            }, "Incorrect geographic summary");
    require(hasNotice(report.at("data_quality_warnings"), "evidence_record_count_mismatch") &&
            hasNotice(report.at("data_quality_warnings"), "geographic_coverage_incomplete"),
            "Missing data-quality warnings");

    require(text.find("\nRecords: " + traffic.at("total_records").dump() + "\n") != std::string::npos &&
            text.find("\nTotal bytes: " + traffic.at("total_bytes").dump() + "\n") != std::string::npos &&
            text.find("\nTCP: " + traffic.at("protocol_counts").at("TCP").dump() + "\n") != std::string::npos &&
            text.find("\n" + src + ": " + traffic.at("source_ip_counts").at(src).dump() + "\n") != std::string::npos &&
            text.find("\n443: " + traffic.at("destination_port_counts").at(1).at("records").dump() + "\n")
                != std::string::npos,
            "JSON traffic statistics differ from the text report");

    const auto alias = directory / "evidence-link";
    fs::create_symlink(source, alias);
    bool refused = false;
    try {
        writer.exportJSON(alias.string(), analyzer, alerts, geo, evidence);
    } catch (const std::runtime_error& error) {
        refused = std::string(error.what()).find("JSON report destination is an evidence file") !=
                  std::string::npos;
    }
    require(refused && readFile(source) == input && fs::last_write_time(source) == originalWriteTime,
            "Report export changed or failed to protect original evidence");

    auto invalidEvidence = evidence;
    invalidEvidence.front().filename.push_back(static_cast<char>(0xff));
    refused = false;
    try {
        writer.exportJSON(jsonPath.string(), analyzer, alerts, geo, invalidEvidence);
    } catch (const std::runtime_error& error) {
        refused = std::string(error.what()).find("Cannot encode investigation JSON report") !=
                  std::string::npos;
    }
    require(refused && readFile(jsonPath) == encoded,
            "Failed encoding must preserve the previous report");
}

} // namespace

int main() {
    try {
        const Workspace workspace;
        checkEmptyReport(workspace.path());
        checkPopulatedReport(workspace.path());
    } catch (const std::exception& error) {
        std::cerr << "INVESTIGATION JSON REPORT TEST FAILED: " << error.what() << '\n';
        return 1;
    }
}
