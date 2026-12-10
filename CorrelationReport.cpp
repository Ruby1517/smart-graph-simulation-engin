#include "CorrelationReport.h"
#include "ZeekTsv.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <map>
#include <ostream>
#include <set>
#include <stdexcept>
#include <tuple>

namespace {
using nlohmann::json;

constexpr std::size_t graphDnsAddressLimit = 16;

constexpr auto methodology =
    "Exact: scoped UID and compatible directed endpoints. Inferred: prior scoped client DNS answer within TTL and UTC window. "
    "Ambiguous: conflicting UID, multiple live DNS observations, or endpoint-time proximity.";
constexpr auto limitations =
    "Associations are investigative context. Clock drift, caching, proxies, missing captures, and copied or duplicate logs can affect results. "
    "Timestamp proximity and graph paths do not establish causation. DNS response timing is estimated from the logged RTT when available, otherwise it uses the query timestamp.";

bool finding(const CorrelationEvent& event) {
    return !event.supportingLines.empty() || event.type == "port_scan_finding" ||
           event.type == "dns_finding" || event.type == "http_finding" || event.type == "tls_finding";
}

struct FindingContext {
    std::vector<std::vector<std::size_t>> associations;
    std::vector<std::size_t> unlinkedConnections;
};

FindingContext findingContext(const CorrelationResult& result) {
    std::map<std::pair<std::size_t, std::size_t>, std::size_t> recordEvents;
    std::vector<std::vector<std::size_t>> eventLinks(result.events.size());
    for (std::size_t i = 0; i < result.events.size(); ++i) {
        const auto& row = result.events[i];
        if (row.line) recordEvents.emplace(std::make_pair(row.source, row.line), i);
    }
    for (std::size_t i = 0; i < result.links.size(); ++i) {
        const auto& link = result.links[i];
        if (link.confidence != "exact" && link.confidence != "inferred") continue;
        const auto remember = [&](std::size_t event) {
            if (eventLinks[event].size() < maxCorrelationCandidates) eventLinks[event].push_back(i);
        };
        remember(link.anchor);
        for (const auto candidate : link.candidates) remember(candidate);
    }
    FindingContext context;
    context.associations.resize(result.events.size());
    for (std::size_t i = 0; i < result.events.size(); ++i) {
        const auto& row = result.events[i];
        if (row.type == "connection" && eventLinks[i].empty()) context.unlinkedConnections.push_back(i);
        if (!finding(row)) continue;
        std::set<std::size_t> unique;
        for (const auto line : row.supportingLines) {
            const auto record = recordEvents.find({row.source, line});
            if (record == recordEvents.end()) continue;
            const auto& associations = eventLinks[record->second];
            unique.insert(associations.begin(), associations.end());
        }
        context.associations[i].assign(unique.begin(), unique.end());
    }
    return context;
}

struct GraphBuilder {
    json nodes = json::array();
    json edges = json::array();
    std::map<std::tuple<std::string, std::string, std::string, std::string>, std::size_t> scoped;

    std::size_t node(const char* type, const std::string& label, const CorrelationSource& source, std::size_t event) {
        const auto id = nodes.size();
        nodes.push_back({{"id", id}, {"type", type}, {"label", label}, {"sensor", source.sensor},
                         {"capture", source.capture}, {"event", event}});
        return id;
    }

    std::size_t sharedNode(const char* type, const std::string& label, const CorrelationSource& source, std::size_t event) {
        const auto [it, inserted] = scoped.emplace(std::make_tuple(type, label, source.sensor, source.capture), nodes.size());
        if (inserted) node(type, label, source, event);
        return it->second;
    }

    void edge(std::size_t from, std::size_t to, const char* type, const char* confidence, std::size_t event) {
        edges.push_back({{"from", from}, {"to", to}, {"type", type}, {"confidence", confidence}, {"event", event}});
    }
};

} // namespace

nlohmann::json correlationJson(const CorrelationResult& result) {
    json manifest = json::array(), events = json::array(), links = json::array(), timeline = json::array();
    json correlatedFindings = json::array();
    const auto context = findingContext(result);
    std::map<std::string, std::size_t> counts{{"exact", 0}, {"inferred", 0}, {"ambiguous", 0}, {"unmatched", 0}};
    GraphBuilder graph;
    for (std::size_t i = 0; i < result.sources.size(); ++i) {
        const auto& source = result.sources[i];
        manifest.push_back({{"source", i}, {"sensor", source.sensor}, {"capture", source.capture},
                            {"format", correlationFormatName(source.format)}, {"filename", source.path.string()},
                            {"original_filename", source.path.filename().string()}});
    }
    for (std::size_t i = 0; i < result.events.size(); ++i) {
        const auto& row = result.events[i];
        const bool isFinding = finding(row);
        events.push_back({
            {"id", i}, {"source", row.source}, {"line", row.line}, {"type", row.type},
            {"time_utc", formatUtcTimestamp(row.time)}, {"timestamp", row.timestamp}, {"uid", row.uid},
            {"origin", row.origin}, {"responder", row.responder}, {"protocol", row.protocol},
            {"transport", row.transport}, {"domain", row.domain}, {"detail", row.detail},
            {"origin_port", row.originPort ? json(*row.originPort) : json(nullptr)},
            {"responder_port", row.responderPort ? json(*row.responderPort) : json(nullptr)},
            {"answers", row.answers}, {"ttls_seconds", row.ttls}, {"supporting_lines", row.supportingLines},
            {"last_utc", row.lastUtc}, {"limitation", row.limitation}, {"benign", row.benign}
        });
        const auto& source = result.sources.at(row.source);
        graph.node(isFinding ? "finding" : row.type.c_str(), row.type + " #" + std::to_string(i + 1), source, i);
    }
    std::vector<std::size_t> sourceNodes;
    for (const auto& source : result.sources) graph.node("evidence_source", source.path.string(), source, result.events.size());
    for (std::size_t i = 0; i < result.sources.size(); ++i) sourceNodes.push_back(result.events.size() + i);
    for (std::size_t i = 0; i < result.events.size(); ++i) {
        const auto& row = result.events[i];
        const auto& source = result.sources[row.source];
        graph.edge(i, sourceNodes[row.source], "recorded_in", "observed", i);
        if (row.origin.empty()) continue;
        const auto origin = graph.sharedNode("host", row.origin, source, i);
        graph.edge(origin, i, finding(row) ? "finding_involves_host" : "originated", "observed", i);
        if (!row.responder.empty()) {
            const auto responder = graph.sharedNode("host", row.responder, source, i);
            if (row.type == "connection") graph.edge(origin, responder, "observed_communication", "observed", i);
            graph.edge(i, responder, "responder", "observed", i);
        }
        if (!row.domain.empty()) {
            const auto domain = graph.sharedNode("domain", row.domain, source, i);
            graph.edge(i, domain, "logged_domain", "observed", i);
            if (row.type == "dns_response" && row.detail == "NOERROR") {
                std::set<std::string> ips;
                for (const auto& answer : row.answers) {
                    if (ips.size() >= graphDnsAddressLimit) break;
                    try { ips.insert(zeekAddress(answer)); }
                    catch (const std::runtime_error&) { /* Additional DNS record types stay in the event. */ }
                }
                for (const auto& address : ips) {
                    const auto answerNode = graph.sharedNode("host", address, source, i);
                    graph.edge(domain, answerNode, "observed_dns_answer", "observed", i);
                }
            }
        }
    }
    std::size_t nextLink = 0;
    for (std::size_t i = 0; i < result.events.size(); ++i) {
        timeline.push_back({{"event", i}, {"association", nullptr}});
        while (nextLink < result.links.size() && result.links[nextLink].anchor == i) {
            const auto& link = result.links[nextLink];
            ++counts[link.confidence];
            links.push_back({{"id", nextLink}, {"anchor", link.anchor}, {"method", link.method},
                             {"confidence", link.confidence}, {"limitation", link.limitation}, {"role", link.role},
                             {"candidates", link.candidates}, {"candidate_count", link.candidateCount}});
            timeline.push_back({{"event", i}, {"association", nextLink}});
            for (const auto candidate : link.candidates) {
                graph.edge(i, candidate, link.method.c_str(), link.confidence.c_str(), i);
            }
            ++nextLink;
        }
    }
    std::size_t findingCount = 0;
    for (std::size_t i = 0; i < result.events.size(); ++i) {
        findingCount += finding(result.events[i]);
        if (!context.associations[i].empty()) {
            correlatedFindings.push_back({{"finding", i}, {"association_samples", context.associations[i]}});
        }
    }
    return {
        {"window_seconds", result.window}, {"candidate_sample_limit", maxCorrelationCandidates},
        {"graph_dns_address_limit", graphDnsAddressLimit},
        {"manifest", std::move(manifest)}, {"methodology", methodology}, {"limitations", limitations},
        {"warnings", result.warnings}, {"counts", counts}, {"finding_count", findingCount},
        {"events", std::move(events)}, {"associations", std::move(links)}, {"timeline", std::move(timeline)},
        {"correlated_findings", std::move(correlatedFindings)},
        {"connections_without_exact_or_inferred_support", context.unlinkedConnections},
        {"graph", {{"nodes", std::move(graph.nodes)}, {"edges", std::move(graph.edges)}}}
    };
}

void writeCorrelationText(std::ostream& output, const CorrelationResult& result) {
    output << "\nMULTI-SOURCE CORRELATION\nInclusive UTC window (seconds): " << result.window
           << '\n' << methodology << '\n' << limitations << '\n';
    for (const auto& warning : result.warnings) output << "WARNING: " << warning << '\n';
    for (std::size_t i = 0; i < result.sources.size(); ++i) {
        const auto& source = result.sources[i];
        output << "Source " << i + 1 << " | " << correlationFormatName(source.format) << " | " << source.sensor
               << " / " << source.capture << " | " << source.path.string() << '\n';
    }
    const auto context = findingContext(result);
    output << "Connections without exact or inferred support: " << context.unlinkedConnections.size() << '\n';
    output << "UNIFIED UTC TIMELINE\n";
    std::size_t nextLink = 0;
    for (std::size_t i = 0; i < result.events.size(); ++i) {
        const auto& row = result.events[i];
        output << formatUtcTimestamp(row.time) << " | " << row.type << " | Source " << row.source + 1;
        if (row.line) output << ", line " << row.line;
        if (!row.timestamp.empty()) output << " | Original time " << row.timestamp;
        if (!row.uid.empty()) output << " | UID " << row.uid;
        output << " | " << row.origin << " -> " << row.responder << " | " << row.domain << " | " << row.detail << '\n';
        if (!row.supportingLines.empty()) {
            output << "  Supporting lines:";
            for (const auto line : row.supportingLines) output << ' ' << line;
            output << '\n';
        }
        if (!context.associations[i].empty()) {
            output << "  Exact or inferred association context:";
            for (const auto association : context.associations[i]) output << ' ' << association + 1;
            output << '\n';
        }
        if (!row.lastUtc.empty()) output << "  End UTC: " << row.lastUtc << '\n';
        if (!row.limitation.empty()) output << "  " << row.limitation << '\n';
        if (!row.benign.empty()) output << "  Possible benign explanation: " << row.benign << '\n';
        while (nextLink < result.links.size() && result.links[nextLink].anchor == i) {
            const auto& link = result.links[nextLink++];
            output << "  Association " << nextLink << " | " << link.confidence << " | " << link.method << " | " << link.candidateCount << " candidates";
            for (const auto id : link.candidates) {
                const auto& candidate = result.events[id];
                output << " | source " << candidate.source + 1 << ", line " << candidate.line;
            }
            output << '\n' << "  " << link.limitation << '\n';
        }
    }
}
