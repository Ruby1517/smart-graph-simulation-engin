#include "HttpAnalysis.h"
#include "ObservationWindow.h"

#include <algorithm>
#include <cstdlib>
#include <limits>
#include <stdexcept>
#include <tuple>

namespace {

using Rows = std::vector<const HttpObservation*>;
using Counts = std::map<std::string, std::size_t>;

struct Rule {
    const char* id;
    const char* metric;
    const char* limitation;
    const char* benign;
};

constexpr Rule rateRule{"high_request_rate", "HTTP records", "An originator may represent multiple devices.",
                        "Traffic bursts, monitoring, and shared proxies can produce high request rates."};
constexpr Rule errorRule{"repeated_http_errors", "4xx or 5xx responses", "Only recorded status codes contribute.",
                         "Broken links, authentication prompts, and service outages can generate repeated errors."};
constexpr Rule rareRule{"rare_user_agent", "capture-wide User-Agent occurrences",
                        "Rarity is specific to this capture, and the header is self-reported.",
                        "A new client, a health check, or a specialized integration can use a rare User-Agent."};
constexpr Rule repeatRule{"repeated_resource", "requests to the same URI",
                          "Grouping uses the observed authority and exact logged URI, including its query.",
                          "Dashboards, retries, and polling often request the same resource."};
constexpr Rule periodicRule{"periodic_requests", "requests with consistent spacing",
                            "Gaps are compared with the first gap of the run. Missing and duplicate timestamps can break a run.",
                            "Health checks, scheduled jobs, and client keepalives can run periodically."};
constexpr Rule bodyRule{"large_request_body", "request body bytes",
                        "Zeek body lengths describe observed HTTP data and can be incomplete.",
                        "File uploads, backups, and bulk API submissions can have large request bodies."};
constexpr Rule pathRule{"distinct_uri_paths", "distinct URI paths",
                        "Query and fragment text are excluded. Paths are compared as logged without decoding.",
                        "Web crawlers, automated testing, and users navigating a large site can visit many paths."};

void emit(HttpAnalysis& result, const Rule& rule, const Rows& rows, Window window, std::uint64_t value,
          std::uint64_t threshold, const std::string& target = {}, const std::string& uri = {},
          const std::string& agent = {}, bool maximum = false) {
    if (rows.empty() || (maximum ? value > threshold : value < threshold)) return;
    HttpFinding finding{rule.id, rows[window.begin]->source, target, uri, agent, rule.metric,
                        maximum ? "at_most" : "at_least", rule.limitation, rule.benign, value, threshold,
                        rows[window.begin]->time, rows[window.end]->time, {}};
    for (auto i = window.begin; i <= window.end && finding.lines.size() < 7; ++i) {
        finding.lines.push_back(rows[i]->line);
    }
    if (window.end - window.begin >= 7) finding.lines.push_back(rows[window.end]->line);
    result.findings.push_back(std::move(finding));
}

void countText(Counts& counts, const std::string& value) {
    if (!value.empty()) ++counts[value];
}

void countBytes(HttpBodyStats& stats, const std::optional<std::uint64_t>& value) {
    if (!value) {
        ++stats.missing;
        return;
    }
    if (*value > std::numeric_limits<std::uint64_t>::max() - stats.bytes) {
        throw std::runtime_error("HTTP body byte total exceeds the supported 64-bit range");
    }
    ++stats.known;
    if (*value == 0) ++stats.zero;
    stats.bytes += *value;
}

UtcInstant minute(UtcInstant time) {
    const auto remainder = (time.seconds % 60 + 60) % 60;
    // The first representable UTC instant is itself on a minute boundary.
    return {time.seconds - remainder, 0};
}

Window countWindow(const Rows& rows, int seconds) {
    return strongestWindow(rows, seconds, [](std::size_t, bool) {}, [](std::size_t n) { return n; });
}

Window periodicWindow(const Rows& rows, int seconds, int toleranceMs) {
    constexpr std::int64_t nanos = 1000000000;
    const std::int64_t tolerance = static_cast<std::int64_t>(toleranceMs) * 1000000;
    Window best;
    std::size_t begin = 0;
    std::int64_t reference = 0;
    for (std::size_t end = 1; end < rows.size(); ++end) {
        const auto previous = rows[end - 1]->time;
        const auto current = rows[end]->time;
        if (previous == current || beyondWindow(previous, current, seconds)) {
            begin = end;
            reference = 0;
            continue;
        }
        const auto gap = (current.seconds - previous.seconds) * nanos + current.nanoseconds - previous.nanoseconds;
        if (!reference || std::abs(gap - reference) > tolerance) {
            begin = end - 1;
            reference = gap;
        }
        while (beyondWindow(rows[begin]->time, current, seconds)) ++begin;
        const auto count = end + 1 - begin;
        if (count > best.value) best = {begin, end, count};
    }
    return best;
}

std::string uriPath(const std::string& uri) {
    auto start = std::size_t{0};
    if (uri.rfind("http://", 0) == 0 || uri.rfind("https://", 0) == 0) {
        start = uri.find_first_of("/?#", uri.find("://") + 3);
        if (start == std::string::npos || uri[start] != '/') return "/";
    }
    if (uri.empty() || uri[start] != '/') return {};
    return uri.substr(start, uri.find_first_of("?#", start) - start);
}

} // namespace

HttpAnalysis analyzeHttp(std::vector<HttpObservation> observations, HttpSettings settings) {
    std::sort(observations.begin(), observations.end(), [](const auto& a, const auto& b) {
        return a.time == b.time ? a.line < b.line : a.time < b.time;
    });
    HttpAnalysis result{};
    result.settings = settings;
    result.observations = std::move(observations);
    std::map<std::string, Rows> hosts, errors;
    std::map<std::string, const HttpObservation*> largest;
    std::map<std::pair<std::string, std::string>, Rows> paths, agents;
    std::map<std::tuple<std::string, std::string, std::string>, Rows> resources;
    std::map<std::size_t, std::string> pathByLine;
    std::size_t knownAgents = 0;

    for (const auto& row : result.observations) {
        ++result.hosts[row.source];
        ++result.minutes[minute(row.time)];
        ++result.statuses[row.status ? std::to_string(*row.status) : "Unavailable"];
        countText(result.methods, row.method);
        countText(result.domains, row.domain);
        countText(result.uris, row.uri);
        countBytes(result.request, row.requestBytes);
        countBytes(result.response, row.responseBytes);
        hosts[row.source].push_back(&row);
        if (row.status && *row.status >= 400) errors[row.source].push_back(&row);
        if (!row.userAgent.empty()) {
            ++knownAgents;
            ++result.agents[row.userAgent];
            agents[{row.source, row.userAgent}].push_back(&row);
        }
        if (row.requestBytes) {
            const auto [entry, inserted] = largest.emplace(row.source, &row);
            if (!inserted && *row.requestBytes > *entry->second->requestBytes) entry->second = &row;
        }
        const auto& target = row.domain.empty() ? row.destination : row.domain;
        if (!row.uri.empty() && !target.empty()) {
            resources[{row.source, target, row.uri}].push_back(&row);
            if (auto path = uriPath(row.uri); !path.empty()) {
                pathByLine.emplace(row.line, std::move(path));
                paths[{row.source, target}].push_back(&row);
            }
        }
    }

    for (const auto& [source, rows] : hosts) {
        const auto window = countWindow(rows, settings.window);
        emit(result, rateRule, rows, window, window.value, settings.rate);
    }
    for (const auto& [source, rows] : errors) {
        const auto window = countWindow(rows, settings.window);
        emit(result, errorRule, rows, window, window.value, settings.errors);
    }
    if (knownAgents >= static_cast<std::size_t>(settings.agentBaseline)) {
        for (const auto& [key, rows] : agents) {
            emit(result, rareRule, rows, {0, rows.size() - 1, 0}, result.agents.at(key.second),
                 settings.rareAgent, {}, {}, key.second, true);
        }
    }
    for (const auto& [source, row] : largest) {
        emit(result, bodyRule, {row}, {}, *row->requestBytes, settings.largeBody,
             row->domain.empty() ? row->destination : row->domain, row->uri);
    }
    for (const auto& [key, rows] : resources) {
        const auto& [source, target, uri] = key;
        const auto repeated = countWindow(rows, settings.window);
        emit(result, repeatRule, rows, repeated, repeated.value, settings.repeat, target, uri);
        const auto periodic = periodicWindow(rows, settings.window, settings.toleranceMs);
        emit(result, periodicRule, rows, periodic, periodic.value, settings.periodic, target, uri);
    }
    for (const auto& group : paths) {
        const auto& rows = group.second;
        Counts distinct;
        const auto window = strongestWindow(rows, settings.window, [&](std::size_t index, bool add) {
            const auto& path = pathByLine.at(rows[index]->line);
            if (add) ++distinct[path];
            else if (auto it = distinct.find(path); --it->second == 0) distinct.erase(it);
        }, [&](std::size_t) { return distinct.size(); });
        emit(result, pathRule, rows, window, window.value, settings.distinctPaths, group.first.second);
    }
    return result;
}
