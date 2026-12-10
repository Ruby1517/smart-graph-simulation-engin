#include "CorrelationEngine.h"
#include "ObservationWindow.h"
#include "ZeekTsv.h"

#include <algorithm>
#include <queue>
#include <set>
#include <stdexcept>
#include <string_view>
#include <tuple>
#include <unordered_map>

namespace {
using Ids = std::vector<std::size_t>;
using Index = std::unordered_map<std::string, Ids>;

bool dns(const CorrelationEvent& event) { return event.type == "dns_query"; }
bool protocolObservation(const CorrelationEvent& event) {
    return dns(event) || event.type == "http_request" || event.type == "tls_session";
}

std::string key(const std::string& scope, std::string_view a, std::string_view b = {}) {
    return scope + '\0' + std::string(a) + '\0' + std::string(b);
}

bool compatible(const CorrelationEvent& observation, const CorrelationEvent& connection) {
    return (!observation.origin.empty() || !observation.responder.empty()) &&
           (observation.origin.empty() || observation.origin == connection.origin) &&
           (observation.responder.empty() || observation.responder == connection.responder) &&
           (!observation.originPort || observation.originPort == connection.originPort) &&
           (!observation.responderPort || observation.responderPort == connection.responderPort) &&
           (observation.transport.empty() || observation.transport == connection.transport);
}

void add(CorrelationResult& result, std::size_t anchor, const char* method, const char* confidence,
         const char* limitation, Ids candidates, std::size_t count) {
    if (candidates.size() > maxCorrelationCandidates) candidates.resize(maxCorrelationCandidates);
    result.links.push_back({anchor, method, confidence, limitation, std::move(candidates), count});
}

struct Answer {
    std::size_t event;
    UtcInstant observed, expiry;
};

UtcInstant expiry(UtcInstant time, UtcInstant ttl, int window) {
    if (ttl.seconds >= window) return {time.seconds + window, time.nanoseconds};
    const auto nanos = static_cast<std::int64_t>(time.nanoseconds) + ttl.nanoseconds;
    return {time.seconds + ttl.seconds + nanos / 1000000000, static_cast<std::int32_t>(nanos % 1000000000)};
}

struct DnsGroup {
    Ids connections;
    std::vector<Answer> answers;
};

} // namespace

const char* correlationFormatName(CorrelationFormat format) {
    if (format == CorrelationFormat::Dns) return "dns";
    if (format == CorrelationFormat::Http) return "http";
    if (format == CorrelationFormat::Tls) return "ssl";
    if (format == CorrelationFormat::X509) return "x509";
    return "conn";
}

bool validCaptureIdentifier(const std::string& value) {
    return !value.empty() && value.size() <= 64 && std::all_of(value.begin(), value.end(), [](unsigned char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
               (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
    });
}

CorrelationResult correlate(std::vector<CorrelationEvent> events,
                            std::vector<CorrelationSource> sources, int window) {
    if (window < 1) throw std::invalid_argument("Correlation window must be positive");
    std::stable_sort(events.begin(), events.end(), [](const auto& a, const auto& b) {
        return std::tie(a.time, a.source, a.line, a.type) < std::tie(b.time, b.source, b.line, b.type);
    });
    CorrelationResult result{window, std::move(sources), std::move(events), {}, {}};
    const auto& rows = result.events;
    std::vector<std::string> scopes;
    for (const auto& source : result.sources) scopes.push_back(key(source.sensor, source.capture));
    Index uidLists, endpoints;
    std::unordered_map<std::string, DnsGroup> groups;
    for (std::size_t id = 0; id < rows.size(); ++id) {
        const auto& row = rows[id];
        const auto& scope = scopes.at(row.source);
        if (row.type == "connection") {
            if (!row.uid.empty()) uidLists[key(scope, row.uid)].push_back(id);
            const auto endpointKey = key(scope, row.origin, row.responder);
            endpoints[endpointKey].push_back(id);
            groups[endpointKey].connections.push_back(id);
        }
    }

    // Index duplicate UIDs by each endpoint mask actually used by observations.
    Index connectionSignatures;
    const auto endpointSignature = [](const CorrelationEvent& row, unsigned mask) {
        return key(key(mask & 16 ? "" : row.origin, mask & 1 ? row.responder : "", mask & 2 ? row.transport : ""),
                   mask & 4 ? std::to_string(row.originPort.value_or(0)) : "",
                   mask & 8 ? std::to_string(row.responderPort.value_or(0)) : "");
    };
    // A mask is built lazily only when the capture uses it.
    std::set<unsigned> neededMasks;
    for (const auto& row : rows) {
        if (!protocolObservation(row) || row.uid.empty()) continue;
        neededMasks.insert((row.responder.empty() ? 0u : 1u) | (row.transport.empty() ? 0u : 2u) |
                           (row.originPort ? 4u : 0u) | (row.responderPort ? 8u : 0u) | (row.origin.empty() ? 16u : 0u));
    }
    std::size_t duplicateUidGroups = 0;
    for (const auto& entry : uidLists) {
        if (entry.second.size() < 2) continue;
        ++duplicateUidGroups;
        for (const auto id : entry.second) {
            for (const auto mask : neededMasks) {
                connectionSignatures[key(entry.first, std::to_string(mask), endpointSignature(rows[id], mask))].push_back(id);
            }
        }
    }

    for (std::size_t id = 0; id < rows.size(); ++id) {
        const auto& row = rows[id];
        if (!protocolObservation(row)) continue;
        const auto& scope = scopes.at(row.source);
        const auto uidKey = key(scope, row.uid);
        auto uid = row.uid.empty() ? uidLists.end() : uidLists.find(uidKey);
        if (uid != uidLists.end()) {
            const Ids* matches = &uid->second;
            if (matches->size() == 1) {
                if (!compatible(row, rows[matches->front()])) matches = nullptr;
            } else {
                const unsigned mask = (row.responder.empty() ? 0u : 1u) | (row.transport.empty() ? 0u : 2u) |
                                      (row.originPort ? 4u : 0u) | (row.responderPort ? 8u : 0u) | (row.origin.empty() ? 16u : 0u);
                const auto found = connectionSignatures.find(key(uidKey, std::to_string(mask), endpointSignature(row, mask)));
                matches = found == connectionSignatures.end() ? nullptr : &found->second;
            }
            if (matches && matches->size() == 1 && compatible(row, rows[matches->front()])) {
                add(result, id, "sensor_capture_uid", "exact",
                    "Scoped UID and available directed endpoints agree. The association identifies a logged connection, not causation.",
                    {matches->front()}, 1);
            } else {
                const auto& candidates = matches ? *matches : uid->second;
                add(result, id, "uid_conflict", "ambiguous",
                    "The scoped UID has conflicting or unavailable host information, or multiple compatible connection records. Duplicates are retained.",
                    Ids(candidates.begin(), candidates.begin() + std::min(candidates.size(), maxCorrelationCandidates)),
                    candidates.size());
            }
        } else {
            const auto found = endpoints.find(key(scope, row.origin, row.responder));
            Ids candidates;
            std::size_t count = 0;
            if (!row.responder.empty() && found != endpoints.end()) {
                const auto& ids = found->second;
                const UtcInstant low{row.time.seconds - window, row.time.nanoseconds};
                const UtcInstant high{row.time.seconds + window, row.time.nanoseconds};
                const auto first = std::lower_bound(ids.begin(), ids.end(), low, [&](auto i, auto t) { return rows[i].time < t; });
                const auto last = std::upper_bound(first, ids.end(), high, [&](auto t, auto i) { return t < rows[i].time; });
                count = static_cast<std::size_t>(last - first);
                candidates.assign(first, first + std::min(count, maxCorrelationCandidates));
            }
            if (count) add(result, id, "endpoint_time_window", "ambiguous",
                           "Same scoped directed IP pair within the UTC window. Ports and UID are not asserted by this method.",
                           std::move(candidates), count);
            else add(result, id, "no_connection_candidate", "unmatched",
                     "No scoped UID or directed endpoint-time candidate was visible in the supplied connection logs.", {}, 0);
        }

        if (!dns(row) || row.detail != "NOERROR" || row.domain.empty() || row.answers.size() != row.ttls.size()) continue;
        const auto observed = row.answerTime.value_or(row.time);
        std::unordered_map<DnsGroup*, UtcInstant> expiryByGroup;
        for (std::size_t i = 0; i < row.answers.size(); ++i) {
            if (row.ttls[i] == "-" || row.ttls[i].empty()) continue;
            std::string address;
            try { address = zeekAddress(row.answers[i]); }
            catch (const std::runtime_error&) { continue; } // Non-address answers are valid DNS evidence.
            const auto group = groups.find(key(scope, row.origin, address));
            if (group == groups.end()) continue;
            const auto ttl = parseZeekTimestamp(row.ttls[i]);
            if (ttl == UtcInstant{0, 0}) continue;
            const auto until = expiry(observed, ttl, window);
            const auto [entry, inserted] = expiryByGroup.emplace(&group->second, until);
            if (!inserted && until < entry->second) entry->second = until;
        }
        for (const auto& entry : expiryByGroup) entry.first->answers.push_back({id, observed, entry.second});
    }

    // Sweep per scope/client/answer. The active set lets dense DNS traffic retain candidate counts
    // without enumerating every possible DNS-to-connection pair.
    for (auto& entry : groups) {
        auto& group = entry.second;
        std::sort(group.answers.begin(), group.answers.end(), [](const auto& a, const auto& b) {
            return std::tie(a.observed, a.event) < std::tie(b.observed, b.event);
        });
        auto compare = [](const Answer& a, const Answer& b) { return b.expiry < a.expiry; };
        std::priority_queue<Answer, std::vector<Answer>, decltype(compare)> expires(compare);
        std::set<std::size_t> active;
        std::size_t next = 0;
        for (const auto id : group.connections) {
            const auto time = rows[id].time;
            while (next < group.answers.size() && group.answers[next].observed < time) {
                expires.push(group.answers[next]);
                active.insert(group.answers[next++].event);
            }
            while (!expires.empty() && expires.top().expiry < time) {
                active.erase(expires.top().event);
                expires.pop();
            }
            if (active.empty()) continue;
            Ids samples;
            for (auto it = active.rbegin(); it != active.rend() && samples.size() < maxCorrelationCandidates; ++it) {
                samples.push_back(*it);
            }
            add(result, id, "dns_answer_ttl", active.size() == 1 ? "inferred" : "ambiguous",
                "Same scoped client and destination as a prior logged DNS IP answer. TTL starts at query time plus RTT where available, otherwise query time is a proxy. Caching and capture gaps limit attribution.",
                std::move(samples), active.size());
        }
    }
    if (duplicateUidGroups) {
        result.warnings.push_back(std::to_string(duplicateUidGroups) +
            " scoped UIDs occur in multiple connection rows. Endpoint information is used to disambiguate when possible.");
    }
    std::sort(result.links.begin(), result.links.end(), [](const auto& a, const auto& b) {
        return std::tie(a.anchor, a.method) < std::tie(b.anchor, b.method);
    });
    return result;
}
