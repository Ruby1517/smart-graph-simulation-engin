#include "CorrelationEngine.h"

#include <algorithm>
#include <cassert>
#include <string>
#include <tuple>
#include <vector>

int main() {
    using Format = CorrelationFormat;
    const std::vector<CorrelationSource> sources{
        {Format::Connection, "sensor-a", "capture-1", "conn.log"},
        {Format::Http, "sensor-a", "capture-1", "http.log"},
        {Format::Connection, "sensor-b", "capture-1", "other-conn.log"},
        {Format::Http, "sensor-a", "capture-2", "other-http.log"},
        {Format::Dns, "sensor-a", "capture-1", "dns.log"},
    };
    const auto event = [](std::size_t source, std::size_t line, const char* type, const char* uid, UtcInstant time) {
        CorrelationEvent row;
        row.source = source;
        row.line = line;
        row.type = type;
        row.uid = uid;
        row.time = time;
        row.origin = "192.0.2.1";
        row.responder = "198.51.100.1";
        row.originPort = 50000;
        row.responderPort = 80;
        return row;
    };
    auto dns = event(4, 5, "dns_query", "", {1, 0});
    dns.responder = "192.0.2.53";
    dns.answerTime = UtcInstant{2, 0};
    dns.domain = "demo.example.test";
    dns.detail = "NOERROR";
    dns.answers = {"198.51.100.1"};
    dns.ttls = {"2.000000001"};
    auto conflict = event(1, 10, "http_request", "shared", {5, 0});
    conflict.originPort = 60000;
    std::vector<CorrelationEvent> rows{
        event(1, 9, "http_request", "shared", {4, 0}), event(2, 7, "connection", "shared", {4, 1}),
        event(0, 8, "connection", "shared", {4, 1}), event(1, 7, "http_request", "shared", {4, 1}),
        event(3, 7, "http_request", "shared", {4, 1}), conflict,
        event(0, 10, "connection", "past-ttl", {4, 2}), event(0, 12, "connection", "pre-response", {1, 1}),
        dns,
    };
    // A dense endpoint group still emits a bounded sample with the full candidate count.
    for (std::size_t i = 0; i < 15; ++i) rows.push_back(event(0, 20 + i, "connection", "", {100, 0}));
    rows.push_back(event(1, 25, "http_request", "", {101, 0}));
    const auto result = correlate(std::move(rows), sources, 5);
    const auto find = [&](std::size_t source, std::size_t line, const char* method) -> const CorrelationLink* {
        const auto it = std::find_if(result.links.begin(), result.links.end(), [&](const auto& link) {
            return result.events[link.anchor].source == source && result.events[link.anchor].line == line &&
                   link.method == method;
        });
        return it == result.links.end() ? nullptr : &*it;
    };
    const auto* first = find(1, 7, "sensor_capture_uid");
    const auto* second = find(1, 9, "sensor_capture_uid");
    assert(first && second && first->confidence == "exact" && first->candidates == second->candidates);
    assert(result.events[first->candidates[0]].source == 0);
    assert(find(3, 7, "no_connection_candidate")->confidence == "unmatched");
    assert(find(1, 10, "uid_conflict")->confidence == "ambiguous");
    assert(find(0, 8, "dns_answer_ttl")->confidence == "inferred");
    assert(!find(0, 10, "dns_answer_ttl") && !find(0, 12, "dns_answer_ttl"));
    const auto* temporal = find(1, 25, "endpoint_time_window");
    assert(temporal && temporal->confidence == "ambiguous" && temporal->candidateCount == 15);
    assert(temporal->candidates.size() == maxCorrelationCandidates);
    const auto sorted = [](const auto& a, const auto& b) {
        return std::tie(a.time, a.source, a.line, a.type) < std::tie(b.time, b.source, b.line, b.type);
    };
    assert(std::is_sorted(result.events.begin(), result.events.end(), sorted));
}
