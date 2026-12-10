#include "HttpAnalysis.h"
#include "ZeekTsv.h"

#include <charconv>
#include <limits>
#include <stdexcept>

namespace {

template <typename Number>
std::optional<Number> number(const ZeekTsvRow& row, const char* field, Number minimum, Number maximum) {
    const auto text = row.get(field);
    if (text.empty()) return {};
    Number parsed{};
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, parsed);
    if (result.ec != std::errc{} || result.ptr != end || parsed < minimum || parsed > maximum) {
        throw std::runtime_error(std::string("Invalid numeric field ") + field);
    }
    return parsed;
}

std::string domainFromHost(std::string host) {
    const auto port = host.rfind(':');
    if (port != std::string::npos && port + 1 < host.size() &&
        (host.find(':') == port || (port > 0 && host[port - 1] == ']')) &&
        host.find_first_not_of("0123456789", port + 1) == std::string::npos) {
        host.resize(port);
    }
    if (host.size() > 1 && host.back() == '.') host.pop_back();
    for (char& c : host) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return host;
}

} // namespace

std::vector<HttpObservation> readHttpSnapshot(const EvidenceSnapshot& snapshot, std::size_t maximumRecords) {
    std::vector<HttpObservation> records;
    readZeekTsv(snapshot, "HTTP", {"ts", "id.orig_h"}, [&](const ZeekTsvRow& row) {
        if (records.size() >= maximumRecords) throw std::runtime_error("Evidence record limit exceeded");
        HttpObservation item{};
        item.line = row.line;
        item.timestamp = row.get("ts");
        item.time = parseZeekTimestamp(item.timestamp);
        item.uid = row.get("uid");
        item.source = zeekAddress(row.get("id.orig_h"));
        if (const auto destination = row.get("id.resp_h"); !destination.empty()) {
            item.destination = zeekAddress(destination);
        }
        item.sourcePort = row.port("id.orig_p");
        item.destinationPort = row.port("id.resp_p");
        item.method = row.get("method");
        item.host = row.get("host");
        item.domain = domainFromHost(item.host);
        item.uri = row.get("uri");
        item.referrer = row.get("referrer");
        item.userAgent = row.get("user_agent");
        item.status = number(row, "status_code", 100u, 599u);
        item.requestBytes = number<std::uint64_t>(row, "request_body_len", 0, std::numeric_limits<std::uint64_t>::max());
        item.responseBytes = number<std::uint64_t>(row, "response_body_len", 0, std::numeric_limits<std::uint64_t>::max());
        item.requestMime = row.list("orig_mime_types");
        item.responseMime = row.list("resp_mime_types");
        records.push_back(std::move(item));
    }, [](const auto& columns) {
        if (!columns.count("method") && !columns.count("uri")) {
            throw std::runtime_error("Expected method or uri column in an HTTP log");
        }
    });
    return records;
}
