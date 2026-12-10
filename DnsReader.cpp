#include "DnsAnalysis.h"
#include "ZeekTsv.h"

#include <map>
#include <regex>
#include <stdexcept>

namespace {

std::string codeName(const std::string& code, const std::map<std::string, std::string>& names) {
    const auto found = names.find(code);
    return found == names.end() ? code : found->second;
}

const std::map<std::string, std::string> queryTypes = {
    {"1", "A"}, {"2", "NS"}, {"5", "CNAME"}, {"6", "SOA"}, {"12", "PTR"}, {"15", "MX"},
    {"16", "TXT"}, {"28", "AAAA"}, {"33", "SRV"}, {"64", "SVCB"}, {"65", "HTTPS"}
};
const std::map<std::string, std::string> responseCodes = {
    {"0", "NOERROR"}, {"1", "FORMERR"}, {"2", "SERVFAIL"}, {"3", "NXDOMAIN"},
    {"4", "NOTIMP"}, {"5", "REFUSED"}, {"6", "YXDOMAIN"}, {"7", "YXRRSET"},
    {"8", "NXRRSET"}, {"9", "NOTAUTH"}, {"10", "NOTZONE"}
};

std::string normalizedDomain(std::string query) {
    if (query.size() > 1 && query.back() == '.') query.pop_back();
    for (char& character : query) {
        if (character >= 'A' && character <= 'Z') character += 'a' - 'A';
    }
    return query;
}

} // namespace

std::vector<DnsObservation> readDnsSnapshot(const EvidenceSnapshot& snapshot, std::size_t maximumRecords) {
    std::vector<DnsObservation> records;
    const std::regex ttlSyntax(R"([0-9]{1,10}(\.[0-9]{1,9})?)");
    readZeekTsv(snapshot, "DNS", {"ts", "id.orig_h", "id.resp_h", "query"},
        [&](const ZeekTsvRow& row) {
            if (records.size() >= maximumRecords) throw std::runtime_error("Evidence record limit exceeded");
            DnsObservation record{};
            record.line = row.line;
            record.timestamp = row.get("ts");
            record.uid = row.get("uid");
            record.sourcePort = row.port("id.orig_p");
            record.resolverPort = row.port("id.resp_p");
            record.transport = row.get("proto");
            if (const auto rtt = row.get("rtt"); !rtt.empty()) {
                const auto elapsed = parseZeekTimestamp(rtt);
                if (elapsed.seconds < 0) throw std::runtime_error("Invalid DNS rtt");
                record.responseDelay = elapsed;
            }
            record.time = parseZeekTimestamp(record.timestamp);
            record.source = zeekAddress(row.get("id.orig_h"));
            record.resolver = zeekAddress(row.get("id.resp_h"));
            record.query = row.get("query");
            record.domain = normalizedDomain(record.query);
            record.type = row.get("qtype_name");
            if (record.type.empty()) record.type = codeName(row.get("qtype"), queryTypes);
            record.response = row.get("rcode_name");
            if (record.response.empty()) record.response = codeName(row.get("rcode"), responseCodes);
            if (record.response.empty()) record.response = "NO_RESPONSE_CODE";
            record.answers = row.list("answers");
            record.ttls = row.list("TTLs");
            for (auto& ttl : record.ttls) if (ttl == row.unset) ttl = "-";
            for (const auto& ttl : record.ttls) {
                if (ttl != "-" && !std::regex_match(ttl, ttlSyntax)) {
                    throw std::runtime_error("Invalid TTL");
                }
            }
            records.push_back(std::move(record));
        });
    return records;
}
