#include "DnsAnalysis.h"
#include "EvidenceSnapshot.h"

#include <arpa/inet.h>

#include <algorithm>
#include <map>
#include <regex>
#include <stdexcept>
#include <string_view>

namespace {

std::vector<std::string> split(const std::string& value, char separator) {
    std::vector<std::string> fields;
    std::size_t start = 0;
    for (auto end = value.find(separator); end != std::string::npos; end = value.find(separator, start)) {
        fields.push_back(value.substr(start, end - start));
        start = end + 1;
    }
    fields.push_back(value.substr(start));
    return fields;
}

std::string address(const std::string& value) {
    unsigned char bytes[16];
    char canonical[INET6_ADDRSTRLEN];
    for (const int family : {AF_INET, AF_INET6}) {
        if (inet_pton(family, value.c_str(), bytes) == 1 &&
            inet_ntop(family, bytes, canonical, sizeof(canonical))) return canonical;
    }
    throw std::runtime_error("Invalid originator or responder IP address");
}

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

std::vector<DnsObservation> readDnsSnapshot(const EvidenceSnapshot& snapshot) {
    auto input = snapshot.open();
    std::vector<DnsObservation> records;
    std::map<std::string, std::size_t> columns;
    char vectorSeparator = ',';
    std::string unset = "-", empty = "(empty)";
    std::size_t lineNumber = 0;
    std::string line;
    const std::regex ttlSyntax(R"([0-9]{1,10}(\.[0-9]{1,9})?)");

    while (std::getline(input, line)) {
        ++lineNumber;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        try {
            if (!std::all_of(line.begin(), line.end(), [](unsigned char c) {
                return c == '\t' || (c >= 32 && c <= 126);
            })) throw std::runtime_error("Expected Zeek ASCII text");
            if (line.rfind("#separator ", 0) == 0 && line != "#separator \\x09") {
                throw std::runtime_error("Expected tab-separated Zeek log");
            }
            if (line.rfind("#set_separator\t", 0) == 0) {
                if (line.size() != 16) throw std::runtime_error("Expected single-character Zeek set separator");
                vectorSeparator = line.back();
            }
            if (line.rfind("#unset_field\t", 0) == 0) unset = line.substr(13);
            if (line.rfind("#empty_field\t", 0) == 0) empty = line.substr(13);
            if (line.rfind("#fields\t", 0) == 0) {
                const auto names = split(line.substr(8), '\t');
                columns.clear();
                for (std::size_t i = 0; i < names.size(); ++i) {
                    if (names[i].empty() || !columns.emplace(names[i], i).second) {
                        throw std::runtime_error("Empty or duplicate column");
                    }
                }
                for (const auto* field : {"ts", "id.orig_h", "id.resp_h", "query"}) {
                    if (!columns.count(field)) throw std::runtime_error(std::string("Missing column ") + field);
                }
            }
            if (line.front() == '#') continue;
            if (columns.empty()) throw std::runtime_error("Missing #fields header");
            const auto fields = split(line, '\t');
            if (fields.size() != columns.size()) throw std::runtime_error("Row does not match #fields");
            const auto get = [&](const char* name) -> std::string {
                const auto found = columns.find(name);
                if (found == columns.end()) return {};
                const auto& value = fields[found->second];
                return value == unset || value == empty ? std::string{} : value;
            };
            const auto list = [&](const char* name) {
                const auto value = get(name);
                return value.empty() ? std::vector<std::string>{} : split(value, vectorSeparator);
            };

            DnsObservation record{};
            record.line = lineNumber;
            record.timestamp = get("ts");
            record.time = parseZeekTimestamp(record.timestamp);
            record.source = address(get("id.orig_h"));
            record.resolver = address(get("id.resp_h"));
            record.query = get("query");
            record.domain = normalizedDomain(record.query);
            record.type = get("qtype_name");
            if (record.type.empty()) record.type = codeName(get("qtype"), queryTypes);
            record.response = get("rcode_name");
            if (record.response.empty()) record.response = codeName(get("rcode"), responseCodes);
            if (record.response.empty()) record.response = "NO_RESPONSE_CODE";
            record.answers = list("answers");
            record.ttls = list("TTLs");
            for (auto& ttl : record.ttls) if (ttl == unset) ttl = "-";
            for (const auto& ttl : record.ttls) {
                if (ttl != "-" && !std::regex_match(ttl, ttlSyntax)) {
                    throw std::runtime_error("Invalid TTL");
                }
            }
            records.push_back(std::move(record));
        } catch (const std::invalid_argument& error) {
            throw std::runtime_error("Zeek DNS parse error at line " + std::to_string(lineNumber) + ": " + error.what());
        } catch (const std::runtime_error& error) {
            throw std::runtime_error("Zeek DNS parse error at line " + std::to_string(lineNumber) + ": " + error.what());
        }
    }
    if (columns.empty()) throw std::runtime_error("Zeek DNS log has no #fields header");
    snapshot.verifyConsumed(input);
    return records;
}
