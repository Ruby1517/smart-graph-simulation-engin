#include "ZeekTsv.h"
#include "EvidenceSnapshot.h"

#include <arpa/inet.h>

#include <algorithm>
#include <charconv>
#include <stdexcept>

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

} // namespace

std::string zeekAddress(const std::string& value) {
    unsigned char bytes[16];
    char canonical[INET6_ADDRSTRLEN];
    for (const int family : {AF_INET, AF_INET6}) {
        if (inet_pton(family, value.c_str(), bytes) == 1 &&
            inet_ntop(family, bytes, canonical, sizeof(canonical))) return canonical;
    }
    throw std::runtime_error("Invalid originator or responder IP address");
}

std::string ZeekTsvRow::get(const char* name) const {
    const auto found = columns.find(name);
    if (found == columns.end()) return {};
    const auto& value = fields[found->second];
    return value == unset || value == empty ? std::string{} : value;
}

std::optional<unsigned> ZeekTsvRow::port(const char* name) const {
    const auto value = get(name);
    if (value.empty()) return {};
    unsigned parsed{};
    const auto end = value.data() + value.size();
    const auto result = std::from_chars(value.data(), end, parsed);
    if (result.ec != std::errc{} || result.ptr != end || parsed > 65535) {
        throw std::runtime_error(std::string("Invalid numeric field ") + name);
    }
    return parsed;
}

std::vector<std::string> ZeekTsvRow::list(const char* name) const {
    const auto value = get(name);
    return value.empty() ? std::vector<std::string>{} : split(value, vectorSeparator);
}

void readZeekTsv(const EvidenceSnapshot& snapshot, const char* protocol,
                 std::initializer_list<const char*> required,
                 const std::function<void(const ZeekTsvRow&)>& consume,
                 const std::function<void(const std::map<std::string, std::size_t>&)>& checkHeader) {
    auto input = snapshot.open();
    std::map<std::string, std::size_t> columns;
    char vectorSeparator = ',';
    std::string unset = "-", empty = "(empty)";
    std::size_t lineNumber = 0;
    std::string line;
    const auto prefix = std::string("Zeek ") + protocol;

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
                for (const auto* field : required) {
                    if (!columns.count(field)) throw std::runtime_error(std::string("Missing column ") + field);
                }
                if (checkHeader) checkHeader(columns);
            }
            if (line.front() == '#') continue;
            if (columns.empty()) throw std::runtime_error("Missing #fields header");
            const auto fields = split(line, '\t');
            if (fields.size() != columns.size()) throw std::runtime_error("Row does not match #fields");
            consume({lineNumber, columns, fields, unset, empty, vectorSeparator});
        } catch (const std::invalid_argument& error) {
            throw std::runtime_error(prefix + " parse error at line " + std::to_string(lineNumber) + ": " + error.what());
        } catch (const std::runtime_error& error) {
            throw std::runtime_error(prefix + " parse error at line " + std::to_string(lineNumber) + ": " + error.what());
        }
    }
    if (columns.empty()) throw std::runtime_error(prefix + " log has no #fields header");
    snapshot.verifyConsumed(input);
}
