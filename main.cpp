#include "InvestigationRunner.h"

#include <algorithm>
#include <charconv>
#include <initializer_list>
#include <iostream>
#include <limits>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

class UsageError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

using Arguments = std::map<std::string_view, std::string_view>;

void printHelp() {
    std::cout <<
        "Smart Graph Simulation & Network Forensics Engine\n"
        "Offline analysis of network connection logs.\n\n"
        "Usage:\n"
        "  graph --help\n"
        "  graph --version\n"
        "  graph analyze --input <file> --format csv|zeek --port-threshold <integer>\n"
        "                --window <seconds> --output <file.json|file.txt> [--overwrite]\n"
        "  graph analyze --input <dns.log> --format zeek-dns --output <file.json|file.txt> [DNS options]\n"
        "  graph demo [--output-dir <directory>] [--overwrite]\n\n"
        "Analyze options:\n"
        "  --input           CSV or Zeek connection log to capture and analyze\n"
        "  --format          csv, zeek (ASCII conn.log), or zeek-dns (ASCII dns.log)\n"
        "  --port-threshold  Distinct destination ports per directed pair (1-65536)\n"
        "  --window          Positive whole seconds, inclusive of the endpoint\n"
        "  --output          Report path ending in .json or .txt\n"
        "  --overwrite       Allow replacement of an existing regular output file\n\n"
        "DNS options (positive integers, with defaults):\n"
        "  --dns-window 60        Window in seconds for aggregate indicators\n"
        "  --dns-rate 100         Query records per originator\n"
        "  --dns-failures 10      Failure responses per originator\n"
        "  --dns-subdomains 20    Distinct subdomains per originator and suffix\n"
        "  --dns-label-length 18  Minimum DGA-like first-label length\n"
        "  --dns-label-digits 4   Minimum digits in a DGA-like label\n"
        "  --dns-low-ttl 30       Maximum low TTL in seconds\n"
        "  --dns-changing-ips 4   Distinct low-TTL IPs across changing answer sets\n"
        "  --dns-txt 10           TXT query records per originator\n\n"
        "Observation times use UTC. CSV timestamps without an offset are treated as UTC.\n"
        "Zeek timestamps are Unix epoch seconds.\n\n"
        "Demo reads the sample files in data/ and writes both reports and synthetic\n"
        "GeoJSON to data/ unless --output-dir is set.\n"
        "Exit codes: 0 success, 1 analysis or I/O failure, 2 invalid arguments.\n";
}

Arguments parseOptions(
    int argc, char* argv[], std::initializer_list<std::string_view> valueOptions
) {
    Arguments arguments;
    for (int i = 2; i < argc; ++i) {
        const std::string_view option = argv[i];
        const bool flag = option == "--overwrite";
        if (!flag && std::find(valueOptions.begin(), valueOptions.end(), option) == valueOptions.end()) {
            throw UsageError("Unknown option: " + std::string(option));
        }
        if (arguments.count(option) != 0) {
            throw UsageError("Duplicate option: " + std::string(option));
        }
        if (flag) {
            arguments.emplace(option, std::string_view{});
            continue;
        }
        const std::string_view value = i + 1 < argc ? argv[i + 1] : "";
        if (value.empty() || value.substr(0, 2) == "--") {
            throw UsageError("Missing value for " + std::string(option));
        }
        arguments.emplace(option, value);
        ++i;
    }
    return arguments;
}

std::string_view required(const Arguments& arguments, std::string_view option) {
    const auto found = arguments.find(option);
    if (found == arguments.end()) {
        throw UsageError("Missing required option: " + std::string(option));
    }
    return found->second;
}

unsigned int positiveNumber(std::string_view name, std::string_view value, unsigned int maximum) {
    unsigned int number = 0;
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, number);
    if (parsed.ec != std::errc{} || parsed.ptr != end || number == 0 || number > maximum) {
        throw UsageError(std::string(name) + " must be an integer between 1 and " +
                         std::to_string(maximum));
    }
    return number;
}

AnalysisOptions parseAnalyze(int argc, char* argv[]) {
    const auto args = parseOptions(argc, argv, {
        "--input", "--format", "--port-threshold", "--window", "--output",
        "--dns-window", "--dns-rate", "--dns-failures", "--dns-subdomains", "--dns-label-length",
        "--dns-label-digits", "--dns-low-ttl", "--dns-changing-ips", "--dns-txt"
    });
    const auto input = required(args, "--input");
    const auto format = required(args, "--format");
    if (format != "csv" && format != "zeek" && format != "zeek-dns") {
        throw UsageError("Unsupported input format: " + std::string(format) + ". Use csv, zeek, or zeek-dns.");
    }
    const bool isDns = format == "zeek-dns";
    const auto max = std::numeric_limits<int>::max();
    PortScanSettings scan{};
    DnsSettings dns;
    const auto dnsOption = [&](std::string_view key, int& value, int maximum) {
        if (const auto found = args.find(key); found != args.end()) {
            if (!isDns) throw UsageError(std::string(key) + " requires --format zeek-dns");
            value = positiveNumber(key, found->second, maximum);
        }
    };
    dnsOption("--dns-window", dns.window, max);
    dnsOption("--dns-rate", dns.rate, max);
    dnsOption("--dns-failures", dns.failures, max);
    dnsOption("--dns-subdomains", dns.subdomains, max);
    dnsOption("--dns-label-length", dns.labelLength, 63);
    dnsOption("--dns-label-digits", dns.labelDigits, 62);
    dnsOption("--dns-low-ttl", dns.lowTtl, max);
    dnsOption("--dns-changing-ips", dns.changingAddresses, max);
    dnsOption("--dns-txt", dns.txt, max);
    if (isDns) {
        if (args.count("--window") || args.count("--port-threshold")) {
            throw UsageError("Use DNS options instead of port-scan options with --format zeek-dns");
        }
    } else {
        scan.portThreshold = positiveNumber("--port-threshold", required(args, "--port-threshold"), 65536);
        scan.windowSeconds = positiveNumber("--window", required(args, "--window"), max);
    }
    const std::filesystem::path output(required(args, "--output"));
    const auto extension = output.extension();
    if (extension != ".json" && extension != ".txt") {
        throw UsageError("--output must end in .json or .txt");
    }
    return {
        std::filesystem::path(input),
        isDns ? EvidenceFormat::ZeekDns : (format == "csv" ? EvidenceFormat::CSV : EvidenceFormat::Zeek),
        scan, output,
        extension == ".json" ? ReportFormat::JSON : ReportFormat::Text,
        args.count("--overwrite") != 0, dns
    };
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc == 1) {
        printHelp();
        return 0;
    }
    try {
        const std::string_view command = argv[1];
        if ((command == "--help" && argc == 2) ||
            ((command == "analyze" || command == "demo") && argc == 3 &&
             std::string_view(argv[2]) == "--help")) {
            printHelp();
        } else if (command == "--version" && argc == 2) {
            std::cout << "graph " << GRAPH_VERSION << '\n';
        } else if (command == "analyze") {
            InvestigationRunner{}.analyze(parseAnalyze(argc, argv));
        } else if (command == "demo") {
            const auto args = parseOptions(argc, argv, {"--output-dir"});
            const auto directory = args.find("--output-dir");
            InvestigationRunner{}.demo(directory == args.end() ? std::filesystem::path("data")
                                                                : std::filesystem::path(directory->second),
                                       args.count("--overwrite") != 0);
        } else if (command == "--help" || command == "--version") {
            throw UsageError("Unexpected arguments after " + std::string(command));
        } else {
            throw UsageError("Unknown command: " + std::string(command));
        }
    } catch (const UsageError& error) {
        std::cerr << "Usage error: " << error.what() << "\nRun graph --help for usage.\n";
        return 2;
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
