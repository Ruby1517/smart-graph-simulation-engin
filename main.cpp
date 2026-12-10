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
        "  graph analyze --input <http.log> --format zeek-http --output <file.json|file.txt> [HTTP options]\n"
        "  graph analyze --input <log> --format zeek-ssl|zeek-x509 --output <file.json|file.txt> [TLS options]\n"
        "  graph correlate --source <conn|dns|http|ssl|x509> <sensor> <capture> <path> [--source ...]\n"
        "                  --output <file.json|file.txt> [--window <seconds>] [--port-threshold <integer>] [--overwrite]\n"
        "  graph demo [--output-dir <directory>] [--overwrite]\n\n"
        "Analyze options:\n"
        "  --input           CSV or Zeek ASCII log to capture and analyze\n"
        "  --format          csv, zeek (conn.log), zeek-dns (dns.log), zeek-http (http.log), zeek-ssl (ssl.log), or zeek-x509 (x509.log)\n"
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
        "HTTP options (positive integers, with defaults):\n"
        "  --http-window 60                 Inclusive UTC window in seconds\n"
        "  --http-rate 100                  HTTP records per originator\n"
        "  --http-errors 10                 HTTP 4xx or 5xx responses per originator\n"
        "  --http-rare-ua 1                 Maximum capture-wide occurrences of a rare User-Agent\n"
        "  --http-ua-base 20                Minimum recorded User-Agents to evaluate rarity\n"
        "  --http-repeat 20                 Repetitions of the same URI\n"
        "  --http-periodic 5                Minimum observations in a periodic run (at least 3)\n"
        "  --http-period-tolerance-ms 100   Tolerance around the initial gap in milliseconds\n"
        "  --http-large-body 1048576        Minimum observed request body bytes\n"
        "  --http-distinct-paths 20         Distinct URI paths per originator and target\n\n"
        "TLS options for zeek-ssl and correlate (defaults):\n"
        "  --tls-window 60  --tls-min-version 12  --tls-validity-grace 0\n"
        "  --tls-validation-failures 1  --tls-reuse-names 5  --tls-failed-sessions 5\n"
        "  --tls-rare-occurrences 1  --tls-baseline 20\n\n"
        "Observation times use UTC. CSV timestamps without an offset are treated as UTC.\n"
        "Zeek timestamps are Unix epoch seconds.\n\n"
        "Demo reads the sample files in data/ and writes both reports and synthetic\n"
        "GeoJSON to data/ unless --output-dir is set.\n"
        "Exit codes: 0 success, 1 analysis or I/O failure, 2 invalid arguments.\n";
}

const std::map<std::string_view, unsigned TlsSettings::*> tlsOptions{
    {"--tls-window", &TlsSettings::window}, {"--tls-min-version", &TlsSettings::minimumVersion},
    {"--tls-validity-grace", &TlsSettings::validityGrace}, {"--tls-validation-failures", &TlsSettings::validationFailures},
    {"--tls-reuse-names", &TlsSettings::reuseNames}, {"--tls-failed-sessions", &TlsSettings::failedSessions},
    {"--tls-rare-occurrences", &TlsSettings::rareOccurrences}, {"--tls-baseline", &TlsSettings::baseline},
};

Arguments parseOptions(
    int argc, char* argv[], std::initializer_list<std::string_view> valueOptions
) {
    Arguments arguments;
    for (int i = 2; i < argc; ++i) {
        const std::string_view option = argv[i];
        const bool flag = option == "--overwrite";
        if (!flag && std::find(valueOptions.begin(), valueOptions.end(), option) == valueOptions.end() &&
            !(std::string_view(argv[1]) == "analyze" && tlsOptions.count(option))) {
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

void readTlsOptions(const Arguments& args, TlsSettings& settings, bool applicable) {
    for (const auto& [name, member] : tlsOptions) {
        const auto it = args.find(name);
        if (it == args.end()) continue;
        if (!applicable) throw UsageError(std::string(name) + " requires TLS session evidence");
        if (member == &TlsSettings::validityGrace && it->second == "0") continue;
        const auto value = positiveNumber(name, it->second, std::numeric_limits<int>::max());
        if (member == &TlsSettings::minimumVersion && (value < 10 || value > 13)) {
            throw UsageError("--tls-min-version must be 10, 11, 12, or 13");
        }
        settings.*member = value;
    }
}

AnalysisOptions parseAnalyze(int argc, char* argv[]) {
    const auto args = parseOptions(argc, argv, {
        "--input", "--format", "--port-threshold", "--window", "--output",
        "--dns-window", "--dns-rate", "--dns-failures", "--dns-subdomains", "--dns-label-length",
        "--dns-label-digits", "--dns-low-ttl", "--dns-changing-ips", "--dns-txt",
        "--http-window", "--http-rate", "--http-errors", "--http-rare-ua", "--http-ua-base",
        "--http-repeat", "--http-periodic", "--http-period-tolerance-ms", "--http-large-body", "--http-distinct-paths"
    });
    const auto input = required(args, "--input");
    const auto format = required(args, "--format");
    if (format != "csv" && format != "zeek" && format != "zeek-dns" && format != "zeek-http" && format != "zeek-ssl" && format != "zeek-x509") {
        throw UsageError("Unsupported input format: " + std::string(format) + ". Use csv, zeek, zeek-dns, zeek-http, zeek-ssl, or zeek-x509.");
    }
    const bool isDns = format == "zeek-dns";
    const bool isHttp = format == "zeek-http";
    const bool isTls = format == "zeek-ssl";
    const bool isX509 = format == "zeek-x509";
    TlsSettings tls;
    readTlsOptions(args, tls, isTls);
    const auto max = std::numeric_limits<int>::max();
    PortScanSettings scan{};
    DnsSettings dns;
    HttpSettings http;
    const auto protocolOption = [&](std::string_view key, int& value, int maximum, std::string_view expected) {
        if (const auto found = args.find(key); found != args.end()) {
            if (format != expected) throw UsageError(std::string(key) + " requires --format " + std::string(expected));
            value = positiveNumber(key, found->second, maximum);
        }
    };
    const auto dnsOption = [&](std::string_view key, int& value, int maximum) {
        protocolOption(key, value, maximum, "zeek-dns");
    };
    const auto httpOption = [&](std::string_view key, int& value) {
        protocolOption(key, value, max, "zeek-http");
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
    httpOption("--http-window", http.window);
    httpOption("--http-rate", http.rate);
    httpOption("--http-errors", http.errors);
    httpOption("--http-rare-ua", http.rareAgent);
    httpOption("--http-ua-base", http.agentBaseline);
    httpOption("--http-repeat", http.repeat);
    httpOption("--http-periodic", http.periodic);
    httpOption("--http-period-tolerance-ms", http.toleranceMs);
    httpOption("--http-large-body", http.largeBody);
    httpOption("--http-distinct-paths", http.distinctPaths);
    if (http.periodic < 3) throw UsageError("--http-periodic must be at least 3");
    if (isDns || isHttp || isTls || isX509) {
        if (args.count("--window") || args.count("--port-threshold")) {
            throw UsageError("Use protocol-specific options instead of port-scan options with --format " + std::string(format));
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
        isDns ? EvidenceFormat::ZeekDns : isHttp ? EvidenceFormat::ZeekHttp :
            isTls ? EvidenceFormat::ZeekTls : isX509 ? EvidenceFormat::ZeekX509 :
            (format == "csv" ? EvidenceFormat::CSV : EvidenceFormat::Zeek),
        scan, output,
        extension == ".json" ? ReportFormat::JSON : ReportFormat::Text,
        args.count("--overwrite") != 0, dns, http, tls
    };
}

CorrelationOptions parseCorrelation(int argc, char* argv[]) {
    CorrelationOptions result;
    Arguments options;
    constexpr auto max = std::numeric_limits<int>::max();
    for (int i = 2; i < argc;) {
        const std::string_view option = argv[i++];
        if (option == "--source") {
            if (argc - i < 4 || result.sources.size() >= maxCorrelationSources) {
                throw UsageError("Provide each source as format, sensor, capture, and path (up to nine files)");
            }
            const std::string_view format = argv[i++];
            const std::string sensor = argv[i++];
            const std::string capture = argv[i++];
            const std::filesystem::path path = argv[i++];
            if (!validCaptureIdentifier(sensor) || !validCaptureIdentifier(capture) || path.empty() ||
                path.string().rfind("--", 0) == 0) {
                throw UsageError("Invalid source sensor, capture, or path");
            }
            static const std::map<std::string_view, CorrelationFormat> formats{
                {"conn", CorrelationFormat::Connection}, {"dns", CorrelationFormat::Dns}, {"http", CorrelationFormat::Http},
                {"ssl", CorrelationFormat::Tls}, {"x509", CorrelationFormat::X509},
            };
            const auto type = formats.find(format);
            if (type == formats.end()) throw UsageError("Source format must be conn, dns, http, ssl, or x509");
            result.sources.push_back({type->second, sensor, capture, path});
            continue;
        }
        if (option != "--overwrite" && option != "--output" && option != "--window" && option != "--port-threshold" && !tlsOptions.count(option)) {
            throw UsageError("Unknown correlation option: " + std::string(option));
        }
        std::string_view value;
        if (option != "--overwrite") {
            if (i == argc || std::string_view(argv[i]).rfind("--", 0) == 0) {
                throw UsageError("Missing value for " + std::string(option));
            }
            value = argv[i++];
        }
        if (!options.emplace(option, value).second) throw UsageError("Duplicate option: " + std::string(option));
    }
    if (result.sources.size() < 2) throw UsageError("Supply at least two sources");
    result.output = required(options, "--output");
    const auto extension = result.output.extension();
    if (extension != ".json" && extension != ".txt") throw UsageError("--output must end in .json or .txt");
    result.reportFormat = extension == ".json" ? ReportFormat::JSON : ReportFormat::Text;
    if (options.count("--window")) result.window = positiveNumber("--window", options.at("--window"), max);
    result.scanSettings.windowSeconds = result.window;
    result.tlsSettings.window = result.window;
    readTlsOptions(options, result.tlsSettings, std::any_of(result.sources.begin(), result.sources.end(),
        [](const auto& source) { return source.format == CorrelationFormat::Tls; }));
    if (options.count("--port-threshold")) {
        result.scanSettings.portThreshold = positiveNumber("--port-threshold", options.at("--port-threshold"), 65536);
    }
    result.overwrite = options.count("--overwrite") != 0;
    return result;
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
            ((command == "analyze" || command == "demo" || command == "correlate") && argc == 3 &&
             std::string_view(argv[2]) == "--help")) {
            printHelp();
        } else if (command == "--version" && argc == 2) {
            std::cout << "graph " << GRAPH_VERSION << '\n';
        } else if (command == "analyze") {
            InvestigationRunner{}.analyze(parseAnalyze(argc, argv));
        } else if (command == "correlate") {
            InvestigationRunner{}.analyzeCorrelated(parseCorrelation(argc, argv));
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
