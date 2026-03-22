#include "capture.hpp"
#include "parser.hpp"
#include "../modules/detector.hpp"
#include "../modules/syn_flood/syn_flood.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <vector>
#include <getopt.h>

static std::atomic<bool> g_running{true};

static void signal_handler(int /*sig*/) noexcept
{
    g_running.store(false, std::memory_order_relaxed);
}

static void install_signal_handlers()
{
    struct sigaction sa{};
    sa.sa_handler = signal_handler;
    ::sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;

    ::sigaction(SIGINT,  &sa, nullptr);
    ::sigaction(SIGTERM, &sa, nullptr);
}

// Register all detection modules here.
static std::vector<std::unique_ptr<IDetector>> build_detectors()
{
    std::vector<std::unique_ptr<IDetector>> detectors;

    {
        DetectorConfig cfg;
        cfg.threshold        = 200;
        cfg.window_seconds   = 1;
        cfg.completion_ratio = 0.2f;
        auto d = std::make_unique<SynFloodDetector>();
        d->init(cfg);
        detectors.push_back(std::move(d));
    }

    return detectors;
}

struct Config {
    std::string interface = "eno1";
    bool        verbose   = false;
};

static void print_usage(const char* prog)
{
    std::cout
        << "Usage: " << prog << " [OPTIONS]\n"
        << "\n"
        << "Options:\n"
        << "  -i, --interface <name>   Network interface to capture on (default: eth0)\n"
        << "  -v, --verbose            Print every TCP segment (not just anomalies)\n"
        << "  -h, --help               Show this message\n";
}

static Config parse_args(int argc, char* argv[])
{
    Config cfg;

    static const option long_opts[] = {
        {"interface", required_argument, nullptr, 'i'},
        {"verbose",   no_argument,       nullptr, 'v'},
        {"help",      no_argument,       nullptr, 'h'},
        {nullptr,     0,                 nullptr,  0 }
    };

    int opt;
    while ((opt = ::getopt_long(argc, argv, "i:vh", long_opts, nullptr)) != -1) {
        switch (opt) {
            case 'i': cfg.interface = ::optarg; break;
            case 'v': cfg.verbose   = true;     break;
            case 'h':
                print_usage(argv[0]);
                std::exit(EXIT_SUCCESS);
            default:
                print_usage(argv[0]);
                std::exit(EXIT_FAILURE);
        }
    }

    return cfg;
}

static void on_frame(const uint8_t* data, std::size_t len, bool verbose,
                     std::vector<std::unique_ptr<IDetector>>& detectors)
{
    auto seg = Parser::parse(data, len);
    if (!seg) return;

    for (auto& det : detectors) {
        if (auto alert = det->feed(*seg)) {
            std::cout
                << "[ALERT] [" << alert_level_str(alert->level) << "] "
                << '[' << alert->module << "] "
                << alert->description
                << "  dst=" << Parser::ip_to_str(alert->dst_ip)
                << ':' << alert->dst_port
                << '\n';
        }
    }

    if (!verbose) return;

    std::cout
        << Parser::ip_to_str(seg->src_ip) << ':' << seg->src_port
        << " → "
        << Parser::ip_to_str(seg->dst_ip) << ':' << seg->dst_port
        << "  [" << Parser::flags_to_str(seg->flags) << ']'
        << "  seq=" << seg->seq_num
        << "  ack=" << seg->ack_num
        << "  win=" << seg->window_size
        << "  len=" << seg->payload_len
        << '\n';
}

int main(int argc, char* argv[])
{
    const Config cfg = parse_args(argc, argv);

    install_signal_handlers();

    std::cout << "[tcpwatch] starting on interface: " << cfg.interface << '\n';
    std::cout << "[tcpwatch] press Ctrl+C to stop\n";

    auto detectors = build_detectors();

    try {
        CaptureSocket cap(cfg.interface);

        auto last_tick = std::chrono::steady_clock::now();

        cap.loop(g_running, [&](const uint8_t* data, std::size_t len) {
            on_frame(data, len, cfg.verbose, detectors);

            // Tick detectors once per second to expire stale state.
            const auto now = std::chrono::steady_clock::now();
            if (now - last_tick >= std::chrono::seconds(1)) {
                for (auto& det : detectors) det->tick();
                last_tick = now;
            }
        });

    } catch (const CaptureSocket::Error& e) {
        std::cerr << "[error] " << e.what() << '\n';
        return EXIT_FAILURE;
    }

    std::cout << "\n[tcpwatch] stopped cleanly\n";
    return EXIT_SUCCESS;
}
