#include "syn_flood.hpp"

#include <ctime>
#include <sstream>

void SynFloodDetector::init(const DetectorConfig& cfg)
{
    cfg_ = cfg;
    table_.clear();
}

// We only care about SYN (connection attempt), SYN+ACK (server response),
// and pure ACK (handshake completion). Other packet types are ignored.
std::optional<Alert> SynFloodDetector::feed(const TCPSegment& seg)
{
    if (!cfg_.enabled) return std::nullopt;

    const bool is_syn    = seg.is_syn();
    const bool is_synack = seg.is_syn_ack();
    const bool is_ack    = seg.has(TCPFlags::ACK)
                        && !seg.has(TCPFlags::SYN)
                        && !seg.has(TCPFlags::RST)
                        && !seg.has(TCPFlags::FIN);

    if (!is_syn && !is_synack && !is_ack) return std::nullopt;

    // For SYN+ACK the source is the server being targeted,
    // so we track by src instead of dst.
    EndpointKey key;
    if (is_synack) {
        key = { seg.src_ip, seg.src_port };
    } else {
        key = { seg.dst_ip, seg.dst_port };
    }

    const time_t now = std::time(nullptr);
    auto& entry = table_[key];

    if (entry.window_start == 0) {
        entry.window_start = now;
    }

    // Window expired — reset and start fresh.
    if (now - entry.window_start >= static_cast<time_t>(cfg_.window_seconds)) {
        entry = SynFloodEntry{};
        entry.window_start = now;
    }

    if (is_syn)    ++entry.syn_count;
    if (is_synack) ++entry.synack_count;
    if (is_ack)    ++entry.ack_count;

    return evaluate(key, entry);
}

// Alert when both conditions hold:
//   1. syn_count > threshold  (high volume)
//   2. ack_count / syn_count < completion_ratio  (few handshakes complete)
std::optional<Alert> SynFloodDetector::evaluate(const EndpointKey& key,
                                                  const SynFloodEntry& entry) const
{
    if (entry.syn_count == 0) return std::nullopt;
    if (entry.syn_count < cfg_.threshold) return std::nullopt;

    const float ratio = static_cast<float>(entry.ack_count)
                      / static_cast<float>(entry.syn_count);

    if (ratio >= cfg_.completion_ratio) return std::nullopt;

    AlertLevel level;
    if (entry.syn_count > cfg_.threshold * 10) level = AlertLevel::Critical;
    else if (entry.syn_count > cfg_.threshold * 4) level = AlertLevel::High;
    else level = AlertLevel::Medium;

    std::ostringstream desc;
    desc << "SYN flood detected: "
         << entry.syn_count   << " SYN, "
         << entry.synack_count << " SYN+ACK, "
         << entry.ack_count   << " ACK "
         << "in " << cfg_.window_seconds << "s window "
         << "(completion ratio=" << ratio << ", threshold=" << cfg_.completion_ratio << ")";

    Alert alert;
    alert.level       = level;
    alert.module      = name();
    alert.description = desc.str();
    alert.src_ip      = 0;
    alert.dst_ip      = key.ip;
    alert.dst_port    = key.port;
    return alert;
}

void SynFloodDetector::tick()
{
    expire_stale_entries();
}

void SynFloodDetector::expire_stale_entries()
{
    const time_t now = std::time(nullptr);

    for (auto it = table_.begin(); it != table_.end(); ) {
        const bool expired = (now - it->second.window_start)
                           >= static_cast<time_t>(cfg_.window_seconds) * 2;
        if (expired)
            it = table_.erase(it);
        else
            ++it;
    }
}

void SynFloodDetector::reset()
{
    table_.clear();
}
