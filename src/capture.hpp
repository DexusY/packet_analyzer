#pragma once

#include <atomic>
#include <string>
#include <functional>
#include <cstdint>
#include <stdexcept>

// RAII wrapper around a raw AF_PACKET socket.
class CaptureSocket {
public:
    struct Error : std::runtime_error {
        using std::runtime_error::runtime_error;
    };

    using FrameCallback = std::function<void(const uint8_t*, std::size_t)>;

    explicit CaptureSocket(const std::string& interface);
    ~CaptureSocket();

    CaptureSocket(const CaptureSocket&)            = delete;
    CaptureSocket& operator=(const CaptureSocket&) = delete;

    CaptureSocket(CaptureSocket&& other) noexcept;
    CaptureSocket& operator=(CaptureSocket&& other) noexcept;

    // Reads frames until `running` becomes false, calling `cb` for each one.
    void loop(std::atomic<bool>& running, FrameCallback cb);

    int fd() const { return fd_; }

private:
    int         fd_  = -1;
    std::string iface_;

    void bind_to_interface();
    void set_promiscuous(bool enable);
    void close_socket() noexcept;
};
