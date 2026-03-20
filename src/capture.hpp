// capture.hpp - header for the raw socket wrapper
// RAII style so the socket opens in constructor n closes in destructor, no leaks

#pragma once

#include <atomic>
#include <string>
#include <functional>
#include <cstdint>
#include <stdexcept>

class CaptureSocket {
public:
    // custom error type for when socket stuff goes wrong
    struct Error : std::runtime_error {
        using std::runtime_error::runtime_error;
    };

    // callback type - gets called once per raw frame we receive
    using FrameCallback = std::function<void(const uint8_t*, std::size_t)>;

    // opens raw socket on given interface, throws Error if it fails
    explicit CaptureSocket(const std::string& interface);

    ~CaptureSocket();

    // no copying - u cant clone a file descriptor bro
    CaptureSocket(const CaptureSocket&)            = delete;
    CaptureSocket& operator=(const CaptureSocket&) = delete;

    // moving is fine tho - just hand over the fd
    CaptureSocket(CaptureSocket&& other) noexcept;
    CaptureSocket& operator=(CaptureSocket&& other) noexcept;

    // blocks n reads frames forever til running becomes false
    void loop(std::atomic<bool>& running, FrameCallback cb);

    int fd() const { return fd_; }

private:
    int         fd_  = -1;
    std::string iface_;

    void bind_to_interface();
    void set_promiscuous(bool enable);
    void close_socket() noexcept;
};
