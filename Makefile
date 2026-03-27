CC       := gcc
CFLAGS   := -std=c99 -D_DEFAULT_SOURCE -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wpedantic -O2
TARGET   := tcpwatch

SRCS     := src/main.c src/parser.c src/capture_impl.c src/attacker_profile.c \
            src/config_parser.c \
            modules/detector.c modules/syn_flood/syn_flood.c \
            modules/port_scan/port_scan.c \
            modules/fin_scan/fin_scan.c \
            modules/xmas_scan/xmas_scan.c \
            modules/ack_scan/ack_scan.c \
            modules/synack_flood/synack_flood.c \
            modules/ack_flood/ack_flood.c \
            modules/rst_injection/rst_injection.c \
            modules/fin_injection/fin_injection.c \
            modules/session_hijack/session_hijack.c \
            modules/sockstress/sockstress.c
OBJS     := $(SRCS:.c=.o)

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(TARGET)
