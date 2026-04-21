CC       := gcc
CFLAGS   := -std=c99 -D_DEFAULT_SOURCE -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wpedantic -O2 \
            $(shell mysql_config --cflags 2>/dev/null)
LDFLAGS  := -lpthread $(shell mysql_config --libs 2>/dev/null || echo -lmysqlclient)
TARGET   := tcpwatch

# Optional: enable pcap replay mode with: make PCAP=1
PCAP     ?= 0
ifeq ($(PCAP),1)
CFLAGS  += -DHAVE_PCAP
LDFLAGS += -lpcap
endif

SRCS     := src/main.c src/parser.c src/capture_impl.c src/capture_pcap.c \
            src/attacker_profile.c \
            src/config_parser.c src/db_logger.c src/ring_buffer.c src/worker_pool.c \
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
            modules/sockstress/sockstress.c \
            modules/udp_flood/udp_flood.c \
            modules/udp_port_scan/udp_port_scan.c \
            modules/dns_amplification/dns_amplification.c \
            modules/ntp_amplification/ntp_amplification.c \
            modules/ssdp_reflection/ssdp_reflection.c \
            modules/memcached_amplification/memcached_amplification.c
OBJS     := $(SRCS:.c=.o)

COMPOSE  := docker compose -f ../docker-compose.yml

.PHONY: all clean db-start db-stop run

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(TARGET)

# Start the database container (blocks until MySQL is healthy).
db-start:
	$(COMPOSE) up -d --wait db

# Stop and remove the database container (data volume is preserved).
db-stop:
	$(COMPOSE) stop db

# Build then run tcpwatch against the local database.
# Override IFACE to capture on a different interface, e.g.:
#   make run IFACE=wlan0
IFACE ?= eno1
run: all db-start
	TCPWATCH_DB_HOST=127.0.0.1 \
	TCPWATCH_DB_PORT=3306 \
	TCPWATCH_DB_USER=root \
	TCPWATCH_DB_PASS=rootpassword \
	TCPWATCH_DB_NAME=tcpwatch_db \
	sudo -E ./$(TARGET) -i $(IFACE)
