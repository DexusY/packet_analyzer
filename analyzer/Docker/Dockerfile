FROM gcc:latest AS builder

WORKDIR /app
COPY . .
RUN make clean && make

FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends iproute2 && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /app/tcpwatch .
RUN mkdir -p logs/ip

ENTRYPOINT ["./tcpwatch"]

# docker build -f Docker/Dockerfile -t tcpwatch .                                                                                                                                                                                                                                                                             
                                                                                                                                                                                                                                                                                                                            #   
# Run with network access (--net=host gives access to host interfaces)                                                                                                                                                                                                                                                        
# docker run --rm -it --net=host --cap-add=NET_RAW tcpwatch -i eth0  