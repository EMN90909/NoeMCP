FROM golang:1.22-bookworm AS build
WORKDIR /app
COPY go.mod ./
COPY go.sum ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -o /usr/local/bin/noemcp ./cmd/noemcp

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /usr/local/bin/noemcp /usr/local/bin/noemcp
COPY supabase ./supabase
COPY src ./src
ENV PORT=8090 NOEMCP_DOMAIN=mcp.noqeri.noethric.xyz NOEMCP_TLS_CERT_DIR=/app/certs
EXPOSE 8090
CMD ["noemcp"]
