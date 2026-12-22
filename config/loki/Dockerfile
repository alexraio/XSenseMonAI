FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS healthcheck-builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src
COPY healthcheck.go .
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -ldflags="-s -w" -o /healthcheck healthcheck.go

FROM grafana/loki:3.6.24

COPY --from=healthcheck-builder /healthcheck /usr/local/bin/healthcheck
COPY loki-config.yaml /etc/loki/local-config.yaml

CMD ["-config.file=/etc/loki/local-config.yaml"]
