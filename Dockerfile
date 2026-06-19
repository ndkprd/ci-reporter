FROM golang:1.26-alpine AS builder

WORKDIR /build

COPY go.mod .
COPY cmd/ ./cmd/

RUN go build -o /ci-reporter ./cmd/

FROM alpine:3.23

COPY --from=builder /ci-reporter /usr/local/bin/ci-reporter

ENTRYPOINT ["ci-reporter"]
