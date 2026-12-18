# syntax=docker/dockerfile:1
# cservice-api (Undernet's CService API, the production policy service) for the opt-in Docker suite that runs it
# as the test networks' SASL backend instead of policyd (IRCU3_POLICY=cservice-api, docs/testing.md). The build
# context is a cservice-api checkout, not this repository:
#
#   docker build -f contrib/cservice-api/Dockerfile -t ircu3-csapi:test "${CSERVICE_API_SRC:-../cservice-api}"
#
# (`just csapi-build` does that.) The harness gives the container its config (`-config /etc/cservice-api/config.yml`)
# and the listener's certificate; it runs its migrations at start (database.auto_migration).

FROM golang:1.25 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/cservice-api ./cmd/cservice-api

FROM alpine:3
# busybox `nc` is the harness's readiness probe of the IRC listener.
RUN apk add --no-cache ca-certificates && mkdir -p /etc/cservice-api
COPY --from=build /out/cservice-api /usr/local/bin/cservice-api
EXPOSE 8080 8443
ENTRYPOINT ["/usr/local/bin/cservice-api"]
