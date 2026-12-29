# Development-only Linux image. A public release still requires independent audit.
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
# The licences each program carries (ADR 0133).
COPY licences.go LICENSE ./
COPY docs/third-party ./docs/third-party
COPY web/workbench ./web/workbench
RUN mkdir -p /out && \
    CGO_ENABLED=0 go build -trimpath -o /out/rootwelld ./cmd/rootwelld && \
    CGO_ENABLED=0 GOOS=js GOARCH=wasm go build -trimpath -o /out/rootwell.wasm ./cmd/rootwell-browser && \
    cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" /out/wasm_exec.js && \
    CGO_ENABLED=0 go test -c -o /out/volume-drill.test ./internal/certstore && \
    CGO_ENABLED=0 go test -c -o /out/ca-trust-drill.test ./internal/acmestaging

# Exactly what .dockerignore lets in; scripts/test-build-context.sh lists it.
FROM scratch AS context
COPY . /

FROM scratch AS volume-drill
COPY --from=build /out/volume-drill.test /volume-drill.test
USER 65532:65532
ENTRYPOINT ["/volume-drill.test"]

# The HTTPS API needs normal public system roots, not staging issuance roots.
# Both the test and serving images inherit the exact list a release carries
# (ADR 0118), never the build image's own.
FROM scratch AS trust-base
COPY deploy/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

FROM trust-base AS ca-trust-drill
COPY --from=build /out/ca-trust-drill.test /ca-trust-drill.test
USER 65532:65532
ENTRYPOINT ["/ca-trust-drill.test"]

FROM trust-base
COPY --from=build /out/rootwelld /rootwelld
COPY --from=build /src/web/workbench /assets
COPY --from=build /out/rootwell.wasm /assets/rootwell.wasm
COPY --from=build /out/wasm_exec.js /assets/wasm_exec.js
USER 65532:65532
ENTRYPOINT ["/rootwelld"]
CMD ["serve", "/data", "/key/instance.key", "/assets"]
