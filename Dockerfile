# syntax=docker/dockerfile:1
# The digests are from `crane digest golang:1.27.5-trixie` and `crane digest gcr.io/distroless/static-debian13:nonroot`.
FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=${VERSION}" -o /out/honeypot ./cmd/honeypot
RUN mkdir -p /out/state

FROM gcr.io/distroless/static-debian13:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931
LABEL org.opencontainers.image.source=https://github.com/The-IT-Dept/honeypot org.opencontainers.image.licenses=Apache-2.0
COPY --from=build /out/honeypot /honeypot
COPY --from=build /src/deploy/honeypot.example.yaml /etc/honeypot/honeypot.yaml
# A new volume takes its owner from here.
COPY --from=build --chown=65532:65532 --chmod=0700 /out/state /var/lib/honeypot
VOLUME /var/lib/honeypot
USER 65532:65532
ENTRYPOINT ["/honeypot"]
CMD ["run"]
