FROM --platform=$BUILDPLATFORM golang:1.25-bookworm AS build
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY pkg ./pkg
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/raillint ./cmd/raillint

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/raillint /raillint
ENTRYPOINT ["/raillint"]
