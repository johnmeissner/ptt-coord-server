# syntax=docker/dockerfile:1
FROM golang:1.24-alpine AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /ptt-coord-server .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /ptt-coord-server /ptt-coord-server
EXPOSE 8443/tcp 7480/udp
USER nonroot
ENTRYPOINT ["/ptt-coord-server"]
