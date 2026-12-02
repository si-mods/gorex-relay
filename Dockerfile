FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -o /out/gorex-relay .

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/gorex-relay /gorex-relay
VOLUME /data
ENV STORE_FILE=/data/bindings.json
EXPOSE 8443
# The optional DERP half (NET-004): TCP for the relay, UDP for STUN.
EXPOSE 443 3478/udp
ENTRYPOINT ["/gorex-relay"]
