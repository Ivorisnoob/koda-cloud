# The server as a container: a static binary on a distroless base that runs as a non-root
# user with nothing but the binary (docs/server.md sections 8 and 11). Build from server/:
#   docker build -t koda-cloud .
# Run it behind the TLS proxy that serves its public URL:
#   docker run -v koda-data:/data -p 8080:8080 \
#     -e KODA_CLOUD_PUBLIC_URL=https://cloud.example.org \
#     -e KODA_CLOUD_TRUSTED_PROXIES=172.16.0.0/12 koda-cloud
FROM golang:1.27.4 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /koda-cloud ./cmd/koda-cloud

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /koda-cloud /koda-cloud
VOLUME /data
ENV KODA_CLOUD_LISTEN=:8080 KODA_CLOUD_DATA_DIR=/data
EXPOSE 8080
ENTRYPOINT ["/koda-cloud"]
