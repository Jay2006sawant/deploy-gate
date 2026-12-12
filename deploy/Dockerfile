# Build context: a directory holding the static deploy-gate and cosign binaries.
FROM alpine:3.20
RUN apk add --no-cache ca-certificates && adduser -D -u 65532 gate
COPY deploy-gate cosign /usr/local/bin/
USER 65532:65532
ENV HOME=/tmp DOCKER_CONFIG=/docker
ENTRYPOINT ["/usr/local/bin/deploy-gate"]
