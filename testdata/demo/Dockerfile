FROM golang:1.22 AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -o /demo .
ARG VARIANT=signed
RUN echo "$VARIANT" > /variant

FROM scratch
ARG SOURCE=
LABEL org.opencontainers.image.source=$SOURCE
COPY --from=build /demo /demo
COPY --from=build /variant /variant
EXPOSE 8080
ENTRYPOINT ["/demo"]
