FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/jitterbug ./cmd/jitterbug

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/jitterbug /usr/local/bin/jitterbug
USER nonroot:nonroot
EXPOSE 8766
ENTRYPOINT ["/usr/local/bin/jitterbug"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8766", "-listen-any"]
