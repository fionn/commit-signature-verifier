FROM docker.io/golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN ["go", "mod", "download"]

COPY . .
ARG VERSION
RUN go build -v -trimpath -mod=readonly -ldflags="-s -X main.version=${VERSION}" \
    -o bin/commit-signature-verifier github.com/fionn/commit-signature-verifier/cmd

FROM scratch
USER 65534:65534

ENV port=8080
ENV ADDRESS=0.0.0.0:$port
EXPOSE $port

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /src/bin/commit-signature-verifier /bin/commit-signature-verifier

ENTRYPOINT ["/bin/commit-signature-verifier"]
