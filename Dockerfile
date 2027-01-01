FROM docker.io/golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build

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
