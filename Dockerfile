FROM docker.io/golang:1.27.5-alpine3.25@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d AS build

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
