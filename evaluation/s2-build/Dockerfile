FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN mkdir -p /out && for component in sender receiver agent coordinator analyze analyze-study; do CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/$component ./cmd/$component; done

FROM alpine:3.22
RUN addgroup -S transfer && adduser -S -G transfer transfer
COPY --from=build /out/ /usr/local/bin/
USER transfer
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/coordinator"]

