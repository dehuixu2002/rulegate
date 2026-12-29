FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.* ./
RUN go mod download
COPY *.go ./
RUN go mod tidy && go test ./... && CGO_ENABLED=0 go build -trimpath -o /node .

FROM alpine:3.23
COPY --from=build /node /node
USER 10001
ENTRYPOINT ["/node"]
