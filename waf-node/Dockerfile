FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY *.go ./
RUN --mount=type=tmpfs,target=/root/.cache --mount=type=tmpfs,target=/tmp go vet ./... && go test ./... && CGO_ENABLED=0 go build -trimpath -o /node .

FROM alpine:3.23
COPY --from=build /node /node
USER 10001
ENTRYPOINT ["/node"]
