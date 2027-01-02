ARG BASE_IMAGE=golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a
FROM ${BASE_IMAGE} AS builder
WORKDIR /workspace
COPY go.mod go.sum ./
RUN go mod download
COPY hack/reloadapp/main.go ./main.go
RUN CGO_ENABLED=0 GOOS=linux go build -a -o reloadapp ./main.go

FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=builder /workspace/reloadapp /reloadapp
USER 65532:65532
ENTRYPOINT ["/reloadapp"]
