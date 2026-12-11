FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION#v}" -o /out/deployvouch ./cmd/deployvouch

FROM alpine:3.20
# git reads the policy from another branch (--policy-ref); curl and jq post GitLab merge request comments.
RUN apk add --no-cache ca-certificates curl git jq \
	&& adduser -D -u 10001 deployvouch
COPY --from=build /out/deployvouch /usr/local/bin/deployvouch
RUN ln -s deployvouch /usr/local/bin/dv
USER deployvouch
WORKDIR /work
ENTRYPOINT ["deployvouch"]
CMD ["help"]
