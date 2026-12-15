FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS compiler
ENV GOTOOLCHAIN=local CGO_ENABLED=0
WORKDIR /src

FROM compiler AS build
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
ARG TARGETARCH
ARG VERSION=dev
RUN --mount=type=cache,target=/root/.cache/go-build \
    GOARCH="$TARGETARCH" go build -mod=readonly -trimpath -ldflags "-s -w -X main.version=${VERSION#v}" -o /out/deployvouch ./cmd/deployvouch

# Compile the upstream entry point with patched dependencies and our release compiler.
FROM compiler AS kubectl
COPY build/kubectl/go.mod build/kubectl/go.sum ./
RUN go mod download && go mod verify \
    && cp "$(go env GOMODCACHE)/k8s.io/kubectl@v0.37.4/LICENSE" /kubectl.LICENSE
COPY build/kubectl/kubectl.go ./
ARG TARGETARCH
RUN --mount=type=cache,target=/root/.cache/go-build \
    GOARCH="$TARGETARCH" go build -mod=readonly -trimpath \
    -ldflags "-s -w -X k8s.io/client-go/pkg/version.gitVersion=v1.37.4+deployvouch \
    -X k8s.io/component-base/version.gitVersion=v1.37.4+deployvouch \
    -X k8s.io/component-base/version.gitMajor=1 -X k8s.io/component-base/version.gitMinor=37" \
    -o /kubectl .

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
# git reads the policy from another branch (--policy-ref); curl and jq post GitLab merge request comments.
RUN apk add --no-cache ca-certificates curl git jq \
	&& adduser -D -u 10001 deployvouch
COPY --from=build /out/deployvouch /usr/local/bin/deployvouch
COPY --from=kubectl /kubectl.LICENSE /usr/share/licenses/kubectl/LICENSE
COPY --from=kubectl /kubectl /usr/local/bin/kubectl
RUN ln -s deployvouch /usr/local/bin/dv
USER deployvouch
WORKDIR /work
# CI runners may keep this image alive between commands. Check the installed clients
# and trust store without touching the checkout, cluster or external services.
HEALTHCHECK --interval=60s --timeout=5s --retries=3 \
    CMD test -s /etc/ssl/certs/ca-certificates.crt && dv version && kubectl version --client
ENTRYPOINT ["deployvouch"]
CMD ["help"]
