FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION#v}" -o /out/deployvouch ./cmd/deployvouch

# kubectl, for gating Kubernetes YAML against a cluster.
FROM alpine:3.20 AS kubectl
ARG TARGETARCH
ARG KUBECTL_VERSION=v1.37.4
ARG KUBECTL_SHA256_AMD64=dbb78632a3ce9f64c5dbe98bf4200d3063ef67f806745cdf95caf0e1497f4ca8
ARG KUBECTL_SHA256_ARM64=266da77a984d697e61062c7e37ddfee81b95804913ea7e564a9188a04784d871
RUN apk add --no-cache curl \
	&& arch="${TARGETARCH:-$(apk --print-arch | sed -e s/x86_64/amd64/ -e s/aarch64/arm64/)}" \
	&& case "$arch" in amd64) sum="$KUBECTL_SHA256_AMD64" ;; arm64) sum="$KUBECTL_SHA256_ARM64" ;; *) echo "no kubectl checksum for $arch" >&2; exit 1 ;; esac \
	&& curl -fsSLo /kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${arch}/kubectl" \
	&& echo "$sum  /kubectl" | sha256sum -c - \
	&& chmod +x /kubectl

FROM alpine:3.20
# git reads the policy from another branch (--policy-ref); curl and jq post GitLab merge request comments.
RUN apk add --no-cache ca-certificates curl git jq \
	&& adduser -D -u 10001 deployvouch
COPY --from=build /out/deployvouch /usr/local/bin/deployvouch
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
