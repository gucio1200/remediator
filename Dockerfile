FROM rust:1.100.1-alpine3.24@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS build
RUN apk add --no-cache musl-dev build-base cmake perl clang
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
RUN mkdir src \
 && echo 'fn main() {}' > src/main.rs \
 && cargo build --release --locked \
 && rm -rf src
COPY src ./src
RUN touch src/main.rs \
 && cargo build --release --locked

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS tools
ARG TARGETARCH
# renovate: datasource=github-releases depName=anchore/grype
ARG GRYPE_VERSION=v0.122.1
# renovate: datasource=github-releases depName=helm/helm
ARG HELM_VERSION=v4.3.3
# renovate: datasource=github-releases depName=kubernetes-sigs/kustomize extractVersion=^kustomize/(?<version>.+)$
ARG KUSTOMIZE_VERSION=v5.8.3
# renovate: datasource=github-releases depName=project-copacetic/copacetic
ARG COPA_VERSION=v0.15.0
RUN apk add --no-cache curl
WORKDIR /tools
RUN set -euo pipefail; \
    url="https://github.com/anchore/grype/releases/download/${GRYPE_VERSION}"; \
    file="grype_${GRYPE_VERSION#v}_linux_${TARGETARCH}.tar.gz"; \
    curl -fsSLO --retry 3 "${url}/${file}"; \
    curl -fsSL --retry 3 "${url}/grype_${GRYPE_VERSION#v}_checksums.txt" | grep " ${file}\$" | sha256sum -c -; \
    tar -xzf "${file}" grype; \
    rm "${file}"
RUN set -euo pipefail; \
    file="helm-${HELM_VERSION}-linux-${TARGETARCH}.tar.gz"; \
    curl -fsSLO --retry 3 "https://get.helm.sh/${file}"; \
    curl -fsSL --retry 3 "https://get.helm.sh/${file}.sha256sum" | grep " ${file}\$" | sha256sum -c -; \
    tar -xzf "${file}" "linux-${TARGETARCH}/helm"; \
    mv "linux-${TARGETARCH}/helm" helm; \
    rm -r "${file}" "linux-${TARGETARCH}"
RUN set -euo pipefail; \
    url="https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2F${KUSTOMIZE_VERSION}"; \
    file="kustomize_${KUSTOMIZE_VERSION}_linux_${TARGETARCH}.tar.gz"; \
    curl -fsSLO --retry 3 "${url}/${file}"; \
    curl -fsSL --retry 3 "${url}/checksums.txt" | grep " ${file}\$" | sha256sum -c -; \
    tar -xzf "${file}" kustomize; \
    rm "${file}"
RUN set -euo pipefail; \
    url="https://github.com/project-copacetic/copacetic/releases/download/${COPA_VERSION}"; \
    file="copa_${COPA_VERSION#v}_linux_${TARGETARCH}.tar.gz"; \
    curl -fsSLO --retry 3 "${url}/${file}"; \
    curl -fsSL --retry 3 "${url}/copacetic_checksums.txt" | grep " ${file}\$" | sha256sum -c -; \
    tar -xzf "${file}" copa; \
    rm "${file}"

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=tools /tools/grype /tools/helm /tools/kustomize /tools/copa /usr/local/bin/
COPY --from=gcr.io/go-containerregistry/crane:v0.22.1@sha256:1f968817b95790bed063f71175aa6b8ff879fa17064020415f3e18bb6e6a36e1 /ko-app/crane /usr/local/bin/crane
COPY --from=ghcr.io/sigstore/cosign/cosign:v3.1.6@sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769 /ko-app/cosign /usr/local/bin/cosign
COPY --from=build /src/target/release/remediator /remediator
USER 65532
ENTRYPOINT ["/remediator"]
CMD ["run"]
