# TrustFlow validation sandbox, the attack box: one container per session (ADR 0006, docs/design/modules/sandbox.md).
# Manual mode gives the operator a real bash with the tools below; agentic mode serves the same tools over MCP.
# Build from the repository root:  docker build -f sandbox/Dockerfile -t trustflow-sandbox:dev .
#
# Every tool is pinned, and everything a tool would download at run time (Terraform, its providers,
# Kubescape's frameworks) is baked in: a session's network only reaches the sandbox cluster.

ARG STRATUS_IMAGE=ghcr.io/datadog/stratus-red-team@sha256:74412409f4c2b9c12ee4091846f8f56c25fd57a8e0d248e764bed7513d4cb231
ARG KUBESCAPE_IMAGE=quay.io/kubescape/kubescape-cli@sha256:8783ba590eec1eb828335f71f053e77df651e0a01802324cfbb3fd91e0ba0338

FROM ${STRATUS_IMAGE} AS stratus
FROM ${KUBESCAPE_IMAGE} AS kubescape
RUN ["/usr/bin/kubescape", "download", "artifacts", "--output", "/tmp/kubescape-artifacts"]

FROM debian:bookworm-slim AS fetch
ARG KUBECTL_VERSION=v1.37.0
# Stratus pins these (it downloads them on first use otherwise). The providers are every version the Kubernetes
# techniques of the pinned Stratus ask for: 2.7.1 and 2.13.0 of kubernetes, 3.3.x of random. A version missing
# here fails that technique's warm-up with "Failed to query available provider packages".
ARG TERRAFORM_VERSION=1.3.10
# The operator's tools, pinned to the digests GitHub publishes for each release asset.
ARG PEIRATES_VERSION=v1.1.35
ARG PEIRATES_SHA256=da4cb966ad7b2f9995c3a751b6cbd0e88dbe0c629854fd42a76d9d055bdcace8
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG YQ_VERSION=v4.55.1
ARG YQ_SHA256=6e92be74575f4a03255b0aff9f7fcba37071a26c955387d4f62ca21ed4e190e9
ARG TF_PROVIDERS="kubernetes:2.7.1 kubernetes:2.13.0 random:3.3.2"
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip xz-utils \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /fetch
RUN curl -fsSLo kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl" \
 && curl -fsSLo kubectl.sha256 "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl.sha256" \
 && echo "$(cat kubectl.sha256)  kubectl" | sha256sum -c - && chmod 0755 kubectl
RUN curl -fsSLO "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_amd64.zip" \
 && curl -fsSLO "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_SHA256SUMS" \
 && grep "linux_amd64.zip" "terraform_${TERRAFORM_VERSION}_SHA256SUMS" | sha256sum -c - \
 && unzip -q "terraform_${TERRAFORM_VERSION}_linux_amd64.zip" terraform
RUN curl -fsSLo peirates.tar.xz "https://github.com/inguardians/peirates/releases/download/${PEIRATES_VERSION}/peirates-linux-amd64.tar.xz" \
 && echo "${PEIRATES_SHA256}  peirates.tar.xz" | sha256sum -c - \
 && mkdir peirates-x && tar -xJf peirates.tar.xz -C peirates-x && find peirates-x -type f -name peirates -exec mv {} ./peirates \; \
 && chmod 0755 peirates \
 && curl -fsSLo trivy.tar.gz "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
 && echo "${TRIVY_SHA256}  trivy.tar.gz" | sha256sum -c - && tar -xzf trivy.tar.gz trivy \
 && curl -fsSLo yq "https://github.com/mikefarah/yq/releases/download/${YQ_VERSION}/yq_linux_amd64" \
 && echo "${YQ_SHA256}  yq" | sha256sum -c - && chmod 0755 yq
RUN set -e; for pv in ${TF_PROVIDERS}; do \
      name="${pv%%:*}"; v="${pv##*:}"; P="registry.terraform.io/hashicorp/$name"; mkdir -p "mirror/$P"; \
      F="terraform-provider-${name}_${v}_linux_amd64.zip"; S="terraform-provider-${name}_${v}_SHA256SUMS"; \
      curl -fsSLo "mirror/$P/$F" "https://releases.hashicorp.com/terraform-provider-${name}/${v}/$F"; \
      curl -fsSLo "$S" "https://releases.hashicorp.com/terraform-provider-${name}/${v}/$S"; \
      (cd "mirror/$P" && grep " $F\$" "/fetch/$S" | sha256sum -c -); \
    done

FROM python:3.13-slim-bookworm
# The operator's shell and tools (Debian's own packages). No sudo, no compilers: the box runs without capabilities,
# so nmap does connect scans (-sT), not raw SYN scans.
RUN apt-get update && apt-get install -y --no-install-recommends \
      bash bash-completion ca-certificates curl wget jq git vim tmux less file procps iproute2 \
      dnsutils netcat-openbsd ncat nmap openssh-client unzip xz-utils \
 && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    HOME=/work/home TRUSTFLOW_WORK=/work \
    KUBECONFIG=/etc/trustflow/kubeconfig \
    TF_CLI_CONFIG_FILE=/opt/trustflow/terraformrc \
    TRUSTFLOW_KUBESCAPE_ARTIFACTS=/opt/kubescape-artifacts
COPY --from=stratus /stratus /usr/local/lib/trustflow/stratus
COPY --chmod=0755 sandbox/image/stratus-wrapper.sh /usr/local/bin/stratus
COPY --from=kubescape /usr/bin/kubescape /usr/local/bin/kubescape
COPY --from=kubescape /tmp/kubescape-artifacts /opt/kubescape-artifacts
COPY --from=fetch /fetch/kubectl /fetch/terraform /fetch/peirates /fetch/trivy /fetch/yq /usr/local/bin/
COPY --from=fetch /fetch/mirror /opt/terraform-mirror
COPY pyproject.toml README.md /src/core/
COPY src /src/core/src
COPY sandbox/pyproject.toml /src/sandbox/
COPY sandbox/src /src/sandbox/src
RUN pip install /src/core /src/sandbox && rm -rf /src \
 && useradd --uid 10001 --home-dir /work/home --no-create-home --shell /bin/bash analyst
COPY sandbox/image/terraformrc /opt/trustflow/terraformrc
COPY sandbox/image/profile.sh /etc/profile.d/trustflow.sh
COPY sandbox/image/motd /etc/trustflow-motd
COPY --chmod=0755 sandbox/image/entrypoint.sh /usr/local/bin/sandbox-entrypoint
USER 10001
WORKDIR /work
EXPOSE 8811
ENTRYPOINT ["/usr/local/bin/sandbox-entrypoint"]
CMD ["console"]
