# TrustFlow validation sandbox: one container per session (ADR 0006, docs/design/modules/sandbox.md).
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
ARG TF_PROVIDERS="kubernetes:2.7.1 kubernetes:2.13.0 random:3.3.2"
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip && rm -rf /var/lib/apt/lists/*
WORKDIR /fetch
RUN curl -fsSLo kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl" \
 && curl -fsSLo kubectl.sha256 "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl.sha256" \
 && echo "$(cat kubectl.sha256)  kubectl" | sha256sum -c - && chmod 0755 kubectl
RUN curl -fsSLO "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_amd64.zip" \
 && curl -fsSLO "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_SHA256SUMS" \
 && grep "linux_amd64.zip" "terraform_${TERRAFORM_VERSION}_SHA256SUMS" | sha256sum -c - \
 && unzip -q "terraform_${TERRAFORM_VERSION}_linux_amd64.zip" terraform
RUN set -e; for pv in ${TF_PROVIDERS}; do \
      name="${pv%%:*}"; v="${pv##*:}"; P="registry.terraform.io/hashicorp/$name"; mkdir -p "mirror/$P"; \
      F="terraform-provider-${name}_${v}_linux_amd64.zip"; S="terraform-provider-${name}_${v}_SHA256SUMS"; \
      curl -fsSLo "mirror/$P/$F" "https://releases.hashicorp.com/terraform-provider-${name}/${v}/$F"; \
      curl -fsSLo "$S" "https://releases.hashicorp.com/terraform-provider-${name}/${v}/$S"; \
      (cd "mirror/$P" && grep " $F\$" "/fetch/$S" | sha256sum -c -); \
    done

FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    HOME=/work/home TRUSTFLOW_WORK=/work \
    KUBECONFIG=/etc/trustflow/kubeconfig \
    TF_CLI_CONFIG_FILE=/opt/trustflow/terraformrc \
    TRUSTFLOW_KUBESCAPE_ARTIFACTS=/opt/kubescape-artifacts
COPY --from=stratus /stratus /usr/local/bin/stratus
COPY --from=kubescape /usr/bin/kubescape /usr/local/bin/kubescape
COPY --from=kubescape /tmp/kubescape-artifacts /opt/kubescape-artifacts
COPY --from=fetch /fetch/kubectl /fetch/terraform /usr/local/bin/
COPY --from=fetch /fetch/mirror /opt/terraform-mirror
COPY pyproject.toml README.md /src/core/
COPY src /src/core/src
COPY sandbox/pyproject.toml /src/sandbox/
COPY sandbox/src /src/sandbox/src
RUN pip install /src/core /src/sandbox && rm -rf /src \
 && useradd --uid 10001 --home-dir /work/home --no-create-home --shell /usr/sbin/nologin sandbox
COPY sandbox/image/terraformrc /opt/trustflow/terraformrc
COPY --chmod=0755 sandbox/image/entrypoint.sh /usr/local/bin/sandbox-entrypoint
USER 10001
WORKDIR /work
EXPOSE 8811
ENTRYPOINT ["/usr/local/bin/sandbox-entrypoint"]
CMD ["console"]
