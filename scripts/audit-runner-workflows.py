#!/usr/bin/env python3
# ruff: noqa: ANN001, ANN201, ARG001, D103, EM101, EM102, N999, PLR2004, RUF100, TRY003
# pylint: disable=invalid-name,too-many-branches,too-many-locals
# pylint: disable=too-many-boolean-expressions,too-many-lines,too-many-statements
"""Fail closed when workflow routing or remote action pins escape fleet policy."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml  # pylint: disable=import-error

SHA_RE = re.compile(r"[0-9a-f]{40}")
RUNNER_IMAGE_PREFIX = r"ghcr\.io/f5-sales-demo/self-hosted-runner@sha256:"
IMAGE_DIGEST_RE = re.compile(RUNNER_IMAGE_PREFIX + r"[0-9a-f]{64}")
CLOUD_MACHINE_RE = re.compile(r"(?:Standard_[A-Za-z0-9_]+|[a-z][a-z0-9]*[.][a-z0-9]+)")
SAFE_RUNNER_LABEL_RE = re.compile(r"[a-z0-9][a-z0-9.-]*")
MACOS_LABEL_PATTERN = r"macos-(?:latest|[0-9]+)(?:-intel)?"
MACOS_RUNNER_LABEL_RE = re.compile(MACOS_LABEL_PATTERN + r"|xcode-[0-9]+")
CANONICAL_REPOSITORY_LABEL = "${{ github.event.repository.name }}"
PULL_REQUEST_EVENT = "github.event_name == 'pull_request' && "
PULL_REQUEST_HEAD_REPO = "github.event.pull_request.head.repo.full_name"
PULL_REQUEST_SOURCE = PULL_REQUEST_HEAD_REPO + " == github.repository"
PULL_REQUEST_GUARD = PULL_REQUEST_EVENT + PULL_REQUEST_SOURCE
CERTIFICATE_OWNER = "f5-sales-demo/certificate-management"
CERTIFICATE_GUARD = f"github.repository == '{CERTIFICATE_OWNER}' && "
CERTIFICATE_PR_GUARD = CERTIFICATE_GUARD + PULL_REQUEST_GUARD
OWNER_BOUND_PR_DOCKER_GUARDS = {
    (
        "f5-sales-demo/certificate-management",
        ".github/workflows/certificate-current-artifacts-pr.yml",
        "customization",
    ): CERTIFICATE_PR_GUARD,
}
BENCHMARK_TRUST_GUARD = (
    "github.event_name == 'pull_request' && "
    "github.event.action == 'labeled' && "
    "github.event.label.name == 'compute-benchmark-approved' && "
    "github.event.pull_request.head.repo.full_name == github.repository"
)
TRUSTED_COMPUTE_ROUTE_EXPRESSIONS = {
    "terraform-provider-xcsh-toolchain-canary": (
        "${{ github.event_name == 'pull_request' && "
        "github.event.pull_request.head.repo.full_name != github.repository && "
        "'ubuntu-latest' || 'terraform-provider-xcsh-toolchain-canary' }}"
    ),
    "terraform-provider-xcsh-compute": (
        "${{ github.event_name == 'pull_request' && "
        "github.event.pull_request.head.repo.full_name != github.repository && "
        "'ubuntu-latest' || 'terraform-provider-xcsh-compute' }}"
    ),
}
CALLABLE_DOCKER_GUARD = (
    "github.event_name == 'workflow_dispatch' || "
    "(github.event_name == 'pull_request' && "
    "github.event.pull_request.head.repo.full_name == github.repository)"
)
DEFAULT_BRANCH_DOCKER_GUARD = (
    "github.event_name == 'workflow_dispatch' || "
    "(github.event_name == 'push' && "
    "(github.ref == format('refs/heads/{0}', "
    "github.event.repository.default_branch) || "
    "startsWith(github.ref, 'refs/tags/v'))) || "
    "(github.event_name == 'pull_request' && "
    "github.event.pull_request.head.repo.full_name == github.repository)"
)
TAG_ONLY_DOCKER_GUARD = "startsWith(github.ref, 'refs/tags/v')"
SCHEDULED_DEFAULT_BRANCH_DOCKER_GUARD = (
    "github.event_name == 'workflow_dispatch' || "
    "github.event_name == 'schedule' || "
    "(github.event_name == 'push' && "
    "github.ref == format('refs/heads/{0}', github.event.repository.default_branch) && "
    "github.ref_protected == true)"
)
PAGES_DOCKER_GUARD = (
    "github.event_name == 'workflow_dispatch' || "
    "(github.event_name == 'push' && "
    "github.ref == format('refs/heads/{0}', "
    "github.event.repository.default_branch)) || "
    "(github.event_name == 'pull_request' && "
    "github.event.pull_request.head.repo.full_name == github.repository)"
)
SOCKETLESS_ROUTE_EXPRESSION = (
    "${{ inputs.socketless_runner_label || "
    'fromJSON(format(\'["self-hosted","Linux","X64","{0}",'
    '"ubuntu-24.04"]\', github.event.repository.name)) }}'
)
CONTAINER_ROUTE_EXPRESSION = (
    "${{ inputs.container_build_runner_label || "
    'fromJSON(format(\'["self-hosted","Linux","X64","{0}",'
    '"container-build"]\', github.event.repository.name)) }}'
)
ARC_SOCKET_EXPR = "${{ inputs.socketless_runner_label || 'managed-socketless' }}"
BUILD_EXPR = "${{ inputs.container_build_runner_label || 'managed-container-build' }}"
HOSTED_SOCKET_EXPR = "${{ inputs.socketless_runner_label || 'ubuntu-latest' }}"
HOSTED_BUILD_EXPR = "${{ inputs.container_build_runner_label || 'ubuntu-24.04' }}"
# fmt: off
XCSH_LINKED_ISSUE_ROUTE = "${{ github.repository == 'f5-sales-demo/xcsh' && 'ubuntu-latest' || 'managed-socketless' }}"  # fmt: skip
XCSH_UNTRUSTED_LINT = (
    "github.repository == 'f5-sales-demo/xcsh' && (github.event_name == 'merge_group' || "
    "(github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name != github.repository))"
)
XCSH_HOSTED_SOCKET_EXPR = f"${{{{ {XCSH_UNTRUSTED_LINT} && 'ubuntu-latest' || inputs.socketless_runner_label || 'ubuntu-latest' }}}}"  # fmt: skip
XCSH_HOSTED_BUILD_EXPR = f"${{{{ {XCSH_UNTRUSTED_LINT} && 'ubuntu-24.04' || inputs.container_build_runner_label || 'ubuntu-24.04' }}}}"  # fmt: skip
CANONICAL_SUPER_LINTER_INPUTS = {
    "socketless_runner_label": "${{ github.repository == 'f5-sales-demo/xcsh' && 'xcsh-socketless' || 'managed-socketless' }}",
    "container_build_runner_label": "${{ github.repository == 'f5-sales-demo/xcsh' && 'xcsh-container-build' || 'managed-container-build' }}",
}
# fmt: on
XCSH_REPOSITORY = "f5-sales-demo/xcsh"
XCSH_ARM64_SIGNING_WORKFLOW = ".github/workflows/macos-release-signing.yml"
XCSH_ARM64_SIGNING_ROUTE = {
    "group": "xcsh-imac-release",
    "labels": "xcsh-imac-release-arm64",
}
XCSH_ARM64_SIGNING_GUARD = (
    "${{ inputs.release_arch == 'arm64' && "
    "github.repository == 'f5-sales-demo/xcsh' && "
    "((github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')) || "
    "(github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main')) }}"
)
XCSH_ARM64_VERIFY_WORKFLOW = ".github/workflows/macos-release-verification.yml"
XCSH_ACTION_REPOSITORY = "f5-sales-demo/xcsh-action"
XCSH_ACTION_IMAC_WORKFLOW = ".github/workflows/macos-imac-ci.yml"
XCSH_ACTION_IMAC_JOBS = {
    "test-arm64": "ARM64",
    "validate-arm64": "ARM64",
    "validate-x64": "X64",
}
XCSH_ACTION_IMAC_GUARD = (
    "github.repository == 'f5-sales-demo/xcsh-action' && "
    "((github.ref == 'refs/heads/main' && "
    "github.workflow_ref == 'f5-sales-demo/xcsh-action/.github/workflows/ci.yml@refs/heads/main' && "
    "(github.event_name == 'push' || github.event_name == 'workflow_dispatch')) || "
    "(github.event_name == 'pull_request' && "
    "github.event.pull_request.head.repo.full_name == github.repository && "
    "startsWith(github.workflow_ref, 'f5-sales-demo/xcsh-action/.github/workflows/ci.yml@refs/pull/')))"
)
XCSH_X64_CI_WORKFLOW = ".github/workflows/macos-x64-ci.yml"
XCSH_X64_ROUTE = {"group": "xcsh-imac-x64", "labels": "xcsh-imac-x64"}
XCSH_ARM64_VERIFY_GUARD = (
    "${{ github.repository == 'f5-sales-demo/xcsh' && "
    "((github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') && "
    "startsWith(github.workflow_ref, 'f5-sales-demo/xcsh/.github/workflows/ci.yml@refs/tags/v')) || "
    "(github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' && "
    "((inputs.rehearsal && github.workflow_ref == "
    "'f5-sales-demo/xcsh/.github/workflows/macos-release-rehearsal.yml@refs/heads/main') || "
    "(!inputs.rehearsal && github.workflow_ref == "
    "'f5-sales-demo/xcsh/.github/workflows/release-github-backfill.yml@refs/heads/main')))) }}"
)
XCSH_X64_CI_GUARD = (
    "${{ github.repository == 'f5-sales-demo/xcsh' && github.ref == 'refs/heads/main' && "
    "vars.XCSH_ROSETTA_X64_CI == 'true' && "
    "((inputs.suite == 'image' && github.workflow_ref == "
    "'f5-sales-demo/xcsh/.github/workflows/ci.yml@refs/heads/main' && "
    "(github.event_name == 'push' || github.event_name == 'workflow_dispatch')) || "
    "(inputs.suite == 'zig' && github.workflow_ref == "
    "'f5-sales-demo/xcsh/.github/workflows/zig-cache-prime.yml@refs/heads/main' && "
    "(github.event_name == 'push' || github.event_name == 'schedule' || "
    "github.event_name == 'workflow_dispatch'))) }}"
)
XCSH_RELEASE_PUBLISHERS = {
    (".github/workflows/ci.yml", "create-release"),
    (".github/workflows/ci.yml", "update-homebrew"),
    (".github/workflows/release-github-backfill.yml", "backfill"),
}
XCSH_IMAC_LABEL = "xcsh-imac-arm64"
XCSH_IMAC_MATRIX_ROUTE = (
    f"matrix.os == 'xcode-27' && github.repository == '{XCSH_REPOSITORY}' && "
)  # fmt: skip
XCSH_IMAC_TAG_GUARD = (
    "(github.event_name == 'push' || github.event_name == 'workflow_dispatch') && "
    "startsWith(github.ref, 'refs/tags/v')"
)  # fmt: skip
XCSH_IMAC_JOBS = {
    (".github/workflows/ci.yml", "image-runtime"): (
        DEFAULT_BRANCH_DOCKER_GUARD,
        "matrix.os",
    ),
    (".github/workflows/ci.yml", "native"): (
        DEFAULT_BRANCH_DOCKER_GUARD,
        "matrix.runner || matrix.os",
    ),
    (".github/workflows/ci.yml", "verify-standalone-install"): (
        XCSH_IMAC_TAG_GUARD,
        "matrix.os",
    ),
    (".github/workflows/ci.yml", "verify-homebrew-install"): (
        XCSH_IMAC_TAG_GUARD,
        "matrix.os",
    ),
    (".github/workflows/release-homebrew-backfill.yml", "verify-homebrew-install"): (
        "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'",
        "matrix.os",
    ),
    (".github/workflows/zig-cache-prime.yml", "prime"): (
        "(github.event_name == 'push' || github.event_name == 'schedule' || "
        "github.event_name == 'workflow_dispatch') && github.ref == 'refs/heads/main'",
        "matrix.os",
    ),
}
XCSH_COMPUTE_WORKFLOW = ".github/workflows/compute-benchmark.yml"
XCSH_MANUAL_COMPUTE_ROUTE_EXPRESSION = "${{ needs.prepare.outputs.runner_label }}"
XCSH_MANUAL_COMPUTE_ROUTE_LABELS = {
    "workload": frozenset(
        {
            "xcsh-compute",
            "xcsh-compute-16-vcpu-candidate",
            "xcsh-compute-f32-candidate",
        }
    ),
    "dag-control": frozenset({"xcsh-compute-16-vcpu-candidate"}),
    "dag-candidate-native": frozenset({"xcsh-compute-16-vcpu-candidate"}),
    "dag-candidate-rust": frozenset({"xcsh-compute-16-vcpu-candidate"}),
    "dag-candidate-typescript": frozenset({"xcsh-compute-16-vcpu-candidate"}),
}
XCSH_CANDIDATE_RESTRICTED_GRANTS = {
    label: frozenset(
        (XCSH_REPOSITORY, XCSH_COMPUTE_WORKFLOW, job_id)
        for job_id, labels in XCSH_MANUAL_COMPUTE_ROUTE_LABELS.items()
        if label in labels
    )
    for label in (
        "xcsh-compute-16-vcpu-candidate",
        "xcsh-compute-f32-candidate",
    )
}
# fmt: off
XCSH_CANDIDATE_GRANT_IDENTITIES = frozenset().union(*XCSH_CANDIDATE_RESTRICTED_GRANTS.values())
# fmt: on
PROVIDER_REPOSITORY = "f5-sales-demo/terraform-provider-xcsh"
PROVIDER_BENCHMARK_WORKFLOW = ".github/workflows/workload-benchmark.yml"
PROVIDER_CANDIDATE_LABEL = "terraform-provider-xcsh-32vcpu-candidate"
PROVIDER_MANUAL_COMPUTE_ROUTE_EXPRESSION = "${{ needs.validate.outputs.runner_label }}"
PROVIDER_MANUAL_COMPUTE_ROUTE_LABELS = {
    "eks-candidate": frozenset({"terraform-provider-xcsh-compute"}),
}
# fmt: off
PROVIDER_CANDIDATE_GRANT_IDENTITIES = frozenset(
    (PROVIDER_REPOSITORY, PROVIDER_BENCHMARK_WORKFLOW, job_id)
    for job_id in PROVIDER_MANUAL_COMPUTE_ROUTE_LABELS
)
CANDIDATE_GRANT_IDENTITIES = (
    XCSH_CANDIDATE_GRANT_IDENTITIES | PROVIDER_CANDIDATE_GRANT_IDENTITIES
)
# fmt: on
DOCS_ICONS_REPOSITORY = "f5-sales-demo/docs-icons"
DOCS_SOCKETLESS_ROUTE_EXPRESSION = "${{ github.repository == 'f5-sales-demo/docs-icons' && 'docs-socketless' || 'managed-socketless' }}"  # fmt: skip
DOCS_SOCKETLESS_ROUTE_LABELS = {DOCS_ICONS_REPOSITORY: "docs-socketless"}
AUTO_MERGE_DOCS_REPOSITORIES = (
    "f5-sales-demo/docs-builder",
    "f5-sales-demo/docs-icons",
    "f5-sales-demo/docs-theme",
    "f5-sales-demo/f5-sales-demo.github.io",
    "f5-sales-demo/i18n-core",
    "f5-sales-demo/starlight-llms-txt",
)
AUTO_MERGE_DOCS_JSON = json.dumps(AUTO_MERGE_DOCS_REPOSITORIES, separators=(",", ":"))
AUTO_MERGE_ROUTE_EXPRESSION = (
    "${{ github.repository == 'f5-sales-demo/xcsh' && 'xcsh-socketless' || "
    f"contains(fromJSON('{AUTO_MERGE_DOCS_JSON}'), github.repository) && "
    "'docs-socketless' || 'managed-socketless' }}"
)
AUTO_MERGE_ROUTE_LABELS = dict.fromkeys(AUTO_MERGE_DOCS_REPOSITORIES, "docs-socketless")
AUTO_MERGE_ROUTE_LABELS["f5-sales-demo/xcsh"] = "xcsh-socketless"
DOCS_ROUTE_LABELS_BY_EXPRESSION = {
    DOCS_SOCKETLESS_ROUTE_EXPRESSION: DOCS_SOCKETLESS_ROUTE_LABELS,
    AUTO_MERGE_ROUTE_EXPRESSION: AUTO_MERGE_ROUTE_LABELS,
}
RELEASE_CHAIN_REPOSITORIES = frozenset(
    {
        "f5-sales-demo/api-specs-enriched",
        "f5-sales-demo/marketplace",
        "f5-sales-demo/multi-cloud-networking",
        "f5-sales-demo/terraform-provider-xcsh",
    }
)
RELEASE_CHAIN_LINKED_ISSUE_ROUTE_EXPRESSION = (
    "${{ (github.repository == 'f5-sales-demo/api-specs-enriched' || "
    "github.repository == 'f5-sales-demo/marketplace' || "
    "github.repository == 'f5-sales-demo/multi-cloud-networking' || "
    "github.repository == 'f5-sales-demo/terraform-provider-xcsh') && "
    "'ubuntu-latest' || (github.repository == 'f5-sales-demo/docs-icons' && "
    "'docs-socketless' || 'managed-socketless') }}"
)
REUSABLE_RUNNER_WORKFLOWS = {
    "f5-sales-demo/docs-control/.github/workflows/github-pages-deploy.yml",
    "f5-sales-demo/docs-control/.github/workflows/super-linter.yml",
}
REUSABLE_DEFINITION_ROUTES = {
    (".github/workflows/github-pages-deploy.yml", "trust-gate"): (
        "ubuntu-24.04",
        SOCKETLESS_ROUTE_EXPRESSION,
    ),
    (".github/workflows/github-pages-deploy.yml", "build"): (
        "container-build",
        CONTAINER_ROUTE_EXPRESSION,
    ),
    (".github/workflows/github-pages-deploy.yml", "deploy"): (
        "ubuntu-24.04",
        SOCKETLESS_ROUTE_EXPRESSION,
    ),
}


DOCS_ARC_COHORT = frozenset(
    f"f5-sales-demo/{name}"
    for name in (
        "f5-sales-demo.github.io",
        "docs-builder",
        "docs-icons",
        "docs-theme",
        "i18n-core",
        "starlight-llms-txt",
    )
)
MANAGED_ARC_COHORT = frozenset(
    f"f5-sales-demo/{name}"
    for name in (
        "administration",
        "api-protection",
        "api-specs",
        "apt-repo",
        "bot-advanced",
        "bot-standard",
        "cdn",
        "cdn-simulator",
        "console",
        "client-side-defense",
        "custom-responses",
        "prompt-charity",
        "ansible",
        "order-of-operations",
        "ddos",
        "demo-resource-template",
        "demo-resources",
        "devcontainer",
        "dns",
        "docs-control",
        "html-to-markdown",
        "marketplace",
        "marketplace-claude-code",
        "multi-cloud-networking",
        "canada",
        "nginx",
        "observability",
        "origin-server",
        "starlight-mega-menu",
        "statistics",
        "gitops",
        "certificate-management",
        "blindfold-contract",
        "traffic-generator",
        "vscode-xcsh",
        "was",
        "webapp-api-protection",
        "xcsh-action",
        "xcsh-chrome-extension",
    )
)
ARC_SHARED_CONTRACTS = (
    (
        frozenset({"f5-sales-demo/gitops"}),
        {
            "socketless": {"label": "managed-socketless", "profile": "ubuntu-24.04"},
            "container-build": {
                "label": "managed-container-build",
                "profile": "container-build",
            },
            "terraform": {
                "label": "gitops-terraform",
                "attestation": "gitops-terraform",
            },
        },
    ),
    (
        DOCS_ARC_COHORT,
        {
            "socketless": {
                "label": "docs-socketless",
                "profile": "ubuntu-24.04",
            },
            "container-build": {
                "label": "docs-container-build",
                "profile": "container-build",
            },
        },
    ),
    (
        MANAGED_ARC_COHORT,
        {
            "socketless": {
                "label": "managed-socketless",
                "profile": "ubuntu-24.04",
            },
            "container-build": {
                "label": "managed-container-build",
                "profile": "container-build",
            },
        },
    ),
    (
        frozenset({"f5-sales-demo/api-specs-enriched"}),
        {
            "socketless": {
                "label": "managed-socketless",
                "profile": "ubuntu-24.04",
            },
            "container-build": {
                "label": "managed-container-build",
                "profile": "container-build",
            },
            "compute": {
                "label": "api-specs-enriched-compute",
                "profile": "ubuntu-24.04",
            },
        },
    ),
    (
        frozenset({"f5-sales-demo/terraform-provider-xcsh"}),
        {
            "socketless": {
                "label": "managed-socketless",
                "attestation": "terraform-provider-xcsh-d8",
            },
            "container-build": {
                "label": "managed-container-build",
                "profile": "container-build",
            },
            "compute": {
                "label": "terraform-provider-xcsh-compute",
                "attestation": "terraform-provider-xcsh-d16",
            },
        },
    ),
    (
        frozenset({"f5-sales-demo/xcsh"}),
        {
            "socketless": {
                "label": "xcsh-socketless",
                "profile": "ubuntu-24.04",
            },
            "container-build": {
                "label": "xcsh-container-build",
                "profile": "container-build",
            },
            "compute": {
                "label": "xcsh-compute",
                "profile": "ubuntu-24.04",
            },
        },
    ),
)
XCSH_ARM64_CONTAINER_LABEL = "xcsh-container-build-arm64"
XCSH_ARM64_CONTAINER_PROFILE = "container-build-arm64"
XCSH_ARM64_CONTAINER_SCALE_SET = {
    "label": XCSH_ARM64_CONTAINER_LABEL,
    "profile": "container-build",
    "image": "ghcr.io/f5-sales-demo/self-hosted-runner@sha256:ea973bbd064fe2331664a6f8e3d4bb3edd8b28793b39d08fbe51db247d9f61fb",
}
XCSH_ARM64_CONTAINER_WORKFLOW = ".github/workflows/container.yml"
XCSH_ARM64_CONTAINER_GUARDS = {
    (XCSH_REPOSITORY, XCSH_ARM64_CONTAINER_WORKFLOW, "container-build-arm64"): (
        "github.event_name == 'workflow_dispatch' || "
        "(github.event_name == 'push' && "
        "(github.ref == format('refs/heads/{0}', github.event.repository.default_branch) "
        "|| startsWith(github.ref, 'refs/tags/v'))) || "
        "(github.event_name == 'pull_request' && "
        "github.event.pull_request.head.repo.full_name == github.repository)"
    ),
    (
        XCSH_REPOSITORY,
        XCSH_ARM64_CONTAINER_WORKFLOW,
        "publish-ghcr-arm64",
    ): "startsWith(github.ref, 'refs/tags/v')",
}
XCSH_CANDIDATE_SCALE_SETS = {
    "compute-16-vcpu-candidate": {
        "label": "xcsh-compute-16-vcpu-candidate",
        "attestation": "xcsh-compute-16-vcpu-candidate",
    },
    "compute-f32-candidate": {
        "label": "xcsh-compute-f32-candidate",
        "attestation": "xcsh-compute-f32-candidate",
    },
}
PROVIDER_CANDIDATE_SCALE_SETS = {
    "compute-32-vcpu-density-candidate": {
        "label": "terraform-provider-xcsh-32vcpu-candidate",
        "attestation": "terraform-provider-xcsh-32vcpu-candidate",
    },
}
PROVIDER_TOOLCHAIN_CANARY_REPOSITORY = "f5-sales-demo/terraform-provider-xcsh"
PROVIDER_TOOLCHAIN_CANARY_PROFILE = "compute-toolchain-canary"
PROVIDER_TOOLCHAIN_CANARY_LABEL = "terraform-provider-xcsh-toolchain-canary"
PROVIDER_TOOLCHAIN_CANARY_SCALE_SETS = {
    PROVIDER_TOOLCHAIN_CANARY_PROFILE: {
        "label": PROVIDER_TOOLCHAIN_CANARY_LABEL,
        "attestation": PROVIDER_TOOLCHAIN_CANARY_LABEL,
    },
}
PROVIDER_TOOLCHAIN_CANARY_GRANTS = frozenset(
    (PROVIDER_TOOLCHAIN_CANARY_REPOSITORY, workflow, job)
    for workflow, job in (
        (".github/workflows/_build-test.yml", "build"),
        (".github/workflows/_build-test.yml", "vet"),
        (".github/workflows/_build-test.yml", "race"),
        (".github/workflows/_build-test.yml", "lint"),
        (".github/workflows/_generate-docs.yml", "generate"),
        (".github/workflows/_generate-provider.yml", "generate"),
        (".github/workflows/_tag-release.yml", "preflight"),
        (".github/workflows/_tag-release.yml", "publish"),
        (".github/workflows/ci.yml", "validate-docs-generation"),
        (".github/workflows/ci.yml", "validate-mock-fixtures"),
        (".github/workflows/on-merge.yml", "publish-regeneration"),
    )
)

RESERVED_ARC_LABELS = frozenset(
    {
        "gitops-terraform",
        "api-specs-enriched-compute",
        "docs-container-build",
        "docs-socketless",
        "managed-container-build",
        "managed-socketless",
        "terraform-provider-xcsh-compute",
        PROVIDER_TOOLCHAIN_CANARY_LABEL,
        "terraform-provider-xcsh-32vcpu-candidate",
        "xcsh-container-build",
        XCSH_ARM64_CONTAINER_LABEL,
        "xcsh-compute",
        "xcsh-compute-16-vcpu-candidate",
        "xcsh-compute-f32-candidate",
        "xcsh-socketless",
    }
)


def expected_arc_scale_sets(repository):
    """Return the exact shared-label contract for a governed ARC cohort."""
    for cohort, contract in ARC_SHARED_CONTRACTS:
        if repository in cohort:
            return contract
    return None


def arc_scale_sets_match_contract(repository, scale_sets):
    """Accept the stable contract or xcsh's exact temporary benchmark extension."""
    expected = expected_arc_scale_sets(repository)
    if repository == XCSH_REPOSITORY and XCSH_ARM64_CONTAINER_PROFILE in scale_sets:
        scale_sets = scale_sets.copy()
        arm64_scale_set = scale_sets.pop(XCSH_ARM64_CONTAINER_PROFILE)
        if arm64_scale_set != XCSH_ARM64_CONTAINER_SCALE_SET:
            return False
    if scale_sets == expected:
        return True
    if expected is None:
        return False
    if repository == XCSH_REPOSITORY:
        qualified = {
            name: {
                **route,
                "image": (
                    "ghcr.io/f5-sales-demo/self-hosted-runner@sha256:2ad97a7dfa9e240e81b4771af9b9a47c1c48d89f5cd3d8449cdd46fccb879cc0"
                    if name == "container-build"
                    else "ghcr.io/f5-sales-demo/self-hosted-runner@sha256:26b5415d6d62ce46d7f22c146954f3eabe0fcf228bc78791ce51fd77dc6a1bc3"
                ),
            }
            for name, route in expected.items()
        }
        return scale_sets in (
            {**expected, **XCSH_CANDIDATE_SCALE_SETS},
            qualified,
            {**qualified, **XCSH_CANDIDATE_SCALE_SETS},
        )
    if repository == PROVIDER_REPOSITORY:
        return any(
            scale_sets == contract
            for contract in (
                {**expected, **PROVIDER_CANDIDATE_SCALE_SETS},
                {**expected, **PROVIDER_TOOLCHAIN_CANARY_SCALE_SETS},
                {
                    **expected,
                    **PROVIDER_CANDIDATE_SCALE_SETS,
                    **PROVIDER_TOOLCHAIN_CANARY_SCALE_SETS,
                },
            )
        )
    return False


def validate_xcsh_candidate_grants(repository, scale_sets, restricted_routes):
    """Require exact grants for scoped xcsh runner labels."""
    if repository == XCSH_REPOSITORY and XCSH_ARM64_CONTAINER_PROFILE in scale_sets:
        grants = (restricted_routes or {}).get(XCSH_ARM64_CONTAINER_LABEL, [])
        actual = {
            (grant.get("repository"), grant.get("workflow"), grant.get("job"))
            for grant in grants
            if isinstance(grant, dict)
        }
        if actual != set(XCSH_ARM64_CONTAINER_GUARDS):
            raise AuditError("xcsh ARM64 container grants are invalid")
        scale_sets = scale_sets.copy()
        scale_sets.pop(XCSH_ARM64_CONTAINER_PROFILE)
    expected_scale_sets = expected_arc_scale_sets(repository)
    candidate_contract = (
        repository == XCSH_REPOSITORY
        and expected_scale_sets is not None
        and scale_sets == {**expected_scale_sets, **XCSH_CANDIDATE_SCALE_SETS}
    )
    if not candidate_contract:
        return
    for label, expected in XCSH_CANDIDATE_RESTRICTED_GRANTS.items():
        grants = (restricted_routes or {}).get(label, [])
        actual = {
            (grant.get("repository"), grant.get("workflow"), grant.get("job"))
            for grant in grants
            if isinstance(grant, dict)
        }
        if actual != expected:
            raise AuditError(f"xcsh candidate grants are invalid for {label}")


def validate_toolchain_canary_grants(repository, scale_sets, routes):
    """Require the exact provider toolchain jobs, without benchmark or foreign grants."""
    if repository != PROVIDER_TOOLCHAIN_CANARY_REPOSITORY:
        return
    if PROVIDER_TOOLCHAIN_CANARY_PROFILE not in scale_sets:
        return
    grants = (routes or {}).get(PROVIDER_TOOLCHAIN_CANARY_LABEL, [])
    fields = {"repository", "workflow", "job"}
    if (
        not isinstance(grants, list)
        or len(grants) != len(PROVIDER_TOOLCHAIN_CANARY_GRANTS)
        or any(not isinstance(grant, dict) or set(grant) != fields for grant in grants)
    ):
        raise AuditError("provider toolchain canary grants are invalid")
    actual: set[tuple[str, str, str]] = set()
    for grant in grants:
        if any(not isinstance(value, str) for value in grant.values()):
            raise AuditError("provider toolchain canary grant fields must be strings")
        actual.add((grant["repository"], grant["workflow"], grant["job"]))
    if actual != PROVIDER_TOOLCHAIN_CANARY_GRANTS:
        raise AuditError("provider toolchain canary grants are invalid")


def validate_provider_candidate_grants(repository, scale_sets, restricted_routes):
    expected_scale_sets = expected_arc_scale_sets(repository)
    candidate_contract = (
        repository == PROVIDER_REPOSITORY
        and expected_scale_sets is not None
        and scale_sets
        in (
            {**expected_scale_sets, **PROVIDER_CANDIDATE_SCALE_SETS},
            {
                **expected_scale_sets,
                **PROVIDER_CANDIDATE_SCALE_SETS,
                **PROVIDER_TOOLCHAIN_CANARY_SCALE_SETS,
            },
        )
    )
    if not candidate_contract:
        return
    expected = {(PROVIDER_REPOSITORY, PROVIDER_BENCHMARK_WORKFLOW, "eks-candidate")}
    grants = (restricted_routes or {}).get(PROVIDER_CANDIDATE_LABEL, [])
    actual = {
        (grant.get("repository"), grant.get("workflow"), grant.get("job"))
        for grant in grants
        if isinstance(grant, dict)
    }
    if actual != expected:
        raise AuditError("provider candidate grants are invalid")


class AuditError(ValueError):
    """A deterministic workflow policy violation."""


def workflow_on(value):
    return value.get("on", value.get(True)) if isinstance(value, dict) else None


def benchmark_trust_guard_is_allowed(repository, relative, job_id, route_label, guard):
    """Require the generic same-repository guard for direct restricted routes."""
    if route_label == XCSH_ARM64_CONTAINER_LABEL:
        expected = XCSH_ARM64_CONTAINER_GUARDS.get((repository, relative, job_id))
        return expected is not None and guard == expected
    if route_label == "gitops-terraform":
        expected_events = {
            (".github/workflows/terraform-deploy.yml", "deploy"): "push",
            (".github/workflows/terraform-cleanup.yml", "cleanup"): "delete",
        }
        event = expected_events.get((relative, job_id))
        expected_guard = (
            "github.repository == 'f5-sales-demo/gitops' && "
            f"(github.event_name == '{event}' || github.event_name == 'workflow_dispatch')"
        )
        if event == "push":
            create_guard = expected_guard.replace(
                "github.event_name == 'push' ||",
                "github.event_name == 'push' || (github.event_name == 'create' && github.event.ref_type == 'branch') ||",
            )
            # Keep the current push/manual deployment valid during fleet rollout.
            if guard == create_guard:
                guard = expected_guard
        identity_matches = repository == "f5-sales-demo/gitops" and event is not None
        return identity_matches and guard == expected_guard
    return guard == BENCHMARK_TRUST_GUARD


def load_policy(path, repository):
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AuditError(f"cannot read runner policy: {exc}") from exc
    if raw.get("schema_version") != 5:
        raise AuditError("runner policy schema_version must be 5")
    repositories = raw.get("repositories")
    if not isinstance(repositories, dict) or repository not in repositories:
        raise AuditError(f"repository is not governed: {repository}")
    profiles = raw.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        raise AuditError("runner policy profiles must be a non-empty object")
    validate_arc_attestations(raw)
    exceptions = raw.get("hosted_exceptions", {}).get(repository, {})
    if not isinstance(exceptions, dict):
        raise AuditError("repository hosted exceptions must be an object")
    return raw, exceptions


def validate_arc_attestations(policy):
    """Validate immutable ARC runtime evidence and exact restricted-job grants."""
    attestations = policy.get("arc_attestations")
    if not isinstance(attestations, dict):
        raise AuditError("runner policy ARC attestations must be an object")
    fields = {
        "label",
        "runner_profile",
        "image",
        "vm_size",
        "cpu_limit",
        "memory_limit_bytes",
        "docker_socket",
        "repositories",
    }
    labels = set()
    for name, spec in attestations.items():
        if not isinstance(name, str) or not SAFE_RUNNER_LABEL_RE.fullmatch(name):
            raise AuditError("ARC attestation names must be safe strings")
        if not isinstance(spec, dict) or set(spec) != fields:
            raise AuditError("ARC attestation fields are incomplete or unknown")
        label = spec["label"]
        repositories = spec["repositories"]
        if not isinstance(label, str) or not SAFE_RUNNER_LABEL_RE.fullmatch(label):
            raise AuditError("ARC attestation label must be a safe string")
        if label in labels:
            raise AuditError(f"duplicate ARC attestation label: {label}")
        labels.add(label)
        valid_repositories = True
        for item in repositories if isinstance(repositories, list) else ():
            if not isinstance(item, str) or item.count("/") != 1:
                valid_repositories = False
        if (
            not isinstance(spec["runner_profile"], str)
            or not SAFE_RUNNER_LABEL_RE.fullmatch(spec["runner_profile"])
            or not isinstance(spec["vm_size"], str)
            or not CLOUD_MACHINE_RE.fullmatch(spec["vm_size"])
            or not isinstance(spec["cpu_limit"], int)
            or spec["cpu_limit"] <= 0
            or not isinstance(spec["memory_limit_bytes"], int)
            or spec["memory_limit_bytes"] <= 0
            or not isinstance(spec["docker_socket"], bool)
            or not isinstance(spec["image"], str)
            or not IMAGE_DIGEST_RE.fullmatch(spec["image"])
            or not isinstance(repositories, list)
            or not repositories
            or not valid_repositories
            or len(repositories) != len(set(repositories))
        ):
            raise AuditError(f"ARC attestation is malformed: {name}")
    restricted = policy.get("restricted_routes")
    if not isinstance(restricted, dict):
        raise AuditError("restricted_routes must be an object")
    grant_fields = {"repository", "workflow", "job"}
    for label, grants in restricted.items():
        if label not in labels or not isinstance(grants, list) or not grants:
            raise AuditError("restricted route must name an attested label and grants")
        identities = set()
        for grant in grants:
            if not isinstance(grant, dict) or set(grant) != grant_fields:
                raise AuditError("restricted route grant fields are invalid")
            identity = (grant["repository"], grant["workflow"], grant["job"])
            if (
                not all(isinstance(item, str) and item for item in identity)
                or not grant["workflow"].startswith(".github/workflows/")
                or identity in identities
            ):
                raise AuditError("restricted route grant is malformed or duplicated")
            identities.add(identity)


def remote_dependency(value):
    if not isinstance(value, str):
        raise AuditError(f"uses must be a string, got {value!r}")
    if value.startswith(("./", "$/", "docker://")):
        return None
    if "@" not in value:
        raise AuditError(f"remote action has no revision: {value}")
    _, revision = value.rsplit("@", 1)
    if not SHA_RE.fullmatch(revision):
        raise AuditError(f"remote action is not commit-pinned: {value}")
    return value


def expected_self_hosted_labels(profile, profiles):
    labels = ["self-hosted", "Linux", "X64", CANONICAL_REPOSITORY_LABEL]
    if profile:
        if profile not in profiles:
            raise AuditError(f"unknown runner profile: {profile}")
        labels.extend(profiles[profile].get("labels", []))
    return labels


def docker_socket_value(profiles, profile):
    spec = profiles.get(profile)
    return spec.get("docker_socket") if isinstance(spec, dict) else None


def repository_routes(policy, repository):
    """Parse the repository's exact legacy or ARC scheduling routes."""
    profiles = policy.get("profiles", {})
    runner = policy.get("repositories", {}).get(repository, {}).get("runner", {})
    if not isinstance(runner, dict) or set(runner) - {"profiles", "arc_scale_sets"}:
        raise AuditError("repository runner policy has unknown fields")
    scale_sets = runner.get("arc_scale_sets")
    if scale_sets is not None:
        if "profiles" in runner:
            raise AuditError(
                "repository runner policy cannot combine ARC scale sets and legacy profiles",
            )
        if not isinstance(scale_sets, dict) or not scale_sets:
            raise AuditError("repository ARC scale sets must be a non-empty object")
        profiles_by_label = {}
        attestations = policy.get("arc_attestations", {})
        attestations_by_label = {}
        for name, spec in scale_sets.items():
            if not isinstance(name, str) or not re.fullmatch(
                r"[a-z0-9][a-z0-9.-]*",
                name,
            ):
                raise AuditError("repository ARC scale sets must use safe route names")
            if not isinstance(spec, dict) or set(spec) not in (
                {"label", "profile"},
                {"label", "profile", "image"},
                {"label", "attestation"},
            ):
                raise AuditError("ARC scale set must name one profile or attestation")
            if "image" in spec and repository != XCSH_REPOSITORY:
                raise AuditError("repository-scoped image pins are restricted to xcsh")
            label = spec.get("label")
            profile = spec.get("profile")
            if not isinstance(label, str) or not re.fullmatch(
                r"[a-z0-9][a-z0-9.-]*",
                label,
            ):
                raise AuditError("ARC scale set label must be a safe string")
            attestation_name = spec.get("attestation")
            if attestation_name is not None:
                attestation = attestations.get(attestation_name)
                if (
                    not isinstance(attestation, dict)
                    or attestation.get("label") != label
                    or repository not in attestation.get("repositories", [])
                ):
                    message = "ARC scale set attestation does not authorize repository"
                    raise AuditError(message)
                profile = policy["defaults"]["profile"]
                attestations_by_label[label] = attestation
            elif not isinstance(profile, str) or profile not in profiles:
                raise AuditError("ARC scale set profile must be defined")
            if label in profiles_by_label:
                raise AuditError(f"duplicate ARC scale set label: {label}")
            profiles_by_label[label] = profile
        expected = expected_arc_scale_sets(repository)
        if expected is not None and not arc_scale_sets_match_contract(
            repository,
            scale_sets,
        ):
            raise AuditError(f"{repository} ARC scale-set contract is invalid")
        validate_xcsh_candidate_grants(
            repository,
            scale_sets,
            policy.get("restricted_routes"),
        )
        validate_provider_candidate_grants(
            repository,
            scale_sets,
            policy.get("restricted_routes"),
        )
        validate_toolchain_canary_grants(
            repository,
            scale_sets,
            policy.get("restricted_routes"),
        )
        if expected is None:
            leaked = set(profiles_by_label) & RESERVED_ARC_LABELS
            if leaked:
                message = "reserved ARC scale-set label escaped its cohort"
                raise AuditError(f"{message}: {sorted(leaked)}")
        restricted = policy.get("restricted_routes", {})
        grants_by_label = {}
        for label, grants in restricted.items():
            grants_by_label[label] = {grant_identity(grant) for grant in grants}
        return {
            "kind": "arc",
            "profiles_by_label": profiles_by_label,
            "attestations_by_label": attestations_by_label,
            "restricted_grants": grants_by_label,
        }

    allowed = runner.get("profiles", list(profiles))
    if (
        not isinstance(allowed, list)
        or not allowed
        or not all(isinstance(name, str) and name in profiles for name in allowed)
        or len(allowed) != len(set(allowed))
    ):
        raise AuditError("repository runner profiles must be unique known profiles")
    return {"kind": "legacy", "profiles": tuple(allowed)}


def grant_identity(grant):
    return grant["repository"], grant["workflow"], grant["job"]


def canonical_caller_label(value, repository):
    """Resolve the exact governed caller expression for the repository under audit."""
    if value == XCSH_LINKED_ISSUE_ROUTE:
        xcsh = repository == XCSH_REPOSITORY
        return "ubuntu-latest" if xcsh else "managed-socketless"
    for name, expression in CANONICAL_SUPER_LINTER_INPUTS.items():
        if value != expression:
            continue
        prefix = "xcsh" if repository == XCSH_REPOSITORY else "managed"
        suffix = "container-build"
        if name == "socketless_runner_label":
            suffix = "socketless"
        return f"{prefix}-{suffix}"
    return value


def canonical_route_label(value, repository):
    """Resolve only exact governed scalar or fork-safe compute expressions."""
    value = tuple(value) if isinstance(value, list) else value
    value = canonical_caller_label(value, repository)
    hosted_super_linter_labels = {
        HOSTED_SOCKET_EXPR: "ubuntu-latest",
        XCSH_HOSTED_SOCKET_EXPR: "ubuntu-latest",
        HOSTED_BUILD_EXPR: "ubuntu-24.04",
        XCSH_HOSTED_BUILD_EXPR: "ubuntu-24.04",
    }
    if value in hosted_super_linter_labels:
        return hosted_super_linter_labels[value]
    if value == RELEASE_CHAIN_LINKED_ISSUE_ROUTE_EXPRESSION:
        if repository in RELEASE_CHAIN_REPOSITORIES:
            return "ubuntu-latest"
        return DOCS_SOCKETLESS_ROUTE_LABELS.get(repository, "managed-socketless")
    if value in DOCS_ROUTE_LABELS_BY_EXPRESSION:
        labels = DOCS_ROUTE_LABELS_BY_EXPRESSION[value]
        return labels.get(repository, "managed-socketless")
    for label, expression in TRUSTED_COMPUTE_ROUTE_EXPRESSIONS.items():
        if value == expression:
            return label
    return value


def scoped_route_label(repository, relative, job_id, value):
    """Resolve the exact fork-isolated provider shell job and no other context."""
    expression = "${{ github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name != github.repository && 'ubuntu-latest' || 'managed-socketless' }}"
    if (
        repository == PROVIDER_REPOSITORY
        and relative == ".github/workflows/ci.yml"
        and job_id == "validate-shell-scripts"
        and value == expression
    ):
        return "managed-socketless"
    return value


def trusted_dynamic_route_labels(repository, relative, job_id, runs_on, workflow):
    """Resolve exact manual benchmark route expressions in their job context."""
    triggers = workflow_on(workflow)
    if (
        repository == PROVIDER_REPOSITORY
        and relative == PROVIDER_BENCHMARK_WORKFLOW
        and runs_on == PROVIDER_MANUAL_COMPUTE_ROUTE_EXPRESSION
        and isinstance(triggers, dict)
        and set(triggers) == {"workflow_dispatch"}
    ):
        return PROVIDER_MANUAL_COMPUTE_ROUTE_LABELS.get(job_id)
    if (
        repository != XCSH_REPOSITORY
        or relative != XCSH_COMPUTE_WORKFLOW
        or runs_on != XCSH_MANUAL_COMPUTE_ROUTE_EXPRESSION
        or not isinstance(triggers, dict)
        or set(triggers) != {"workflow_dispatch"}
    ):
        return None
    return XCSH_MANUAL_COMPUTE_ROUTE_LABELS.get(job_id)


def profile_for_route(runs_on, profiles, routes, repository):
    """Resolve one security-equivalent profile for an exact scheduling route."""
    if routes["kind"] == "arc":
        if not isinstance(runs_on, str):
            return None
        label = canonical_route_label(runs_on, repository)
        return routes["profiles_by_label"].get(label)
    if not isinstance(runs_on, list) or len(runs_on) != 5:
        return None
    expected_prefix = ["self-hosted", "Linux", "X64"]
    repository_labels = {
        repository.split("/", 1)[1],
        CANONICAL_REPOSITORY_LABEL,
    }
    if runs_on[:3] != expected_prefix or runs_on[3] not in repository_labels:
        return None
    candidates = []
    for name in routes["profiles"]:
        spec = profiles[name]
        if spec.get("labels") == [runs_on[4]]:
            candidates.append((name, spec))
    if candidates:
        reference = candidates[0][1]
        if all(spec == reference for _, spec in candidates[1:]):
            return candidates[0][0]
    return None


def reusable_definition_profile(repository, relative, job_id, runs_on):
    """Resolve only the two governed reusable definitions' exact fallback expressions."""
    if repository != "f5-sales-demo/docs-control":
        return None
    expected = REUSABLE_DEFINITION_ROUTES.get((relative, job_id))
    if expected is None or runs_on != expected[1]:
        return None
    return expected[0]


def validate_reusable_runner_inputs(job, routes, profiles, default_profile, repository):
    """Validate runner-label inputs on governed reusable workflow calls."""
    uses = job.get("uses")
    target = uses.rsplit("@", 1)[0] if isinstance(uses, str) and "@" in uses else uses
    if target not in REUSABLE_RUNNER_WORKFLOWS:
        return
    inputs = job.get("with", {})
    if not isinstance(inputs, dict):
        raise AuditError("reusable workflow with inputs must be an object")
    names = ("socketless_runner_label", "container_build_runner_label")
    values = {name: inputs.get(name, "") for name in names}
    supplied = {name for name, value in values.items() if value not in (None, "")}
    if supplied and supplied != set(names):
        raise AuditError("ARC reusable runner labels must be supplied together")
    if not supplied:
        if routes["kind"] == "arc":
            raise AuditError("ARC reusable workflow call requires both runner labels")
        return
    if routes["kind"] != "arc":
        raise AuditError("legacy reusable workflow calls cannot override runner labels")
    conditional = set()
    for name, value in values.items():
        if value == CANONICAL_SUPER_LINTER_INPUTS[name]:
            conditional.add(name)
    if conditional:
        if conditional != set(names) or not target.endswith("/super-linter.yml"):
            message = "conditional ARC runner labels must be supplied together"
            raise AuditError(message)
        for name in names:
            values[name] = canonical_caller_label(values[name], repository)
    expected_profiles = {
        "socketless_runner_label": default_profile,
        "container_build_runner_label": "container-build",
    }
    for name, expected_profile in expected_profiles.items():
        value = values[name]
        safe_label = isinstance(value, str) and SAFE_RUNNER_LABEL_RE.fullmatch(value)
        if not safe_label:
            raise AuditError(f"{name} must be a safe scalar label")
        resolved = routes["profiles_by_label"].get(value)
        if resolved != expected_profile or expected_profile not in profiles:
            raise AuditError(f"{name} does not match its policy-approved profile")


def exception_for(exceptions, relative, job_id):
    workflow = exceptions.get(relative, {})
    if not isinstance(workflow, dict):
        raise AuditError(f"hosted exception workflow must be an object: {relative}")
    return workflow.get(job_id)


def is_macos_runner_label(value):
    """Recognize a scalar native Mac label without accepting expressions."""
    return isinstance(value, str) and MACOS_RUNNER_LABEL_RE.fullmatch(value) is not None


def hosted_macos_alternatives(exception):
    """Accept only explicit scalar Mac labels for a governed rolling migration."""
    if not isinstance(exception, dict) or "runs_on_alternatives" not in exception:
        return []
    primary = exception.get("runs_on")
    alternatives = exception["runs_on_alternatives"]
    if (
        not is_macos_runner_label(primary)
        or not isinstance(alternatives, list)
        or not alternatives
        or any(not is_macos_runner_label(label) for label in alternatives)
        or len(set(alternatives)) != len(alternatives)
        or primary in alternatives
    ):
        raise AuditError("invalid macOS runner alternatives")
    return alternatives


def trigger_names(workflow):
    value = workflow_on(workflow)
    if isinstance(value, str):
        return {value}
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return set(value)
    if isinstance(value, dict) and all(isinstance(item, str) for item in value):
        return set(value)
    raise AuditError("workflow trigger is malformed")


def allows_xcsh_arm64_signing(repository, relative, job_id, job, workflow):
    """Authorize only the release job in the protected xcsh reusable workflow."""
    on = workflow_on(workflow)
    condition = job.get("if")
    return (
        repository == XCSH_REPOSITORY
        and relative == XCSH_ARM64_SIGNING_WORKFLOW
        and job_id == "sign-arm64"
        and isinstance(on, dict)
        and set(on) == {"workflow_call"}
        and job.get("runs-on") == XCSH_ARM64_SIGNING_ROUTE
        and job.get("environment") == "release"
        and job.get("permissions", workflow.get("permissions"))
        == {
            "actions": "read",
            "contents": "read",
        }
        and isinstance(condition, str)
        and " ".join(condition.split()) == XCSH_ARM64_SIGNING_GUARD
    )


def allows_xcsh_read_only_mac(repository, relative, job_id, job, workflow):
    """Authorize each dedicated Mac runner job with its exact read-only guard."""
    jobs = {
        (XCSH_ARM64_VERIFY_WORKFLOW, "verify"): (
            XCSH_ARM64_SIGNING_ROUTE,
            "workflow_call",
            XCSH_ARM64_VERIFY_GUARD,
            {"actions": "read", "contents": "read"},
        ),
        (XCSH_X64_CI_WORKFLOW, "run"): (
            XCSH_X64_ROUTE,
            "workflow_call",
            XCSH_X64_CI_GUARD,
            {"contents": "read"},
        ),
    }
    if repository == XCSH_ACTION_REPOSITORY:
        if relative != XCSH_ACTION_IMAC_WORKFLOW:
            return False
        arch = XCSH_ACTION_IMAC_JOBS.get(job_id)
        if arch is None:
            return False
        workflow_env = json.dumps(workflow.get("env"))
        if re.search(r"secrets\s*[.\[]", workflow_env, re.IGNORECASE):
            return False
        route: object = {"group": "xcsh-action-imac", "labels": ["xcsh-action", arch]}
        trigger = "workflow_call"
        guard = XCSH_ACTION_IMAC_GUARD
        permissions = {"contents": "read"}
    else:
        contract = jobs.get((relative, job_id))
        if repository != XCSH_REPOSITORY or contract is None:
            return False
        route, trigger, guard, permissions = contract
    on = workflow_on(workflow)
    condition = job.get("if")
    return (
        isinstance(on, dict)
        and set(on) == {trigger}
        and not (on[trigger] or {}).get("secrets")
        and job.get("runs-on") == route
        and "environment" not in job
        and "secrets" not in job
        and not re.search(r"secrets\s*[.\[]", json.dumps(job), re.IGNORECASE)
        and job.get("permissions", workflow.get("permissions")) == permissions
        and isinstance(condition, str)
        and " ".join(condition.split()) == guard
    )


def audit_xcsh_imac_route(repository, relative, job_id, job):
    """Keep the personal iMac out of the hosted matrix's fallback routes."""
    runs_on = job.get("runs-on")
    if XCSH_IMAC_LABEL in json.dumps(job.get("strategy")).lower():
        return "the xcsh iMac label cannot be supplied by a matrix"
    if XCSH_IMAC_LABEL not in json.dumps(runs_on).lower():
        return None
    route = XCSH_IMAC_JOBS.get((relative, job_id))
    if repository == XCSH_REPOSITORY and route and isinstance(runs_on, str):
        guard, fallback = route
        trusted_arm64 = f"{XCSH_IMAC_MATRIX_ROUTE}({guard})"
        expected = f"${{{{ {trusted_arm64} && '{XCSH_IMAC_LABEL}' || {fallback} }}}}"
        if " ".join(runs_on.split()) == expected:
            return None
    return "the xcsh iMac label requires an approved macOS matrix job and trust guard"


def dependency_names(job):
    needs = job.get("needs") if isinstance(job, dict) else None
    if isinstance(needs, str):
        return (needs,)
    if isinstance(needs, list) and all(isinstance(name, str) for name in needs):
        return tuple(needs)
    return ()


def transitive_dependencies(workflow, job_id):
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        return set(), False

    reachable = set()
    active = {job_id}
    cycle = False

    def visit(name) -> None:
        nonlocal cycle
        if name in active:
            cycle = True
            return
        if name in reachable:
            return
        reachable.add(name)
        dependency_job = jobs.get(name)
        if not isinstance(dependency_job, dict):
            return
        active.add(name)
        for dependency in dependency_names(dependency_job):
            visit(dependency)
        active.remove(name)

    for dependency in dependency_names(jobs.get(job_id)):
        visit(dependency)
    return reachable, cycle


# pylint: disable-next=too-many-arguments,too-many-locals
def audit_docker_route(  # noqa: PLR0917
    workflow, relative, job_id, job, profiles, routes, repository, profile
):
    errors: list[str] = []
    if profile not in profiles or not profiles[profile].get("docker_socket"):
        return errors
    try:
        triggers = trigger_names(workflow)
    except AuditError as exc:
        return [f"Docker-capable job has a malformed trigger: {exc}"]
    allowed = {"pull_request", "push", "schedule", "workflow_call", "workflow_dispatch"}
    if not triggers or not triggers <= allowed:
        errors.append(
            "Docker-capable jobs require a protected push, same-repository PR, or manual dispatch",
        )
        return errors
    if triggers == {"workflow_dispatch"}:
        return errors
    tag_only = job.get("if") == TAG_ONLY_DOCKER_GUARD and "push" in triggers
    if not tag_only:
        pages_build = (
            relative,
            job_id,
        ) == (".github/workflows/github-pages-deploy.yml", "build")
        if pages_build:
            expected_guard = PAGES_DOCKER_GUARD
        elif "schedule" in triggers:
            expected_guard = SCHEDULED_DEFAULT_BRANCH_DOCKER_GUARD
        elif triggers == {"pull_request"}:
            expected_guard = OWNER_BOUND_PR_DOCKER_GUARDS.get(
                (repository, relative, job_id),
                PULL_REQUEST_GUARD,
            )
        elif "push" in triggers or triggers == {"workflow_call"}:
            expected_guard = DEFAULT_BRANCH_DOCKER_GUARD
        else:
            expected_guard = CALLABLE_DOCKER_GUARD
        if job.get("if") != expected_guard:
            errors.append(
                "Docker-capable PR job requires the complete same-repository guard",
            )
    dependencies, cycle = transitive_dependencies(workflow, job_id)
    if cycle:
        errors.append("Docker-capable job dependency graph must be acyclic")
    if "trust-gate" not in dependencies:
        errors.append("Docker-capable PR job requires the socketless trust-gate")
    trust_gate = workflow.get("jobs", {}).get("trust-gate")
    trust_runs_on = trust_gate.get("runs-on") if isinstance(trust_gate, dict) else None
    trust_profile = profile_for_route(trust_runs_on, profiles, routes, repository)
    if trust_profile is None:
        trust_context = repository, relative, "trust-gate", trust_runs_on
        trust_profile = reusable_definition_profile(*trust_context)
    if docker_socket_value(profiles, trust_profile) is not False:
        errors.append("Docker-capable PR job requires a socketless trust-gate job")
    return errors


def step_requires_docker(step):
    """Return whether an executable step needs the Docker socket, not comments."""
    if not isinstance(step, dict):
        return False
    uses = step.get("uses")
    docker_uses = ("docker://", "docker/", "super-linter/super-linter@")
    if isinstance(uses, str) and uses.startswith(docker_uses):
        return True
    run = step.get("run")
    if not isinstance(run, str):
        return False
    executable = "\n".join(line.split("#", 1)[0] for line in run.splitlines())
    return bool(re.search(r"(?<![\w-])docker(?:\s|$)", executable))


def step_has_privileged_package_install(step):
    """Reject self-hosted provisioning assumptions in executable shell content."""
    if not isinstance(step, dict) or not isinstance(step.get("run"), str):
        return False
    executable = "\n".join(line.split("#", 1)[0] for line in step["run"].splitlines())
    return bool(
        re.search(r"(?<![\w-])sudo(?:\s|$)", executable)
        or re.search(r"(?<![\w-])apt(?:-get)?\s+(?:update|install)(?:\s|$)", executable)
    )


# pylint: disable-next=too-many-arguments,too-many-locals
def audit_job(  # noqa: PLR0917
    repository,
    relative,
    job_id,
    job,
    profiles,
    routes,
    exceptions,
    workflow_context,
):
    default_profile, workflow = workflow_context
    errors = []
    if not isinstance(job, dict):
        return [f"{relative}/{job_id}: job must be an object"]
    imac_error = audit_xcsh_imac_route(repository, relative, job_id, job)
    if imac_error is not None:
        errors.append(f"{relative}/{job_id}: {imac_error}")
    if "uses" in job:
        try:
            remote_dependency(job["uses"])
            validate_reusable_runner_inputs(job, routes, profiles, default_profile, repository)  # fmt: skip
        except AuditError as exc:
            errors.append(f"{relative}/{job_id}: {exc}")
        if "runs-on" in job:
            errors.append(
                f"{relative}/{job_id}: reusable-workflow job cannot set runs-on",
            )
        return errors
    runs_on = scoped_route_label(repository, relative, job_id, job.get("runs-on"))
    exception = exception_for(exceptions, relative, job_id)
    identity = (repository, relative, job_id)
    uses_arm64_builder = runs_on == XCSH_ARM64_CONTAINER_LABEL
    if uses_arm64_builder and identity in XCSH_ARM64_CONTAINER_GUARDS:
        exception = None
    if isinstance(runs_on, dict):
        if not (
            allows_xcsh_arm64_signing(repository, relative, job_id, job, workflow)
            or allows_xcsh_read_only_mac(repository, relative, job_id, job, workflow)
        ):
            message = "unapproved runner group or source guard"
            errors.append(f"{relative}/{job_id}: {message}")
        if any(map(step_requires_docker, job.get("steps", []))):
            message = "the restricted Mac runner has no Docker socket"
            errors.append(f"{relative}/{job_id}: {message}")
        if any(map(step_has_privileged_package_install, job.get("steps", []))):
            message = "the restricted Mac runner cannot use sudo"
            errors.append(f"{relative}/{job_id}: {message}")
    elif exception is not None:
        allowed = exception.get("runs_on") if isinstance(exception, dict) else None
        resolved_runs_on = canonical_route_label(runs_on, repository)
        try:
            alternatives = hosted_macos_alternatives(exception)
        except AuditError as exc:
            errors.append(f"{relative}/{job_id}: {exc}")
            alternatives = []
        if allowed == "matrix":
            if not isinstance(runs_on, str) or "matrix." not in runs_on:
                errors.append(
                    f"{relative}/{job_id}: hosted exception requires matrix runs-on",
                )
        elif (
            resolved_runs_on != allowed
            and resolved_runs_on not in alternatives
            and not (
                repository == XCSH_REPOSITORY
                and (relative, job_id) in XCSH_RELEASE_PUBLISHERS
                and resolved_runs_on == "xcsh-socketless"
                and job.get("environment") == "release"
                and "verify-macos-release" in dependency_names(job)
            )
        ):
            errors.append(
                f"{relative}/{job_id}: hosted runs-on {runs_on!r} does not match {allowed!r}",
            )
        reason = exception.get("reason") if isinstance(exception, dict) else None
        if not isinstance(reason, str) or len(reason.strip()) < 12:
            errors.append(f"{relative}/{job_id}: hosted exception reason is incomplete")
    else:
        profile = default_profile
        dynamic_route_labels = trusted_dynamic_route_labels(
            repository,
            relative,
            job_id,
            runs_on,
            workflow,
        )
        is_candidate_job = identity in CANDIDATE_GRANT_IDENTITIES
        is_manual_route = isinstance(runs_on, str) and runs_on in {
            XCSH_MANUAL_COMPUTE_ROUTE_EXPRESSION,
            PROVIDER_MANUAL_COMPUTE_ROUTE_EXPRESSION,
        }
        if is_candidate_job and not is_manual_route:
            message = "candidate job requires the exact manual route expression"
            errors.append(f"{relative}/{job_id}: {message}")
        if is_manual_route and dynamic_route_labels is None:
            message = "manual route requires its workflow_dispatch job context"
            errors.append(f"{relative}/{job_id}: {message}")
        resolved_profile = profile_for_route(
            runs_on,
            profiles,
            routes,
            repository,
        )
        if dynamic_route_labels is not None:
            profiles_by_label = routes["profiles_by_label"]
            dynamic_profiles = set(map(profiles_by_label.get, dynamic_route_labels))
            if None not in dynamic_profiles and len(dynamic_profiles) == 1:
                resolved_profile = next(iter(dynamic_profiles))
        if resolved_profile is None:
            definition_context = repository, relative, job_id, runs_on
            resolved_profile = reusable_definition_profile(*definition_context)
        if resolved_profile is not None:
            profile = resolved_profile
        valid_route = resolved_profile is not None
        if not valid_route:
            errors.append(
                f"{relative}/{job_id}: runs-on must use the canonical repository route, got {runs_on!r}",
            )
        canonical_label = canonical_route_label(
            runs_on,
            repository,
        )
        route_labels = dynamic_route_labels or frozenset({canonical_label})
        for route_label in route_labels:
            grants = routes.get("restricted_grants", {}).get(route_label)
            if grants is None:
                continue
            if identity not in grants:
                errors.append(
                    f"{relative}/{job_id}: restricted runner route is not allowlisted",
                )
            if runs_on == route_label and not benchmark_trust_guard_is_allowed(
                repository,
                relative,
                job_id,
                route_label,
                job.get("if"),
            ):
                errors.append(
                    f"{relative}/{job_id}: direct restricted route requires the exact same-repository benchmark guard",
                )
        steps = job.get("steps", [])
        requires_docker = any(map(step_requires_docker, steps))
        profile_has_socket = docker_socket_value(profiles, profile) is True
        if requires_docker and not profile_has_socket:
            errors.append(
                f"{relative}/{job_id}: Docker workload requires a Docker socket profile",
            )
        route_errors = audit_docker_route(
            workflow,
            relative,
            job_id,
            job,
            profiles,
            routes,
            repository,
            profile,
        )
        route_prefix = f"{relative}/{job_id}: "
        errors.extend(route_prefix + error for error in route_errors)
        if any(map(step_has_privileged_package_install, steps)):
            errors.append(
                f"{relative}/{job_id}: self-hosted jobs cannot use sudo or apt package installation",
            )
    for index, step in enumerate(job.get("steps", [])):
        if not isinstance(step, dict) or "uses" not in step:
            continue
        try:
            remote_dependency(step["uses"])
        except AuditError as exc:
            errors.append(f"{relative}/{job_id}/steps/{index}: {exc}")
    return errors


def audit_repository(root, repository, policy_path):
    root = Path(root)
    policy, exceptions = load_policy(policy_path, repository)
    profiles = policy["profiles"]
    routes = repository_routes(policy, repository)
    errors = []
    actual_exceptions = set()
    workflows = root / ".github/workflows"
    for path in sorted((*workflows.glob("*.yml"), *workflows.glob("*.yaml"))):
        relative = path.relative_to(root).as_posix()
        try:
            document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            errors.append(f"{relative}: cannot parse workflow: {exc}")
            continue
        if not isinstance(document, dict) or not isinstance(document.get("jobs"), dict):
            errors.append(f"{relative}: workflow must contain a jobs object")
            continue
        if workflow_on(document) is None:
            errors.append(f"{relative}: workflow trigger is missing")
        for job_id, job in document["jobs"].items():
            if exception_for(exceptions, relative, job_id) is not None:
                actual_exceptions.add((relative, job_id))
            errors.extend(
                audit_job(
                    repository,
                    relative,
                    job_id,
                    job,
                    profiles,
                    routes,
                    exceptions,
                    (policy["defaults"]["profile"], document),
                )
            )
    declared_exceptions = set()
    for workflow, jobs in exceptions.items():
        for job_id in jobs:
            declared_exceptions.add((workflow, job_id))
    staged_exceptions = set()
    is_provider = repository == PROVIDER_REPOSITORY
    route_labels = routes.get("profiles_by_label", {})
    if is_provider and PROVIDER_CANDIDATE_LABEL in route_labels:
        staged_exceptions.add((PROVIDER_BENCHMARK_WORKFLOW, "hosted-serial"))
    signing_workflow_present = (root / XCSH_ARM64_SIGNING_WORKFLOW).is_file()
    if repository == XCSH_REPOSITORY and not signing_workflow_present:
        staged_exceptions.add((XCSH_ARM64_SIGNING_WORKFLOW, "sign-intel"))
    unused_exceptions = declared_exceptions - actual_exceptions - staged_exceptions
    for workflow, job_id in sorted(unused_exceptions):
        errors.append(f"unused hosted exception: {workflow}/{job_id}")
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--repository", required=True)
    parser.add_argument(
        "--policy",
        type=Path,
        default=Path(".github/config/self-hosted-runner-policy.json"),
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        errors = audit_repository(args.root, args.repository, args.policy)
    except AuditError as exc:
        errors = [str(exc)]
    if args.json:
        print(json.dumps({"repository": args.repository, "errors": errors}, indent=2))
    else:
        for error in errors:
            print(f"::error::{error}", file=sys.stderr)
        if not errors:
            message = "validated workflow routing and immutable pins"
            print(f"{message} for {args.repository}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
