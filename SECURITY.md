# Security policy

kube-tower only reads from your clusters and registries: it never creates, modifies or deletes
Kubernetes objects, and it never displays secret values.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's
[private vulnerability reporting](https://github.com/Arcanexus/kube-tower/security/advisories/new)
instead. You will get an answer as soon as possible.

## Verifying the image and the chart

From 1.5.0, the image `ghcr.io/arcanexus/kube-tower` and the chart `oci://ghcr.io/arcanexus/charts/kube-tower`
are signed with cosign (keyless, the identity of the GitHub Actions workflows of this repository) and the
image carries its SBOM and provenance. See [Signed images and SBOM](docs/supply-chain.md).

## Supported versions

Only the latest release receives security fixes.
