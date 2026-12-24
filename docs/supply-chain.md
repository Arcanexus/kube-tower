# Signed images and SBOM

Every image `ghcr.io/arcanexus/kube-tower` and every chart `oci://ghcr.io/arcanexus/charts/kube-tower`
published by the CI is **signed with [cosign](https://docs.sigstore.dev/)**, without a key: the signature
holds the identity of the GitHub Actions workflow that built it, recorded in Sigstore's public
transparency log. Each image also carries its **SBOM** (the list of its packages) and its **provenance**
(how and from which commit it was built).

## Verify an image

```sh
cosign verify ghcr.io/arcanexus/kube-tower:1.5.1 \
  --certificate-identity-regexp '^https://github.com/Arcanexus/kube-tower/\.github/workflows/docker-publish\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

For an image of the `main` branch, end the identity with `@refs/heads/main`. A verification that fails
means the image was not built by this repository's workflow: do not run it.

The chart:

```sh
cosign verify ghcr.io/arcanexus/charts/kube-tower:1.5.1 \
  --certificate-identity-regexp '^https://github.com/Arcanexus/kube-tower/\.github/workflows/helm-publish\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Admission controllers can require the signature before a pod starts, for instance a
[Kyverno](https://kyverno.io/docs/writing-policies/verify-images/sigstore/) `verifyImages` rule with the
same subject and issuer, or the Sigstore policy-controller.

## SBOM

Three ways to read it:

- **SPDX file of the release**: `kube-tower-v1.5.1.spdx.json` is attached to each
  [GitHub Release](https://github.com/Arcanexus/kube-tower/releases) (also in the artifacts of the
  *Docker Build* run, for the `main` branch).
- **cosign attestation** on the image, signed like the image:

  ```sh
  cosign verify-attestation --type spdxjson ghcr.io/arcanexus/kube-tower:1.5.1 \
    --certificate-identity-regexp '^https://github.com/Arcanexus/kube-tower/\.github/workflows/docker-publish\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    | jq -r .payload | base64 -d | jq .predicate
  ```

- **BuildKit attestations**, one SBOM and one provenance per platform (amd64, arm64, arm/v7):

  ```sh
  docker buildx imagetools inspect ghcr.io/arcanexus/kube-tower:1.5.1 --format '{{ json .SBOM }}'
  docker buildx imagetools inspect ghcr.io/arcanexus/kube-tower:1.5.1 --format '{{ json .Provenance }}'
  ```

Scanners read the SBOM directly: `trivy sbom kube-tower-v1.5.1.spdx.json`, `grype sbom:kube-tower-v1.5.1.spdx.json`.

Images and charts published before 1.5.0 are not signed and have no SBOM.

## Build

The workflows that build and publish the image and the chart use third-party GitHub Actions pinned
by commit SHA (`uses: docker/build-push-action@<sha> # v7.4.0`), not by tag: a tag can be moved to other
code, a commit cannot. Dependabot (`github-actions` ecosystem) proposes the new versions every week and
updates the SHA and the comment together. Only the jobs that publish get `packages: write` or
`id-token: write`.
