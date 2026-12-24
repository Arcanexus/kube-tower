# Dependencies are installed on the build machine (no QEMU emulation) for the target
# architecture: pip only takes wheels built for it (musllinux), and the .pyc files do not depend on
# the CPU. A dependency without such a wheel fails the build instead of being compiled under QEMU.
# Keep both stages on the same Python version (.pyc files are per Python minor version). The version is
# read from the base image, so a Dependabot bump of both FROM lines is all an upgrade needs.
FROM --platform=$BUILDPLATFORM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b AS deps

ARG TARGETARCH
ARG TARGETVARIANT

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

COPY src/requirements.txt /tmp/requirements.txt

RUN set -eu; \
    case "${TARGETARCH}${TARGETVARIANT}" in \
        amd64) arch=x86_64 ;; \
        arm64) arch=aarch64 ;; \
        armv7) arch=armv7l ;; \
        *) echo "unsupported platform ${TARGETARCH}${TARGETVARIANT}" >&2; exit 1 ;; \
    esac; \
    pyver="$(python -c 'import sys; print("%d.%d" % sys.version_info[:2])')"; \
    site="/deps/usr/local/lib/python${pyver}/site-packages"; \
    # Every package, transitive ones included, is pinned with the hashes of its files (pip-compile lock):
    # a file changed on PyPI fails the build.
    cp /tmp/requirements.txt /tmp/locked.txt; \
    if [ "${arch}" = armv7l ]; then \
        # PyYAML has no arm/v7 wheel: build its pure Python version (no C extension, works on any CPU) from
        # its source archive, checked against the lock, then pin the wheel built by its own hash
        awk '/^[a-zA-Z]/{keep=($0 ~ /^pyyaml==/)} keep' /tmp/requirements.txt > /tmp/pyyaml.txt; \
        awk '/^[a-zA-Z]/{skip=($0 ~ /^pyyaml==/)} !skip' /tmp/requirements.txt > /tmp/locked.txt; \
        PYYAML_FORCE_LIBYAML=0 pip wheel --no-deps --no-binary pyyaml --require-hashes \
            -r /tmp/pyyaml.txt --wheel-dir /tmp/wheels; \
        wheel="$(ls /tmp/wheels/pyyaml-*.whl)"; \
        echo "pyyaml @ file://${wheel} --hash=sha256:$(sha256sum "${wheel}" | cut -d' ' -f1)" >> /tmp/locked.txt; \
    fi; \
    pip install --target "${site}" --only-binary=:all: --require-hashes \
        --python-version "${pyver}" --implementation cp --abi "cp$(echo "${pyver}" | tr -d .)" \
        --platform "musllinux_1_2_${arch}" --platform "musllinux_1_1_${arch}" \
        -r /tmp/locked.txt; \
    # kubernetes ships an asyncio client kube-tower does not use (~65 MB with the aiohttp stack)
    rm -rf "${site}/kubernetes/aio" "${site}/bin"; \
    for pkg in aiohttp aiohttp_retry aiohappyeyeballs aiosignal attr attrs frozenlist multidict propcache yarl; do \
        rm -rf "${site}/${pkg}" "${site}/${pkg}"-*.dist-info; \
    done; \
    find "${site}/kubernetes" -depth \( -name test -o -name '*_test.py' \) -exec rm -rf {} +


FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

# uvicorn trusts X-Forwarded-Proto/For from the ingress controller (TLS terminated upstream). The chart sets
# it from proxy.forwardedAllowIps: the addresses of the ingress controller pods (a CIDR) rather than anyone.
ENV FORWARDED_ALLOW_IPS=*

# Unprivileged user, matches runAsUser in the Helm chart. pip is not used at run time: removed with
# the packages it vendors (setuptools, msgpack, urllib3...), which image scanners report with their CVEs.
RUN adduser -D -H -u 10001 -s /sbin/nologin kube-tower \
    && rm -rf /usr/local/bin/pip* /usr/local/lib/python3.*/site-packages/pip \
        /usr/local/lib/python3.*/site-packages/pip-*.dist-info /usr/local/lib/python3.*/ensurepip/_bundled

# /deps holds usr/local/lib/python3.X/site-packages, X being the version of the base image
COPY --from=deps /deps/ /
COPY src/ /app/src/

# Version shown by the UI and the metrics, given by the CI from the image tag
ARG VERSION=dev
ENV KUBE_TOWER_VERSION=${VERSION}

WORKDIR /app
USER 10001

EXPOSE 8080
CMD ["python", "-m", "uvicorn", "--factory", "kube_tower.main:create_app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
