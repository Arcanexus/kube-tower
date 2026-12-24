#!/usr/bin/env bash
# End-to-end test of the chart's distributed mode on a kind cluster, with the kube-tower:e2e image
# loaded in it: every pod starts, a scan goes through the worker and trivy pods (tasks and results in
# Valkey), the UI pods show the state the controller publishes in Valkey, and a standby controller takes
# over (with the inventory kept in Valkey) when the active one stops.
set -euo pipefail

NS=kube-tower
RELEASE=kube-tower
cd "$(dirname "$0")/../.."

log() { echo "--- $*"; }

diagnose() {
    log "diagnostics"
    kubectl -n "$NS" get pods,svc,lease -o wide || true
    for pod in $(kubectl -n "$NS" get pods -o name); do
        echo "=== $pod"
        kubectl -n "$NS" logs "$pod" --all-containers --tail=60 || true
    done
}
trap 'diagnose' ERR

# Waits until the command succeeds: wait_for <seconds> <description> <command...>
wait_for() {
    local timeout=$1 what=$2
    shift 2
    local end=$((SECONDS + timeout))
    until "$@" >/dev/null 2>&1; do
        if ((SECONDS > end)); then
            echo "timeout after ${timeout}s: $what" >&2
            "$@" || true
            return 1
        fi
        sleep 5
    done
    log "$what"
}

# GET <url> from a pod (target: pod/<name> or deploy/<name>), with the Python of the image, as the admin
# account (Basic auth, its password in the auth Secret the controller creates)
PASSWORD=""
fetch() {
    kubectl -n "$NS" exec "$1" -- python -c '
import base64, sys, urllib.request
auth = base64.b64encode(sys.argv[2].encode()).decode()
request = urllib.request.Request(sys.argv[1], headers={"Authorization": f"Basic {auth}"})
sys.stdout.write(urllib.request.urlopen(request, timeout=20).read().decode())' "$2" "admin:$PASSWORD"
}
# HTTP status of a GET <url> without credentials
status() {
    kubectl -n "$NS" exec "$1" -- python -c '
import sys, urllib.error, urllib.request
try:
    print(urllib.request.urlopen(sys.argv[1], timeout=20).status)
except urllib.error.HTTPError as exc:
    print(exc.code)' "$2"
}
snapshot() { fetch deploy/"$RELEASE"-ui http://127.0.0.1:8080/api/snapshot; }
scanned() { snapshot | jq -e '.finished_at != null and (.images | length) > 0'; }
vulnerabilities_scanned() { snapshot | jq -e '.vulnerabilities_finished_at != null'; }
holder() { kubectl -n "$NS" get lease "$RELEASE"-controller -o jsonpath='{.spec.holderIdentity}'; }
# The controller Service (its /metrics, port 9090) reaches the pod of the active controller only (labelled by it)
active_endpoint() {
    [ "$(kubectl -n "$NS" get pods -l kube-tower.arcanexus.com/active-controller=true -o name)" = "pod/$(holder)" ] &&
        [ "$(kubectl -n "$NS" get endpoints "$RELEASE"-controller -o json | jq '[.subsets[]?.addresses[]?] | length')" = "1" ]
}

log "install"
kubectl create namespace "$NS"
helm install "$RELEASE" charts/kube-tower -n "$NS" -f tests/e2e/distributed-values.yaml --wait --timeout 10m
kubectl -n "$NS" get pods -o wide

log "admission policy: the ServiceAccount creates only its own Secrets, labels only its own pods"
if kubectl api-resources --api-group=admissionregistration.k8s.io -o name | grep -q '^validatingadmissionpolicies'; then
    kubectl get validatingadmissionpolicy "$RELEASE"-"$NS"
    sa=system:serviceaccount:$NS:$RELEASE
    denied() { ! "$@" 2>/tmp/denied && grep -q "ValidatingAdmissionPolicy" /tmp/denied && cat /tmp/denied; }
    denied kubectl -n "$NS" --as="$sa" create secret generic not-kube-towers --from-literal=a=b
    pod=$(kubectl -n "$NS" get pods -l app.kubernetes.io/component=worker -o jsonpath='{.items[0].metadata.name}')
    denied kubectl -n "$NS" --as="$sa" label pod "$pod" other=label
    kubectl -n "$NS" --as="$sa" label --overwrite pod "$pod" kube-tower.arcanexus.com/active-controller=false
    kubectl -n "$NS" label pod "$pod" kube-tower.arcanexus.com/active-controller-
fi

log "login (auth.enabled, on by default)"
wait_for 120 "the controller created the auth Secret" kubectl -n "$NS" get secret "$RELEASE"-auth
PASSWORD=$(kubectl -n "$NS" get secret "$RELEASE"-auth -o jsonpath='{.data.admin\.password}' | base64 -d)
[ -n "$PASSWORD" ]
[ "$(status deploy/"$RELEASE"-ui http://127.0.0.1:8080/api/snapshot)" = 401 ]
# The ui pods read the Secret once the kubelet has mounted it (about a minute)
wait_for 180 "the admin account logs in on the ui pods" snapshot

log "one active controller"
wait_for 120 "the controller Service reaches the active controller" active_endpoint
first=$(holder)
[ -n "$first" ]
echo "active controller: $first"

wait_for 600 "a scan went through the worker pods" scanned
snapshot | jq '{finished_at, images: (.images | length), charts: (.charts | length), errors: (.errors | length)}'
wait_for 900 "the trivy pod scanned the vulnerabilities" vulnerabilities_scanned
snapshot | jq '[.images[] | select(.vulnerabilities != null and .vulnerabilities.message == null)] | length'

# krr ran in its pod for the cluster, called by a worker with its ServiceAccount token (no Prometheus in
# kind: its answer is an error of krr itself, not a refusal of the krr server)
krr_answered() { snapshot | jq -e '.resource_scans | length > 0'; }
wait_for 600 "krr answered for the cluster" krr_answered
snapshot | jq '.resource_scans'
snapshot | jq -e '[.resource_scans[] | select((.message // "") | test("krr server (answered 40|.*unreachable)"))] | length == 0'

# Every ui pod shows the same inventory, published by the controller in Valkey
for pod in $(kubectl -n "$NS" get pods -l app.kubernetes.io/component=ui -o name); do
    count=$(fetch "$pod" http://127.0.0.1:8080/api/snapshot | jq '.images | length')
    echo "$pod: $count images"
    [ "$count" -gt 0 ]
done
# The pages answer, and the metrics come from the controller
# grep reads all of a page (no -q): with pipefail, a fetch cut short by `grep -q` fails with SIGPIPE (141)
fetch deploy/"$RELEASE"-ui http://127.0.0.1:8080/ | grep kube-tower >/dev/null
fetch deploy/"$RELEASE"-ui http://"$RELEASE"-controller:9090/metrics | grep kube_tower_image_outdated >/dev/null

log "every pod tells it is there and ships its log lines"
pods() { kubectl -n "$NS" get pods -l 'app.kubernetes.io/component in (controller,ui,worker,trivy)' -o jsonpath='{.items[*].metadata.name}'; }
all_reported() {
    page=$(fetch deploy/"$RELEASE"-ui http://127.0.0.1:8080/administration/processes) || return 1
    for pod in $(pods); do grep -q "<code>$pod</code>" <<<"$page" || return 1; done
    ! grep -q 'process-lost' <<<"$page"
}
wait_for 60 "the Administration page lists every pod, none lost" all_reported
worker_logs() { fetch deploy/"$RELEASE"-ui "http://127.0.0.1:8080/administration?tab=logs&role=worker" | grep "class=\"log-source\" title=\"Roles: worker\">$RELEASE-worker-" >/dev/null; }
wait_for 60 "the Logs page shows the lines of the worker pods" worker_logs

log "failover"
images=$(snapshot | jq '.images | length')
kubectl -n "$NS" delete pod "$first" --wait=false
standby_took_over() { h=$(holder) && [ -n "$h" ] && [ "$h" != "$first" ] && active_endpoint; }
wait_for 120 "the standby controller took over" standby_took_over
echo "active controller: $(holder)"
# The new controller read the inventory from Valkey: no new scan needed to show it
same_inventory() { [ "$(snapshot | jq '.images | length')" = "$images" ]; }
wait_for 60 "the UI shows the inventory kept in Valkey" same_inventory
kubectl -n "$NS" logs "$(holder)" | grep -E "snapshot read from Redis: [1-9]"

log "rollout of the controller"
kubectl -n "$NS" rollout restart deploy/"$RELEASE"-controller
kubectl -n "$NS" rollout status deploy/"$RELEASE"-controller --timeout=180s
wait_for 120 "an active controller after the rollout" active_endpoint

log "ok"
