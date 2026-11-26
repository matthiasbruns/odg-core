#!/usr/bin/env bash
# Reproduces the review findings for open-component-model/odg-core#1281.
# Builds from a clean `git archive` of $SHA:
#   head       final image, unmodified PR head                    (F0, F7)
#   fixed      PR head + probes/loader-fix.patch (F0 fix only)    (F1-F6)
#   installer  the Dockerfile's `installer` stage (has /bin/sh, git) as control
# F1-F6 do not depend on the loader; they need the patch only because nothing can
# start in the unmodified image. See README.md.
#
# Env:
#   SHA        PR head to test (default: ff037aa3)
#   CTR        container CLI: podman (default) or docker
#   PLATFORM   build platform (default: linux/arm64)
#   MIRROR     freshclam mirror host:port reachable from containers
#              (default: host.containers.internal:18080, i.e. a local
#              `kubectl -n odg port-forward --address 127.0.0.1 svc/freshclam 18080:8080`)
#   KUBECONFIG optional; enables the kubelet preStop check (F5)
#   SKIP_BUILD=1 reuses images built by an earlier run
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(git -C "$HERE" rev-parse --show-toplevel)
SHA=${SHA:-ff037aa34b72b3e78ef99f9de4a8f3c320bdcc4b}
CTR=${CTR:-podman}
PLATFORM=${PLATFORM:-linux/arm64}
MIRROR=${MIRROR:-host.containers.internal:18080}
WORK=${WORK:-$(mktemp -d)}; mkdir -p "$WORK"
TAG=pr1281-${SHA:0:8}
HEAD_IMG=localhost/odg-core:$TAG
FIXED_IMG=localhost/odg-core:$TAG-loaderfix
INSTALLER=localhost/odg-core:$TAG-installer

say() { printf '\n## %s\n' "$*"; }
verdict() { printf 'RESULT %s: %s\n' "$1" "$2"; }
run_img() { "$CTR" run --rm --platform "$PLATFORM" "$@"; }

build() { # build <context> <tag> [extra args]
    local ctx=$1 ref=$2; shift 2
    "$CTR" build --platform "$PLATFORM" "$@" --build-arg ODG_CORE_LIBS_VERSION=0.0.0+pr1281 \
        -t "$ref" -f "$ctx/Dockerfile" "$ctx" > "$WORK/build-${ref##*:}.log" 2>&1 \
        || { echo "build of $ref failed, see $WORK/build-${ref##*:}.log"; exit 1; }
}

say "setup"
echo "date:     $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "sha:      $SHA ($(git -C "$REPO" log -1 --format=%s "$SHA"))"
echo "runtime:  $("$CTR" --version)"
echo "platform: $PLATFORM"

if [[ "${SKIP_BUILD:-0}" != 1 ]]; then
    rm -rf "$WORK/src" "$WORK/src-loaderfix" && mkdir -p "$WORK/src"
    git -C "$REPO" archive "$SHA" | tar -x -C "$WORK/src"
    (cd "$WORK/src" && ODG_CORE_LIBS_VERSION=0.0.0+pr1281 uv run --quiet python3 setup.py -q \
        bdist_wheel --dist-dir dist >/dev/null 2>&1)
    cp -R "$WORK/src" "$WORK/src-loaderfix"
    (cd "$WORK/src-loaderfix" && git apply "$HERE/probes/loader-fix.patch")
    build "$WORK/src" "$HEAD_IMG"
    build "$WORK/src" "$INSTALLER" --target installer
    build "$WORK/src-loaderfix" "$FIXED_IMG"
fi
for ref in "$HEAD_IMG" "$FIXED_IMG" "$INSTALLER"; do
    echo "image: $ref $("$CTR" image inspect --format '{{.Id}}' "$ref")"
done
echo "loader-fix.patch:"; sed 's/^/    /' "$HERE/probes/loader-fix.patch"

# ---------------------------------------------------------------------------
say "F0 unmodified head: no process can start (dynamic loader missing)"
for argv in "python3 -c print(1)" "/usr/bin/freshclam --version" "/usr/local/bin/pg_dump --version"; do
    printf '%s -> ' "$argv"
    # shellcheck disable=SC2086
    run_img --entrypoint "${argv%% *}" "$HEAD_IMG" ${argv#* } 2>&1 | tr -d '\n' | cut -c1-200
    echo
done
run_img --entrypoint sh "$INSTALLER" -c '
echo "installer stage: PT_INTERP of python3.14 = $(readelf -l /usr/bin/python3.14 | grep -o "interpreter: [^]]*")"
echo "installer stage: /lib -> $(readlink /lib), rpm -ql glibc lists: $(rpm -ql glibc | grep ld-linux)"
echo "installer stage: /rootfs/lib holds: [$(ls /rootfs/lib)]"'
c=$("$CTR" create --platform "$PLATFORM" "$HEAD_IMG")
echo "final image ld-linux entries: $("$CTR" export "$c" | tar -t | grep ld-linux | tr '\n' ' ')"
"$CTR" rm -f "$c" >/dev/null
f0=$(run_img "$HEAD_IMG" python3 -c 'print("python ok")' 2>&1)
f0_fixed=$(run_img "$FIXED_IMG" python3 -c 'print("python ok")' 2>&1)
echo "head: $f0" | tr -d '\n' | cut -c1-160; echo
echo "head + loader-fix.patch: $f0_fixed"
[[ "$f0" != *"python ok"* && "$f0_fixed" == "python ok" ]] \
    && verdict F0 "REPRODUCED (head cannot exec python; same head with only the loader symlink can)" \
    || verdict F0 "NOT REPRODUCED"

say "binaries: head + loader-fix vs installer stage"
for ref in "$FIXED_IMG" "$INSTALLER"; do
    run_img --entrypoint /opt/venv/bin/python3 "$ref" -c '
import os, shutil, sys
names = ["sh", "sleep", "git", "helm"]
print(sys.argv[1], " ".join(f"{n}={shutil.which(n)}" for n in names),
      "git-remote-https=" + str(os.path.exists("/usr/libexec/git/git-remote-https")))
' "$ref"
done

# ---------------------------------------------------------------------------
say "F1 malware hit raises instead of returning a finding (+ F2 clamd log lost)"
# clamav.yaml mounts the freshclam config at /etc/clamav/freshclam.conf (Alpine path);
# SUSE freshclam reads /etc/freshclam.conf, and malware/clamav.py:58 runs
# `freshclam --version` (without --config-file) whenever clamd reports malware.
printf 'DatabaseMirror %s\nPrivateMirror %s\n' "$MIRROR" "$MIRROR" > "$WORK/freshclam.conf"
run_entrypoint() {
    run_img --read-only --user 10000:10000 \
        --tmpfs /tmp:mode=1777 --tmpfs /run/clamav:mode=1777 \
        --tmpfs /var/log/clamav:mode=1777 --tmpfs /var/lib/clamav:mode=1777 \
        -v "$WORK/freshclam.conf:/etc/clamav/freshclam.conf:ro" "$@" \
        -v "$HERE/probes:/probe:ro" -e PYTHONPATH=/probe \
        "$FIXED_IMG" python3 /clamav_entrypoint.py
}
run_entrypoint > "$WORK/entrypoint-chart-layout.log" 2>&1 &
run_entrypoint -v "$WORK/freshclam.conf:/etc/freshclam.conf:ro" > "$WORK/entrypoint-control.log" 2>&1 &
wait
for run in chart-layout control; do
    echo "--- entrypoint run: $run"
    grep -v '^\s*$' "$WORK/entrypoint-$run.log"
done
grep -q 'PROBE: scan raised: CalledProcessError' "$WORK/entrypoint-chart-layout.log" \
    && grep -q 'PROBE: scan result: ClamAVMalwareFinding' "$WORK/entrypoint-control.log" \
    && verdict F1 "REPRODUCED (chart layout raises on EICAR; control with /etc/freshclam.conf returns the finding)" \
    || verdict F1 "NOT REPRODUCED"

# clamd.log lines look like 'Thu Nov 26 11:05:11 2026 -> ...'; count them in container stdout
logged=$(grep -oE 'clamd.log has [0-9]+ lines' "$WORK/entrypoint-chart-layout.log" | grep -oE '[0-9]+')
forwarded=$(grep -vE '^PROBE' "$WORK/entrypoint-chart-layout.log" | grep -cE '^[A-Z][a-z]{2} [A-Z][a-z]{2} +[0-9]+ [0-9:]{8} [0-9]{4} -> ')
echo "clamd.log lines: ${logged:-?}, of which forwarded to stdout: $forwarded"

echo "--- control: entrypoint's _tail_log thread without and with os.execv"
for mode in noexec exec; do
    printf '%s: ' "$mode"
    run_img --read-only --tmpfs /tmp:mode=1777 -e MODE=$mode "$FIXED_IMG" python3 -c '
import os, sys, threading, time
sys.path.insert(0, "/")
import clamav_entrypoint as ep
log = "/tmp/clamd.log"; open(log, "a").close()
threading.Thread(target=ep._tail_log, args=(log,), daemon=True).start()
time.sleep(1)
worker = "import time\nopen(\"/tmp/clamd.log\", \"a\").write(\"clamd-line\\n\")\ntime.sleep(3)\nprint(\"worker done\")"
if os.environ["MODE"] == "exec":
    os.execv("/opt/venv/bin/python3.14", ["python3", "-c", worker])
exec(worker)
' | tr '\n' ' '
    echo
done
[[ "${logged:-0}" -gt 0 && "$forwarded" -eq 0 ]] \
    && verdict F2 "REPRODUCED (clamd.log has $logged lines, none reach container stdout)" \
    || verdict F2 "NOT REPRODUCED"

# ---------------------------------------------------------------------------
say "F3 freshclam OnUpdateExecute hook never runs (no /bin/sh)"
# same hook as src/freshclam/freshclam.conf:16
cat > "$WORK/freshclam-hooks.conf" <<EOF
DatabaseMirror $MIRROR
PrivateMirror $MIRROR
DatabaseDirectory /www
UpdateLogFile /freshclam/freshclam.log
OnUpdateExecute echo up-to-date > /freshclam/status
EOF
f3=()
for ref in "$FIXED_IMG" "$INSTALLER"; do
    out=$(run_img --user 10000:10000 --tmpfs /www:mode=1777 --tmpfs /freshclam:mode=1777 \
        -v "$WORK/freshclam-hooks.conf:/cfg/freshclam.conf:ro" --entrypoint /opt/venv/bin/python3 "$ref" -c '
import os, subprocess
r = subprocess.run(["/usr/bin/freshclam", "--config-file", "/cfg/freshclam.conf"], capture_output=True, text=True)
updated = [l for l in r.stdout.splitlines() if " updated " in l]
status = open("/freshclam/status").read().strip() if os.path.exists("/freshclam/status") else "MISSING"
print(f"freshclam rc={r.returncode} updated={len(updated)} status-file={status}")
')
    echo "$ref: $out"; f3+=("$out")
done
[[ "${f3[0]}" == *"rc=0"* && "${f3[0]}" == *"status-file=MISSING"* && "${f3[1]}" == *"status-file=up-to-date"* ]] \
    && verdict F3 "REPRODUCED (same update, hook output only where /bin/sh exists)" \
    || verdict F3 "NOT REPRODUCED"

# ---------------------------------------------------------------------------
say "F4 SLA report: git clone over https fails although /usr/bin/git is present"
f4=()
for ref in "$FIXED_IMG" "$INSTALLER"; do
    out=$(run_img --tmpfs /tmp:mode=1777 --entrypoint /opt/venv/bin/python3 "$ref" -c '
import tempfile, gitutil
cfg = gitutil.GitCfg(
    repo_url="https://github.com/open-component-model/odg-core",
    auth=("x-access-token", "dummy"),
    auth_type=gitutil.AuthType.HTTP_TOKEN,
)
try:
    gitutil.GitHelper.clone_into(target_directory=tempfile.mkdtemp(), git_cfg=cfg, checkout_branch="master")
    print("clone ok")
except Exception as e:
    print("clone_into raised:", type(e).__name__, " ".join(str(e).split())[-220:])
' 2>&1 | tail -1)
    echo "$ref: $out"; f4+=("$out")
done
[[ "${f4[0]}" == *"raised"* && "${f4[1]}" == *"clone ok"* ]] \
    && verdict F4 "REPRODUCED" || verdict F4 "NOT REPRODUCED"

# ---------------------------------------------------------------------------
say "F5 preStop 'exec: sleep' hooks remaining in extension charts"
git -C "$REPO" grep -n -E -e '^[[:space:]]+- sleep$' "$SHA" -- charts/ | sed "s/^$SHA://"
remaining=$(git -C "$REPO" grep -l -E -e '^[[:space:]]+- sleep$' "$SHA" -- charts/ | wc -l | tr -d ' ')
echo "chart files still running 'exec: sleep': $remaining"
run_img --entrypoint /opt/venv/bin/python3 "$FIXED_IMG" -c 'import shutil; print("sleep in image:", shutil.which("sleep"))'
if [[ -n "${KUBECONFIG:-}" ]]; then
    ns=pr1281-prestop-$RANDOM
    kubectl create ns "$ns" >/dev/null
    kubectl -n "$ns" apply -f "$HERE/probes/prestop-pods.yaml" >/dev/null
    kubectl -n "$ns" wait --for=condition=Ready pod --all --timeout=120s >/dev/null
    for pod in exec-sleep sleep-action; do
        (s=$(date +%s); kubectl -n "$ns" delete pod "$pod" --wait=true >/dev/null
         echo "$pod: deleted after $(( $(date +%s) - s ))s") &
    done
    wait
    kubectl -n "$ns" get events -o custom-columns=POD:.involvedObject.name,REASON:.reason,MESSAGE:.message \
        | grep -E 'PreStop|Killing'
    failed=$(kubectl -n "$ns" get events -o custom-columns=R:.reason --no-headers | grep -c FailedPreStopHook)
    kubectl delete ns "$ns" --wait=false >/dev/null
    [[ "$remaining" -gt 0 && "$failed" -gt 0 ]] \
        && verdict F5 "REPRODUCED ($remaining chart files still exec sleep; kubelet: FailedPreStopHook)" \
        || verdict F5 "NOT REPRODUCED"
else
    verdict F5 "PARTIAL ($remaining chart files still exec sleep; set KUBECONFIG for the kubelet check)"
fi

# ---------------------------------------------------------------------------
say "F6 odg-operator: helm template (existing review thread, still open on this head)"
run_img --read-only --tmpfs /tmp:mode=1777 "$FIXED_IMG" python3 -c '
import os, tempfile
import odg_operator.__main__ as operator
chart = tempfile.mkdtemp(); os.makedirs(chart + "/templates")
open(chart + "/Chart.yaml", "w").write("apiVersion: v2\nname: probe\nversion: 0.1.0\n")
open(chart + "/templates/cm.yaml", "w").write("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: probe\n")
try:
    print("manifests:", list(operator._helm_template(chart, {}, "ns")))
except Exception as e:
    print("_helm_template raised:", type(e).__name__, e)
' 2>&1 | grep -E 'manifests:|raised' | tee "$WORK/f6.log"
grep -q 'FileNotFoundError' "$WORK/f6.log" && verdict F6 "REPRODUCED" || verdict F6 "NOT REPRODUCED"

# ---------------------------------------------------------------------------
say "F7 Dockerfile.debug (make build-docker-debug-local) no longer builds"
"$CTR" tag "$HEAD_IMG" "odg-core:$TAG-dbgbase"
"$CTR" build --platform "$PLATFORM" --build-arg "ODG_CORE_LIBS_VERSION=$TAG-dbgbase" \
    -f "$WORK/src/Dockerfile.debug" "$WORK/src" > "$WORK/build-debug.log" 2>&1
echo "build exit: $?"
grep -E 'STEP .*apk add|/bin/sh' "$WORK/build-debug.log" | tail -2
grep -qE '/bin/sh.*(not found|no such file)' "$WORK/build-debug.log" \
    && verdict F7 "REPRODUCED" || verdict F7 "NOT REPRODUCED"

say "done (work dir: $WORK)"
