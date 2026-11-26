# Review evidence for open-component-model/odg-core#1281

Head tested: `ff037aa34b72b3e78ef99f9de4a8f3c320bdcc4b` ("test if x86 builds"). Images are built from a clean `git archive` of that commit with podman. Each check runs the image's own code (real clamd/freshclam, the real `malware.clamav.scan()`, `gitutil`, `odg_operator._helm_template`) and pairs it with a control that differs in one thing only.

| # | What breaks | Control | Log |
|---|---|---|---|
| F0 | No process can start on either arch: the loader is copied to `/usr/lib*/ld-linux-*`, but `/rootfs/lib` and `/rootfs/lib64` are real directories, not symlinks into `usr/`, so `/lib/ld-linux-aarch64.so.1` and `/lib64/ld-linux-x86-64.so.2` are missing. CI is green because the build never runs anything in the final stage. | Same head plus [`probes/loader-fix.patch`](probes/loader-fix.patch) starts Python | [arm64](logs/repro-arm64.log) (F0 section), [amd64](logs/f0-amd64.log), [amd64 with patch](logs/f0-amd64-loaderfix.log) |
| F1 | A malware hit raises `CalledProcessError` instead of returning a finding: `malware/clamav.py` runs `freshclam --version`, SUSE's freshclam reads `/etc/freshclam.conf`, the chart mounts the config at `/etc/clamav/freshclam.conf`. | Same run with the config also at `/etc/freshclam.conf` returns `ClamAVMalwareFinding` | [chart layout](logs/entrypoint-chart-layout.log), [control](logs/entrypoint-control.log) |
| F2 | clamd's log never reaches the container output: `os.execv` in `clamav_entrypoint.py` replaces the process and kills the `_tail_log` thread. | Same thread without `execv` forwards the line | [repro-arm64.log](logs/repro-arm64.log) (F1/F2 section) |
| F3 | freshclam's `OnUpdateExecute` hook (`src/freshclam/freshclam.conf`) does nothing, because freshclam runs it through `/bin/sh`. | Same freshclam and update in the `installer` stage writes the status file | [repro-arm64.log](logs/repro-arm64.log) (F3 section) |
| F4 | `git clone https://...` (SLA report) fails although `/usr/bin/git` was added: `git: 'remote-https' is not a git command`, since `/usr/libexec/git/git-remote-https` is not copied. | `installer` stage clones | [repro-arm64.log](logs/repro-arm64.log) (F4 section) |
| F5 | 9 extension charts still use `preStop: exec: [sleep, "60"]`. On kind, a container without `sleep` gets `FailedPreStopHook` and stops at once. | Native `preStop: sleep: {seconds: N}` delays as intended | [repro-arm64.log](logs/repro-arm64.log) (F5 section) |
| F6 | odg-operator `_helm_template` raises `FileNotFoundError: 'helm'`. | n/a (no helm anywhere in the build) | [repro-arm64.log](logs/repro-arm64.log) (F6 section) |
| F7 | `Dockerfile.debug` (`make build-docker-debug-local`) fails at `RUN apk add`: `/bin/sh` not found. | n/a | [build-debug.log](logs/build-debug.log) |

F1 to F6 run on the head plus the loader patch, because nothing can start in the unmodified image. The patch only adds the loader symlinks; it touches nothing those checks exercise.

## Run it

```sh
# freshclam mirror for F1-F3 (any ODG install with the clamav extension)
kubectl -n odg port-forward --address 127.0.0.1 svc/freshclam 18080:8080 &
KUBECONFIG=<kind kubeconfig> ./repro.sh            # arm64, podman; CTR=docker MIRROR=host.docker.internal:18080 for docker
PLATFORM=linux/amd64 ./f0-loader.sh                # F0 on amd64 (slow under emulation)
```

Each check ends with a `RESULT Fn: REPRODUCED | NOT REPRODUCED` line.
