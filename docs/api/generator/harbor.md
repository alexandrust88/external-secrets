# Harbor generator

`Harbor` creates an owned Harbor robot account and returns registry-friendly
`username`, `password`, and optional `.dockerconfigjson` data. It is a
stateful generator: the state stores only the Harbor account identity and
non-secret desired fingerprints. The generated credential is never stored in
`GeneratorState`.

## Configuration

```yaml
apiVersion: generators.external-secrets.io/v1alpha1
kind: Harbor
metadata:
  name: harbor-robot
  namespace: apps
spec:
  endpoint:
    url: https://harbor.example.invalid
    verifyTLS: true
    unsafeSkipTLSVerify: false
  administratorCredential:
    secretRef:
      name: harbor-admin
      key: credentials.json # {"username":"...","password":"..."}
  robot:
    level: project
    name: workload-puller
    project: library
    duration: 30
    permissions:
      - kind: project
        namespace: library
        access:
          - resource: repository
            action: pull
            effect: allow
  output:
    registryHost: harbor.example.invalid
    dockerConfig:
      enabled: true
      key: .dockerconfigjson
  lifecycle:
    cleanup: enabled
    renewalWindow: 72h
```

The administrator reference is a same-namespace SecretKeySelector. Cross-
namespace references, plaintext credentials, project wildcards, deny rules,
wildcard actions/resources, and permission values not proven by the selected
exact Harbor patch are rejected before any Harbor mutation.

The current local contract records exact Harbor 2.12.0, 2.13.0, 2.14.0, and
2.15.2 Swagger revisions. Harbor may append an image revision to
`systeminfo.harbor_version`; only that suffix on one of the listed exact patch
versions is accepted. This is an implementation evidence set pending ESO
maintainer review; unknown or unlisted versions fail closed. The currently
accepted permission fixture is project-scoped `repository:pull` and
`repository:push` with `effect: allow`.

For a project robot, Harbor returns the authenticated username as
`robot$<project>+<name>` even though `robot.name` is the unprefixed requested
name. The generator exposes Harbor's returned username in `username` and in
the Docker config.

## ExternalSecret usage

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: harbor-credentials
  namespace: apps
spec:
  refreshInterval: 1h
  target:
    name: harbor-credentials
    creationPolicy: Owner
  dataFrom:
    - sourceRef:
        generatorRef:
          apiVersion: generators.external-secrets.io/v1alpha1
          kind: Harbor
          name: harbor-robot
```

## Safety and cleanup

Use HTTPS and normal certificate verification in production. The two TLS
flags must both be explicitly set to enable an insecure local connection.
Cleanup is idempotent and verifies the stored robot ID/name before deletion;
name alone is never ownership proof. After the first successful handoff, a
normal refresh reuses only the owned target Secret and validated non-secret
state; it never creates another robot merely because ESO reconciled again. If
the state or target output is missing, inconsistent, or inside the renewal
window, reconciliation fails closed and requires an approved rotation or
cleanup path. Any post-create validation/output failure attempts immediate
robot revocation. Run the opt-in real Kubernetes + Harbor test with
`HARBOR_E2E=1 ./test/e2e/harbor/run-local.sh`.

Harbor `ClusterGenerator` support is intentionally not registered until its
cross-namespace reference and RBAC policy are approved; use the namespaced
`Harbor` resource shown above.
