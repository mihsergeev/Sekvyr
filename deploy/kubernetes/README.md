# Sekvyr in Kubernetes

[Русская версия](README.ru.md)

The existing init/sidecar and ESO paths are described below. The new operator
has separate [installation/bootstrap](../../operator/docs/install.en.html) and
[operations/rotation/rollback](../../operator/docs/operations.en.html) guides.
It uses its own CRDs, administrative UID pins and rollout disabled by default.
Its E2E2 API needs panel 1.1.0 or later; panel 1.0.3 and earlier have no
E2E2 API.

Projected ServiceAccount tokens avoid a permanent machine client id/secret
pair. JWTs, machine sessions and node keys remain sensitive: a stolen bearer
can be used until expiry or applicable revocation. Example comments saying
there is "nothing to steal" are not a security guarantee.

## 1. No static secrets: the ServiceAccount token

The pod presents its projected ServiceAccount token, the panel checks the
signature against the cluster keys and returns authorized values. The example
requests a one-hour token with panel audience and bound Pod claims. The panel
uses offline JWKS and namespace + ServiceAccount name, without live TokenReview
or registration of SA UID. Pod deletion does not guarantee immediate JWT
revocation. The new operator's separate UID pins do not change that backend model.

Once per cluster:

```sh
kubectl get --raw /openid/v1/jwks                    # public keys
kubectl get --raw /.well-known/openid-configuration  # public issuer metadata
```

In the panel: Servers, menu "...", "Add a cluster" (name, `issuer`, `audience`,
keys). Then, in the same menu, "Identity in a cluster" with this cluster, the
namespace and the ServiceAccount name, and grant it an environment: the panel
owner or an admin does it in the Access section, a maintainer with
"Connect an application" on the identity's page under Servers.

Then [agent-sidecar.yaml](agent-sidecar.yaml): an init container writes the file
before the application starts, a sidecar keeps it fresh. The image
`ghcr.io/mihsergeev/sekvyr-agent` holds the same signed agent the panel gives to
servers. It does not update itself in a pod (`--no-update`): select a separately
reviewed image digest. Review the YAML example before applying it; a floating
tag is not a reproducible pin. Images from agent 1.0.8 on carry build provenance:
`gh attestation verify oci://ghcr.io/mihsergeev/sekvyr-agent@<digest> --repo
mihsergeev/Sekvyr --source-ref refs/tags/sekvyr-agent-v<version>
--deny-self-hosted-runners`.

A successful sync at the example's interval normally reaches the file in about
a minute; network failures do not offer that deadline. The application sees it
only when it reads the file again, on a timer or through inotify (the file is
replaced as a whole, so
watch the `/secrets` directory, not the file). A reload signal from the sidecar
needs more: the sidecar runs as uid 65534 with every capability dropped and
cannot signal a process of another user. It works with
`shareProcessNamespace: true` on the pod, the same `runAsUser` for the sidecar
and the application, and `--on-change "pkill -HUP -x app"` for the sidecar.
Otherwise restart the pods.

The file is written for Docker Compose and systemd, which read it exactly. Other
`.env` readers disagree about quotes, `$` and line breaks: Node (`--env-file`),
python-dotenv and phpdotenv change some values or refuse the file, for example
`P@ss$w0rd'x`. If the application parses the file itself, check it with such
values, or put the agent binary into its image and start it with
`sekvyr run -- <command>`, which passes the values in the environment unchanged.

Legacy E2E1 projects with browser-side encryption need a node key shared by all
replicas:
the example shows how to create it once as a Secret and point
`SEKVYR_NODE_KEY` at it. Without a shared key every pod would make its own,
and the project key sealed for one of them would not open in the others. This
is not an E2E2 bootstrap guide: unchanged published agent 1.0.3 was tested in
stage 7 as a Plain init/sidecar regression, without claiming E2E2 support.

Why the cluster keys and not TokenReview: the panel needs no credentials for the
cluster and no access to its API. The price is updating the keys when the
cluster rotates them: Servers, the clusters table, "Update keys". The
identities of its pods and their grants stay as they are.

## 2. External Secrets Operator

For those who already run ESO: [external-secrets.yaml](external-secrets.yaml).
The panel answers a plain request, ESO puts the values into a `Secret`.

The price is a static "client id + secret" pair in a cluster `Secret`: ESO makes
a single request and cannot exchange the secret for a short-lived token first.
It is the same kind of secret any other ESO provider keeps, and it travels only
over TLS, but it is exactly what the first way does not need at all.

Every key is a separate request. The audit log records a new set of values, a
new address and once a day; repeated reads in between are counted, not logged
one by one.

## What a machine can do

This section concerns the panel machine API: it only reads values.
The machine API has four routes that change anything (token, report,
revoke, enroll), and none of them touches values. A captured pod gives away its
own secrets, which it holds in memory anyway, but it cannot spoil the shared
store or swap values for its neighbours. The new operator separately writes
Kubernetes Secrets and, with explicit opt-in, patches Deployments under its
RBAC/UID gates; panel machine permissions do not make it read-only in Kubernetes.
