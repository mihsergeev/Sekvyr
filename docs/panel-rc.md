# Publishing a reviewed panel release

Release candidates (`X.Y.Z-rc.N`) and stable releases (`X.Y.Z`) take the same
path. Use the signed backend, frontend, PostgreSQL and caddy image digests from the
immutable GitHub release. Only a release candidate is a GitHub prerelease.

## Prepare and review

1. Push the exact release commit to `rc/panel-v<version>`. Wait for CI and the
   backend, frontend, PostgreSQL, caddy and operator native builds and scans to pass. Record the
   candidate run ID and attempt. If a rebuild is needed, rerun **all** candidate
   jobs so their artifacts belong to one attempt.
2. Tag that commit as `v<version>`. Run **Build and promote reviewed releases**
   with `--ref v<version> -f phase=prepare -f candidate_run=<id> -f candidate_attempt=<n>`.
   The workflow verifies the candidate and CI, assembles the image archives,
   and signs `release-manifest.json`. The manifest records the source revision,
   candidate attempt, artifact IDs and hashes, image digests, and asset hashes.
3. Download `panel-release-assets-attempt-<n>` from the prepare run into a clean
   directory. Review the source and final assets for secrets and private data.
   Keep the manifest and its Sigstore bundle with the OCI archives and SBOMs.
   Confirm immutable releases are enabled in the repository settings. Create a
   draft for the existing tag with exactly the prepared assets and the reviewed
   release notes. Add `--prerelease` only for a release candidate.

   ```sh
   gh release create "$tag" reviewed/* --draft --verify-tag \
     --title "$tag" --notes-file notes.md
   gh release view "$tag" --json databaseId --jq .databaseId
   sha256sum reviewed/release-manifest.json
   ```

## Promote and publish

Run the same workflow with `--ref "$tag" -f phase=promote`,
`-f release_id=<draft-id>` and `-f manifest_sha256=<reviewed-sha256>`.
It fetches the exact draft assets, verifies the signature and hashes, and
copies and checks the images by digest before attesting them. If a push fails,
dispatch the same inputs again. The draft has the reviewed bytes needed for the
retry even after the candidate and prepare artifacts expire. An immutable
published release also works as a source for restoring its image digests.

A stable release also gets the `<version>` and `latest` tags on the same
promoted digests. Nothing is rebuilt, and a published version tag never moves:
a retry only confirms it. `latest` stays on the highest published version. Release candidates get no tags and are installed by
digest. The **Release** workflow on a `v<version>` tag only checks the tag and
publishes the Kubernetes agent image when the agent has the same new version.
It refuses an agent version that another commit has already published. If the
images were pushed and only the attestation failed, run the failed job again: it
attests the published digests and pushes nothing.

After a successful promotion, compare the release ID and manifest hash in the
workflow summary with the approved draft. Check the draft still has the exact
reviewed assets, then publish it: a release candidate with
`--prerelease --latest=false`, a stable release with `--latest`. Verify the
release and the published manifest with `gh release verify "$tag"` and
`gh release verify-asset "$tag" reviewed/release-manifest.json`.

## Install from a reviewed release

Check out the release source tag and verify the downloaded release manifest with
`gh release verify-asset "$tag" release-manifest.json`. Verify its workflow
signature and the attestations for all image digests before deploying. In the
following example, `repo` is the GitHub repository, `tag` the published tag,
and `revision` its checked-out commit SHA.

```sh
set -e
workflow="$repo/.github/workflows/panel-rc.yml"
gh attestation verify release-manifest.json --repo "$repo" \
  --bundle release-manifest.sigstore.json --signer-workflow "$workflow" \
  --signer-digest "$revision" --source-digest "$revision" \
  --source-ref "refs/tags/$tag" --deny-self-hosted-runners
for component in backend frontend postgres caddy; do
  ref=$(jq -er --arg component "$component" '.images[$component]' release-manifest.json)
  gh attestation verify "oci://$ref" --repo "$repo" --signer-workflow "$workflow" \
    --signer-digest "$revision" --source-digest "$revision" \
    --source-ref "refs/tags/$tag" --deny-self-hosted-runners
done
jq '{services: (.images | del(.caddy) | map_values({image: .}) |
  with_entries(if .key == "postgres" then .key = "db" else . end))}' \
  release-manifest.json > compose.panel-rc.json
```

caddy is left out of the override on purpose: it runs from its own
`/srv/caddy/compose.yml`, not as a service of the panel. Put its reference from
the manifest there, see [Upgrading caddy](install.md#upgrading-caddy).

Append `compose.panel-rc.json` after `compose.ghcr.yml` and the installation's
other overlays in `COMPOSE_FILE`. Use the released database image without
the local-build `compose.postgres-hardened.yml` overlay. Check all three pins with
`docker compose config --images`, then run `python3 ops/check_compose_networks.py`
with the same `COMPOSE_FILE`. Resolve unsafe static/dynamic allocation before
using the usual backup and deploy procedure.

## Upgrade a digest-pinned installation

For the next release, verify its manifest and image attestations as above and write
the resulting override to a new file. Back up the running installation with
`ops/backup.sh` using its current configuration. Check out the new source tag,
replace the active override with the new file and check all three pins with
`docker compose config --images`. Before starting the new containers, run
`python3 ops/check_compose_networks.py` with the new override. Confirm the running
database uses PostgreSQL 18 before applying the 18.7 image to its data directory.
Pull the pinned images with `docker compose pull db backend frontend`, then apply the configuration with
`docker compose up -d` and check the running version.

`ops/update.sh` requires both panel images to use the requested tag. To move
from a digest-pinned RC to a compatible newer stable release, back up the
running RC before changing `COMPOSE_FILE`. Then remove the digest override
from `COMPOSE_FILE` and run `ops/update.sh <stable-tag>`.

## Publish the matching operator release

Use the same candidate run and attempt. Dispatch `prepare` from
`sekvyr-operator-v<operator-version>` on the same commit. Preparation also
requires a successful Operator verification run, then signs the operator image,
SBOMs, Helm package and both offline provision binaries into a separate
manifest. Review those assets and attach them with their verification bundle to
the operator draft. Dispatch `promote` from the operator tag using that draft's
ID and reviewed manifest hash. Verify the published release, chart checksum and
operator image attestation before changing a deployment's digest.
