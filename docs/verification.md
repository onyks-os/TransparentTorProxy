# Release Verification

Release assets published by the automated pipeline are signed with **Sigstore**
(keyless signing through GitHub Actions OIDC). Sigstore is the canonical
verification path: it is what `.github/workflows/release.yml` produces on every
tag, and it binds the artifact to the workflow that built it rather than to a
private key held on a maintainer's laptop.

## The short way

From a checkout of the repository, with [`gh`](https://cli.github.com/) and the
Sigstore client (`pip install sigstore`):

```bash
scripts/verify-release.sh v0.5.2
```

It downloads every asset of the release and fails unless each one verifies
against its bundle *and* the signing certificate names this repository's release
workflow at that tag, from 0.6.0 each package has a SLSA provenance attestation from
that workflow and tag, `SHA256SUMS.txt` matches, and PyPI serves exactly the signed
wheel and sdist. The same script runs in CI after every release and weekly
(`.github/workflows/verify-release.yml`), together with an install of the
published `.deb` and `.rpm` in clean containers.

From 0.5.0, there are two Fedora RPMs. The Fedora 44 RPM keeps its
existing Sigstore bundle. The Fedora 45 RPM also has an OpenPGP signature inside
the RPM. CI generates a new key for each release, publishes its public half as
`transparent-tor-proxy-<version>-fc45-rpm-key.asc`, and signs both the key and
the RPM with Sigstore. There is no long-lived RPM signing secret in CI. Verify
the key's Sigstore bundle against the release workflow and tag before importing
it; the key by itself is not proof of its origin.

The sections below do the same by hand, one artifact at a time.

## 1. Verify the Sigstore signature

Every published artifact ships with a matching `.sigstore.json` bundle. With the
Sigstore Python client (`pip install sigstore`), for the release tag you downloaded
(`v0.5.2` in the example):

```bash
sigstore verify identity \
  --bundle transparent-tor-proxy_0.5.2_all.deb.sigstore.json \
  --cert-identity "https://github.com/onyks-os/TransparentTorProxy/.github/workflows/release.yml@refs/tags/v0.5.2" \
  --cert-oidc-issuer "https://token.actions.githubusercontent.com" \
  transparent-tor-proxy_0.5.2_all.deb
```

Or with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```bash
cosign verify-blob \
  --bundle transparent-tor-proxy_0.5.2_all.deb.sigstore.json \
  --certificate-identity "https://github.com/onyks-os/TransparentTorProxy/.github/workflows/release.yml@refs/tags/v0.5.2" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  transparent-tor-proxy_0.5.2_all.deb
```

The certificate identity **must** name the tag you are verifying. A bundle that
verifies against a different ref is not a bundle for this release.

You can verify each artifact directly, or verify `SHA256SUMS.txt` once and then
check the artifacts against it:

```bash
sha256sum -c SHA256SUMS.txt
```

For Fedora 45, after verifying the Sigstore bundles for the RPM and its public
key, verify the inline signature and require DNF to enforce it for the local
file (replace `<version>` with the downloaded release version):

```bash
sudo rpmkeys --import transparent-tor-proxy-<version>-fc45-rpm-key.asc
rpmkeys --checksig transparent-tor-proxy-<version>-1.fc45.noarch.rpm
sudo dnf --setopt=localpkg_gpgcheck=1 install ./transparent-tor-proxy-<version>-1.fc45.noarch.rpm
```

DNF's local-file signature check needs the explicit setting above. A generated
key is scoped to one release, so import the matching key when installing a new
release. The release verification workflow checks the same signature in a fresh
Fedora 45 container.

### Build provenance (from 0.6.0)

From 0.6.0, every `.deb`, `.rpm`, wheel, sdist and SBOM also has a
[SLSA build provenance](https://slsa.dev/spec/v1.1/provenance) attestation:
an in-toto statement of how and from what it was built, stored by GitHub. The
Sigstore bundle says who signed the file; the provenance says which workflow,
commit and tag produced it. With `gh`:

```bash
gh attestation verify transparent-tor-proxy_<version>_all.deb \
  --repo onyks-os/TransparentTorProxy \
  --signer-workflow github.com/onyks-os/TransparentTorProxy/.github/workflows/release.yml \
  --source-ref refs/tags/v<version> --deny-self-hosted-runners
```

`slsa-verifier` and Sigstore policy controllers read the same attestation.
PyPI shows its own [PEP 740](https://peps.python.org/pep-0740/) attestations
for the wheel and sdist, uploaded by the publishing jobs.

## 2. What each artifact contains: the SBOMs

Every package has its own CycloneDX SBOM beside it, named after it
(`transparent-tor-proxy_0.5.2_all.deb.cdx.json`, and so on), signed like the
package. It is read from the package itself by `packaging/make_sbom.py`, so it
declares:

- the package, by version and SHA-256;
- what it **requires**, as the package declares it, with the version floor and who
  is expected to provide it (`pip`, or the distribution).

Releases up to 0.4.9 published a single `sbom.json` instead, which described the
build machine's Python environment rather than any package.

## 3. Rebuild it yourself

A signature proves the release workflow built an artifact. It cannot prove the
workflow built what the source says - that the build machine added nothing. A
reproducible build can: from 0.4.10 on, building the same tag again produces the
same bytes, so anyone can rebuild a release and compare.

```bash
git clone --branch v0.5.2 https://github.com/onyks-os/TransparentTorProxy
cd TransparentTorProxy
packaging/release.sh           # needs python3 with twine, podman or docker, rpm, dpkg-deb
sha256sum packaging/*.whl packaging/*.tar.gz packaging/*.rpm
```

and compare with `SHA256SUMS.txt` from the release (any release from 0.4.10 on;
the signed Fedora 45 RPM is the exception described below). What makes it work:

- every timestamp is the tagged commit's (`SOURCE_DATE_EPOCH`), and the `.rpm`
  records no build host;
- the wheel and sdist are built from a copy of the sources with normalised
  permissions, in a venv installed from `packaging/build-requirements.txt` with
  `--require-hashes` - one version and one digest per package, backend included -
  inside a Python image pinned by digest;
- the Fedora 44 and 45 RPMs are each built in a matching image pinned by digest.

The images matter more than they seem: the same files compress to different
bytes under a different zlib, and Fedora ships zlib-ng, so a wheel built directly
on a Fedora host never matches one built on Debian or Ubuntu even though every
file inside is identical. Measured on the same commit and `SOURCE_DATE_EPOCH`:
the wheel, the sdist, the `.rpm` and their SBOMs built on a Fedora 44
workstation are byte-identical to the ones CI built on Ubuntu 24.04; the `.deb`
is not, for the reason below.

The unsigned Fedora 45 RPM is checked for reproducibility before signing.
OpenPGP's newly generated key and signature make its published bytes unique to
that release run. The post-release verifier compares the signed RPM's package
header and payload with a fresh unsigned rebuild, regenerates the SBOM from the
published signed RPM, and verifies the published final bytes with Sigstore.

Two limits, stated plainly. The `.deb` is compressed by the host's `dpkg-deb`, so
it rebuilds identically only on the same distribution release as the release
runner (Ubuntu 24.04). And the tools installed *inside* the pinned Fedora image
are that day's packages, so a rebuild months later may differ in the `.rpm` for
reasons that are not tampering. CI checks both ends:
every change is built twice and must match (`scripts/check-reproducible.sh`), and
every release is rebuilt from its tag on a fresh runner right after publication
and compared with what was published (`.github/workflows/verify-release.yml`).

## 4. Optional: GPG signature

Releases built locally by a maintainer may additionally carry a detached GPG
signature `SHA256SUMS.txt.asc`. **The automated pipeline does not produce one** -
CI holds no persistent maintainer key. The temporary Fedora 45 RPM key is a
separate key and does not sign the checksums. Treat the detached signature's
absence as normal and use the Sigstore bundle above.

When a `.asc` is present:

```bash
gpg --keyserver keys.openpgp.org --recv-keys 34774E0CEC668426
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
```

The release signing key fingerprint is:

`6AB8 C37F 2182 75FD E595  58D7 3477 4E0C EC66 8426`

You can also look the key up on [keys.openpgp.org](https://keys.openpgp.org).
`packaging/release.sh` signs with this key explicitly, so a signature made by any
other key should be treated as untrusted.

## What a failed verification means

A verification failure means the artifact is not the one this project published.
Do not install it, and please report it through the process in
[SECURITY.md](../SECURITY.md).
