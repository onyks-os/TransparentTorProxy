# Secrets Management Policy

TTP does not require secrets to operate. During development:

1. **No secrets are hardcoded** in the source code.
2. **Releases use no stored key.** Sigstore signing and PyPI publishing use short-lived identities that GitHub Actions gives to the release workflow. The Fedora 45 RPM key is generated for each release and discarded.
3. The one token the workflows need, which publishes the documentation site, is a **GitHub Secret**. A maintainer's optional GPG key stays on their machine.
4. If a secret is accidentally committed, it is revoked immediately. GitHub's secret scanning and push protection are on.
