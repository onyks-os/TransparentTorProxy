## Summary

<!-- What does this change do, and why? Link the issue it closes: Closes #123 -->

## Type of change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature (non-breaking change that adds functionality)
- [ ] Breaking change (fix or feature that changes existing behavior)
- [ ] Documentation only
- [ ] CI / build / tooling

## How has this been tested?

<!-- Describe the tests you ran and how a reviewer can reproduce them. -->

## For a bug fix

<!-- Delete this section if the change is not a bug fix. -->

- **Failing test:** the output of the new test failing on the base branch, before the fix
  (squash merges lose the commit order, so it goes here):

  ```text

  ```

- **Found by:** CI / VM job / user / review / maintainer by hand
- **Why did it escape, and which test layer should have caught it?** (unit / NSE / VM / none)

## Checklist

- [ ] `make verify` passes locally.
- [ ] Tests are added or updated for the change.
- [ ] `CHANGELOG.md` is updated under `[Unreleased]`.
- [ ] Documentation required by [`docs/documentation-policy.md`](../docs/documentation-policy.md) is updated.
- [ ] An [ADR](../docs/decisions/) is added if this change is architectural.
- [ ] All commits are signed off (`git commit -s`) per the [DCO](../CONTRIBUTING.md#developer-certificate-of-origin-dco).
- [ ] A change to a critical module, `packaging/` or a privilege boundary has a [cross-model review](cross-model-review.md), each finding marked confirmed or false positive.

## Security considerations

<!-- Does this change touch a trust boundary, parse untrusted input, alter privileges, or add a
     dependency? If yes, say how the threat model in docs/security-assessment.md is affected.
     If no, write "None". -->
