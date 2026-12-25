---
title: Project rules
tags: [auth, cli]
---

# Project rules

Markdown metadata is **optional**. Two different mechanisms exist, and
they do not do the same thing:

1. **YAML frontmatter** (`title:`, `tags:` above) is read by
   `capri_sdk.from_md`: the title seeds the heading context and the tags
   seed record triggers. Nothing else in frontmatter is interpreted.
2. **HTML-comment metadata** (below) is a convention understood by some
   other tools and by this repo's eval harness `markdown_meta_rag` arm.
   `from_md` does **not** honor it: the comment converts as ordinary
   prose and every converted record is labelled `ev=unverified`,
   because evidence is authored, never inferred from prose. Do not rely
   on comment metadata to expire or supersede anything after conversion;
   author those fields in the `.capri` records themselves.

## auth rule

<!-- id=auth-cur ev=verified exp=2027-12-31 -->
For auth header token refresh work use the current auth header always.

## cli rule

<!-- id=cli-cur ev=verified exp=2027-12-31 -->
For cli flag command option work use the current mode flag always.

The `exp=` dates in comments are still worth linting in CI (see
`examples/ci-prep/`): a stale date means the prose was due for review,
even though no converter enforces it.
