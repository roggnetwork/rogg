# ggrt docs

Published at https://ggrt.roggnet.com/docs/ from the latest release. The
site itself is in [site/](../site/README.md).

- Using ggrt: [configuration](configuration.md), [policy](policy.md),
  [ggsh](cli-reference.md), [metrics](metrics.md),
  [Rust library](library.md),
  [tunnel encapsulation](tunnel-encapsulation.md).
- Developing ggrt: [contributing](contributing.md), [testing](testing.md),
  [BGP architecture](architecture.md).

Each page starts with front matter: `title` and `weight` (sidebar order).
`using.md` and `developing.md` are sidebar headings, not pages. Link to
other pages with relative `.md` paths, so links work on GitHub and on the
site.
