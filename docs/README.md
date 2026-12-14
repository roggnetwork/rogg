# rogg docs

The pages are in [content/](content/_index.md). They are published at
https://docs.roggnetwork.com from the latest release.

- Using rogg: [configuration](content/configuration.md),
  [policy](content/policy.md), [ggsh](content/cli-reference.md),
  [metrics](content/metrics.md), [Rust library](content/library.md),
  [tunnel encapsulation](content/tunnel-encapsulation.md).
- Developing rogg: [contributing](content/contributing.md),
  [testing](content/testing.md), [BGP architecture](content/architecture.md).

The site is built with [Hugo](https://gohugo.io):

```bash
make docs                    # preview at http://localhost:1313
make docs-deploy             # publish the latest release
make docs-deploy ref=master  # publish master, e.g. to test
```

The Docs workflow also publishes the latest release after each Release
workflow run.

The theme is [Hextra](https://imfing.github.io/hextra/), a Hugo module
pinned in `go.mod`, so building needs Go as well.

Each page starts with front matter: `title` and `weight` (sidebar order).
`using.md` and `developing.md` are sidebar headings, not pages. Link to
other pages with relative `.md` paths, so links work on GitHub and on the
site. The site also serves `llms.txt` and each page as Markdown, for agents.
