# ggrt.roggnet.com

The ggrt website: a landing page, [news](content/news/) and the
[docs](../docs/README.md), which are mounted from `docs/`.

It's built with [Hugo](https://gohugo.io):

```bash
make site                    # preview at http://localhost:1313
make site-deploy             # publish the latest release
make site-deploy ref=master  # publish master, e.g. to test
```

The Site workflow also publishes the latest release after each Release
workflow run.

The theme is [Hextra](https://imfing.github.io/hextra/), a Hugo module
pinned in `go.mod`, so building needs Go as well. The site also serves
`llms.txt` and each page as Markdown, for agents.
