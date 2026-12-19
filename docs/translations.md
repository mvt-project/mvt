# Translations

This documentation is written in English, and the English version published at [docs.mvt.re](https://docs.mvt.re) is the reference: new and updated pages appear there first, and it is the only version maintained by the MVT project.

Community translations are maintained outside this repository by volunteers. They are not reviewed by the MVT project, and they may lag behind the English documentation or cover an older version of it:

- [Spanish / Español](https://cdisonancia.gitlab.io/mvt-esp/) by [Colectivo Disonancia](https://colectivodisonancia.net/) (not fully updated)
- [Turkish / Türkçe](https://ardaispartalioglu.github.io/mvt-tr/) by [@ardaispartalioglu](https://github.com/ardaispartalioglu)

!!! warning
    Translations are provided by their maintainers. When a translated page and the English one differ, the English page is authoritative.

## Contributing a translation

The documentation sources are the Markdown files in the [`docs` folder](https://github.com/mvt-project/mvt/tree/main/docs) of the repository, listed in [`mkdocs.yml`](https://github.com/mvt-project/mvt/blob/main/mkdocs.yml).

To start a translation:

1. Translate the pages you want to cover, keeping the file names and the links between pages intact.
2. Publish the translated site, for example with GitHub Pages or GitLab Pages, and keep its sources in a public repository so that others can contribute and corrections can be proposed.
3. Open an issue or a pull request against this repository to have it listed on this page.

You can preview the documentation locally with `uv sync --group docs` followed by `uv run mkdocs serve`.

If you would like to help bring translations into the official documentation site, see issue [#260](https://github.com/mvt-project/mvt/issues/260).
