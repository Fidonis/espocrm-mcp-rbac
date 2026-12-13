# Third-party licenses

The runtime Python dependencies bundled with the `src/` server (the
dependencies of `src/uv.lock` without the development group), as reported by
`pip-licenses`. Development-only dependencies are excluded. Regenerate after a
dependency change with:

    cd src && uv sync --frozen --no-dev \
      && uv run --no-sync --with pip-licenses pip-licenses --format=markdown --with-urls \
           --ignore-packages pip-licenses prettytable wcwidth \
      ; uv sync --frozen

`papaia-kit` is vendored under `vendor/papaia-kit/` (MIT, Fidonis GmbH).

Installed 3 packages in 5ms
| Name                      | Version    | License                                       | URL                                                                                |
|---------------------------|------------|-----------------------------------------------|------------------------------------------------------------------------------------|
| Jinja2                    | 3.1.6      | BSD License                                   | https://github.com/pallets/jinja/                                                  |
| MarkupSafe                | 3.0.4      | BSD-3-Clause                                  | https://github.com/pallets/markupsafe/                                             |
| PyJWT                     | 2.15.1     | MIT                                           | https://github.com/jpadilla/pyjwt                                                  |
| PyYAML                    | 6.0.4      | MIT; MIT License                              | https://pyyaml.org/                                                                |
| Pygments                  | 2.21.0     | BSD-2-Clause                                  | https://pygments.org                                                               |
| aiofile                   | 3.12.3     | Apache-2.0                                    | https://github.com/mosquito/aiofile                                                |
| annotated-types           | 0.8.0      | MIT                                           | https://github.com/annotated-types/annotated-types                                 |
| anyio                     | 4.16.0     | MIT                                           | https://anyio.readthedocs.io/en/stable/versionhistory.html                         |
| attrs                     | 26.1.0     | MIT                                           | https://www.attrs.org/en/stable/changelog.html                                     |
| beartype                  | 0.23.1     | MIT                                           | UNKNOWN                                                                            |
| cachetools                | 8.0.5      | MIT                                           | https://github.com/tkem/cachetools/                                                |
| caio                      | 0.12.10    | Apache-2.0                                    | UNKNOWN                                                                            |
| certifi                   | 2026.11.20 | MPL-2.0; Mozilla Public License 2.0 (MPL 2.0) | https://github.com/certifi/python-certifi                                          |
| cffi                      | 2.1.1      | MIT-0                                         | https://cffi.readthedocs.io/en/latest/whatsnew.html                                |
| click                     | 8.5.1      | BSD-3-Clause                                  | https://github.com/pallets/click/                                                  |
| cryptography              | 51.0.1     | Apache-2.0 OR BSD-3-Clause                    | https://github.com/pyca/cryptography                                               |
| cyclopts                  | 5.7.6      | Apache-2.0                                    | https://github.com/BrianPugh/cyclopts                                              |
| dnspython                 | 2.9.2      | ISC                                           | https://www.dnspython.org                                                          |
| docstring_parser          | 0.18.0     | MIT; MIT License                              | https://github.com/rr-/docstring_parser                                            |
| email-validator           | 2.4.0      | The Unlicense (Unlicense); Unlicense          | https://github.com/JoshData/python-email-validator                                 |
| exceptiongroup            | 1.3.2      | MIT License                                   | https://github.com/agronholm/exceptiongroup/blob/main/CHANGES.rst                  |
| fastmcp                   | 4.2.9      | Apache-2.0                                    | https://gofastmcp.com                                                              |
| fastmcp-slim              | 4.2.9      | Apache-2.0                                    | https://gofastmcp.com                                                              |
| griffelib                 | 2.4.1      | ISC                                           | https://mkdocstrings.github.io/griffe                                              |
| h11                       | 0.16.0     | MIT; MIT License                              | https://github.com/python-hyper/h11                                                |
| httpcore                  | 1.0.9      | BSD-3-Clause                                  | https://www.encode.io/httpcore/                                                    |
| httpcore2                 | 2.18.1     | BSD-3-Clause                                  | https://github.com/pydantic/httpx2                                                 |
| httptools                 | 0.9.0      | MIT                                           | https://github.com/MagicStack/httptools                                            |
| httpx                     | 0.29.0     | BSD-3-Clause                                  | https://github.com/encode/httpx                                                    |
| httpx2                    | 2.18.1     | BSD-3-Clause                                  | https://github.com/pydantic/httpx2                                                 |
| idna                      | 3.22       | BSD-3-Clause                                  | https://github.com/kjd/idna                                                        |
| joserfc                   | 1.8.0      | BSD License; BSD-3-Clause                     | https://github.com/authlib/joserfc                                                 |
| jsonref                   | 1.1.0      | MIT                                           | https://github.com/gazpachoking/jsonref                                            |
| jsonschema                | 4.26.0     | MIT                                           | https://github.com/python-jsonschema/jsonschema                                    |
| jsonschema-path           | 0.5.0      | Apache Software License; Apache-2.0           | https://github.com/p1c2u/jsonschema-path                                           |
| jsonschema-specifications | 2025.9.1   | MIT                                           | https://github.com/python-jsonschema/jsonschema-specifications                     |
| markdown-it-py            | 4.3.0      | MIT License                                   | https://github.com/executablebooks/markdown-it-py                                  |
| mcp                       | 2.3.0      | MIT; MIT License                              | https://modelcontextprotocol.io                                                    |
| mcp-types                 | 2.3.0      | MIT; MIT License                              | https://modelcontextprotocol.io                                                    |
| mdurl                     | 0.1.2      | MIT License                                   | https://github.com/executablebooks/mdurl                                           |
| openapi-pydantic          | 0.6.0      | MIT; MIT License                              | https://github.com/mike-oakley/openapi-pydantic                                    |
| opentelemetry-api         | 1.46.1     | Apache-2.0                                    | https://github.com/open-telemetry/opentelemetry-python/tree/main/opentelemetry-api |
| packaging                 | 26.4       | Apache-2.0 OR BSD-2-Clause                    | https://github.com/pypa/packaging                                                  |
| papaia-kit                | 0.3.1      | MIT                                           | UNKNOWN                                                                            |
| pathable                  | 0.6.0      | Apache Software License; Apache-2.0           | https://github.com/p1c2u/pathable                                                  |
| platformdirs              | 4.14.10    | MIT                                           | https://github.com/tox-dev/platformdirs                                            |
| py-key-value-aio          | 0.5.0      | Apache-2.0                                    | UNKNOWN                                                                            |
| pycparser                 | 3.12       | BSD-3-Clause                                  | https://github.com/eliben/pycparser                                                |
| pydantic                  | 2.14.4     | MIT                                           | https://github.com/pydantic/pydantic                                               |
| pydantic-settings         | 2.16.4     | MIT                                           | https://github.com/pydantic/pydantic-settings                                      |
| pydantic_core             | 2.50.5     | MIT                                           | https://github.com/pydantic                                                        |
| pyperclip                 | 1.11.0     | BSD; BSD License                              | https://github.com/asweigart/pyperclip                                             |
| python-dotenv             | 1.2.4      | BSD-3-Clause                                  | https://github.com/theskumar/python-dotenv                                         |
| python-multipart          | 0.0.34     | Apache-2.0                                    | https://github.com/Kludex/python-multipart                                         |
| referencing               | 0.37.0     | MIT                                           | https://github.com/python-jsonschema/referencing                                   |
| rich                      | 15.0.0     | MIT; MIT License                              | https://github.com/Textualize/rich                                                 |
| rich-rst                  | 2.2.0      | MIT                                           | https://wasi-master.github.io/rich-rst                                             |
| rpds-py                   | 2026.9.1   | MIT                                           | https://github.com/crate-py/rpds                                                   |
| sse-starlette             | 3.8.0      | BSD-3-Clause                                  | https://github.com/sysid/sse-starlette                                             |
| starlette                 | 1.10.0     | BSD-3-Clause                                  | https://github.com/Kludex/starlette                                                |
| truststore                | 0.10.5     | MIT                                           | https://github.com/sethmlarson/truststore                                          |
| typing-inspection         | 0.4.5      | MIT                                           | https://github.com/pydantic/typing-inspection                                      |
| typing_extensions         | 4.16.0     | PSF-2.0                                       | https://github.com/python/typing_extensions                                        |
| uncalled-for              | 0.7.0      | MIT                                           | https://github.com/chrisguidry/uncalled-for                                        |
| uvicorn                   | 0.56.0     | BSD-3-Clause                                  | https://uvicorn.dev/                                                               |
| uvloop                    | 0.24.0     | Apache Software License; MIT License          | UNKNOWN                                                                            |
| watchfiles                | 1.3.0      | MIT; MIT License                              | https://github.com/samuelcolvin/watchfiles                                         |
| websockets                | 17.4       | BSD-3-Clause                                  | https://github.com/python-websockets/websockets                                    |
