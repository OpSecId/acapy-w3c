# VCALM OpenAPI document

`oas.yaml` and `components/` are copied from the VCALM specification
repository, https://github.com/w3c/vcalm, at commit
`e68bea458ab228e7f470ff731f2f4c6c4f6a4442` (2026-12-15).

Copyright © World Wide Web Consortium. Licensed under the
[W3C Software and Document License](https://www.w3.org/Consortium/Legal/2015/copyright-software-and-document).

Changes: the `servers` block of `oas.yaml` is removed; the plugin sets
`servers` to its own public URL when it serves the document. The files are
otherwise unchanged.

To update, copy `oas.yaml` and `components/` from a newer commit, remove the
`servers` block again, and update the commit above.
