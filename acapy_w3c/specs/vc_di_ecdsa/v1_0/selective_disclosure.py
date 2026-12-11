"""Selective disclosure functions, also used by bbs-2023."""


async def label_replacement_canonicalize_nquads(
    nquads: list[str], label_map_factory_function: object
) -> dict:
    """Canonicalize N-Quads, replacing blank node labels.

    Spec: 3.4.1 labelReplacementCanonicalizeNQuads
    https://www.w3.org/TR/vc-di-ecdsa/#labelreplacementcanonicalizenquads
    """
    raise NotImplementedError


async def label_replacement_canonicalize_json_ld(
    document: dict, label_map_factory_function: object
) -> dict:
    """Canonicalize a JSON-LD document, replacing blank node labels.

    Spec: 3.4.2 labelReplacementCanonicalizeJsonLd
    https://www.w3.org/TR/vc-di-ecdsa/#labelreplacementcanonicalizejsonld
    """
    raise NotImplementedError


async def create_label_map_function(label_map: dict) -> object:
    """Create a label map factory function from a label map.

    Spec: 3.4.3 createLabelMapFunction
    https://www.w3.org/TR/vc-di-ecdsa/#createlabelmapfunction
    """
    raise NotImplementedError


async def create_hmac_id_label_map_function(key: bytes) -> object:
    """Create a label map factory function that uses an HMAC.

    Spec: 3.4.4 createHmacIdLabelMapFunction
    https://www.w3.org/TR/vc-di-ecdsa/#createhmacidlabelmapfunction
    """
    raise NotImplementedError


async def skolemize_nquads(input_nquads: list[str], urn_scheme: str) -> list[str]:
    """Replace blank nodes in N-Quads with URNs.

    Spec: 3.4.5 skolemizeNQuads
    https://www.w3.org/TR/vc-di-ecdsa/#skolemizenquads
    """
    raise NotImplementedError


async def deskolemize_nquads(input_nquads: list[str], urn_scheme: str) -> list[str]:
    """Replace URNs in N-Quads with blank nodes.

    Spec: 3.4.6 deskolemizeNQuads
    https://www.w3.org/TR/vc-di-ecdsa/#deskolemizenquads
    """
    raise NotImplementedError


async def skolemize_expanded_json_ld(
    expanded: list, urn_scheme: str, random_string: str, count: int
) -> list:
    """Give every node in expanded JSON-LD an id.

    Spec: 3.4.7 skolemizeExpandedJsonLd
    https://www.w3.org/TR/vc-di-ecdsa/#skolemizeexpandedjsonld
    """
    raise NotImplementedError


async def skolemize_compact_json_ld(document: dict, urn_scheme: str) -> dict:
    """Give every node in compact JSON-LD an id.

    Spec: 3.4.8 skolemizeCompactJsonLd
    https://www.w3.org/TR/vc-di-ecdsa/#skolemizecompactjsonld
    """
    raise NotImplementedError


async def to_deskolemized_nquads(skolemized_document: dict, options: dict) -> list[str]:
    """Convert a skolemized document to deskolemized N-Quads.

    Spec: 3.4.9 toDeskolemizedNQuads
    https://www.w3.org/TR/vc-di-ecdsa/#todeskolemizednquads
    """
    raise NotImplementedError


async def json_pointer_to_paths(pointer: str) -> list:
    """Convert a JSON Pointer to a list of paths.

    Spec: 3.4.10 jsonPointerToPaths
    https://www.w3.org/TR/vc-di-ecdsa/#jsonpointertopaths
    """
    raise NotImplementedError


async def create_initial_selection(source: dict) -> dict:
    """Create the initial selection for a node.

    Spec: 3.4.11 createInitialSelection
    https://www.w3.org/TR/vc-di-ecdsa/#createinitialselection
    """
    raise NotImplementedError


async def select_paths(
    paths: list, document: dict, selection_document: dict, arrays: list
) -> None:
    """Select the values at paths into a selection document.

    Spec: 3.4.12 selectPaths
    https://www.w3.org/TR/vc-di-ecdsa/#selectpaths
    """
    raise NotImplementedError


async def select_json_ld(pointers: list[str], document: dict) -> dict | None:
    """Select the parts of a document that JSON Pointers identify.

    Spec: 3.4.13 selectJsonLd
    https://www.w3.org/TR/vc-di-ecdsa/#selectjsonld
    """
    raise NotImplementedError


async def relabel_blank_nodes(nquads: list[str], label_map: dict) -> list[str]:
    """Relabel the blank nodes in N-Quads.

    Spec: 3.4.14 relabelBlankNodes
    https://www.w3.org/TR/vc-di-ecdsa/#relabelblanknodes
    """
    raise NotImplementedError


async def select_canonical_nquads(
    pointers: list[str], skolemized_compact_document: dict, label_map: dict
) -> list[str]:
    """Select canonical N-Quads that JSON Pointers identify.

    Spec: 3.4.15 selectCanonicalNQuads
    https://www.w3.org/TR/vc-di-ecdsa/#selectcanonicalnquads
    """
    raise NotImplementedError


async def canonicalize_and_group(
    document: dict, label_map_factory_function: object, group_definitions: dict
) -> dict:
    """Canonicalize a document and group its N-Quads.

    Spec: 3.4.16 canonicalizeAndGroup
    https://www.w3.org/TR/vc-di-ecdsa/#canonicalizeandgroup
    """
    raise NotImplementedError


async def hash_mandatory_nquads(mandatory: list[str], hasher: object) -> bytes:
    """Hash the mandatory N-Quads.

    Spec: 3.4.17 hashMandatoryNQuads
    https://www.w3.org/TR/vc-di-ecdsa/#hashmandatorynquads
    """
    raise NotImplementedError
