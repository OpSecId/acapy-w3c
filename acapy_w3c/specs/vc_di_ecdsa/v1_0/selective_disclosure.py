"""Selective disclosure functions, also used by bbs-2023.

Spec: Data Integrity ECDSA Cryptosuites v1.0, 3.4 Selective Disclosure
Functions
https://www.w3.org/TR/vc-di-ecdsa/#selective-disclosure-functions

JSON-LD runs in safe mode with the local document loader, as everywhere
in this plugin. Blank node labels are handled without their ``_:`` prefix.
"""

import base64
import copy
import hashlib
import hmac
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field

from pyld import jsonld as pyld
from pyld.canon import URDNA2015
from pyld.nquads import parse_nquads

from ....common import jsonld

# A label map factory: canonicalIdMap (input label -> canonical label) to a
# map of input labels to new labels
LabelMapFactory = Callable[[dict[str, str]], dict[str, str]]

BLANK_NODE = re.compile(r"_:([^\s]+)")
SKOLEM_IRI = re.compile(r"<urn:bnid:([^>]+)>")
URN_SCHEME = "urn:bnid:"

# An unselected position of a sparse array in a selection document
_MISSING = object()


class PointerError(ValueError):
    """A JSON Pointer does not match the document."""


def b64url(data: bytes) -> str:
    """Base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    """Decode base64url, with or without padding."""
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canonicalize_nquads(nquads: list[str]) -> tuple[list[str], dict[str, str]]:
    """RDFC-1.0 of N-Quads: the canonical N-Quads and the canonical id map.

    The map takes each input blank node label to its canonical label.
    """
    dataset = parse_nquads("".join(nquads))
    algorithm = URDNA2015()
    canonical = algorithm.main(dataset, {"format": "application/n-quads"})
    id_map = {
        old.removeprefix("_:"): new.removeprefix("_:")
        for old, new in algorithm.canonical_issuer.existing.items()
    }
    return canonical.splitlines(keepends=True), id_map


def to_nquads(document) -> list[str]:
    """A JSON-LD document (compact or expanded) as N-Quads, in safe mode."""
    expanded = jsonld.expand(document) if isinstance(document, dict) else document
    text = pyld.to_rdf(expanded, jsonld.options(format="application/n-quads"))
    return text.splitlines(keepends=True)


def label_replacement_canonicalize_nquads(
    nquads: list[str], label_map_factory_function: LabelMapFactory
) -> tuple[list[str], dict[str, str]]:
    """Canonicalize N-Quads, replacing blank node labels.

    Returns the N-Quads, sorted, and the label map.

    Spec: 3.4.1 labelReplacementCanonicalizeNQuads
    https://www.w3.org/TR/vc-di-ecdsa/#labelreplacementcanonicalizenquads
    """
    # 1-3: canonical N-Quads and canonicalIdMap
    canonical, canonical_id_map = canonicalize_nquads(nquads)
    # 4: labelMap
    label_map = label_map_factory_function(canonical_id_map)
    # 5: replace each canonical label with its new label. The canonical
    # N-Quads carry the canonical labels, so the map is keyed by those
    c14n_to_new = {canonical_id_map[k]: v for k, v in label_map.items()}
    output = [
        BLANK_NODE.sub(lambda m: "_:" + c14n_to_new[m.group(1)], nquad)
        for nquad in canonical
    ]
    # 6: sorted by code point
    output.sort()
    # 7
    return output, label_map


def label_replacement_canonicalize_json_ld(
    document: dict, label_map_factory_function: LabelMapFactory
) -> tuple[list[str], dict[str, str]]:
    """Canonicalize a JSON-LD document, replacing blank node labels.

    Spec: 3.4.2 labelReplacementCanonicalizeJsonLd
    https://www.w3.org/TR/vc-di-ecdsa/#labelreplacementcanonicalizejsonld
    """
    # 1: deserialize to N-Quads; 2: replace labels
    return label_replacement_canonicalize_nquads(
        to_nquads(document), label_map_factory_function
    )


def create_label_map_function(label_map: dict[str, str]) -> LabelMapFactory:
    """Create a label map factory function from a label map.

    Spec: 3.4.3 createLabelMapFunction
    https://www.w3.org/TR/vc-di-ecdsa/#createlabelmapfunction
    """

    def factory(canonical_id_map: dict[str, str]) -> dict[str, str]:
        # input label -> the label the map gives its canonical label
        try:
            return {inp: label_map[c14n] for inp, c14n in canonical_id_map.items()}
        except KeyError as error:
            raise ValueError(f"the label map has no label {error}") from error

    return factory


def create_hmac_id_label_map_function(key: bytes) -> LabelMapFactory:
    """Create a label map factory function that uses an HMAC.

    Each canonical label becomes "u" + base64url(HMAC-SHA-256(key, label)).

    Spec: 3.4.4 createHmacIdLabelMapFunction
    https://www.w3.org/TR/vc-di-ecdsa/#createhmacidlabelmapfunction
    """

    def factory(canonical_id_map: dict[str, str]) -> dict[str, str]:
        return {
            inp: "u" + b64url(hmac.new(key, c14n.encode("utf-8"), "sha256").digest())
            for inp, c14n in canonical_id_map.items()
        }

    return factory


def skolemize_nquads(input_nquads: list[str], urn_scheme: str = URN_SCHEME) -> list[str]:
    """Replace blank nodes in N-Quads with URNs.

    Spec: 3.4.5 skolemizeNQuads
    https://www.w3.org/TR/vc-di-ecdsa/#skolemizenquads
    """
    return [
        BLANK_NODE.sub(lambda m: f"<{urn_scheme}{m.group(1)}>", nquad)
        for nquad in input_nquads
    ]


def deskolemize_nquads(
    input_nquads: list[str], urn_scheme: str = URN_SCHEME
) -> list[str]:
    """Replace URNs in N-Quads with blank nodes.

    Spec: 3.4.6 deskolemizeNQuads
    https://www.w3.org/TR/vc-di-ecdsa/#deskolemizenquads
    """
    pattern = (
        SKOLEM_IRI
        if urn_scheme == URN_SCHEME
        else re.compile("<" + re.escape(urn_scheme) + r"([^>]+)>")
    )
    return [pattern.sub(lambda m: "_:" + m.group(1), nquad) for nquad in input_nquads]


@dataclass
class _Labeler:
    urn_scheme: str
    random_string: str
    count: int = 0


def skolemize_expanded_json_ld(
    expanded: list, urn_scheme: str, random_string: str, count: int = 0
) -> list:
    """Give every node in expanded JSON-LD an id.

    A node with no id gets ``{urnScheme}_{randomString}_{count}``; a blank
    node id ``_:x`` becomes ``{urnScheme}x``.

    Spec: 3.4.7 skolemizeExpandedJsonLd
    https://www.w3.org/TR/vc-di-ecdsa/#skolemizeexpandedjsonld
    """
    return _skolemize(expanded, _Labeler(urn_scheme, random_string, count))


def _skolemize(expanded: list, labeler: _Labeler) -> list:
    skolemized = []
    for element in expanded:
        # literals are copied
        if not isinstance(element, dict) or "@value" in element:
            skolemized.append(copy.deepcopy(element))
            continue
        node = {}
        for name, value in element.items():
            node[name] = (
                _skolemize(value, labeler)
                if isinstance(value, list)
                else _skolemize([value], labeler)[0]
            )
        node_id = node.get("@id")
        if node_id is None:
            node["@id"] = f"{labeler.urn_scheme}_{labeler.random_string}_{labeler.count}"
            labeler.count += 1
        elif isinstance(node_id, str) and node_id.startswith("_:"):
            node["@id"] = labeler.urn_scheme + node_id[2:]
        skolemized.append(node)
    return skolemized


@dataclass
class Skolemized:
    """The skolemized expanded and compact forms of a document."""

    expanded: list
    compact: dict


def skolemize_compact_json_ld(document: dict, urn_scheme: str = URN_SCHEME) -> Skolemized:
    """Give every node in compact JSON-LD an id.

    Spec: 3.4.8 skolemizeCompactJsonLd
    https://www.w3.org/TR/vc-di-ecdsa/#skolemizecompactjsonld
    """
    # 1: expand, in safe mode
    expanded = jsonld.expand(document)
    # 2: skolemize, with a random string
    skolemized_expanded = skolemize_expanded_json_ld(
        expanded, urn_scheme, str(uuid.uuid4())
    )
    # 3: compact with the document's context
    skolemized_compact = pyld.compact(
        skolemized_expanded, document.get("@context"), jsonld.options()
    )
    # 4
    return Skolemized(skolemized_expanded, skolemized_compact)


def to_deskolemized_nquads(
    skolemized_document, urn_scheme: str = URN_SCHEME
) -> list[str]:
    """Convert a skolemized document to deskolemized N-Quads.

    Spec: 3.4.9 toDeskolemizedNQuads
    https://www.w3.org/TR/vc-di-ecdsa/#todeskolemizednquads
    """
    if skolemized_document is None:
        return []
    # 1: skolemized N-Quads; 2: deskolemized
    return deskolemize_nquads(to_nquads(skolemized_document), urn_scheme)


def json_pointer_to_paths(pointer: str) -> list:
    """Convert a JSON Pointer to a list of paths.

    Array indexes become integers; ~1 and ~0 are unescaped (RFC 6901).

    Spec: 3.4.10 jsonPointerToPaths
    https://www.w3.org/TR/vc-di-ecdsa/#jsonpointertopaths
    """
    if not isinstance(pointer, str) or (pointer and not pointer.startswith("/")):
        raise PointerError(f"{pointer!r} is not a JSON Pointer")
    paths: list = []
    for path in pointer.split("/")[1:]:
        if "~" not in path:
            paths.append(int(path) if path.isdigit() else path)
        else:
            if re.search(r"~(?![01])", path):
                raise PointerError(f"invalid escape in JSON Pointer {pointer!r}")
            paths.append(path.replace("~1", "/").replace("~0", "~"))
    return paths


def create_initial_selection(source: dict) -> dict:
    """Create the initial selection for a node.

    "All non-blank node identifiers in the path of any JSON Pointer MUST be
    included in the selection", and the node's type.

    Spec: 3.4.11 createInitialSelection
    https://www.w3.org/TR/vc-di-ecdsa/#createinitialselection
    """
    selection = {}
    node_id = source.get("id")
    if node_id and not (isinstance(node_id, str) and node_id.startswith("_:")):
        selection["id"] = node_id
    if source.get("type"):
        selection["type"] = source["type"]
    return selection


def _get(parent, path):
    if isinstance(parent, list):
        if isinstance(path, int) and 0 <= path < len(parent):
            return parent[path]
        return _MISSING
    if isinstance(parent, dict):
        return parent.get(str(path), _MISSING)
    return _MISSING


def _put(parent, path, value) -> None:
    if isinstance(parent, list):
        parent.extend([_MISSING] * (path + 1 - len(parent)))
        parent[path] = value
    else:
        parent[str(path)] = value


def select_paths(
    paths: list, document: dict, selection_document: dict, arrays: list
) -> None:
    """Select the values at paths into a selection document.

    Spec: 3.4.12 selectPaths
    https://www.w3.org/TR/vc-di-ecdsa/#selectpaths
    """
    parent_value = document
    value = parent_value
    selected_parent = selection_document
    selected_value = selected_parent
    for path in paths:
        selected_parent = selected_value
        parent_value = value
        value = _get(parent_value, path)
        # "If value is now undefined, an error MUST be raised"
        if value is _MISSING:
            raise PointerError(f"JSON Pointer path {paths!r} does not match the document")
        selected_value = _get(selected_parent, path)
        if selected_value is _MISSING:
            if isinstance(value, list):
                selected_value = []
                arrays.append(selected_value)
            elif isinstance(value, dict):
                selected_value = create_initial_selection(value)
            else:
                selected_value = None
            _put(selected_parent, path, selected_value)
    if not isinstance(value, (dict, list)):
        # a literal
        selected_value = value
    elif isinstance(value, list):
        # the whole array
        selected_value = copy.deepcopy(value)
    else:
        # an object, with the id and type already selected
        selected_value = {**selected_value, **copy.deepcopy(value)}
    _put(selected_parent, paths[-1], selected_value)


def select_json_ld(pointers: list[str], document: dict) -> dict | None:
    """Select the parts of a document that JSON Pointers identify.

    Spec: 3.4.13 selectJsonLd
    https://www.w3.org/TR/vc-di-ecdsa/#selectjsonld
    """
    # 1: no pointers, no selection
    if not pointers:
        return None
    # 2: arrays, made dense at the end
    arrays: list = []
    # 3, 4: the selection document, with the @context
    selection_document = create_initial_selection(document)
    selection_document = {"@context": copy.deepcopy(document.get("@context"))} | (
        selection_document
    )
    # 5: each pointer
    for pointer in pointers:
        paths = json_pointer_to_paths(pointer)
        if not paths:
            # the whole document
            return copy.deepcopy(document)
        select_paths(paths, document, selection_document, arrays)
    # 6: make sparse arrays dense
    for array in arrays:
        array[:] = [item for item in array if item is not _MISSING]
    # 7
    return selection_document


def relabel_blank_nodes(nquads: list[str], label_map: dict[str, str]) -> list[str]:
    """Relabel the blank nodes in N-Quads.

    Spec: 3.4.14 relabelBlankNodes
    https://www.w3.org/TR/vc-di-ecdsa/#relabelblanknodes
    """
    return [
        BLANK_NODE.sub(lambda m: "_:" + label_map[m.group(1)], nquad) for nquad in nquads
    ]


@dataclass
class Selection:
    """A selection: the document, its deskolemized and canonical N-Quads."""

    selection_document: dict | None
    deskolemized_nquads: list[str]
    nquads: list[str]


def select_canonical_nquads(
    pointers: list[str], skolemized_compact_document: dict, label_map: dict[str, str]
) -> Selection:
    """Select canonical N-Quads that JSON Pointers identify.

    Spec: 3.4.15 selectCanonicalNQuads
    https://www.w3.org/TR/vc-di-ecdsa/#selectcanonicalnquads
    """
    # 1: selectionDocument
    selection_document = select_json_ld(pointers, skolemized_compact_document)
    # 2: deskolemizedNQuads
    deskolemized = to_deskolemized_nquads(selection_document)
    # 3: canonical labels
    nquads = relabel_blank_nodes(deskolemized, label_map)
    # 4
    return Selection(selection_document, deskolemized, nquads)


@dataclass
class Group:
    """The canonical N-Quads a group's pointers match, and those they do not.

    Both map each N-Quad's index in the canonical N-Quads to the N-Quad,
    in index order.
    """

    matching: dict[int, str] = field(default_factory=dict)
    non_matching: dict[int, str] = field(default_factory=dict)
    deskolemized_nquads: list[str] = field(default_factory=list)


@dataclass
class Grouped:
    """The result of canonicalizeAndGroup."""

    groups: dict[str, Group]
    skolemized: Skolemized
    deskolemized_nquads: list[str]
    label_map: dict[str, str]
    nquads: list[str]


def canonicalize_and_group(
    document: dict,
    label_map_factory_function: LabelMapFactory,
    group_definitions: dict[str, list[str]],
) -> Grouped:
    """Canonicalize a document and group its N-Quads.

    Spec: 3.4.16 canonicalizeAndGroup
    https://www.w3.org/TR/vc-di-ecdsa/#canonicalizeandgroup
    """
    # 1: skolemize
    skolemized = skolemize_compact_json_ld(document)
    # 2: deskolemized N-Quads of the whole document
    deskolemized = to_deskolemized_nquads(skolemized.expanded)
    # 3: canonical N-Quads with replaced labels, and the label map
    nquads, label_map = label_replacement_canonicalize_nquads(
        deskolemized, label_map_factory_function
    )
    # 4: each group's selection
    selections = {
        name: select_canonical_nquads(pointers, skolemized.compact, label_map)
        for name, pointers in group_definitions.items()
    }
    # 5: matching and non-matching N-Quads of each group
    groups = {}
    for name, selection in selections.items():
        selected = set(selection.nquads)
        group = Group(deskolemized_nquads=selection.deskolemized_nquads)
        for index, nquad in enumerate(nquads):
            if nquad in selected:
                group.matching[index] = nquad
            else:
                group.non_matching[index] = nquad
        groups[name] = group
    # 6
    return Grouped(groups, skolemized, deskolemized, label_map, nquads)


def hash_mandatory_nquads(mandatory: list[str], hasher=hashlib.sha256) -> bytes:
    """Hash the mandatory N-Quads: the hash of their UTF-8 concatenation.

    Spec: 3.4.17 hashMandatoryNQuads
    https://www.w3.org/TR/vc-di-ecdsa/#hashmandatorynquads
    """
    return hasher("".join(mandatory).encode("utf-8")).digest()
