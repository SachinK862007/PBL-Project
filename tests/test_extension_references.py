"""Every script reference in the extension must resolve.

Chrome reports a failed service-worker module fetch as "An unknown error
occurred when fetching the script." — the same generic error for a renamed
file, a module that was never written, a page importing a name the module does
not export, or a non-JavaScript file wired in as a script. These checks catch
that whole class before it reaches the browser.

They are static on purpose: the browser cannot be driven from the test suite,
but every path and export it would fetch can be verified here.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
EXTENSION = ROOT / "extension"

IMPORT_RE = re.compile(
    r"""import\s+(?P<clause>[^;'"]+?)\s+from\s+['"](?P<path>[^'"]+)['"]""",
    re.MULTILINE,
)
DYNAMIC_IMPORT_RE = re.compile(r"""import\(\s*['"](?P<path>[^'"]+)['"]\s*\)""")
NAMED_RE = re.compile(r"\{(?P<names>[^}]*)\}")
SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*['"](?P<src>[^'"]+)['"][^>]*>""",
    re.IGNORECASE,
)


def _js_files():
    return sorted(EXTENSION.rglob("*.js"))


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _exports(source: str) -> set[str]:
    names: set[str] = set()
    for match in re.finditer(r"export\s+(?:async\s+)?function\s+(?P<name>\w+)", source):
        names.add(match.group("name"))
    for match in re.finditer(r"export\s+(?:const|let|var|class)\s+(?P<name>\w+)", source):
        names.add(match.group("name"))
    # `export { a, b as c }` re-exports, if any are added later.
    for block in re.findall(r"export\s*\{(?P<names>[^}]*)\}", source):
        for entry in block.split(","):
            token = entry.strip()
            if not token:
                continue
            names.add(token.split(" as ")[-1].strip())
    if re.search(r"export\s+default\b", source):
        names.add("default")
    return names


def _resolve(from_file: Path, specifier: str) -> Path | None:
    if not specifier.startswith("."):
        return None
    target = (from_file.parent / specifier).resolve()
    if target.is_file():
        return target
    if target.with_suffix(".js").is_file():
        return target.with_suffix(".js")
    if (target / "index.js").is_file():
        return target / "index.js"
    return None


# ------------------------------------------------------------------ manifest


def test_manifest_is_valid_json_with_an_existing_worker():
    manifest = json.loads(_read(EXTENSION / "manifest.json"))
    assert manifest["manifest_version"] == 3

    worker = manifest["background"]["service_worker"]
    assert manifest["background"].get("type") == "module"
    assert (EXTENSION / worker).is_file(), f"service worker missing: {worker}"


def test_every_manifest_reference_exists():
    manifest = json.loads(_read(EXTENSION / "manifest.json"))
    references = [manifest["background"]["service_worker"], manifest["action"]["default_popup"]]
    references.extend(manifest.get("icons", {}).values())
    for entry in manifest.get("content_scripts", []):
        references.extend(entry.get("js", []))
        references.extend(entry.get("css", []))
    for entry in manifest.get("web_accessible_resources", []):
        for resource in entry.get("resources", []):
            if "*" in resource or "?" in resource:
                assert list(EXTENSION.glob(resource)), f"web-accessible glob matches nothing: {resource}"
                continue
            references.append(resource)

    missing = [relative for relative in references if not (EXTENSION / relative).is_file()]
    assert missing == [], f"manifest references missing files: {missing}"


# --------------------------------------------------------------------- pages


def test_every_page_script_source_exists_and_is_java_script():
    for page in sorted(EXTENSION.rglob("*.html")):
        for match in SCRIPT_SRC_RE.finditer(_read(page)):
            src = match.group("src")
            assert not src.lower().endswith((".svg", ".png", ".css", ".json")), (
                f"{page.relative_to(EXTENSION)} loads a non-script asset as JavaScript: {src}"
            )
            assert src.endswith(".js"), f"{page.relative_to(EXTENSION)} script is not a .js file: {src}"
            target = (page.parent / src).resolve()
            assert target.is_file(), f"{page.relative_to(EXTENSION)} references a missing script: {src}"
            assert target.is_relative_to(EXTENSION), f"{page.relative_to(EXTENSION)} loads outside the package: {src}"


def test_no_html_uses_inline_scripting_that_csp_would_block():
    # MV3 pages cannot run inline scripts; an inline <script> would fail at load.
    for page in sorted(EXTENSION.rglob("*.html")):
        for match in re.finditer(r"<script\b(?P<attrs>[^>]*)>(?P<body>.*?)</script>", _read(page), re.S):
            if "src=" in match.group("attrs"):
                continue
            assert match.group("body").strip() == "", (
                f"{page.relative_to(EXTENSION)} has an inline script that the extension CSP blocks"
            )


# ------------------------------------------------------------------- modules


def test_every_relative_import_resolves_inside_the_package():
    problems = []
    for path in _js_files():
        source = _read(path)
        specifiers = IMPORT_RE.findall(source)
        specifiers = [match[1] for match in specifiers]
        specifiers += DYNAMIC_IMPORT_RE.findall(source)
        for specifier in specifiers:
            if not specifier.startswith("."):
                continue
            target = _resolve(path, specifier)
            if target is None:
                problems.append(f"{path.relative_to(EXTENSION)} -> {specifier} (missing)")
            elif not target.is_relative_to(EXTENSION):
                problems.append(f"{path.relative_to(EXTENSION)} -> {specifier} (outside the package)")
    assert problems == [], "unresolved imports: " + "; ".join(problems)


def test_every_named_import_exists_in_its_module():
    problems = []
    for path in _js_files():
        source = _read(path)
        for match in IMPORT_RE.finditer(source):
            clause = match.group("clause")
            specifier = match.group("path")
            target = _resolve(path, specifier)
            if target is None:
                continue
            exported = _exports(_read(target))
            named = NAMED_RE.search(clause)
            if named:
                for entry in named.group("names").split(","):
                    token = entry.strip()
                    if not token:
                        continue
                    name = token.split(" as ")[0].strip()
                    if name not in exported:
                        problems.append(
                            f"{path.relative_to(EXTENSION)} imports {name!r} from {specifier}, "
                            f"which does not export it"
                        )
            default = clause.strip()
            if not default.startswith("{") and "default" not in exported:
                # `import x from` needs a default export; none of these modules use one.
                problems.append(
                    f"{path.relative_to(EXTENSION)} default-imports {specifier}, which has no default export"
                )
    assert problems == [], "; ".join(problems)


def test_service_worker_import_graph_is_closed_and_complete():
    manifest = json.loads(_read(EXTENSION / "manifest.json"))
    worker = EXTENSION / manifest["background"]["service_worker"]
    seen: set[Path] = set()
    pending = [worker]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        assert current.is_file(), f"missing module in the service worker graph: {current}"
        for _, specifier in IMPORT_RE.findall(_read(current)):
            target = _resolve(current, specifier)
            assert target is not None, f"{current.name} imports missing module {specifier}"
            pending.append(target)

    names = {path.name for path in seen}
    # The modules the worker needs at startup must be in the graph, not assumed.
    for expected in {
        "service_worker.js",
        "constants.js",
        "native.js",
        "storage.js",
        "test_mode.js",
        "url.js",
    }:
        assert expected in names, f"{expected} is not reachable from the service worker"


# ------------------------------------------------------------------ encoding


def test_extension_scripts_are_utf8_text_without_binary_markers():
    problems = []
    for path in [*_js_files(), *EXTENSION.rglob("*.html"), *EXTENSION.rglob("*.json"), *EXTENSION.rglob("*.css")]:
        raw = path.read_bytes()
        relative = path.relative_to(EXTENSION)
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
            problems.append(f"{relative}: UTF-16 encoded")
            continue
        if b"\x00" in raw:
            problems.append(f"{relative}: contains NUL bytes")
            continue
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            problems.append(f"{relative}: not UTF-8 ({exc})")
            continue
        if path.suffix == ".js" and not raw.strip():
            problems.append(f"{relative}: empty script")
    assert problems == [], "; ".join(problems)


@pytest.mark.parametrize("page", ["popup/popup.html", "details/details.html", "warning/warning.html"])
def test_each_extension_page_loads_its_own_module_script(page):
    html = _read(EXTENSION / page)
    sources = [match.group("src") for match in SCRIPT_SRC_RE.finditer(html)]
    assert sources, f"{page} has no script"
    for src in sources:
        assert (EXTENSION / page).parent.joinpath(src).is_file(), f"{page} script missing: {src}"


# dd

