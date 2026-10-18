#!/usr/bin/env python3
"""
Tutka — Yksityisyys- ja Seurantavahti
Automated Extension Validation & Packaging Script (test/validate-extension.py)

Performs end-to-end static & structural verification of the Chrome MV3 extension:
1. Validates manifest.json schema and verifies all referenced files exist on disk.
2. Verifies PNG binary headers (signature + IHDR dimensions) for icons/icon-{16,48,128}.png.
3. Validates rules/tracker-rules.json (unique integer IDs, valid MV3 resourceTypes, valid queryTransform rule).
4. Verifies all HTML files (popup/popup.html, sidepanel/sidepanel.html, test/tracker-test-bench.html)
   have zero inline on*= handlers and that all document.getElementById(...) lookups in their
   corresponding .js files exist in the HTML.
5. Verifies all runtime message type constants match between popup.js, sidepanel.js, content.js,
   and service-worker.js.
6. Builds the clean distribution archive: tutka-privacy-scanner-v1.0.0.zip
"""

import json
import os
import re
import struct
import sys
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent

VALID_MV3_RESOURCE_TYPES = {
    "main_frame",
    "sub_frame",
    "stylesheet",
    "script",
    "image",
    "font",
    "object",
    "xmlhttprequest",
    "ping",
    "csp_report",
    "media",
    "websocket",
    "webtransport",
    "webbundle",
    "other",
}

VALID_MV3_ACTION_TYPES = {
    "block",
    "redirect",
    "allow",
    "upgradeScheme",
    "modifyHeaders",
    "allowAllRequests",
}


class ValidationFailure(Exception):
    pass


def log_ok(msg: str) -> None:
    print(f"  [OK] {msg}")


def log_fail(msg: str) -> None:
    print(f"  [FAIL] {msg}", file=sys.stderr)
    raise ValidationFailure(msg)


def validate_manifest() -> dict:
    print("\n1. Validating manifest.json & referenced files...")
    manifest_path = ROOT_DIR / "manifest.json"
    if not manifest_path.is_file():
        log_fail("manifest.json is missing")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("manifest_version") != 3:
        log_fail(f"Expected manifest_version 3, got {manifest.get('manifest_version')}")

    referenced_files = set()

    for size, rel_path in manifest.get("icons", {}).items():
        referenced_files.add(rel_path)

    action = manifest.get("action", {})
    if "default_popup" in action:
        referenced_files.add(action["default_popup"])
    for size, rel_path in action.get("default_icon", {}).items():
        referenced_files.add(rel_path)

    side_panel = manifest.get("side_panel", {})
    if "default_path" in side_panel:
        referenced_files.add(side_panel["default_path"])

    bg = manifest.get("background", {})
    if "service_worker" in bg:
        referenced_files.add(bg["service_worker"])

    dnr = manifest.get("declarative_net_request", {})
    for resource in dnr.get("rule_resources", []):
        if "path" in resource:
            referenced_files.add(resource["path"])

    for cs in manifest.get("content_scripts", []):
        for js_file in cs.get("js", []):
            referenced_files.add(js_file)

    for rel in sorted(referenced_files):
        full_path = ROOT_DIR / rel
        if not full_path.is_file():
            log_fail(f"Referenced file in manifest.json does not exist: {rel}")
        log_ok(f"Verified manifest reference: {rel}")

    return manifest


def validate_png_icons() -> None:
    print("\n2. Validating PNG binary headers (IHDR) for icons...")
    expected_icons = {
        "icons/icon-16.png": (16, 16),
        "icons/icon-48.png": (48, 48),
        "icons/icon-128.png": (128, 128),
    }

    png_signature = b"\x89PNG\r\n\x1a\n"
    for rel_path, (exp_w, exp_h) in expected_icons.items():
        p = ROOT_DIR / rel_path
        if not p.is_file():
            log_fail(f"Icon file missing: {rel_path}")
        raw = p.read_bytes()
        if len(raw) < 24 or raw[:8] != png_signature:
            log_fail(f"Invalid PNG signature in {rel_path}")
        chunk_type = raw[12:16]
        if chunk_type != b"IHDR":
            log_fail(f"Missing IHDR header chunk in {rel_path} (got {chunk_type!r})")
        width, height = struct.unpack(">II", raw[16:24])
        if (width, height) != (exp_w, exp_h):
            log_fail(f"Icon {rel_path} dimensions {width}x{height} != expected {exp_w}x{exp_h}")
        log_ok(f"{rel_path}: valid PNG IHDR ({width}x{height}px, {len(raw)} bytes)")


def validate_dnr_rules() -> None:
    print("\n3. Validating rules/tracker-rules.json...")
    rules_path = ROOT_DIR / "rules/tracker-rules.json"
    if not rules_path.is_file():
        log_fail("rules/tracker-rules.json is missing")

    rules = json.loads(rules_path.read_text(encoding="utf-8"))
    if not isinstance(rules, list) or len(rules) == 0:
        log_fail("rules/tracker-rules.json must be a non-empty JSON array")

    seen_ids = set()
    query_transform_rules = 0

    for idx, rule in enumerate(rules):
        rule_id = rule.get("id")
        if not isinstance(rule_id, int) or rule_id <= 0:
            log_fail(f"Rule at index {idx} has invalid integer ID: {rule_id}")
        if rule_id in seen_ids:
            log_fail(f"Duplicate rule ID in tracker-rules.json: {rule_id}")
        seen_ids.add(rule_id)

        action = rule.get("action", {})
        action_type = action.get("type")
        if action_type not in VALID_MV3_ACTION_TYPES:
            log_fail(f"Rule #{rule_id} has invalid action.type: {action_type}")

        if action_type == "redirect":
            redirect = action.get("redirect", {})
            transform = redirect.get("transform", {})
            query_transform = transform.get("queryTransform", {})
            remove_params = query_transform.get("removeParams", [])
            if isinstance(remove_params, list) and len(remove_params) > 0:
                query_transform_rules += 1

        condition = rule.get("condition", {})
        res_types = condition.get("resourceTypes", [])
        if not isinstance(res_types, list) or len(res_types) == 0:
            log_fail(f"Rule #{rule_id} has empty or missing condition.resourceTypes")
        for rt in res_types:
            if rt not in VALID_MV3_RESOURCE_TYPES:
                log_fail(f"Rule #{rule_id} has invalid MV3 resourceType: {rt}")

    log_ok(f"Validated {len(rules)} DNR rules with unique IDs and valid MV3 resourceTypes")
    if query_transform_rules > 0:
        log_ok(f"Verified {query_transform_rules} DNR queryTransform parameter-stripping rule(s)")


def validate_html_and_dom_ids() -> None:
    print("\n4. Validating HTML CSP compliance & DOM ID bindings...")
    pairs = [
        ("popup/popup.html", "popup/popup.js"),
        ("sidepanel/sidepanel.html", "sidepanel/sidepanel.js"),
        ("test/tracker-test-bench.html", "test/tracker-test-bench.js"),
    ]

    inline_handler_re = re.compile(r"\bon[a-zA-Z]+\s*=", re.IGNORECASE)
    html_id_re = re.compile(r'\bid\s*=\s*["\']([^"\']+)["\']')
    js_get_by_id_re = re.compile(r'(?:document\.getElementById|getEl|\$)\(\s*["\']([^"\']+)["\']\s*\)')

    for html_rel, js_rel in pairs:
        html_path = ROOT_DIR / html_rel
        js_path = ROOT_DIR / js_rel
        if not html_path.is_file():
            log_fail(f"Missing HTML file: {html_rel}")
        if not js_path.is_file():
            log_fail(f"Missing JS file: {js_rel}")

        html_content = html_path.read_text(encoding="utf-8")
        js_content = js_path.read_text(encoding="utf-8")

        # Check for inline on*= attributes inside HTML tags
        for tag_match in re.finditer(r"<[a-zA-Z][^>]*>", html_content):
            tag_text = tag_match.group(0)
            if inline_handler_re.search(tag_text):
                log_fail(f"Inline event handler found in {html_rel}: {tag_text}")

        html_ids = set(html_id_re.findall(html_content))
        # Also include dynamic IDs created inside JS if any
        js_created_ids = set(re.findall(r'\.id\s*=\s*["\']([^"\']+)["\']', js_content)) | set(
            html_id_re.findall(js_content)
        )
        known_ids = html_ids | js_created_ids

        referenced_ids = set(js_get_by_id_re.findall(js_content))
        missing_ids = sorted(referenced_ids - known_ids)
        if missing_ids:
            log_fail(f"In {js_rel}, getElementById references missing HTML IDs in {html_rel}: {missing_ids}")

        log_ok(
            f"{html_rel} <-> {js_rel}: 0 inline handlers, all {len(referenced_ids)} DOM ID lookups verified"
        )


def validate_message_types() -> None:
    print("\n5. Validating message type constants across scripts...")
    sw_text = (ROOT_DIR / "background/service-worker.js").read_text(encoding="utf-8")
    content_text = (ROOT_DIR / "content/content.js").read_text(encoding="utf-8")
    popup_text = (ROOT_DIR / "popup/popup.js").read_text(encoding="utf-8")
    sidepanel_text = (ROOT_DIR / "sidepanel/sidepanel.js").read_text(encoding="utf-8")

    # Extract handled message types in service-worker.js and content.js
    sw_cases = set(re.findall(r"case\s+['\"]([A-Z_]+)['\"]\s*:", sw_text))
    sw_emitted = set(re.findall(r"type:\s*['\"]([A-Z_]+)['\"]", sw_text))
    content_handled = set(re.findall(r"message\.type\s*===\s*['\"]([A-Z_]+)['\"]", content_text))
    content_emitted = set(re.findall(r"type:\s*['\"]([A-Z_]+)['\"]", content_text))

    all_supported_types = sw_cases | sw_emitted | content_handled

    for name, src_text in [
        ("popup/popup.js", popup_text),
        ("sidepanel/sidepanel.js", sidepanel_text),
        ("content/content.js", content_text),
    ]:
        sent_types = set(re.findall(r"type:\s*['\"]([A-Z_]+)['\"]", src_text))
        unhandled = sorted(sent_types - all_supported_types)
        if unhandled:
            log_fail(f"{name} sends unhandled message types: {unhandled}")
        log_ok(f"{name}: all {len(sent_types)} message types match handlers ({sorted(sent_types)})")


def build_distribution_zip() -> Path:
    print("\n6. Building clean distribution archive (tutka-privacy-scanner-v1.0.0.zip)...")
    zip_path = ROOT_DIR / "tutka-privacy-scanner-v1.0.0.zip"

    include_paths = [
        "manifest.json",
        "icons",
        "background",
        "content",
        "rules",
        "shared",
        "popup",
        "sidepanel",
        "test/tracker-test-bench.html",
        "test/tracker-test-bench.js",
        "README.md",
        "CHROMEWEBSTORE.md",
    ]

    added_files = []
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in include_paths:
            target = ROOT_DIR / rel
            if not target.exists():
                continue
            if target.is_file():
                zf.write(target, rel)
                added_files.append(rel)
            elif target.is_dir():
                for child in sorted(target.rglob("*")):
                    if child.is_file() and not child.name.endswith(".pyc") and "__pycache__" not in child.parts:
                        arcname = child.relative_to(ROOT_DIR).as_posix()
                        zf.write(child, arcname)
                        added_files.append(arcname)

    size_kb = zip_path.stat().st_size / 1024.0
    log_ok(f"Created {zip_path.name} ({len(added_files)} files, {size_kb:.1f} KB)")
    return zip_path


def main() -> int:
    print("======================================================================")
    print(" Tutka — Yksityisyys- ja Seurantavahti | MV3 Validation & Packager")
    print("======================================================================")
    try:
        validate_manifest()
        validate_png_icons()
        validate_dnr_rules()
        validate_html_and_dom_ids()
        validate_message_types()
        build_distribution_zip()
        print("\n[SUCCESS] All Tutka MV3 validation checks passed!")
        return 0
    except ValidationFailure:
        print("\n[ERROR] Validation failed.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
