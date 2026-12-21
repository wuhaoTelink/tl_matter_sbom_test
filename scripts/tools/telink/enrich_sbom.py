#!/usr/bin/env python3
#
# Copyright (c) 2026 Project CHIP Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
"""Enrich zspdx output so it satisfies the NTIA minimum elements.

Zephyr's `west spdx` (zspdx) emits four SPDX 2.3 tag-value documents that are
accurate about *files* but leave three NTIA-required package fields empty:

  PackageSupplier          -- never emitted at all
  PackageLicenseDeclared   -- always NOASSERTION
  ExternalRef (purl)       -- emitted for one package out of 142
  ExternalRef (CPE)        -- only for modules whose own metadata declares one

This script fills those in, and is deliberately conservative about what it
asserts:

  * purl is derived mechanically from PackageDownloadLocation, so it is exact.
  * PackageSupplier is the repository owner for anything with a VCS location;
    for build-internal CMake targets (which have no upstream) it falls back to
    --default-supplier. That fallback is an *assertion by the SBOM producer*,
    not metadata from upstream -- see --default-supplier. The value always
    carries the SPDX-required `Organization: ` prefix; without one a strict
    decoder rejects the entire document (see check_typed_suppliers).
  * ExternalRef (CPE) comes from module_cpes.json, a maintained map of the
    modules whose upstream repository declares no CPE of its own. An entry is
    applied only while the package still sits at the revision that entry was
    verified against, so bumping a module pin stops the CPE rather than
    asserting a stale version.
  * PackageLicenseDeclared is taken from PackageLicenseConcluded when zspdx
    already computed one (it handles OR expressions correctly), otherwise
    aggregated from the package's file-level LicenseInfoInFile entries. If the
    files disagree, the set is AND-joined, which is the conservative reading.
    Packages whose files are all NONE stay NOASSERTION -- this script never
    invents a license.

The script is idempotent: re-running it will not duplicate fields.

Usage:
    enrich_sbom.py <sbom-dir> [--default-supplier NAME] [--in-place]

Writes *.spdx into <sbom-dir>/enriched/ unless --in-place is given.
"""

import argparse
import hashlib
import json
import os
import re
import sys

# git+https://github.com/org/repo[@revision]
_VCS_RE = re.compile(r"^git\+(?P<url>[^@]+?)(?:@(?P<rev>.+))?$")
# Note: no trailing anchor -- download locations look like
# git+https://github.com/org/repo@<sha>-off, so the repo name is followed by
# '@<rev>', not by end-of-string.
_GITHUB_RE = re.compile(r"github\.com/(?P<org>[^/]+)/(?P<repo>[^/@]+)")

# zspdx appends the west state to the revision; it is not part of the version.
_STATE_SUFFIXES = ("-off", "-dirty")

# Licenses confirmed by the team live in module_licenses.json next to this
# script, so they can be edited without touching code. See that file for why
# the map is needed at all (short version: zspdx only reads an explicit
# SPDX-License-Identifier tag, and several upstream projects embed the full
# license text instead, so their files all come back NONE).
DEFAULT_LICENSE_MAP = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "module_licenses.json")

# CPE answers for the modules whose own repository declares none, maintained the
# same way and for the same reason. See that file for the per-entry evidence and
# for why most of the components cannot have a CPE at all.
DEFAULT_CPE_MAP = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "module_cpes.json")

# Official versions for the components in the build. zspdx records the git
# revision in PackageVersion and leaves about a hundred build-internal targets
# without any version at all, which fails the "producer, name and version for
# every component" requirement. See module_versions.json for the rules and for
# why entries carry a revision.
DEFAULT_VERSION_MAP = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "module_versions.json")

_SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)

# SPDX 2.3: PackageSupplier is [Person: | Organization: | NOASSERTION] <value>.
_TYPED_PREFIXES = ("Person:", "Organization:", "NOASSERTION")


def typed_supplier(name):
    """Return an SPDX-valid PackageSupplier value for a bare name."""
    name = (name or "").strip()
    if name.startswith(_TYPED_PREFIXES):
        return name  # already typed, e.g. --default-supplier "Person: someone"
    return f"Organization: {name}"


def load_cpe_map(path):
    """Return {org/repo: entry} from the maintained CPE map."""
    if not path or not os.path.exists(path):
        print(f"WARNING: CPE map {path!r} not found; no CPEs will be added "
              f"beyond the ones upstream metadata declares", file=sys.stderr)
        return {}
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    valid = {}
    for key, entry in (data.get("cpes") or {}).items():
        # Without a revision there is nothing to check the entry against, so it
        # would assert a version for whatever commit happens to be pinned next.
        if not isinstance(entry, dict) or not entry.get("cpe") or not entry.get("revision"):
            print(f"WARNING: ignoring CPE map entry {key!r}: needs both "
                  f"'cpe' and 'revision'", file=sys.stderr)
            continue
        valid[key] = entry
    return valid


def load_version_map(path):
    """Return {'default': str, 'components': {}, 'prefixes': {}, 'file_prefixes': {}}."""
    if not path or not os.path.exists(path):
        print(f"WARNING: version map {path!r} not found; versions will not be "
              f"filled", file=sys.stderr)
        return {"default": "", "components": {}, "prefixes": {},
                "file_prefixes": {}}
    with open(path, encoding="utf-8") as f:
        data = json.load(f)

    components = {}
    for name, entry in (data.get("components") or {}).items():
        if not isinstance(entry, dict) or not str(entry.get("version") or "").strip():
            print(f"WARNING: ignoring version map entry {name!r}: needs 'version'",
                  file=sys.stderr)
            continue
        components[name] = entry

    def mapping(key):
        return {k: v for k, v in (data.get(key) or {}).items()
                if isinstance(v, str) and v.strip()}

    return {"default": str(data.get("default_version") or "").strip(),
            "components": components,
            "prefixes": mapping("prefixes"),
            "file_prefixes": mapping("file_prefixes")}


def version_for(name, lines, version_map, skipped):
    """Return the official version for one package, or None to leave it alone.

    Exact package name first, then name prefixes (build-internal CMake targets
    that live inside a module), then the first file's path, then the default.
    Entries carrying a revision are applied only while the package still sits
    at that revision, so a moved pin stops the version instead of asserting a
    stale one.
    """
    entry = (version_map.get("components") or {}).get(name)
    if entry:
        expected = str(entry.get("revision") or "").strip()
        if expected:
            # Prefer the VCS revision: after a first pass PackageVersion is the
            # official version, but the download location still carries the
            # commit this entry was verified against.
            rev = revision_from_location(
                field(lines, "PackageDownloadLocation") or "",
                field(lines, "PackageVersion") or "")
            if rev != expected:
                skipped.append(f"{name}: pinned at {rev[:12] or '(no version)'}, "
                               f"version map was verified at {expected[:12]}")
                return None
        return entry["version"]

    for prefix, version in sorted((version_map.get("prefixes") or {}).items(),
                                  key=lambda kv: -len(kv[0])):
        if name.startswith(prefix):
            return version

    first_file = next((l.split(":", 1)[1].strip()
                       for l in lines if l.startswith("FileName:")), "")
    for prefix, version in sorted((version_map.get("file_prefixes") or {}).items(),
                                  key=lambda kv: -len(kv[0])):
        if first_file.startswith(prefix):
            return version

    return version_map.get("default") or None


def module_cpe(lines, version, cpe_map, skipped):
    """Return a CPE for one package, or None to leave it alone.

    Never invents one: a CPE is added only for a repository the map names, and
    only while the package still sits at the revision the entry was verified
    against. Anything else is skipped and reported.
    """
    if any(l.startswith("ExternalRef: SECURITY") for l in lines):
        return None  # upstream declared one; never duplicate it
    dl = field(lines, "PackageDownloadLocation") or ""
    org, repo = repo_for(lines, dl)
    if not org:
        return None
    key = f"{org}/{repo}"
    entry = cpe_map.get(key)
    if not entry:
        return None
    rev = strip_state(version or "")
    if rev != entry["revision"]:
        skipped.append(f"{key}: pinned at {rev[:12] or '(no version)'}, "
                       f"map was verified at {entry['revision'][:12]}")
        return None
    return entry["cpe"]


def load_license_map(path):
    """Return {org/repo: SPDX-id} from the team-maintained JSON file."""
    if not path or not os.path.exists(path):
        print(f"WARNING: license map {path!r} not found; "
              f"no fallback licenses will be applied", file=sys.stderr)
        return {}
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    licenses = data.get("licenses", {})
    # Guard against a reviewer pasting an empty value.
    return {k: v for k, v in licenses.items() if isinstance(v, str) and v.strip()}


def license_from_repo(download_location, license_map):
    """Look up a module's license by the repository it was fetched from."""
    org, repo = repo_from_location(download_location)
    if not org:
        return None
    return license_map.get(f"{org}/{repo}")


def split_blocks(text):
    """Split a tag-value document into (header, [(kind, name, lines), ...]).

    Package blocks start at '##### Package: <name>'; everything else up to the
    first such marker is the document header.
    """
    parts = text.split("##### Package: ")
    header = parts[0]
    blocks = []
    for chunk in parts[1:]:
        lines = chunk.splitlines(keepends=True)
        name = lines[0].strip()
        blocks.append((name, lines[1:]))
    return header, blocks


def strip_state(version):
    for suffix in _STATE_SUFFIXES:
        if version.endswith(suffix):
            return version[: -len(suffix)]
    return version


def repo_from_location(download_location):
    """Return (org, repo) for a GitHub VCS download location, else (None, None)."""
    m = _VCS_RE.match(download_location or "")
    url = m.group("url") if m else (download_location or "")
    g = _GITHUB_RE.search(url)
    if not g:
        return None, None
    repo = g.group("repo")
    if repo.endswith(".git"):
        repo = repo[: -len(".git")]
    return g.group("org"), repo


_GITHUB_PURL_RE = re.compile(r"^pkg:github/(?P<org>[^/]+)/(?P<repo>[^@?#]+)")


def purl_of(lines):
    """Return the PACKAGE_MANAGER purl of a package block, if any."""
    for line in lines:
        if line.startswith("ExternalRef: PACKAGE_MANAGER purl "):
            return line.split()[-1]
    return None


def repo_from_purl(purl):
    """Return (org, repo) for a pkg:github purl, else (None, None)."""
    m = _GITHUB_PURL_RE.match(purl or "")
    if not m:
        return None, None
    repo = m.group("repo")
    if repo.endswith(".git"):
        repo = repo[: -len(".git")]
    return m.group("org"), repo


def repo_for(lines, download_location):
    """Repository identity from the VCS location, falling back to the purl.

    zspdx emits `PackageDownloadLocation: NOASSERTION` for the modules-deps
    documents but still records a purl there, so the download location alone
    leaves those packages without a supplier or a licence lookup.
    """
    org, repo = repo_from_location(download_location)
    if org:
        return org, repo
    return repo_from_purl(purl_of(lines))


def revision_from_location(download_location, fallback_version=""):
    """Return the VCS revision with the west state suffix stripped."""
    m = _VCS_RE.match(download_location or "")
    rev = (m.group("rev") if m else None) or fallback_version
    return strip_state(rev or "")


def derive_purl(download_location, version):
    """Return a pkg:github/... purl, or None if not derivable."""
    org, repo = repo_from_location(download_location)
    if not org:
        return None
    rev = revision_from_location(download_location, version)
    base = f"pkg:github/{org}/{repo}"
    return f"{base}@{rev}" if rev else base


def field(lines, key):
    """Return the value of the first 'key: value' line, or None."""
    prefix = key + ":"
    for line in lines:
        if line.startswith(prefix):
            return line[len(prefix):].strip()
    return None


def package_license_declared(lines, download_location, license_map):
    """Derive a declared license, or None to leave it alone."""
    concluded = field(lines, "PackageLicenseConcluded")
    if concluded and concluded != "NOASSERTION":
        return concluded

    # No conclusion from zspdx -- aggregate what the files actually report.
    seen = set()
    for line in lines:
        if line.startswith("LicenseInfoInFile:"):
            value = line.split(":", 1)[1].strip()
            if value and value != "NONE":
                seen.add(value)
    if len(seen) == 1:
        return seen.pop()
    if seen:
        return " AND ".join(sorted(seen))

    # Files carry no SPDX tag (full-text license headers). Fall back to the
    # team-confirmed license for this repository, if there is one.
    org, repo = repo_for(lines, download_location)
    if not org:
        return None
    return license_map.get(f"{org}/{repo}")


def enrich_block(lines, default_supplier, license_map, cpe_map=None,
                 version_map=None, skipped=None):
    """Return new lines for one Package block with the missing fields filled."""
    name = field(lines, "PackageName") or "<unnamed>"
    version = field(lines, "PackageVersion") or ""
    dl = field(lines, "PackageDownloadLocation") or ""

    additions = {}  # field -> value, inserted after the block's leading fields

    # --- PackageVersion --------------------------------------------------
    #
    # zspdx writes the 40-character git revision (sometimes with a '-off'
    # state suffix) or nothing at all. Neither is a release version, and a
    # missing version fails the "producer, name and version for every
    # component" check, so replace a revision with the official version and
    # keep the commit visible in PackageComment. The purl keeps the revision.
    new_version = version_for(name, lines, version_map or {},
                              skipped if skipped is not None else [])
    if new_version and (not version or _SHA_RE.match(strip_state(version))):
        additions["PackageVersion"] = new_version
        if version:
            additions["PackageComment"] = f"Source revision {strip_state(version)}"

    # --- PackageSupplier -------------------------------------------------
    #
    # SPDX 2.3 defines this field as
    #     PackageSupplier: [Person: | Organization: | NOASSERTION] <value>
    # and a bare name is a spec violation, not a cosmetic one: strict decoders
    # reject the *whole document* over a single bad field. Syft (and therefore
    # Grype) refuses to read the SBOM at all with
    #     invalid subvalue format for <name> (no colon found)
    # so every package loses its CPE and every scan reports zero findings.
    # Found by scanning a real build artifact; a fixture written from the spec
    # already has the correct form and cannot expose this.
    if field(lines, "PackageSupplier") is None:
        org, _ = repo_for(lines, dl)
        additions["PackageSupplier"] = typed_supplier(org or default_supplier)

    # --- PackageLicenseDeclared -----------------------------------------
    if field(lines, "PackageLicenseDeclared") == "NOASSERTION":
        declared = package_license_declared(lines, dl, license_map)
        if declared:
            additions["PackageLicenseDeclared"] = declared

    # --- ExternalRef: purl ----------------------------------------------
    if not any(l.startswith("ExternalRef: PACKAGE_MANAGER purl") for l in lines):
        purl = derive_purl(dl, version)
        if purl:
            additions["ExternalRef"] = f"PACKAGE_MANAGER purl {purl}"

    # --- ExternalRef: CPE -----------------------------------------------
    # Unlocks vulnerability matching: the purl points at a source repository
    # that no advisory database indexes, so a scanner with only the purl here
    # reports nothing at all.
    cpe = module_cpe(lines, version, cpe_map or {}, skipped if skipped is not None else [])
    if cpe:
        additions["ExternalRefCpe"] = f"SECURITY cpe23Type {cpe}"

    if not additions:
        return lines, []

    has_comment = any(l.startswith("PackageComment:") for l in lines)
    # zspdx does not emit the version right after SPDXID (it comes after the
    # download location), so check the whole block before inserting one there.
    has_version = any(l.startswith("PackageVersion:") for l in lines)
    out = []
    inserted = set()
    for line in lines:
        key = line.split(":", 1)[0] if ":" in line else ""

        # Replace in place where the field already exists.
        if key == "PackageLicenseDeclared" and "PackageLicenseDeclared" in additions:
            out.append(f"PackageLicenseDeclared: {additions['PackageLicenseDeclared']}\n")
            inserted.add("PackageLicenseDeclared")
            continue

        if key == "PackageVersion" and "PackageVersion" in additions:
            out.append(f"PackageVersion: {additions['PackageVersion']}\n")
            inserted.add("PackageVersion")
        elif (key == "PackageComment" and "PackageComment" in additions
              and "PackageComment" not in inserted):
            out.append(line.rstrip("\n") + "; " + additions["PackageComment"] + "\n")
            inserted.add("PackageComment")
        else:
            out.append(line)

        # Insert a missing Version right after SPDXID. A replaced one keeps
        # its original position.
        if ("PackageVersion" in additions and "PackageVersion" not in inserted
                and not has_version and key == "SPDXID"):
            out.append(f"PackageVersion: {additions['PackageVersion']}\n")
            inserted.add("PackageVersion")

        # Insert Supplier right after Version (or after SPDXID if no version).
        if "PackageSupplier" in additions and "PackageSupplier" not in inserted:
            if key in ("PackageVersion", "SPDXID"):
                out.append(f"PackageSupplier: {additions['PackageSupplier']}\n")
                inserted.add("PackageSupplier")

        # Record the replaced commit when the block has no comment yet.
        if ("PackageComment" in additions and "PackageComment" not in inserted
                and not has_comment
                and key in ("PackageVersion", "PackageDownloadLocation")):
            out.append(f"PackageComment: {additions['PackageComment']}\n")
            inserted.add("PackageComment")

        # Insert the external refs after DownloadLocation so the VCS fields
        # stay together.
        if key == "PackageDownloadLocation":
            for ref in ("ExternalRef", "ExternalRefCpe"):
                if ref in additions and ref not in inserted:
                    out.append(f"ExternalRef: {additions[ref]}\n")
                    inserted.add(ref)

    # Fallbacks if the anchor fields were absent.
    if "PackageVersion" in additions and "PackageVersion" not in inserted:
        out.insert(1, f"PackageVersion: {additions['PackageVersion']}\n")
    if "PackageSupplier" in additions and "PackageSupplier" not in inserted:
        out.insert(1, f"PackageSupplier: {additions['PackageSupplier']}\n")
    if "PackageComment" in additions and "PackageComment" not in inserted:
        out.append(f"PackageComment: {additions['PackageComment']}\n")
    for ref in ("ExternalRef", "ExternalRefCpe"):
        if ref in additions and ref not in inserted:
            out.append(f"ExternalRef: {additions[ref]}\n")

    return out, sorted(additions)


def add_header_fields(header, creator, doc_version):
    """Add the issuing organization and the document version to the header.

    SPDX 2.3 allows several Creator lines (one Tool plus one Organization or
    Person). It has no explicit document-version field, so the version is
    recorded as DocumentComment, which every tag-value reader keeps.
    """
    lines = header.splitlines(keepends=True)

    if creator:
        value = creator.strip()
        if not value.startswith(("Organization:", "Person:")):
            value = f"Organization: {value}"
        if not any(l.startswith("Creator:") and l.split(":", 1)[1].strip() == value
                   for l in lines):
            idx = max((i for i, l in enumerate(lines) if l.startswith("Creator:")),
                      default=None)
            if idx is None:
                idx = max((i for i, l in enumerate(lines)
                           if l.startswith("DocumentNamespace:")),
                          default=len(lines) - 1)
            lines.insert(idx + 1, f"Creator: {value}\n")

    if doc_version:
        comment = f"SBOM document version {doc_version}"
        if not any(l.startswith("DocumentComment:") and comment in l
                   for l in lines):
            idx = max((i for i, l in enumerate(lines) if l.startswith("Created:")),
                      default=len(lines) - 1)
            lines.insert(idx + 1, f"DocumentComment: {comment}\n")

    return "".join(lines)


def process_document(text, default_supplier, license_map, cpe_map=None,
                     version_map=None, creator=None, doc_version=None,
                     skipped=None):
    header, blocks = split_blocks(text)
    header = add_header_fields(header, creator, doc_version)
    out = [header]
    stats = {"packages": 0, "supplier": 0, "license": 0, "purl": 0, "cpe": 0,
             "version": 0}
    for name, lines in blocks:
        new_lines, added = enrich_block(lines, default_supplier, license_map,
                                       cpe_map, version_map, skipped)
        out.append(f"##### Package: {name}\n")
        out.extend(new_lines)
        stats["packages"] += 1
        if "PackageSupplier" in added:
            stats["supplier"] += 1
        if "PackageLicenseDeclared" in added:
            stats["license"] += 1
        if "ExternalRef" in added:
            stats["purl"] += 1
        if "ExternalRefCpe" in added:
            stats["cpe"] += 1
        if "PackageVersion" in added:
            stats["version"] += 1
    return "".join(out), stats


def check_typed_suppliers(dst):
    """Refuse to ship a document that a strict decoder cannot read.

    One untyped PackageSupplier anywhere makes Syft reject the entire document,
    and at the far end that surfaces as "no vulnerabilities found" rather than
    as an error -- the failure mode that hides work instead of reporting it.
    Cheaper to stop the build here.
    """
    bad = []
    for name in sorted(os.listdir(dst)):
        if not name.endswith(".spdx"):
            continue
        with open(os.path.join(dst, name), encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                if not line.startswith("PackageSupplier:"):
                    continue
                value = line.split(":", 1)[1].strip()
                if not value.startswith(_TYPED_PREFIXES):
                    bad.append(f"{name}:{n}: PackageSupplier: {value}")
    if bad:
        for b in bad[:10]:
            print(f"  {b}", file=sys.stderr)
        sys.exit(f"ERROR: {len(bad)} PackageSupplier value(s) without a "
                 f"Person:/Organization: prefix; SPDX decoders reject the whole "
                 f"document, and every scan of it then reports nothing")
    print("PackageSupplier: every value carries a typed prefix")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sbom_dir", help="directory containing *.spdx from `west spdx`")
    ap.add_argument("--default-supplier", default="Telink Semiconductor",
                    help="PackageSupplier for packages with no upstream VCS "
                         "location, i.e. build-internal CMake targets "
                         "(default: %(default)s)")
    ap.add_argument("--in-place", action="store_true",
                    help="overwrite the input files instead of writing to enriched/")
    ap.add_argument("--license-map", default=DEFAULT_LICENSE_MAP,
                    help="team-maintained JSON of confirmed component licenses "
                         "(default: %(default)s)")
    ap.add_argument("--cpe-map", default=DEFAULT_CPE_MAP,
                    help="team-maintained JSON of CPEs for modules whose "
                         "upstream declares none (default: %(default)s)")
    ap.add_argument("--version-map", default=DEFAULT_VERSION_MAP,
                    help="team-maintained JSON mapping packages to their "
                         "official versions (default: %(default)s)")
    ap.add_argument("--creator",
                    default="Telink Semiconductor (Shanghai) Co., Ltd.",
                    help="issuing organization added as an SPDX Creator line "
                         "(default: %(default)s)")
    ap.add_argument("--document-version", default="1",
                    help="SBOM document version recorded as DocumentComment; "
                         "SPDX 2.3 has no field of its own (default: %(default)s)")
    args = ap.parse_args()

    license_map = load_license_map(args.license_map)
    print(f"license map: {len(license_map)} confirmed entr"
          f"{'y' if len(license_map) == 1 else 'ies'} from {args.license_map}")

    cpe_map = load_cpe_map(args.cpe_map)
    print(f"CPE map: {len(cpe_map)} entr"
          f"{'y' if len(cpe_map) == 1 else 'ies'} from {args.cpe_map}")

    version_map = load_version_map(args.version_map)
    print(f"version map: {len(version_map['components'])} component entr"
          f"{'y' if len(version_map['components']) == 1 else 'ies'}, "
          f"{len(version_map['prefixes'])} name prefix(es), "
          f"{len(version_map['file_prefixes'])} file prefix(es), "
          f"default {version_map['default'] or '(none)'}")

    src = args.sbom_dir
    docs = sorted(f for f in os.listdir(src) if f.endswith(".spdx"))
    if not docs:
        sys.exit(f"ERROR: no *.spdx files found in {src}")

    if args.in_place:
        dst = src
    else:
        dst = os.path.join(src, "enriched")
        os.makedirs(dst, exist_ok=True)

    totals = {"packages": 0, "supplier": 0, "license": 0, "purl": 0, "cpe": 0,
              "version": 0}
    skipped = []
    for doc in docs:
        with open(os.path.join(src, doc), encoding="utf-8") as f:
            text = f.read()
        new_text, stats = process_document(text, args.default_supplier, license_map,
                                          cpe_map, version_map, args.creator,
                                          args.document_version, skipped)
        with open(os.path.join(dst, doc), "w", encoding="utf-8", newline="\n") as f:
            f.write(new_text)
        print(f"{doc:22} {stats['packages']:4d} pkg | "
              f"+{stats['version']:4d} version  +{stats['supplier']:4d} supplier  "
              f"+{stats['license']:4d} license  "
              f"+{stats['purl']:4d} purl  +{stats['cpe']:4d} cpe")
        for k in totals:
            totals[k] += stats[k]

    print(f"{'TOTAL':22} {totals['packages']:4d} pkg | "
          f"+{totals['version']:4d} version  +{totals['supplier']:4d} supplier  "
          f"+{totals['license']:4d} license  "
          f"+{totals['purl']:4d} purl  +{totals['cpe']:4d} cpe")

    # A mapped module that moved off its verified revision is not an error, but
    # it is the one thing that silently costs a version or CVE match, so say it
    # out loud.
    for reason in skipped:
        print(f"map skip (revision moved): {reason}")

    update_external_refs(dst)
    check_typed_suppliers(dst)
    print(f"\nwritten to: {dst}")


def update_external_refs(dst):
    """Point build.spdx at the documents as they exist in this directory.

    zspdx writes ExternalDocumentRef with the checksum of the raw documents.
    Enrichment rewrites those documents, so shipping the enriched set with the
    original checksums makes the set internally inconsistent -- a consumer that
    verifies the references rejects it.
    """
    build = os.path.join(dst, "build.spdx")
    if not os.path.exists(build):
        return
    text = open(build, encoding="utf-8").read()
    updated = 0
    for name in sorted(os.listdir(dst)):
        if not name.endswith(".spdx") or name == "build.spdx":
            continue
        doc = name[: -len(".spdx")]
        path = os.path.join(dst, name)
        sha1 = hashlib.sha1(open(path, "rb").read()).hexdigest()
        pattern = re.compile(
            r"(ExternalDocumentRef:\s+\S+\s+\S*/" + re.escape(doc) + r"\s+SHA1:\s*)[0-9a-f]{40}")
        text, n = pattern.subn(lambda m: m.group(1) + sha1, text)
        updated += n
    with open(build, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(f"build.spdx: refreshed {updated} ExternalDocumentRef checksum(s)")


if __name__ == "__main__":
    main()
