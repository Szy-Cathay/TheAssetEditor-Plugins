"""Checks the plugins listed in plugins/ and generates site/plugins.json, which AssetEditor reads.

    python tools/plugin_list.py check <base commit>      check the listings changed since then (pull requests)
    python tools/plugin_list.py update                   look for new releases and rewrite site/plugins.json
    python tools/plugin_list.py built-in <build folder>  rewrite built-in.json from a build of AssetEditor

A plugin's zip is only ever read, never unpacked or run.

check reads the listings from LISTINGS_ROOT if it's set: a checkout of the pull request. Everything else, this script
included, comes from the checkout it's in, so a pull request can't change how it's checked.
"""

import hashlib
import http.client
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIST_FILE = ROOT / "site" / "plugins.json"
SCHEMA_VERSION = 1

ID = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,62}[A-Za-z0-9])?")
REPO = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")
VERSION = re.compile(r"\d{1,9}(\.\d{1,9}){1,3}")

MAX_ZIP_BYTES = 100 * 1024 * 1024
MAX_UNPACKED_BYTES = 500 * 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
MAX_REASON_CHARS = 500

# The workflow that builds every listed zip, from a tag of the plugin's repo. Its attestation ties the zip to that
# commit of the repo's source. Any version of it in this repo will do: plugin repos pin one, and Dependabot moves them on.
SIGNER_WORKFLOW = "TheAssetEditorGroup/TheAssetEditor-Plugins/.github/workflows/build-plugin.yml"

# How many of VirusTotal's scanners must call a zip malicious before it's held back. One is usually a false alarm.
MALICIOUS_LIMIT = 2


class Problem(Exception):
    """Something that the plugin's author or a maintainer has to fix."""


class Temporary(Exception):
    """Something that may work on the next run, such as a failed connection."""


class NotFound(Exception):
    pass


# --- Web ---------------------------------------------------------------------------------------------------------------


def request(url, headers=None, data=None, limit=MAX_ZIP_BYTES, attempts=3):
    for attempt in range(attempts):
        try:
            all_headers = {"User-Agent": "TheAssetEditor-Plugins", **(headers or {})}
            with urllib.request.urlopen(urllib.request.Request(url, data, all_headers), timeout=60) as response:
                content = response.read(limit + 1)
            if len(content) > limit:
                raise Problem(f"{url} is over {limit // 1024} KB")
            return content
        except urllib.error.HTTPError as e:
            if e.code in (404, 410, 451):
                raise NotFound(url) from e
            if e.code == 401:
                raise  # A bad key or token, which waiting won't fix
            error = e
        except (OSError, http.client.HTTPException) as e:
            error = e
        if attempt + 1 < attempts:
            time.sleep(2**attempt)
    raise Temporary(f"Couldn't read {url}: {error}")


class GitHub:
    def __init__(self, token=None):
        self.headers = {"Accept": "application/vnd.github+json"}
        if token:
            self.headers["Authorization"] = f"Bearer {token}"

    def get(self, path):
        return json.loads(request(f"https://api.github.com/{path}", self.headers))

    def repo(self, repo):
        return self.get(f"repos/{repo}")

    def releases(self, repo):
        releases, page = [], 1
        while True:
            batch = self.get(f"repos/{repo}/releases?per_page=100&page={page}")
            releases += batch
            if len(batch) < 100:
                return releases
            page += 1

    def download(self, url, limit):
        # Without the token: people download it without one too
        return request(url, limit=limit)

    def provenance(self, content, repo, tag):
        """The certificate of the zip's build provenance attestation, checked by the GitHub CLI: signed by
        SIGNER_WORKFLOW on a GitHub-hosted runner, for a build of repo at tag. The CLI reads GITHUB_TOKEN."""
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "plugin.zip"
            path.write_bytes(content)
            result = subprocess.run(
                ["gh", "attestation", "verify", str(path), "--repo", repo, "--signer-workflow", SIGNER_WORKFLOW,
                 "--source-ref", f"refs/tags/{tag}", "--deny-self-hosted-runners", "--format", "json"],
                capture_output=True, encoding="utf-8")
        if result.returncode != 0:
            error = " ".join((result.stderr or result.stdout).split())
            if re.search(r"HTTP 5\d\d|timeout|timed out|connection|rate limit", error, re.IGNORECASE):
                raise Temporary(f"Couldn't check the attestation: {error}")
            raise Problem(error or "gh attestation verify failed")
        try:
            return json.loads(result.stdout)[0]["verificationResult"]["signature"]["certificate"]
        except (ValueError, LookupError, TypeError) as e:
            raise Temporary(f"gh attestation verify gave output this script can't read: {e}") from e


class VirusTotal:
    API = "https://www.virustotal.com/api/v3/"
    POLL_SECONDS = 20
    POLLS = 30

    def __init__(self, key):
        self.headers = {"x-apikey": key}

    def get(self, path):
        return json.loads(request(self.API + path, self.headers))["data"]

    def malicious_count(self, name, content, sha256):
        try:
            stats = self.get(f"files/{sha256}")["attributes"].get("last_analysis_stats") or {}
            if sum(stats.values()) > 0:
                return stats.get("malicious", 0)
        except NotFound:
            pass

        analysis = self.upload(name, content)
        for _ in range(self.POLLS):
            time.sleep(self.POLL_SECONDS)
            attributes = self.get(f"analyses/{analysis}")["attributes"]
            if attributes["status"] == "completed":
                return attributes["stats"].get("malicious", 0)
        raise Temporary(f"VirusTotal hasn't finished scanning {name}")

    def upload(self, name, content):
        # Over 32 MB needs a special address
        url = self.API + "files" if len(content) <= 32 * 1024 * 1024 else self.get("files/upload_url")
        boundary = uuid.uuid4().hex
        body = (
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
            "Content-Type: application/zip\r\n\r\n"
        ).encode() + content + f"\r\n--{boundary}--\r\n".encode()
        headers = {**self.headers, "Content-Type": f"multipart/form-data; boundary={boundary}"}
        return json.loads(request(url, headers, body))["data"]["id"]


# --- Reading one plugin ------------------------------------------------------------------------------------------------


def version_key(version):
    parts = [int(x) for x in version.split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


def dll_key(entry_assembly):
    return Path(entry_assembly).stem.lower()


def read_text(manifest, field, limit, required=False):
    value = manifest.get(field)
    if value is None and not required:
        return ""
    if not isinstance(value, str) or (required and not value.strip()):
        raise Problem(f"plugin.json has no usable {field}")
    value = " ".join(value.split())
    if len(value) > limit:
        raise Problem(f"The {field} in plugin.json is over {limit} characters")
    return value


LISTING_FIELDS = {"id", "repo", "trustedZips", "revoked", "revokedVersions"}
# Only maintainers set these
MAINTAINER_FIELDS = ("trustedZips", "revoked", "revokedVersions")


def read_reason(value, field):
    if not isinstance(value, str) or not value.strip():
        raise Problem(f"{field} must be a reason, as text")
    value = " ".join(value.split())
    if len(value) > MAX_REASON_CHARS:
        raise Problem(f"The reason in {field} is over {MAX_REASON_CHARS} characters")
    return value


def read_revocations(listing):
    """Checks a listing's revoked and revokedVersions, and tidies their reasons' spaces."""
    if "revoked" in listing:
        listing["revoked"] = read_reason(listing["revoked"], "revoked")
    versions = listing.get("revokedVersions", {})
    if not isinstance(versions, dict):
        raise Problem('revokedVersions must map versions to reasons, such as {"1.2.0": "Deletes files"}')
    for version, reason in versions.items():
        if not VERSION.fullmatch(version):
            raise Problem(f"The version {version!r} in revokedVersions must be numbers with dots, such as 1.2.0")
        versions[version] = read_reason(reason, f"revokedVersions {version}")


def is_revoked(version, listing):
    """Whether a maintainer withdrew this version. 1.2 and 1.2.0 are the same."""
    return any(version_key(version) == version_key(x) for x in listing.get("revokedVersions", {}))


def read_listings(folder):
    """Returns the valid listings by id, and the problems by file name."""
    listings, problems, ids, repos = {}, {}, {}, {}
    for path in sorted(folder.rglob("*")):
        if path.is_dir():
            continue
        name = path.relative_to(folder).as_posix()
        try:
            try:
                listing = json.loads(path.read_text(encoding="utf-8-sig"))
            except ValueError as e:
                raise Problem(f"It isn't valid JSON: {e}") from e
            if not isinstance(listing, dict) or not {"id", "repo"} <= set(listing) <= LISTING_FIELDS:
                raise Problem('It must have an "id" and a "repo", and nothing else')
            plugin_id, repo = listing["id"], listing["repo"]
            if not isinstance(plugin_id, str) or not ID.fullmatch(plugin_id):
                raise Problem("The id can only have letters, digits, dots, dashes and underscores, must start and end "
                              "with a letter or digit, and can't be over 64 characters")
            if name != f"{plugin_id}.json":
                raise Problem(f"The file must be plugins/{plugin_id}.json, to match the id")
            if not isinstance(repo, str) or not REPO.fullmatch(repo):
                raise Problem('The repo must look like "owner/name"')
            trusted = listing.get("trustedZips", [])
            if not isinstance(trusted, list) or not all(isinstance(x, str) for x in trusted):
                raise Problem("trustedZips must be a list of SHA-256 hashes")
            read_revocations(listing)
            if plugin_id.lower() in ids:
                raise Problem(f"{ids[plugin_id.lower()]} is already listed, and ids that only differ in case clash")
            if repo.lower() in repos:
                raise Problem(f"{repos[repo.lower()]} already lists {repo}, and a repo can only publish one plugin")
        except Problem as e:
            problems[name] = str(e)
            continue
        ids[plugin_id.lower()] = repos[repo.lower()] = plugin_id
        listings[plugin_id] = listing
    return listings, problems


def read_release(github, plugin_id, repo, repo_id, release, known_ids, dll_owners, trusted=(), scanner=None):
    """Checks a release that isn't in the list yet. Returns its entry, and the manifest's name, author and description."""
    assets = {x["name"]: x for x in release["assets"] if x.get("state", "uploaded") == "uploaded"}
    if "plugin.json" not in assets:
        raise Problem("It has no plugin.json beside the zip")
    manifest_bytes = github.download(assets["plugin.json"]["browser_download_url"], MAX_MANIFEST_BYTES)
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8-sig"))
    except ValueError as e:
        raise Problem("Its plugin.json isn't valid JSON") from e
    if not isinstance(manifest, dict):
        raise Problem("Its plugin.json isn't a JSON object")

    if manifest.get("id") != plugin_id:
        raise Problem(f"The id in its plugin.json is {manifest.get('id')!r}, not {plugin_id!r}")
    version = read_text(manifest, "version", 50, required=True)
    built_for = read_text(manifest, "assetEditorVersion", 50, required=True)
    for value in (version, built_for):
        if not VERSION.fullmatch(value):
            raise Problem(f"The version {value!r} in its plugin.json must be numbers with dots, such as 1.2.0")
    if release["tag_name"] != f"v{version}":
        raise Problem(f"Its tag is {release['tag_name']!r}, but its plugin.json has version {version}")
    texts = {
        "name": read_text(manifest, "name", 100, required=True),
        "author": read_text(manifest, "author", 100),
        "description": read_text(manifest, "description", 1000),
    }

    entry_assembly = read_text(manifest, "entryAssembly", 200, required=True)
    if not entry_assembly.lower().endswith(".dll") or re.search(r'[/\\:]', entry_assembly):
        raise Problem(f"The entryAssembly in its plugin.json is {entry_assembly!r}, which isn't a DLL file name")
    owner = dll_owners.get(dll_key(entry_assembly), plugin_id)
    if owner != plugin_id:
        raise Problem(f"{owner} already uses the DLL name {entry_assembly}, and AssetEditor can't load both")

    depends_on = manifest.get("dependsOn") or []
    if not isinstance(depends_on, list) or not all(isinstance(x, str) for x in depends_on):
        raise Problem("The dependsOn in its plugin.json isn't a list of plugin ids")
    for dependency in depends_on:
        if dependency.lower() not in known_ids:
            raise Problem(f"It depends on the plugin {dependency!r}, which is neither listed nor built in")

    zip_name = f"{plugin_id}-{version}.zip"
    if zip_name not in assets:
        raise Problem(f"It has no {zip_name}")
    asset = assets[zip_name]
    content = github.download(asset["browser_download_url"], MAX_ZIP_BYTES)
    sha256 = hashlib.sha256(content).hexdigest()
    if asset.get("digest") not in (None, f"sha256:{sha256}"):
        raise Temporary(f"{zip_name} changed while it was being read")
    check_zip(zip_name, content, manifest, entry_assembly)
    commit = check_provenance(github, zip_name, content, repo, repo_id, release["tag_name"])

    if scanner and sha256 not in trusted:
        count = scanner.malicious_count(zip_name, content, sha256)
        if count >= MALICIOUS_LIMIT:
            raise Problem(f"{count} of VirusTotal's scanners call {zip_name} malicious: "
                          f"https://www.virustotal.com/gui/file/{sha256} . If it's a false alarm, a maintainer can add "
                          f'"trustedZips": ["{sha256}"] to the listing')

    return {
        "version": version,
        "assetEditorVersion": built_for,
        "entryAssembly": entry_assembly,
        "dependsOn": depends_on,
        "published": release["published_at"][:10],
        "downloadUrl": asset["browser_download_url"],
        "size": len(content),
        "sha256": sha256,
        "commit": commit,
    }, texts


def check_provenance(github, zip_name, content, repo, repo_id, tag):
    """Returns the commit of the repo that the zip was built from."""
    try:
        certificate = github.provenance(content, repo, tag)
    except Problem as e:
        raise Problem(f"{zip_name} isn't built by the shared workflow from this repo's tag {tag}, so it can't be "
                      f"listed. Publish it with the template's Build workflow, by pushing the tag. ({e})") from e
    # The CLI checked the repo by name. Its id is checked too, as a repo can be deleted and another made with its name.
    if str(certificate.get("sourceRepositoryIdentifier")) != str(repo_id):
        raise Problem(f"{zip_name} was built in another repo that had the name {repo}")
    commit = certificate.get("sourceRepositoryDigest")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise Problem(f"The attestation of {zip_name} doesn't say which commit it was built from")
    return commit


def check_zip(zip_name, content, manifest, entry_assembly):
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            files = archive.infolist()
            if sum(x.file_size for x in files) > MAX_UNPACKED_BYTES:
                raise Problem(f"{zip_name} unpacks to over {MAX_UNPACKED_BYTES // 1024 // 1024} MB")
            names = set()
            for file in files:
                # orig_filename: zipfile rewrites the separators in filename
                parts = file.orig_filename.rstrip("/").split("/")
                if re.search(r'[\\:\0]', file.orig_filename) or any(x in ("", ".", "..") for x in parts):
                    raise Problem(f"{zip_name} has a file with an unsafe path: {file.orig_filename!r}")
                if file.filename.lower() in names:
                    raise Problem(f"{zip_name} has {file.filename!r} twice")
                names.add(file.filename.lower())
            if "plugin.json" not in archive.namelist():
                raise Problem(f"{zip_name} must have plugin.json at its top level, not in a folder")
            if entry_assembly.lower() not in names:
                raise Problem(f"{zip_name} doesn't have the plugin's DLL, {entry_assembly}, at its top level")
            if archive.getinfo("plugin.json").file_size > MAX_MANIFEST_BYTES:
                raise Problem(f"The plugin.json in {zip_name} is too big")
            if json.loads(archive.read("plugin.json").decode("utf-8-sig")) != manifest:
                raise Problem(f"The plugin.json in {zip_name} isn't the same as the one beside it")
            if archive.testzip() is not None:
                raise Problem(f"{zip_name} is damaged")
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, ValueError, OSError) as e:
        raise Problem(f"{zip_name} can't be read: {e}") from e


def read_plugin(github, listing, old, known_ids, dll_owners, scanner=None):
    """Returns the plugin's entry, or None if it has no release that can be listed, and a list of problems, or None if
    there may be some but a release couldn't be read this time. old is its entry from the last run."""
    plugin_id, repo = listing["id"], listing["repo"]
    url = f"https://github.com/{repo}"
    if old and old["repo"] != url:
        old = None  # The listing moved to another repo, which starts over

    try:
        info = github.repo(repo)
        releases = github.releases(repo)
    except NotFound as e:
        raise Problem(f"{url} doesn't exist or isn't public") from e
    if info["private"]:
        raise Problem(f"{url} isn't public")
    if old and old.get("repoId", info["id"]) != info["id"]:
        raise Problem(f"{url} isn't the repo that was listed: someone deleted or renamed that one and made another with "
                      "its name. If that's fine, remove the listing, wait for the list to update, and add it again")
    if (info.get("license") or {}).get("spdx_id") in (None, "NOASSERTION"):
        raise Problem(f"GitHub doesn't find an open-source licence in {url}. Add one as a LICENSE file")

    releases = [x for x in releases if not x["draft"] and not x["prerelease"]
                and not (VERSION.fullmatch(x["tag_name"].removeprefix("v")) and is_revoked(x["tag_name"].removeprefix("v"), listing))]
    if not releases:
        return None, [f"{url} has no releases, not counting drafts and pre-releases"]
    releases.sort(key=lambda x: x["published_at"], reverse=True)

    recorded = {f"v{x['version']}": x for x in old["releases"] if not is_revoked(x["version"], listing)} if old else {}
    texts = {x: old[x] for x in ("name", "author", "description")} if old else None
    top_version = max((version_key(x["version"]) for x in recorded.values()), default=(-1,))
    entries, problems, unsure = [], [], False
    for release in releases:
        tag = release["tag_name"]
        known = recorded.get(tag)
        # Listed before zips had to be attested, so it's checked again
        if known and "commit" not in known:
            known = None
        if known:
            asset = next((x for x in release["assets"] if x["name"] == f"{plugin_id}-{known['version']}.zip"), None)
            if asset is None:
                problems.append(f"The zip of release {tag} was removed, so it's no longer listed. Publish a new version")
                continue
            if asset.get("digest") not in (None, f"sha256:{known['sha256']}") or asset["size"] != known["size"]:
                problems.append(f"The zip of release {tag} changed after it was listed, so AssetEditor will refuse it. "
                                "Publish a new version instead")
            entries.append(known)
            continue

        try:
            entry, entry_texts = read_release(
                github, plugin_id, repo, info["id"], release, known_ids, dll_owners, listing.get("trustedZips", []), scanner)
        except (Problem, NotFound) as e:
            # Older releases may be from before the plugin used the template
            if release is releases[0]:
                problems.append(f"Release {tag} can't be listed. {e}")
            continue
        except Temporary as e:
            warn(f"{plugin_id} {tag}: {e}")
            unsure = True
            continue
        entries.append(entry)
        if version_key(entry["version"]) > top_version:
            top_version, texts = version_key(entry["version"]), entry_texts

    if unsure and not problems:
        problems = None
    if not entries:
        return None, problems
    entries.sort(key=lambda x: version_key(x["version"]), reverse=True)
    return with_revoked_versions({
        "id": plugin_id,
        "name": texts["name"],
        "author": texts["author"] or repo.split("/")[0],
        "description": texts["description"],
        "repo": url,
        "repoId": info["id"],
        "releases": entries,
    }, listing), problems


def with_revoked_versions(entry, listing):
    if listing.get("revokedVersions"):
        entry["revokedVersions"] = dict(listing["revokedVersions"])
    return entry


def revoked_entry(listing, old):
    """A withdrawn plugin's entry: nothing to download, but AssetEditor warns whoever has it and won't load it. It's made
    without reading the repo, which may be gone."""
    repo = listing["repo"]
    entry = {
        "id": listing["id"],
        "name": old["name"] if old else listing["id"],
        "author": old["author"] if old else repo.split("/")[0],
        "description": old["description"] if old else "",
        "repo": old["repo"] if old else f"https://github.com/{repo}",
    }
    if old and "repoId" in old:
        entry["repoId"] = old["repoId"]
    entry["releases"] = []
    entry["revoked"] = listing["revoked"]
    return with_revoked_versions(entry, listing)


# --- The whole list ----------------------------------------------------------------------------------------------------


def find_dll_owners(plugins, built_in):
    owners = {x.lower(): "AssetEditor" for x in built_in["dlls"]}
    for plugin in plugins:
        for release in plugin["releases"]:
            owners.setdefault(dll_key(release["entryAssembly"]), plugin["id"])
    return owners


def find_known_ids(listings, built_in):
    return {x.lower() for x in [*listings, *built_in["ids"]]}


def check_not_built_in(plugin_id, built_in):
    if plugin_id.lower() in (x.lower() for x in built_in["ids"]):
        raise Problem(f"AssetEditor has a built-in plugin with the id {plugin_id}")


def update_list(github, listings, old_plugins, built_in, scanner=None):
    """Returns the new plugins, and the problems by plugin id: None if they're the same as last time, as far as anyone
    knows. A plugin that can't be checked keeps its old entry."""
    old = {x["id"]: x for x in old_plugins if x["id"] in listings}
    known_ids = find_known_ids(listings, built_in)
    dll_owners = find_dll_owners(old.values(), built_in)
    plugins, problems = [], {}
    for plugin_id, listing in listings.items():
        entry = old.get(plugin_id)
        if "revoked" in listing:
            plugins.append(revoked_entry(listing, entry))
            continue
        try:
            check_not_built_in(plugin_id, built_in)
            entry, found = read_plugin(github, listing, entry, known_ids, dll_owners, scanner)
            if found != []:
                problems[plugin_id] = found
        except Problem as e:
            problems[plugin_id] = [str(e)]
        except Temporary as e:
            warn(f"{plugin_id}: {e}")
            problems[plugin_id] = None
        except Exception as e:  # One plugin must not stop the others from updating
            problems[plugin_id] = [f"The list's own script failed on it: {type(e).__name__}: {e}"]
        if entry:
            plugins.append(entry)
            for release in entry["releases"]:
                dll_owners.setdefault(dll_key(release["entryAssembly"]), plugin_id)
    plugins.sort(key=lambda x: (x["name"].lower(), x["id"]))
    return plugins, problems


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def read_list():
    return json.loads(LIST_FILE.read_text(encoding="utf-8"))["plugins"]


def read_built_in():
    return json.loads((ROOT / "built-in.json").read_text(encoding="utf-8"))


# --- Commands ----------------------------------------------------------------------------------------------------------


def annotate(kind, text):
    print(f"::{kind}::" + text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A"))


def warn(text):
    annotate("warning", text)


def as_code(text):
    """Text from a plugin, for Markdown: as code, it can't mention people or add links."""
    return "`" + " ".join(text.replace("`", "'").split()) + "`"


def git(*arguments, cwd=ROOT):
    return subprocess.run(["git", *arguments], cwd=cwd, check=True, capture_output=True, encoding="utf-8").stdout


def listings_root():
    """Where check reads the listings from: the pull request's checkout."""
    return Path(os.environ.get("LISTINGS_ROOT") or ROOT).resolve()


def check(base):
    root = listings_root()
    changed = git("diff", "--name-only", "--no-renames", "-z", "--diff-filter=d", f"{base}...HEAD", "--", "plugins/", cwd=root)
    changed = [x.removeprefix("plugins/") for x in changed.split("\0") if x]
    if not changed:
        print("No listings were added or changed.")
        return 0

    github, built_in = GitHub(os.environ.get("GITHUB_TOKEN")), read_built_in()
    listings, problems = read_listings(root / "plugins")
    failed = False
    for name in changed:
        plugin_id = name.removesuffix(".json")
        found = [problems[name]] if name in problems else []
        if not found and "revoked" in listings[plugin_id]:
            # Its repo isn't read: it may be gone
            print(f"{plugin_id} is revoked: {listings[plugin_id]['revoked']}")
            point_out(base, listings[plugin_id], root)
            continue
        if not found:
            others = [x for x in read_list() if x["id"] != plugin_id and x["id"] in listings]
            try:
                check_not_built_in(plugin_id, built_in)
                entry, found = read_plugin(github, listings[plugin_id], None, find_known_ids(listings, built_in),
                                           find_dll_owners(others, built_in))
                if not entry and not found:
                    found = ["None of its releases could be read. Try again later"]
            except (Problem, Temporary) as e:
                found = [str(e)]
        if found:
            failed = True
            for problem in found:
                annotate("error", f"plugins/{name}: {problem}")
            continue

        newest = entry["releases"][0]
        print(f"{plugin_id} is fine: {entry['name']} {newest['version']}, for AssetEditor {newest['assetEditorVersion']}")
        point_out(base, listings[plugin_id], root)
    return 1 if failed else 0


def point_out(base, listing, root=ROOT):
    """Warns about what a maintainer should look at before merging."""
    repo, author = listing["repo"], os.environ.get("PR_AUTHOR")
    if author and author.lower() != repo.split("/")[0].lower():
        warn(f"{author} opened this pull request, but {repo} isn't in their account. Check that its owner agrees.")
    try:
        before = json.loads(git("show", f"{base}:plugins/{listing['id']}.json", cwd=root))
    except subprocess.CalledProcessError:
        before = None
    for field in MAINTAINER_FIELDS:
        if listing.get(field) and listing.get(field) != (before or {}).get(field):
            warn(f"This sets {field} for {listing['id']}. Only a maintainer should.")
    if listing.get("trustedZips"):
        warn(f"{listing['id']} skips the VirusTotal check for the zips in trustedZips.")
    if before and before["repo"].lower() != repo.lower():
        warn(f"This moves {listing['id']} from {before['repo']} to {repo}. Check it against the rules for taking over a plugin.")


def update():
    key = os.environ.get("VIRUSTOTAL_API_KEY")
    if not key:
        print("There's no VIRUSTOTAL_API_KEY, so new zips aren't scanned.")
    listings, bad_files = read_listings(ROOT / "plugins")
    old_plugins = read_list()
    plugins, problems = update_list(
        GitHub(os.environ.get("GITHUB_TOKEN")), listings, old_plugins, read_built_in(), VirusTotal(key) if key else None)
    # A listing that a bad edit broke isn't one that was removed
    for name, problem in bad_files.items():
        plugin_id = name.removesuffix(".json")
        problems[plugin_id] = [f"plugins/{name} can't be used. {problem}"]
        plugins += [x for x in old_plugins if x["id"] == plugin_id and plugin_id not in listings]
    plugins.sort(key=lambda x: (x["name"].lower(), x["id"]))

    write_json(LIST_FILE, {"schemaVersion": SCHEMA_VERSION, "plugins": plugins})
    print(f"{len(plugins)} plugins listed.")
    for plugin_id, found in problems.items():
        for problem in found or []:
            warn(f"{plugin_id}: {problem}")
    if os.environ.get("REPORT_ISSUES") == "true":
        report_issues(problems)
    return 0


def report_issues(problems):
    """Keeps one open issue for each plugin with problems, and closes it once they're gone."""
    def gh(*arguments):
        return subprocess.run(["gh", *arguments], cwd=ROOT, check=True, capture_output=True, encoding="utf-8").stdout

    label = "plugin problem"
    gh("label", "create", label, "--force", "--color", "d93f0b", "--description", "Opened and closed by the list's update")
    issues = json.loads(gh("issue", "list", "--label", label, "--state", "open", "--limit", "1000", "--json", "number,title,body"))
    open_issues = {x["title"]: x for x in issues}
    for plugin_id, found in problems.items():
        title = f"Problem with {plugin_id}"
        if found is None:
            open_issues.pop(title, None)
            continue
        body = "\n".join(f"- {as_code(x)}" for x in found) + "\n\nThis closes by itself once it's fixed."
        issue = open_issues.pop(title, None)
        if issue is None:
            gh("issue", "create", "--title", title, "--label", label, "--body", body)
        elif issue["body"].replace("\r\n", "\n").strip() != body:
            gh("issue", "edit", str(issue["number"]), "--body", body)
    for issue in open_issues.values():
        gh("issue", "close", str(issue["number"]), "--comment", "Fixed.")


def write_built_in(folder):
    """The ids of AssetEditor's built-in plugins, and the names of every DLL it has, which no plugin's DLL may use."""
    manifests = [json.loads(x.read_text(encoding="utf-8-sig")) for x in folder.glob("Plugins/*/plugin.json")]
    if not manifests:
        sys.exit(f"{folder} has no Plugins folder, so it isn't a build of AssetEditor")
    write_json(ROOT / "built-in.json", {
        "ids": sorted((x["id"] for x in manifests), key=str.lower),
        "dlls": sorted({x.stem for x in folder.rglob("*.dll") if not x.name.endswith(".resources.dll")}, key=str.lower),
    })
    return 0


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["check", base]:
            sys.exit(check(base))
        case ["update"]:
            sys.exit(update())
        case ["built-in", folder]:
            sys.exit(write_built_in(Path(folder)))
        case _:
            sys.exit(__doc__)
