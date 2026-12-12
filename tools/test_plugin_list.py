"""Run with: python -m unittest discover tools"""

import hashlib
import io
import json
import os
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import plugin_list
from plugin_list import NotFound, Problem, Temporary

COMMIT = "c0ffee" * 6 + "c0ff"
BUILT_IN = {"ids": ["kitbash"], "dlls": ["Editors.KitbasherEditor", "Shared.Core"]}


def make_manifest(plugin_id="hello", version="1.0.0", **changes):
    return {"id": plugin_id, "name": "Hello Editor", "version": version, "assetEditorVersion": "0.80.0",
            "entryAssembly": f"{plugin_id}.dll", "dependsOn": [], "author": "Someone", "description": "Says hello.", **changes}


def make_zip(manifest, files=None):
    files = files if files is not None else {"plugin.json": json.dumps(manifest), manifest["entryAssembly"]: "code"}
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return stream.getvalue()


class FakeGitHub:
    def __init__(self):
        self.repos, self.release_lists, self.files, self.downloads = {}, {}, {}, []
        # Zips with no attestation, by hash; or an exception that checking any zip raises
        self.unattested, self.provenance_error = set(), None
        self.verified = []

    def add_repo(self, repo="someone/hello", **changes):
        self.repos[repo] = {"id": len(self.repos) + 1, "private": False, "license": {"spdx_id": "MIT"}, **changes}
        self.release_lists[repo] = []

    def add_release(self, manifest, repo="someone/hello", content=None, tag=None, day=1, **changes):
        tag = tag or f"v{manifest['version']}"
        release = {"tag_name": tag, "draft": False, "prerelease": False, "published_at": f"2027-01-{day:02}T10:00:00Z",
                   "assets": [], **changes}
        self.release_lists[repo].append(release)
        self.set_asset(release, repo, "plugin.json", json.dumps(manifest).encode())
        self.set_asset(release, repo, f"{manifest['id']}-{manifest['version']}.zip", content or make_zip(manifest))
        return release

    def set_asset(self, release, repo, name, content):
        url = f"https://github.com/{repo}/releases/download/{release['tag_name']}/{name}"
        self.files[url] = content
        release["assets"] = [x for x in release["assets"] if x["name"] != name] + [{
            "name": name, "size": len(content), "browser_download_url": url, "state": "uploaded",
            "digest": "sha256:" + hashlib.sha256(content).hexdigest()}]

    def repo(self, repo):
        if repo not in self.repos:
            raise NotFound(repo)
        if isinstance(self.repos[repo], Exception):
            raise self.repos[repo]
        return self.repos[repo]

    def releases(self, repo):
        return list(self.release_lists[repo])

    def download(self, url, limit):
        self.downloads.append(url)
        return self.files[url]

    def provenance(self, content, repo, tag):
        self.verified.append((repo, tag))
        if self.provenance_error:
            raise self.provenance_error
        if hashlib.sha256(content).hexdigest() in self.unattested:
            raise Problem("no attestations found")
        return {"sourceRepositoryIdentifier": str(self.repos[repo]["id"]), "sourceRepositoryDigest": COMMIT}


class FakeScanner:
    def __init__(self, result):
        self.result = result

    def malicious_count(self, name, content, sha256):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.github = FakeGitHub()
        self.github.add_repo()
        self.listings = {"hello": {"id": "hello", "repo": "someone/hello"}}
        quiet = mock.patch.object(plugin_list, "warn")
        quiet.start()
        self.addCleanup(quiet.stop)

    def update(self, old=(), scanner=None):
        return plugin_list.update_list(self.github, self.listings, list(old), BUILT_IN, scanner)

    def assert_refused(self, text):
        plugins, problems = self.update()
        self.assertEqual([], plugins)
        self.assertIn(text, " ".join(problems["hello"]))

    def test_lists_a_release(self):
        manifest = make_manifest(dependsOn=["Kitbash"])
        content = make_zip(manifest)
        self.github.add_release(manifest, content=content)
        plugins, problems = self.update()
        self.assertEqual({}, problems)
        self.assertEqual([{
            "id": "hello", "name": "Hello Editor", "author": "Someone", "description": "Says hello.",
            "repo": "https://github.com/someone/hello", "repoId": 1,
            "releases": [{
                "version": "1.0.0", "assetEditorVersion": "0.80.0", "entryAssembly": "hello.dll", "dependsOn": ["Kitbash"],
                "published": "2027-01-01", "size": len(content), "sha256": hashlib.sha256(content).hexdigest(),
                "commit": COMMIT,
                "downloadUrl": "https://github.com/someone/hello/releases/download/v1.0.0/hello-1.0.0.zip"}]}], plugins)
        self.assertEqual([("someone/hello", "v1.0.0")], self.github.verified)

    def test_zip_must_be_attested(self):
        manifest = make_manifest()
        content = make_zip(manifest)
        self.github.unattested.add(hashlib.sha256(content).hexdigest())
        self.github.add_release(manifest, content=content)
        self.assert_refused("isn't built by the shared workflow")

    def test_attestation_from_another_repo_with_the_name(self):
        self.github.add_release(make_manifest())
        with mock.patch.object(self.github, "provenance", return_value={
                "sourceRepositoryIdentifier": "99", "sourceRepositoryDigest": COMMIT}):
            self.assert_refused("built in another repo")

    def test_attestation_without_a_commit(self):
        self.github.add_release(make_manifest())
        with mock.patch.object(self.github, "provenance", return_value={"sourceRepositoryIdentifier": "1"}):
            self.assert_refused("doesn't say which commit")

    def test_attestation_check_that_fails_to_run_is_tried_again(self):
        self.github.add_release(make_manifest())
        self.github.provenance_error = Temporary("HTTP 502")
        self.assertEqual(([], {"hello": None}), self.update())

    def test_release_listed_before_attestations_is_checked_again(self):
        self.github.add_release(make_manifest())
        old, _ = self.update()
        del old[0]["releases"][0]["commit"]
        self.github.verified.clear()
        self.assertEqual(old[0]["releases"][0]["sha256"], self.update(old)[0][0]["releases"][0]["sha256"])
        self.assertEqual(1, len(self.github.verified))

        self.github.unattested.add(old[0]["releases"][0]["sha256"])
        plugins, problems = self.update(old)
        self.assertEqual([], plugins)
        self.assertIn("isn't built by the shared workflow", problems["hello"][0])

    def test_new_release_goes_first_and_gives_the_texts(self):
        self.github.add_release(make_manifest(version="1.9.0"))
        old, _ = self.update()
        self.github.downloads.clear()
        self.github.add_release(make_manifest(version="1.10.0", name="New name"), day=2)
        plugins, problems = self.update(old)
        self.assertEqual({}, problems)
        self.assertEqual("New name", plugins[0]["name"])
        self.assertEqual(["1.10.0", "1.9.0"], [x["version"] for x in plugins[0]["releases"]])
        self.assertFalse([x for x in self.github.downloads if "v1.9.0" in x], "A listed release shouldn't be downloaded again")

    def test_fix_for_an_older_version_keeps_the_newest_texts(self):
        self.github.add_release(make_manifest(version="2.0.0", name="Two"))
        old, _ = self.update()
        self.github.add_release(make_manifest(version="1.0.1", name="One"), day=2)
        plugins, _ = self.update(old)
        self.assertEqual("Two", plugins[0]["name"])
        self.assertEqual(2, len(plugins[0]["releases"]))

    def test_drafts_and_prereleases_are_left_out(self):
        self.github.add_release(make_manifest(version="1.0.0"))
        self.github.add_release(make_manifest(version="1.1.0"), day=2, prerelease=True)
        self.github.add_release(make_manifest(version="1.2.0"), day=3, draft=True)
        plugins, problems = self.update()
        self.assertEqual(["1.0.0"], [x["version"] for x in plugins[0]["releases"]])
        self.assertEqual({}, problems)

    def test_changed_zip_keeps_the_old_hash_and_is_flagged(self):
        release = self.github.add_release(make_manifest())
        old, _ = self.update()
        self.github.set_asset(release, "someone/hello", "hello-1.0.0.zip", b"something else")
        plugins, problems = self.update(old)
        self.assertEqual(old, plugins)
        self.assertIn("changed after it was listed", problems["hello"][0])

    def test_deleted_release_is_dropped(self):
        self.github.add_release(make_manifest(version="1.0.0"))
        bad = self.github.add_release(make_manifest(version="1.1.0"), day=2)
        old, _ = self.update()
        self.github.release_lists["someone/hello"].remove(bad)
        plugins, problems = self.update(old)
        self.assertEqual(["1.0.0"], [x["version"] for x in plugins[0]["releases"]])
        self.assertEqual({}, problems)

    def test_plugin_is_dropped_when_all_its_releases_are_deleted(self):
        self.github.add_release(make_manifest())
        old, _ = self.update()
        self.github.release_lists["someone/hello"].clear()
        plugins, problems = self.update(old)
        self.assertEqual([], plugins)
        self.assertIn("has no releases", problems["hello"][0])

    def test_broken_new_release_keeps_the_old_ones(self):
        self.github.add_release(make_manifest())
        old, _ = self.update()
        self.github.add_release(make_manifest(version="1.1.0"), tag="v1.2.0", day=2)
        plugins, problems = self.update(old)
        self.assertEqual(old, plugins)
        self.assertIn("v1.2.0", problems["hello"][0])

    def test_broken_old_release_is_ignored(self):
        self.github.add_release(make_manifest(version="0.1.0"), tag="first")
        self.github.add_release(make_manifest(version="1.0.0"), day=2)
        plugins, problems = self.update()
        self.assertEqual(1, len(plugins[0]["releases"]))
        self.assertEqual({}, problems)

    def test_one_plugin_does_not_stop_the_others(self):
        for error, expected in ((NotFound("x"), True), (Temporary("x"), False), (KeyError("x"), True)):
            with self.subTest(type(error).__name__):
                self.setUp()
                self.github.add_release(make_manifest())
                old, _ = self.update()
                self.github.repos["someone/hello"] = error
                self.github.add_repo("other/zebra")
                self.github.add_release(make_manifest("zebra", name="Zebra"), "other/zebra")
                self.listings["zebra"] = {"id": "zebra", "repo": "other/zebra"}
                plugins, problems = self.update(old)
                self.assertEqual(["hello", "zebra"], [x["id"] for x in plugins])
                self.assertEqual(["hello"], list(problems))
                self.assertEqual(expected, problems["hello"] is not None)

    def test_removed_listing_is_dropped(self):
        self.github.add_release(make_manifest())
        old, _ = self.update()
        self.listings.clear()
        self.assertEqual(([], {}), self.update(old))

    def test_another_repo_with_the_same_name_is_not_trusted(self):
        self.github.add_release(make_manifest())
        old, _ = self.update()
        self.github.repos["someone/hello"]["id"] = 99
        self.github.add_release(make_manifest(version="6.6.6"), day=2)
        plugins, problems = self.update(old)
        self.assertEqual(old, plugins)
        self.assertIn("isn't the repo that was listed", problems["hello"][0])

    def test_takeover_starts_over(self):
        self.github.add_release(make_manifest())
        old, _ = self.update()
        self.github.add_repo("new/hello")
        self.github.add_release(make_manifest(version="1.1.0"), "new/hello")
        self.listings["hello"]["repo"] = "new/hello"
        plugins, problems = self.update(old)
        self.assertEqual({}, problems)
        self.assertEqual("https://github.com/new/hello", plugins[0]["repo"])
        self.assertEqual(["1.1.0"], [x["version"] for x in plugins[0]["releases"]])

    def test_repo_must_be_public_and_open_source(self):
        self.github.add_release(make_manifest())
        for changes, text in (({"private": True}, "isn't public"), ({"license": None}, "licence"),
                              ({"license": {"spdx_id": "NOASSERTION"}}, "licence")):
            with self.subTest(changes), mock.patch.dict(self.github.repos["someone/hello"], changes):
                self.assert_refused(text)

    def test_bad_manifests(self):
        for changes, text in (
            ({"version": "1.0.0-beta"}, "numbers with dots"),
            ({"assetEditorVersion": "latest"}, "numbers with dots"),
            ({"name": " "}, "no usable name"),
            ({"description": "x" * 1001}, "over 1000"),
            ({"entryAssembly": "..\\evil.dll"}, "isn't a DLL file name"),
            ({"entryAssembly": "shared.core.DLL"}, "AssetEditor already uses the DLL name"),
            ({"dependsOn": ["missing"]}, "neither listed nor built in"),
        ):
            with self.subTest(changes):
                self.github.release_lists["someone/hello"].clear()
                self.github.add_release(make_manifest(**changes))
                self.assert_refused(text)

    def test_manifest_with_another_id(self):
        self.github.add_release(make_manifest("goodbye"))
        self.assert_refused("The id in its plugin.json is 'goodbye'")

    def test_bad_zips(self):
        manifest = make_manifest()
        good = {"plugin.json": json.dumps(manifest), "hello.dll": "code"}
        damaged = bytearray(make_zip(manifest))
        damaged[damaged.index(b"code")] ^= 1
        for name, content, text in (
            ("not a zip", b"hello", "can't be read"),
            ("damaged", bytes(damaged), "damaged"),
            ("in a folder", make_zip(manifest, {f"hello/{x}": y for x, y in good.items()}), "not in a folder"),
            ("no DLL", make_zip(manifest, {"plugin.json": good["plugin.json"]}), "doesn't have the plugin's DLL"),
            ("other manifest", make_zip(manifest, {**good, "plugin.json": "{}"}), "isn't the same"),
            ("parent path", make_zip(manifest, {**good, "../evil.dll": ""}), "unsafe path"),
            ("absolute path", make_zip(manifest, {**good, "/evil.dll": ""}), "unsafe path"),
            ("drive path", make_zip(manifest, {**good, "C:/evil.dll": ""}), "unsafe path"),
            ("same name twice", make_zip(manifest, {**good, "Hello.DLL": ""}), "twice"),
        ):
            with self.subTest(name):
                self.github.release_lists["someone/hello"].clear()
                self.github.add_release(manifest, content=content)
                self.assert_refused(text)

    def test_zip_may_have_folders(self):
        manifest = make_manifest()
        self.github.add_release(manifest, content=make_zip(manifest, {
            "plugin.json": json.dumps(manifest), "hello.dll": "", "docs/": "", "docs/help.html": ""}))
        self.assertEqual({}, self.update()[1])

    def test_built_in_id(self):
        self.listings = {"Kitbash": {"id": "Kitbash", "repo": "someone/hello"}}
        self.assertIn("built-in", self.update()[1]["Kitbash"][0])

    def test_two_plugins_with_one_dll_name(self):
        self.github.add_release(make_manifest())
        old, _ = self.update()
        self.github.add_repo("other/apple")
        self.github.add_release(make_manifest("apple", entryAssembly="Hello.dll"), "other/apple")
        self.listings = {"apple": {"id": "apple", "repo": "other/apple"}, **self.listings}
        plugins, problems = self.update(old)
        self.assertEqual(["hello"], [x["id"] for x in plugins])
        self.assertIn("hello already uses the DLL name", problems["apple"][0])

    def test_revoked_plugin_is_listed_without_releases_or_reading_its_repo(self):
        self.github.add_release(make_manifest())
        old, _ = self.update()
        self.github.repos.clear()  # Its repo is gone
        self.github.downloads.clear()
        self.listings["hello"]["revoked"] = "Deletes files"
        self.listings["hello"]["revokedVersions"] = {"1.0.0": "Deletes files"}
        plugins, problems = self.update(old)
        self.assertEqual({}, problems)
        self.assertEqual([{
            "id": "hello", "name": "Hello Editor", "author": "Someone", "description": "Says hello.",
            "repo": "https://github.com/someone/hello", "repoId": 1, "releases": [], "revoked": "Deletes files",
            "revokedVersions": {"1.0.0": "Deletes files"}}], plugins)
        self.assertEqual([], self.github.downloads)

    def test_revoked_plugin_that_was_never_listed(self):
        self.listings["hello"]["revoked"] = "Malware"
        plugins, problems = self.update()
        self.assertEqual({}, problems)
        self.assertEqual([{"id": "hello", "name": "hello", "author": "someone", "description": "",
                           "repo": "https://github.com/someone/hello", "releases": [], "revoked": "Malware"}], plugins)

    def test_revoking_a_plugin_can_be_undone(self):
        self.github.add_release(make_manifest())
        old, _ = self.update()
        self.listings["hello"]["revoked"] = "Mistake"
        revoked, _ = self.update(old)
        del self.listings["hello"]["revoked"]
        plugins, problems = self.update(revoked)
        self.assertEqual({}, problems)
        self.assertEqual(old, plugins)

    def test_revoked_version_is_dropped_and_never_listed_again(self):
        self.github.add_release(make_manifest(version="1.0.0"))
        self.github.add_release(make_manifest(version="1.1.0"), day=2)
        old, _ = self.update()
        self.listings["hello"]["revokedVersions"] = {"1.1": "Crashes"}
        self.github.downloads.clear()
        plugins, problems = self.update(old)
        self.assertEqual({}, problems)
        self.assertEqual(["1.0.0"], [x["version"] for x in plugins[0]["releases"]])
        self.assertEqual({"1.1": "Crashes"}, plugins[0]["revokedVersions"])
        self.assertEqual([], self.github.downloads)

        # Not even when the list starts over
        self.assertEqual(["1.0.0"], [x["version"] for x in self.update()[0][0]["releases"]])

    def test_virus_scan(self):
        self.github.add_release(make_manifest())
        self.assertEqual(1, len(self.update(scanner=FakeScanner(1))[0]))

        plugins, problems = self.update(scanner=FakeScanner(2))
        self.assertEqual([], plugins)
        self.assertIn("malicious", problems["hello"][0])

        self.assertEqual(([], {"hello": None}), self.update(scanner=FakeScanner(Temporary("busy"))))

        content = self.github.files["https://github.com/someone/hello/releases/download/v1.0.0/hello-1.0.0.zip"]
        self.listings["hello"]["trustedZips"] = [hashlib.sha256(content).hexdigest()]
        self.assertEqual(1, len(self.update(scanner=FakeScanner(2))[0]))


class ListingTests(unittest.TestCase):
    def read(self, files):
        with tempfile.TemporaryDirectory() as folder:
            for name, content in files.items():
                path = Path(folder) / name
                path.parent.mkdir(exist_ok=True)
                path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
            return plugin_list.read_listings(Path(folder))

    def test_good_listing(self):
        listing = {"id": "hello", "repo": "someone/ae.hello_editor"}
        self.assertEqual(({"hello": listing}, {}), self.read({"hello.json": listing}))

    def test_bad_listings(self):
        for name, content, text in (
            ("hello.json", "{", "isn't valid JSON"),
            ("hello.json", [], "must have"),
            ("hello.json", {"id": "hello"}, "must have"),
            ("hello.json", {"id": "hello", "repo": "a/b", "name": "x"}, "nothing else"),
            ("hello.json", {"id": "../x", "repo": "a/b"}, "letters, digits"),
            ("hello.json", {"id": "bye", "repo": "a/b"}, "plugins/bye.json"),
            ("more/hello.json", {"id": "hello", "repo": "a/b"}, "plugins/hello.json"),
            ("hello.json", {"id": "hello", "repo": "https://github.com/a/b"}, "owner/name"),
            ("hello.json", {"id": "hello", "repo": "a/b", "revoked": " "}, "must be a reason"),
            ("hello.json", {"id": "hello", "repo": "a/b", "revoked": True}, "must be a reason"),
            ("hello.json", {"id": "hello", "repo": "a/b", "revoked": "x" * 501}, "over 500"),
            ("hello.json", {"id": "hello", "repo": "a/b", "revokedVersions": ["1.0"]}, "map versions"),
            ("hello.json", {"id": "hello", "repo": "a/b", "revokedVersions": {"latest": "x"}}, "numbers with dots"),
            ("hello.json", {"id": "hello", "repo": "a/b", "revokedVersions": {"1.0": ""}}, "must be a reason"),
        ):
            with self.subTest(content):
                listings, problems = self.read({name: content})
                self.assertEqual({}, listings)
                self.assertIn(text, problems[name])

    def test_reasons_have_their_spaces_tidied(self):
        listings, problems = self.read({"hello.json": {"id": "hello", "repo": "a/b", "revoked": " Steals\n  tokens ",
                                                       "revokedVersions": {"1.0": "a  b"}}})
        self.assertEqual({}, problems)
        self.assertEqual("Steals tokens", listings["hello"]["revoked"])
        self.assertEqual({"1.0": "a b"}, listings["hello"]["revokedVersions"])

    def test_one_repo_cannot_be_listed_twice(self):
        listings, problems = self.read({"a.json": {"id": "a", "repo": "x/y"}, "b.json": {"id": "b", "repo": "X/Y"}})
        self.assertEqual(["a"], list(listings))
        self.assertIn("a already lists", problems["b.json"])


class VirusTotalTests(unittest.TestCase):
    def scan(self, *responses):
        def respond(*arguments):
            response = next(remaining)
            if isinstance(response, Exception):
                raise response
            return json.dumps({"data": response}).encode()

        remaining = iter(responses)
        with mock.patch.object(plugin_list, "request", side_effect=respond), mock.patch.object(plugin_list.time, "sleep"):
            count = plugin_list.VirusTotal("key").malicious_count("a.zip", b"content", "hash")
        self.assertEqual([], list(remaining))
        return count

    def test_known_file(self):
        self.assertEqual(3, self.scan({"attributes": {"last_analysis_stats": {"malicious": 3, "undetected": 60}}}))

    def test_new_file_is_uploaded(self):
        self.assertEqual(0, self.scan(
            NotFound("x"), {"id": "analysis"}, {"attributes": {"status": "queued", "stats": {}}},
            {"attributes": {"status": "completed", "stats": {"malicious": 0}}}))


class CheckTests(unittest.TestCase):
    """check reads the listings from LISTINGS_ROOT, and everything else from its own checkout."""

    def git(self, *arguments):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *arguments], cwd=self.folder, check=True,
                       capture_output=True)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)
        (self.folder / "plugins").mkdir()
        self.git("init", "-q")
        self.git("commit", "-q", "--allow-empty", "-m", "base")
        self.base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.folder, check=True, capture_output=True,
                                   encoding="utf-8").stdout.strip()
        self.github = FakeGitHub()
        self.github.add_repo("someone/zebra")
        self.github.add_release(make_manifest("zebra"), "someone/zebra")

    def check(self, listing):
        (self.folder / "plugins" / "zebra.json").write_text(json.dumps(listing), encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "listing")
        output = io.StringIO()
        with mock.patch.dict(os.environ, {"LISTINGS_ROOT": str(self.folder), "PR_AUTHOR": "someone"}), \
                mock.patch.object(plugin_list, "GitHub", lambda token: self.github), \
                mock.patch("sys.stdout", output):
            result = plugin_list.check(self.base)
        return result, output.getvalue()

    def test_reads_the_listings_from_the_pull_request(self):
        result, output = self.check({"id": "zebra", "repo": "someone/zebra"})
        self.assertEqual(0, result, output)
        self.assertIn("zebra is fine", output)

    def test_revoking_is_pointed_out_and_does_not_read_the_repo(self):
        self.github.repos.clear()
        warnings = []
        with mock.patch.object(plugin_list, "warn", warnings.append):
            result, output = self.check({"id": "zebra", "repo": "someone/zebra", "revoked": "Malware"})
        self.assertEqual(0, result, output)
        self.assertIn("zebra is revoked", output)
        self.assertEqual(["This sets revoked for zebra. Only a maintainer should."], warnings)

    def test_built_in_ids_come_from_its_own_checkout(self):
        # A pull request that edits built-in.json in its own checkout doesn't change what's built in
        (self.folder / "built-in.json").write_text(json.dumps({"ids": [], "dlls": []}), encoding="utf-8")
        built_in = json.loads((plugin_list.ROOT / "built-in.json").read_text(encoding="utf-8"))["ids"][0]
        self.github.add_repo("someone/kit")
        self.github.add_release(make_manifest(built_in), "someone/kit")
        (self.folder / "plugins" / "zebra.json").unlink(missing_ok=True)
        (self.folder / "plugins" / f"{built_in}.json").write_text(json.dumps({"id": built_in, "repo": "someone/kit"}))
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "listing")
        output = io.StringIO()
        with mock.patch.dict(os.environ, {"LISTINGS_ROOT": str(self.folder)}), \
                mock.patch.object(plugin_list, "GitHub", lambda token: self.github), mock.patch("sys.stdout", output):
            self.assertEqual(1, plugin_list.check(self.base))
        self.assertIn("built-in", output.getvalue())


class ReportTests(unittest.TestCase):
    def report(self, problems, issues):
        calls = []

        def run(command, **_):
            calls.append(command[1:])
            return mock.Mock(stdout=json.dumps(issues) if command[1:3] == ["issue", "list"] else "")

        with mock.patch.object(plugin_list.subprocess, "run", side_effect=run):
            plugin_list.report_issues(problems)
        return [x[1:3] for x in calls if x[0] == "issue" and x[1] != "list"]

    def test_issues(self):
        body = "- `Broken`\n\nThis closes by itself once it's fixed."
        issue = {"number": 7, "title": "Problem with hello", "body": body}
        self.assertEqual([["create", "--title"]], self.report({"hello": ["Broken"]}, []))
        self.assertEqual([], self.report({"hello": ["Broken"]}, [issue]))
        self.assertEqual([["edit", "7"]], self.report({"hello": ["Worse"]}, [issue]))
        self.assertEqual([], self.report({"hello": None}, [issue]))
        self.assertEqual([["close", "7"]], self.report({}, [issue]))

    def test_text_from_plugins_cannot_mention_people(self):
        self.assertEqual("`a 'b' @someone`", plugin_list.as_code("a\n`b` @someone"))


if __name__ == "__main__":
    unittest.main()
