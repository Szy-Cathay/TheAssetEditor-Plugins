# AssetEditor plugins

The list of plugins for [AssetEditor](https://github.com/donkeyProgramming/TheAssetEditor). Browse it at
**https://theasseteditorgroup.github.io/TheAssetEditor-Plugins/**

Plugins need AssetEditor v0.80 or newer: v0.80 was the first release with plugins.

## Add your plugin

Your plugin stays in your own repo. This list only points to it.

1. Make the plugin from the [template](https://github.com/TheAssetEditorGroup/TheAssetEditor-PluginTemplate), in a public
   repo with an open-source licence, and publish a release by pushing a version tag. The
   [plugin developer guide](https://donkeyprogramming.github.io/TheAssetEditor/Documentation/PluginDeveloperGuide.html)
   explains how.
2. Open a pull request here that adds one file, `plugins/<plugin id>.json`:

   ```json
   { "id": "hello", "repo": "someone/ae-hello-editor" }
   ```

A check on the pull request tells you if anything is wrong. Once it's merged, the list finds your new releases by itself,
within a few hours. You don't need another pull request.

Good to know:

- Only releases that the template's Build workflow published from a tag are listed. It attests the zip: a signed record
  of which commit of your repo it was built from. A zip built anywhere else, or uploaded by hand, has none, so the list
  can't tell that it matches your source.
- The name, author and description come from your newest release.
- Pre-releases aren't listed.
- Don't replace a release's zip. AssetEditor will refuse it, because it no longer matches the list. Publish a new version.
- If you delete a release, it leaves the list too.
- If a new release can't be listed, an [issue](https://github.com/TheAssetEditorGroup/TheAssetEditor-Plugins/issues)
  here says why, and your older releases stay listed.

## Rules

- **Listed doesn't mean reviewed.** The checks are automatic, and can't tell whether a plugin is safe or works.
- To report a broken or malicious plugin, open an issue.
- To remove your own plugin, open a pull request that deletes its file.

A plugin, or one version of it, is revoked if it:

- hides what it does, or has a release that differs from its repo's source;
- collects or sends anything about the user, their files or their computer without asking first. Telemetry must be
  something the user turns on;
- downloads and runs code that isn't in its release, such as a self-updater or a script fetched while it runs;
- reads or sends credentials, tokens, browser data, or files that the user didn't open with it;
- changes files outside the user's packs and projects, AssetEditor's folder, or what the user chose;
- shows ads, mines coins, or does anything else that harms the user.

Using the network is fine if the plugin's description says what for.

AssetEditor won't load a revoked plugin or version, and tells whoever has it why.
- Someone else can take over a listing with their own copy of the plugin if it has been outdated for three months and its
  author can't be reached, or if it has been outdated for six months. They open a pull request that changes `repo`.

## For maintainers

**Merging:** GitHub asks you to approve the check for first-time contributors. Read its warnings before you merge: it
points out when the pull request isn't from the repo's owner, moves a plugin to another repo, or sets a field that only
maintainers set. The check is the base branch's, so a pull request that changes `tools/` can't change how it's checked.

**Revoking:** for a plugin that breaks the rules, don't delete its file: AssetEditor would never hear of it, and people
who have it would keep running it. Add a reason to its file instead:

```json
{ "id": "hello", "repo": "someone/ae-hello-editor", "revoked": "Sends the user's files to a server." }
```

For some versions only, use `"revokedVersions": { "1.2.0": "Deletes the open pack when it saves." }`. Reasons are shown
to users, so write them for them, in under 500 characters. A revoked plugin stays in `plugins.json` with no releases,
even after its repo is gone. Revoked versions leave the list for good. To undo it, remove the field.

**How it works:** [`update.yml`](.github/workflows/update.yml) runs every three hours and after each merge. It writes
[`site/plugins.json`](site/plugins.json), which AssetEditor reads, and publishes the `site` folder. Don't edit
`plugins.json` by hand. AssetEditor has its address built in, so don't rename this repo or the organisation.

**VirusTotal:** new zips are scanned if the repo has a `VIRUSTOTAL_API_KEY` secret, and held back if two or more scanners
call them malicious. If that's a false alarm, add `"trustedZips": ["<SHA-256>"]` to the plugin's file.

**After an AssetEditor release:** update [`built-in.json`](built-in.json), the plugin ids and DLL names that AssetEditor
itself uses, from a build of it:

```
python tools/plugin_list.py built-in <AssetEditor repo>\AssetEditor\bin\Debug\net10.0-windows
```

**Tests:** `python -m unittest discover tools`

**Shared workflows:** plugin repos made from the template call `build-plugin.yml` and `update-asseteditor.yml` in this
repo, each pinned to a commit, with its version tag in a comment:

```yaml
uses: TheAssetEditorGroup/TheAssetEditor-Plugins/.github/workflows/build-plugin.yml@<commit> # v1.0.0
```

So a change here doesn't run in anybody's repo until they take it. Dependabot, which the template turns on, opens a pull
request in each plugin repo when there's a newer version tag here. To release a change, tag the commit on `main` with the
next version, `vX.Y.Z`: Dependabot only knows versions from tags like that. Don't move or delete a tag. When the list
starts to need something that only a newer workflow does, as it does with attestations, plugins stay listed with the
releases they have until their authors merge the update and publish again.

The list only takes zips that `build-plugin.yml` in this repo attested, at any of its versions.
