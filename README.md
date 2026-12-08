# AssetEditor plugins

The list of plugins for [AssetEditor](https://github.com/donkeyProgramming/TheAssetEditor). Browse it at
**https://theasseteditorgroup.github.io/TheAssetEditor-Plugins/**

Plugins need an AssetEditor newer than v0.79, which isn't out yet.

## Add your plugin

Your plugin stays in your own repo. This list only points to it.

1. Make the plugin from the [template](https://github.com/TheAssetEditorGroup/TheAssetEditor-PluginTemplate), in a public
   repo with an open-source licence, and publish a release.
2. Open a pull request here that adds one file, `plugins/<plugin id>.json`:

   ```json
   { "id": "hello", "repo": "someone/ae-hello-editor" }
   ```

A check on the pull request tells you if anything is wrong. Once it's merged, the list finds your new releases by itself,
within a few hours. You don't need another pull request.

Good to know:

- The name, author and description come from your newest release.
- Pre-releases aren't listed.
- Don't replace a release's zip. AssetEditor will refuse it, because it no longer matches the list. Publish a new version.
- If you delete a release, it leaves the list too.
- If a new release can't be listed, an [issue](https://github.com/TheAssetEditorGroup/TheAssetEditor-Plugins/issues)
  here says why, and your older releases stay listed.

## Rules

- **Listed doesn't mean reviewed.** The checks are automatic, and can't tell whether a plugin is safe or works.
- Broken or malicious plugins get removed. To report one, open an issue.
- To remove your own plugin, open a pull request that deletes its file.
- Someone else can take over a listing with their own copy of the plugin if it has been outdated for three months and its
  author can't be reached, or if it has been outdated for six months. They open a pull request that changes `repo`.

## For maintainers

**Merging:** GitHub asks you to approve the check for first-time contributors. Read its warnings before you merge: it
points out when the pull request isn't from the repo's owner, or moves a plugin to another repo.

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
repo, on `main`. A change to them takes effect in every plugin repo at its next run.
