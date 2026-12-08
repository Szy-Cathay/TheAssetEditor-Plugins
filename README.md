# TheAssetEditor-Plugins

The list of plugins for [AssetEditor](https://github.com/donkeyProgramming/TheAssetEditor). It isn't open for plugins
yet. To start making one, use the [plugin template](https://github.com/TheAssetEditorGroup/TheAssetEditor-PluginTemplate).

## Shared workflows

Plugin repos made from the template call two workflows in this repo:

- `build-plugin.yml` builds and tests a plugin, and publishes a release when a version tag is pushed.
- `update-asseteditor.yml` moves a plugin to a newer AssetEditor and opens a pull request.

They're called on `main`, so a change here takes effect in every plugin repo at its next run.
