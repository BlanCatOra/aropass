# Releasing Aropass

This is the checklist for publishing a version so every download is one click from the README and the GitHub Releases page.

## 1. Prepare the build

- Update the workspace version and Android `versionCode` / `versionName`.
- Run the full gate:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cd android
./gradlew :app:testPlayDebugUnitTest :app:testFdroidDebugUnitTest :app:testGithubDebugUnitTest
```

- Build the release artifacts:

```sh
cargo build --release -p aropass-desktop -p aropass-native-host
cd android
./gradlew :app:assemblePlayRelease :app:assembleFdroidRelease :app:assembleGithubRelease
```

- Sign the Android APKs with the release keystore, verify with `apksigner verify --verbose`, and check the flavor service flags with `aapt2 dump xmltree`.
- Generate `SHA256SUMS.txt` covering every uploaded file.

## 2. Commit, tag, push

Use an **annotated** tag for releases. It records the tagger and date and is what GitHub recommends for published versions.

```sh
git status
git add -A
git commit -m "chore(release): v1.0.0"
git tag -a v1.0.0 -m "Aropass v1.0.0"
git push origin main
git push origin v1.0.0
```

Check the tag points at the release commit:

```sh
git show v1.0.0 --stat --no-patch
git ls-remote --tags origin v1.0.0
```

## 3. Create the GitHub Release

Either use the web UI (**Releases → Draft a new release → choose tag `v1.0.0`**) or the CLI:

```sh
gh release create v1.0.0 \
  --title "Aropass v1.0.0" \
  --notes-file docs/release-notes-v1.0.0.md \
  aropass-desktop-windows-x86_64-v1.0.0.exe \
  aropass-desktop-windows-x86_64-v1.0.0.zip \
  aropass-android-github-v1.0.0.apk \
  aropass-android-fdroid-v1.0.0.apk \
  aropass-android-play-v1.0.0.apk \
  aropass-browser-extension-v1.0.0.zip \
  SHA256SUMS.txt
```

Use a **draft** first if the assets are still being uploaded. Publish only when every file and the checksum manifest are attached.

## 4. One-click links

GitHub exposes two stable URL patterns:

```text
https://github.com/BlanCatOra/aropass/releases/latest
https://github.com/BlanCatOra/aropass/releases/latest/download/<asset-name>
https://github.com/BlanCatOra/aropass/releases/download/<tag>/<asset-name>
```

- `releases/latest/download/<asset>` follows the latest non-prerelease release. The asset **name must stay identical** between versions for this link to keep working.
- `releases/download/v1.0.0/<asset>` is permanent and is what the README table currently uses.
- Keep a `SHA256SUMS.txt` asset in every release and link it next to the downloads.

## 5. Release body template

```markdown
# Aropass vX.Y.Z

One-line summary of the release.

## Highlights

- ...
- ...

## Downloads

| Platform | File |
| --- | --- |
| Windows x64 | `aropass-desktop-windows-x86_64-vX.Y.Z.exe` |
| Android (GitHub) | `aropass-android-github-vX.Y.Z.apk` |
| Android (F-Droid) | `aropass-android-fdroid-vX.Y.Z.apk` |
| Android (Play) | `aropass-android-play-vX.Y.Z.apk` |
| Browser extension | `aropass-browser-extension-vX.Y.Z.zip` |

## Verify

Download `SHA256SUMS.txt` and run `sha256sum -c SHA256SUMS.txt`.

## Notes

- Known issues / upgrade notes.
```

## 6. Post-release checks

- Open the README in an incognito window and click every download link.
- Confirm the latest release is not marked draft or prerelease.
- Confirm `SHA256SUMS.txt` matches every uploaded file.
- If a release is broken, upload a fixed asset and update the notes; do not move a published tag.
