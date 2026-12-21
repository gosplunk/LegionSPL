# Screenshot capture

## Current documentation images

Use an isolated instance with a new configuration volume and no production data. Confirm the release badge, open the alert panel and resolve unexpected failures before capture. On a blank installation, verify Setup required and the link to Connections. Leave that genuine state intact.

Capture the following pages at 1550 × 960 after loading settles. Save PNGs under `docs/images/current/`.

| Page | File |
| --- | --- |
| `/login` with empty credentials | `login.png` |
| `/mcp` with a new chat | `investigation.png` |
| `/configure?section=models` | `models.png` |
| `/configure?section=environment` | `environment.png` |

Review all images for tokens, personal details and site-specific information. The older manifest workflow below produces different filenames and does not replace these four images automatically.

## Historical capture workflow

Automated UI captures for README and release notes.

## Install capture deps

```bash
pip install -r .cursor/skills/agtsmith-screenshots/scripts/requirements.txt
playwright install chromium
```

## Capture

```bash
# Optional for Splunk-embedded targets
export SPLUNK_USER=dev SPLUNK_PASS='...'

# Optional for /configure lane targets (agtsmith login)
export AGTSMITH_UI_USER=dev AGTSMITH_UI_PASS='...'

make screenshots SCREENSHOT_VERSION=v1.5.1
```

## Configure lane captures

```bash
export AGTSMITH_UI_USER=dev AGTSMITH_UI_PASS='...'

make configure-screenshots \
  CONFIGURE_UI_TAG=configure-ui-p2 \
  CONFIGURE_SCREENSHOT_VERSION=v1.5.2-config-p2

make configure-screenshots-diff \
  CONFIGURE_SCREENSHOT_VERSION=v1.5.2-config-p2 \
  CONFIGURE_UI_BASELINE=v1.5.2-config-p1
```

Configure UI version tags are documented in [configure_ui_versions.md](configure_ui_versions.md).

Output: `docs/images/screenshots/v1.5.1/`

Expected README assets:
- `agtsmith-v1.5.1-login.png`
- `agtsmith-v1.5.1-investigation.png`
- `agtsmith-v1.5.1-architecture.png`
- `agtsmith-v1.5.1-data-domains.png`
- `agtsmith-v1.5.1-learning.png`

## Manifest

Edit `.cursor/skills/agtsmith-screenshots/manifest.yaml` to add views.

## Visual diff

```bash
make screenshots-diff SCREENSHOT_VERSION=v1.5.1
```

Diff images: `output/playwright/diff/v1.5.1/`

## Manual fallback

Use Playwright trace or cursor-ide-browser MCP when selectors break after UI refactors.
