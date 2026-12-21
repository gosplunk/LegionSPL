# Offline model logo catalog

The model catalog is a reusable, locally bundled identity collection. It includes
all curated families and every registered publisher/parent identity, including
models that are not installed. A catalog record
never establishes installation, assignment, GPU residency, provider compatibility,
or generation/structured-output qualification.

The application and this tool use the same
`scripts/model_library_metadata.py` resolver. Exact aliases, family identity,
publisher/parent-company artwork and intentional fallbacks are resolved there;
this tool does not add another model matching system. Unknown model IDs keep the
existing neutral fallback. Publisher and parent-company identities are labeled
as such, and do not become fabricated model-family logos.

## Explicit commands

Run from the repository root with Python 3.10 or newer:

```sh
.venv/bin/python scripts/model_logo_catalog.py validate
.venv/bin/python scripts/model_logo_catalog.py gallery --out output/model-logo-catalog --dry-run
.venv/bin/python scripts/model_logo_catalog.py gallery --out output/model-logo-catalog
.venv/bin/python scripts/model_logo_catalog.py export --out output/model-logo-catalog.zip --dry-run
.venv/bin/python scripts/model_logo_catalog.py export --out output/model-logo-catalog.zip
```

`validate` is always read-only. Dry-run validates the same bytes and reports the
planned output without creating files or directories. No command reads runtime
configuration, contacts providers or public services, downloads weights, changes
assignments, or schedules refreshes. Existing metadata refresh remains a separate
explicit operation described in [model identity refresh](model-identity-refresh.md).

Open `output/model-logo-catalog/index.html` directly in a browser. Its images,
styles and provenance are local; no HTTP server or external request is needed.
Separate sections list all families and all publisher/parent records, even where
their artwork is already used by a family. Every record includes its publisher,
identity classification, source, applicable
usage terms and fallback reason where relevant. Source/terms URLs are displayed
as text; loading the gallery never follows them.

When current identities select custom artwork, reviewed official source artwork
remains visible in a separate **Retained source artwork** appendix. These images
are alternatives, not additional model/publisher identities or active assignments.
Their original classification, source, usage terms and notices remain intact in
`retained_source_artwork`, the asset manifest and portable export. For example,
selecting approved custom OpenAI artwork does not discard or reclassify the
bundled official OpenAI source asset or its conditional terms.

`provenance.json` retains the raw `publishers` registry for existing consumers and
adds resolved `publisher_identities` alongside `families` and exact `aliases`.
The same shared resolver supplies both families and standalone publishers;
publisher cards never borrow a model-family mark merely because the organization
published that model. Parent-company artwork requires an explicit relationship
and an eligible reviewed asset, and its identity level remains `parent_company`.

User-approved AI-generated reinterpretations are a separate identity type:
`user-approved-ai-reinterpretation` in the asset manifest and `custom_family` in
resolved metadata for explicit family artwork, or `custom_publisher` for explicitly
approved publisher artwork. They are **unofficial artwork**, not evidence of a publisher
license, endorsement or an official model-family mark. The gallery labels them
accordingly and retains the original official-artwork permission gap and review
URL. Family approval affects only the named family. Publisher approval is explicitly
bound to the named publisher and may be reused by its verified family records;
it remains labeled publisher artwork. Neither scope becomes an implicit custom
parent-company fallback, and neither changes model artifact/assignment identity.

## Checked-in developer reference

To keep a static developer gallery beside the repository documentation without
copying its shared assets or implementation, use:

```sh
.venv/bin/python scripts/model_logo_catalog.py gallery --out docs/reference/model-logo-catalog --link-existing-assets --dry-run
.venv/bin/python scripts/model_logo_catalog.py gallery --out docs/reference/model-logo-catalog --link-existing-assets
```

This mode writes only `index.html` and `provenance.json`. It links the existing
repository artwork and usage documentation with relative local paths, preserving
their source bytes and notices. Open the HTML directly; there is no runtime page,
endpoint or network request. The `asset_base_relative_to_gallery` provenance field
explains how its original manifest paths relate to the gallery folder. This
reference requires the surrounding checkout; use the default gallery mode or ZIP
export when distributing a self-contained copy. `--link-existing-assets` is valid
only with `gallery`, and supports the same dry-run and output-path safeguards.

## Portable export

The ZIP contains the catalog, manifest, source metadata, optional existing HF
snapshot, every manifest asset, retained licenses/notices, identity documentation,
the dated family-lineage evidence and artwork-source review, the static gallery,
resolved `provenance.json`, and the current shared resolver
and validator implementations. It includes no runtime configuration or weights.
The original conditional and revocable artwork terms remain in the records;
exporting does not relicense trademarks or imply endorsement.

After extracting the ZIP, open `index.html` or run:

```sh
python scripts/model_logo_catalog.py validate
python -c 'from scripts.model_library_metadata import model_family_metadata; print(model_family_metadata("granite"))'
python -c 'from scripts.model_library_metadata import model_publisher_metadata; print(model_publisher_metadata("mistral_ai"))'
```

Python tooling uses only the standard library. The application can continue using
the resolver directly; its result preserves future publisher and parent-company
metadata. Keep catalog, manifest, artwork and notices together when redistributing.

The exporter rejects unsafe paths, symlinks, missing files/notices, manifest hash
or dimension mismatches, invalid publisher/parent relationships, candidate
priorities/identity levels, and active/external SVG content through the existing
asset validator. It refuses outputs inside source assets, scripts or configuration.
Artwork notice references are restricted to `assets/legion/identities/licenses/`,
`assets/legion/models/`, and root `LICENSE`/`NOTICE`; a manifest cannot pull runtime
configuration or other arbitrary repository files into the export as a notice.
ZIP members use sorted paths, fixed timestamps and permissions, so unchanged
inputs produce identical bytes. Repeating gallery generation preserves unchanged
file bytes and modification times. Review the produced files before distribution.

For approved reinterpretations, export additionally retains the original approval
hash manifest and README notice. Validation requires `approved_by: "user"`,
`is_official: false`, `identity_scope: "family"` with the exact `family_id`, or
`identity_scope: "publisher"` with the exact `publisher_id`; the two IDs cannot
be bound simultaneously. Legacy custom family assets may omit `identity_scope`.
Every custom asset also requires `approved_source_sha256`,
`approval_manifest_file`, `approval_asset_name` and `notice_file`. The installed
bytes must match both the approved source hash and that exact filename's hash in
the approval manifest. Approval files use the same restricted local notice paths;
no arbitrary configuration file may be included as approval evidence.

Artwork acquisition remains an explicit source/terms review; these commands never
infer permission from a model-weight license. See
[inference identity sources and terms](inference-identity-assets.md) and
[original family artwork](model-library-logo-sources.md).

## Maintain families, publishers and parent identities

1. Establish the family and publisher from an official model card, project
   repository or publisher page. Record the source in the family metadata and
   dated evidence/review files. A repository namespace, converter name, model
   nickname or loose substring is not sufficient lineage evidence. Keep a
   concrete fallback reason when official artwork lacks an applicable reuse grant.
2. Add a stable family key to `assets/legion/models/catalog.json`. Preserve
   existing keys and native artifact IDs. Supply `display_name`, factual
   `description`, `publisher`, `source_url`, and the registered `publisher_id`.
   Add `parent_company_id` only when the relationship is established. Register
   each publisher/parent under the catalog's `publishers` object using a stable
   ID, display name, source URL and initially empty `artwork_candidates` list.
   Optional publisher/parent fields remain compatible with older family records.
3. For example, a family without licensed artwork can retain:

   ```json
   {
     "display_name": "Example family",
     "publisher": "Example AI",
     "publisher_id": "example_ai",
     "parent_company_id": "example_parent",
     "description": "Factual model-family description.",
     "source_url": "https://official.example/model-card",
     "logo_path": "/brand/models/unknown.svg",
     "artwork_candidates": [],
     "icon_fallback_reason": "Official publisher mark exists; reusable artwork permission was not established."
   }
   ```

   Register both referenced publisher IDs before validating. Do not add empty
   claims about an unverified parent merely to fill the optional field.
4. Review artwork separately from model/code/weight licensing. Prefer an official
   family mark, then a publisher mark, then an established parent mark. If none
   can be reused under applicable terms, keep the neutral fallback. Bundle
   reviewed SVG/PNG files under `assets/legion/identities/models/`, preserving
   original colors/proportions and required light/dark presentation. Follow any
   minimum-size, clear-space, attribution, revocation and redistribution limits.
5. Register each new asset in `assets/legion/identities/manifest.json` with its
   stable key, association, authoritative source, retrieval date, classification,
   local path, usage terms/terms URL, and repository-relative `license_file`,
   `notice_file` or `terms_file` fields where applicable. Retain required documents
   locally. Use `official-family`, `official-publisher` or
   `official-parent-company` accurately; a publisher avatar is not a family mark.
   An asset path alone does not establish permission.
6. Add the asset key to the appropriate ordered `artwork_candidates` list:
   family-specific artwork on its family record, publisher artwork on its
   publisher record, parent artwork on its parent record. The shared resolver
   applies family → publisher → parent → fallback priority and labels what the
   chosen artwork represents. Keep existing registered `logo_path` values for
   backward compatibility; do not invent an additional resolver in the UI.
7. Add verified native IDs to `aliases` using the **entire exact identifier**,
   including namespace, quantization and endpoint tag. An alias may provide a
   readable `display_name`, `family`, documented `provenance` and source URL.
   Preserve converter, derivative publisher and upstream-family relationships as
   separate fields when established. For new anchored `rules`, add positive and
   negative collision tests; never infer a publisher from a loose substring.
   Exact aliases and family data do not change saved assignments or role advice.

For separately approved unofficial artwork, preserve the existing official
`artwork_candidates` and permission-review records. Register the custom asset
with the fields above, keeping the original approval manifest and notice under
`assets/legion/identities/licenses/`. Add its manifest key only to the explicitly
matching entity's `custom_artwork_candidates` ordered list: family-scoped assets
on that family and publisher-scoped assets on that publisher. Never put custom
artwork in the official candidate list, reference a family asset from a publisher,
or reference a publisher asset directly from a family custom list. Verified family
records reuse their registered publisher's approved mark through the shared
resolver. Its priority is family custom → official family → publisher custom →
official publisher → explicit custom parent → official parent → neutral fallback. Direct publisher records
resolve their own custom artwork before official publisher/parent artwork. Custom
parent artwork is not implicitly inherited by subsidiary publishers or families.
An explicitly verified parent may supply custom artwork only when that consuming
family or publisher lists the asset under `custom_parent_artwork_candidates` and
the asset's publisher scope/`publisher_id` matches its registered
`parent_company_id`. Its result remains `custom_parent_company`, not family or
direct-publisher artwork. Each consuming entity must opt in separately; a parent
company having a custom icon does not enable it for all subsidiaries or families.
Retain
`icon_official_artwork_gap` and `icon_official_artwork_review_url` in the resolved
custom result, along with `icon_is_official: false`, `icon_approved_by: "user"`
and the approval provenance. A custom icon does not make the model artifact a
fine-tune/custom model and must not change its existing model metadata or routing.

After reviewing a local artwork change, run:

```sh
.venv/bin/python scripts/visual_identity_assets.py --dry-run
.venv/bin/python scripts/visual_identity_assets.py --write
.venv/bin/python scripts/model_logo_catalog.py validate
PYTHONPATH=.:scripts .venv/bin/python -m pytest -q scripts/tests/test_model_library_metadata.py scripts/tests/test_visual_identity_assets.py scripts/tests/test_model_logo_catalog.py
.venv/bin/python scripts/model_logo_catalog.py gallery --out docs/reference/model-logo-catalog --link-existing-assets
.venv/bin/python scripts/model_logo_catalog.py export --out output/model-logo-catalog.zip --dry-run
```

`--write` updates reviewed local asset hashes/dimensions; it does not acquire
artwork or infer permission. Inspect the generated gallery at desktop and narrow
widths and review the catalog/manifest/provenance diff before distributing an
export. Keep required notices with it. Imported HF ranking refresh remains
separate and must not overwrite curated metadata. Runtime use of changed bundled
assets follows the repository's normal deployment workflow; there is no background
network refresh, inference call, model installation or assignment migration.
