# Bundled inference visual identities

> Scope: recorded inventory, hardware and measurements reflect the documented lab run. Check the saved assignments and installed inventory on your own provider before using these results.

LegionSPL serves every identity asset locally. Opening Settings does not request
logos, avatars or metadata from Hugging Face, a CDN or another image host.
Identity is presentation metadata: it never establishes installation, assignment,
residency, generation success, schema qualification or hardware support.

The reviewed manifest is
[`assets/legion/identities/manifest.json`](https://github.com/gosplunk/LegionSPL/blob/main/assets/legion/identities/manifest.json).
Each asset records its association, official/original/fallback classification,
source URL, retrieval date, local path, SHA-256, dimensions, byte size, presentation
surface and available usage terms. Imported transformations retain the upstream
hash separately. The existing model artwork and its licenses are preserved.

## Approved Gemma artwork — 2026-10-23

`model.custom_gemma` prefers the exact user-approved `assets/model-logo-gaps-20261023/gemma.png`, SHA-256 `437d85dc83a422d80324a97c44281db6d500a4a27989d77b05248bbf6e54a88c`. The transparent 256 × 256 RGBA image is copied unchanged to `assets/legion/identities/models/gemma.png` and classified as an **unofficial AI-generated family reinterpretation**, not official Google artwork or publisher permission. Its separate approval manifest, notice and verbatim staged source provenance are retained under `identities/licenses/gemma-20261023-*` and included by the existing portable exporter.

Only Gemma's preferred family candidate changes. The original `model.gemma` SVG, source, license and fallback candidate remain intact, and are shown in the gallery's retained-source appendix alongside Granite/OpenAI. Gemini and Google/Google DeepMind publisher artwork are unchanged. Existing exact aliases, native IDs and runtime behavior are unchanged. Small cyan/blue source specks and partly transparent/distressed wordmark pixels are visible in the approved source and preserved without cleanup or recoloring.

The manifest now contains 47 assets, including 16 user-approved custom marks. The gallery retains 39 families and 36 publisher/parent identities plus three original source-art panels. This adds artwork, not endpoint support, installation, availability, assignment or model qualification. Earlier counts below document their historical checkpoints.

## Installed-family gap artwork — 2026-10-23

Four exact user-approved source PNGs from `assets/model-logo-gaps-20261023/` are now bundled as **unofficial AI-generated family reinterpretations**. Each is transparent 256 × 256 RGBA, copied without pixel editing to `assets/legion/identities/models/`. The source directory stays unchanged; verbatim approval README/manifest copies are retained under `identities/licenses/model-logo-gaps-20261023-*` and travel with offline exports. Approval does not assert official artwork status, publisher permission or legal clearance.

| Exact source / served filename | Canonical family / publisher | Approved asset key | Approved SHA-256 |
|---|---|---|---|
| `intel-neuralchat.png` | `neural_chat` / Intel | `model.custom_neural_chat` | `5da8d1c7acafd343a1138f131ebf6ceb3fa1ef7f0a296e754892b4986e048c32` |
| `zyphra-zamba.png` | `zamba` / Zyphra | `model.custom_zamba` | `2a963aebc6abacc860083acec5afc8452ebad71b490730bf5fbf7ca2453778c1` |
| `poolside-laguna.png` | `laguna` / Poolside | `model.custom_laguna` | `5604996d2cdbb24d047e33320c211094e838c161c7de4e8c74241e51a0097d1d` |
| `ibm-granite.png` | `granite` / IBM | `model.custom_granite` | `1e706a09107c65443ff50625ec2dc259e49a6904d89282b9ca554e2cb318a045` |

These four records use explicit **family** scope and resolve as `custom_family`. They are not publisher-wide Intel, Zyphra, Poolside or IBM identities, and never identify hardware, providers or unrelated families. Those four standalone publisher records retain their neutral resolutions. Granite prefers the new approved concept while retaining the original reviewed `model.granite` SVG, its source, notices and official candidate. The offline gallery/export's **Retained source artwork** appendix therefore preserves both original Granite and OpenAI SVGs. A missing/invalid custom asset falls back through the existing reviewed resolution path; no new resolver was introduced.

All previous **42 manifest records and physical asset hashes remain unchanged**, including the earlier eleven custom images and their exact scopes: Meta remains shared publisher artwork for distinct Muse/Llama identities, Cohere remains explicitly selected parent artwork for Command/North, and OpenAI remains publisher-scoped. Only four family candidate lists changed. The catalog remains **39 families, 36 publisher/parent records, 172 exact aliases and 17 bounded rules**; model IDs, quantizations, lineage, connections, roles, recommendations and inference behavior are unchanged.

The complete manifest now contains **46 assets**, including **15 custom marks**. Its current family resolution counts are 12 custom family, 3 custom publisher, 2 custom parent, 4 official family, 12 publisher and 6 neutral (unknown plus catalog-only OLMo, Yi, DBRX, Jamba and GLM). Applying the resolver to the unchanged recorded 58-model inventory yields **18 official family / 14 publisher / 22 custom family / 3 custom publisher / 1 custom parent / 0 fallback**. That is artwork coverage, not a new discovery, installation, loaded-state or generation assertion. Current endpoint/browser/deployment evidence is recorded separately in the implementation handoff.

### Approved source-image quality

All four originals were opened and inspected. Intel contains scattered blue edge flecks and eroded/transparent pixels. Zyphra has substantial purple/white edge fragments and distressed lettering; Poolside's white wordmark has pronounced erosion and scattered flecks. Granite has small edge specks and a diamond reaching the bottom canvas boundary. These defects exist in the approved source pixels and remain visible when scaled; they were not introduced by the UI. No cleanup, cropping, stretching, recoloring, background insertion or replacement was performed. Future corrections require separately approved source bytes and hashes.

Strict offline asset/catalog validation passes for all 46 files, with no network or runtime configuration read. Historical sections below retain their original scope, counts and source-permission findings; this section supersedes earlier statements that Granite was excluded or that NeuralChat/Zamba/Laguna still lacked displayed artwork. Official-artwork permission gaps remain documented separately from user-approved custom display artwork.

## Publisher scope audit and additional approved artwork — 2026-10-22

The previously deployed six images remain byte-identical. This follow-up adds the exact five user-approved PNGs for **OpenAI, Claude, Grok, Gemini and Kimi**. All eleven images are transparent 256 × 256 RGBA files, classified as **user-approved unofficial AI-generated reinterpretations**, not official publisher artwork or evidence of publisher permission/legal clearance. New source and approval records live under `assets/model-logo-reinterpretations-20261022/additional/`; unchanged copies of its README/manifest are retained in `identities/licenses/` and portable exports. New served images are in `identities/models/`.

The shared resolver now distinguishes `custom_family`, `custom_publisher` and explicitly approved `custom_parent_company` artwork. **Meta** artwork is publisher-scoped and shared by the distinct **Muse** and **Llama** families. Muse Glimmer's exact installed name, publisher-supplied GGUF identity, quantization and display name remain intact; bounded reviewed namespaces also recognize documented Muse variants. **Cohere** artwork is publisher-scoped: Command and North retain **Cohere Labs** as publisher and explicitly select **Cohere** parent artwork. These parent references are opt-in, never inferred from ownership alone. OpenAI publisher artwork applies to verified gpt-oss identities; a compatible endpoint does not confer OpenAI model identity. Claude, Grok, Gemini and Kimi artwork remains family-scoped, without borrowing it for unrelated Anthropic/xAI/Google/Moonshot or parent-company identities.

All existing official assets, sources and notices remain intact, including the original OpenAI SVG. Custom OpenAI is now preferred for display; the official source remains accessible in a separate **Retained source artwork** appendix in the offline gallery and in exported provenance/assets. Granite still uses its existing reviewed SVG; the separately proposed Granite concept is not included.

The catalog audit covers **39 family records, 36 publisher/parent records, 172 exact aliases and 17 bounded rules**. It records substantive primary-source relationships separately from source reachability, verifies IBM/Granite, Meta/Muse/Llama, Microsoft/Phi, NVIDIA/Nemotron, Qwen/Alibaba, Anthropic/Claude, Google DeepMind/Google/Gemini, Moonshot/Kimi and xAI/Grok, and preserves converters and fine-tuner distinctions. See the complete audit matrix. New identities are catalog references only, not installations, role recommendations, runtime adapters or compatibility qualifications.

The complete manifest has **42 assets**: all previous 37 physical files unchanged, plus five exact approved images. Of these, 14 unique official model/project/publisher marks remain bundled, alongside 11 custom marks, five provider marks, eleven original hardware/endpoint graphics and one neutral model icon. The gallery contains 75 family/publisher identity cards plus one retained official source mark. Exports include the public identity/lineage evidence used by bounded aliases; no endpoint inventory, credentials or assignments are read by the exporter.

### Approved source-image quality

The new OpenAI, Grok and Kimi files contain visible light edge flecks/halo remnants at large sizes, and Claude contains small orange/red edge speckles. Gemini is cleaner, with minor colored edge remnants. These are present in the approved PNG pixels, not introduced by the interface. They remain unchanged as requested: no background removal, cleanup, stretching, clipping, tinting or replacement artwork. Contact sheets inspect all eleven images at actual 40px picker and 24px Advanced sizes on Aurora surfaces. Any future cleanup requires a separately approved replacement file/hash.

Historical sections below document the earlier deployment and official-artwork findings. Those findings are preserved; their earlier scope/coverage counts are superseded by this audit and the current handoff.

## User-approved model-logo reinterpretations — 2026-10-22

Six exact, transparent 256 × 256 RGBA PNGs supplied and approved by the user now identify **Qwen, Meta/Llama, NVIDIA/Nemotron, Microsoft/Phi, Cohere/Command and Snowflake/Arctic** through the existing resolver. These are **unofficial AI-generated reinterpretations**, classified `user-approved-ai-reinterpretation` / `custom_family`, **not official family or publisher artwork**. User approval does not assert publisher permission, resolve the official-artwork findings below, or grant an open artwork/trademark license.

The original files and approval manifest remain under `assets/model-logo-reinterpretations-20261022/`. Byte-identical served copies are in `assets/legion/identities/models/`; the original README and approval hashes are retained under `identities/licenses/` and included in portable exports. Each new asset records its approved SHA-256, original filename, family scope, approval record, attribution, transparent presentation and explicit unofficial classification. The complete manifest now has **37 assets: the previous 31 unchanged assets plus six custom images**. No image was edited, recolored, cropped or traced.

Only the six explicitly reviewed family records reference these assets. Existing exact aliases, anchored lineage rules and native connection/model IDs remain unchanged. Publisher and parent-company reference identities do not inherit this custom artwork. NVIDIA hardware, unrelated Meta/Microsoft/Cohere families, unresolved aliases and the Yi/Dolphin architecture collision retain their previous identities. Custom artwork does not mark a model artifact as custom/fine-tuned. The shared inspector and tool gallery preserve the original official-artwork gap separately from the displayed custom artwork.

The recorded 58-artifact inventory changes from **25 official family /15 publisher /18 fallback** to **25 official family /15 publisher /13 custom family /5 fallback**. The seven saved assigned artifacts remain **5 official family /2 publisher**, unchanged across all 12 roles. The remaining installed fallbacks are Muse, NeuralChat, Zamba, Laguna and North; these are distinct families, not licenses to borrow the six reinterpretations. Historical source-review sections below remain valid as official-artwork findings, and their historical coverage totals are superseded by this section.

## Reusable family/publisher catalog — 2026-10-22

The reusable catalog now has **34 recognized model families plus the neutral unknown entry**, **32 publisher/parent records**, **153 exact aliases** and **16 anchored rules**. It is independent of endpoint inventory, role assignments and recommendations. These identities do not install weights, add selectable endpoint models, qualify a provider or restore the removed Models Discovery section.

The existing 30 assets remain byte-identical. One actual upstream asset was added: MiniMax's **complete official vertical white publisher lockup**, extracted unchanged from its [brand-logo archive](https://filecdn.minimax.chat/public/brand-vi/20260914/MiniMax_Logo_Asset.zip), linked by the [official brand page](https://www.minimax.cn/brand-vi). That page offers company-identifying external communication use subject to limited, non-exclusive, non-transferable permission, original artwork/layout/spacing and continuing compliance. This is **conditional identification**, not an open-art license or a sublicense from LegionSPL. The manifest retains source archive/member hashes, exact asset hash, attribution, retrieval date and these conditions; `minimax-USAGE.txt` travels with exports. Reusing applications must satisfy the original offer or obtain permission/use neutral artwork. No model/code license is used as a logo grant.

Five family/project resolutions and 13 publisher resolutions give **18 recognized family records real artwork**; **16 recognized families intentionally use neutral artwork**, plus unknown. There are **14 unique real model/project/publisher marks** (four family/project, ten publisher) plus the neutral icon; hardware/provider assets bring the complete manifest to31. Shared artwork is deduplicated. Publisher and parent-company relationships have stable IDs and never themselves authorize artwork. The resolver tries reviewed family/project, publisher, then explicitly reviewed parent-company candidates; absent/unsafe/missing assets degrade locally. Parent artwork is labeled as parent-company artwork rather than a model logo. No currently bundled parent mark is inferred from a corporate relationship.

New separate family records cover Mixtral, Devstral, Codestral, Command, OLMo, Yi, DBRX, Arctic, Jamba, GLM and MiniMax. Mixtral/Devstral/Codestral share the already reviewed Mistral project mark; MiniMax uses publisher artwork. Their presence is not an installation claim. The observed endpoint already had a Devstral-named artifact under its preserved Mistral mapping, so eleven new family IDs do **not** mean eleven newly discovered/uninstalled model artifacts. [Primary model-card evidence](https://github.com/gosplunk/LegionSPL/blob/main/assets/legion/models/family-evidence-20261022.json) and the [fresh artwork-source review](new-model-logo-source-review-20261022.json) separate model lineage from graphical-use permission. DBRX's API returned401; its exact published repository names were verified from Databricks' own announcement, without authentication or model downloads.

### Qwen and unresolved artwork

Qwen's current official project links actual family artwork, but a reusable graphical-use grant was not established. Its older Apache declaration concerns source code; the current project's external graphic is not covered merely by a weight/code license. The Qwen hosted-service terms reserve Qwen/Alibaba marks, which is distinct from proving every separate project logo globally forbidden. Alibaba's official parent-logo resource is limited to accredited-media editorial use and otherwise requires permission; that offer does not establish this application's eligibility. Qwen remains a verified textual identity with a neutral icon for this precise permission gap. The source review records actual candidate paths/commits and the scope of each finding.

The table distinguishes **explicit restriction** from **permission unestablished**. No logo was fabricated, recolored, traced or borrowed from an unrelated runtime. Existing installed coverage remains **25 family /15 publisher /18 fallback** for58 artifacts and **5 family /2 publisher /0 fallback** for seven saved assigned artifacts. All saved assignments remain unchanged. This work expands reusable metadata and artwork beyond the installed inventory rather than inventing an installed-coverage improvement.

| Family | Graphical-use finding | Primary review source |
|---|---|---|
| Arctic | permission unestablished — Official Snowflake graphics exist; public brand specifications do not establish a general redistribution/application-artwork grant. Unrelated Snowflake framework art is not used. | [Source](https://www.snowflake.com/brand-guidelines/) |
| Command | explicit restriction — Cohere graphical marks require written consent under the reviewed terms; no separate Command artwork grant established. | [Source](https://cohere.com/terms-of-use) |
| DBRX | permission unestablished — Official press assets exist; permission for reusable application/catalog artwork was not established. Partner logo access is conditional, not a general grant. | [Source](https://www.databricks.com/company/newsroom/press-kit) |
| GLM | permission unestablished — Official GLM project documentation includes a Z.ai publisher logo; separate logo reuse guidance was not established. Model MIT terms alone are not treated as an artwork grant. | [Source](https://github.com/zai-org/GLM-4.5/blob/main/resources/logo.svg) |
| Jamba | explicit restriction — AI21 website materials are limited to personal noncommercial use; no separate reusable Jamba logo grant established. | [Source](https://www.ai21.com/terms-of-service/) |
| Laguna | permission unestablished — Poolside integration exceptions are conditional and do not establish this generic library graphical-use permission; plain-text naming is distinct. | [Source](https://poolside.ai/legal/trademark-guidelines) |
| Meta Llama | explicit restriction — Meta graphical marks require written permission outside specified uses; no Llama-family artwork grant established. | [Source](https://opensource.fb.com/legal/trademark/) |
| Muse Glimmer | explicit restriction — Meta graphical marks require written permission; Muse is a separate family, not Llama. | [Source](https://opensource.fb.com/legal/trademark/) |
| Nemotron | explicit restriction — NVIDIA logo use requires written authorization; no independent Nemotron-family graphic grant established. | [Source](https://www.nvidia.com/en-us/about-nvidia/legal-info/logo-brand-usage/) |
| Neural Chat | explicit restriction — Intel third-party graphical marks require license/written permission; no separate NeuralChat artwork grant established. | [Source](https://www.intel.com/content/www/us/en/support/articles/000015080/programs.html) |
| North | explicit restriction — Cohere graphical marks require written consent; no separate North artwork grant established. | [Source](https://cohere.com/terms-of-use) |
| OLMo | explicit restriction — Ai2 terms section 9 requires prior written approval for its marks; public brand toolkit does not independently grant this catalog use. | [Source](https://allenai.org/terms/2024-09-25) |
| Phi | explicit restriction — Microsoft graphical marks require express authorization; no independently applicable Phi artwork permission established. | [Source](https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks) |
| Qwen | permission unestablished — Qwen hosted-service terms reserve graphical marks; older repository Apache declarations concern code. No separate reusable project-art grant established. Alibaba parent media assets allow accredited-media editorial use only; this application does not claim that permission. | [Source](https://qwen.ai/termsservice) |
| Yi | permission unestablished — Official Yi documentation includes artwork, but its Apache declaration explicitly covers code/weights; a separate reusable logo grant was not established. | [Source](https://github.com/01-ai/Yi) |
| Zamba | explicit restriction — Zyphra website graphical reuse is restricted to evaluation or separate permission; no independent reusable Zamba logo grant established. | [Source](https://www.zyphra.com/legal/terms-of-use) |

The developer/reference gallery is separate from product Settings and includes all67 family/publisher/parent reference identities, provenance and fallback reasons. Publisher-only coverage is11 real marks and21 intentional neutral publisher/parent references. The same resolver applied to the existing100-record HF snapshot improves from4 family/4 publisher/92 fallback to6 family/5 publisher/89 fallback (two verified official Ornith GGUF repositories plus gpt-oss publisher artwork); the snapshot bytes and installation state are unchanged. See [catalog maintenance/export](model-logo-catalog.md). All assets and images load locally. Existing top-100 snapshot bytes and explicit refresh tooling remain unchanged.

## Installed-model artwork review — 2026-10-21

This review prioritizes the configured endpoint's **58 installed artifacts** and **seven assigned artifacts** (12 logical roles), rather than importing another discovery list. [Exact before/after coverage and lineage evidence](model-artwork-coverage-20261021.json) separates assigned, installed/discovered and catalog-only IDs. All seven assigned artifacts now have reviewed artwork. Installed resolutions improve from **7 family / 3 publisher / 48 fallback** to **25 family / 15 publisher / 18 fallback**. Assignment, installation, residency and generation verification remain independent.

The manifest now has **30 deduplicated assets**: four official family/project marks, nine official publisher/project marks, five official provider marks, 11 original hardware/endpoint pictograms and one neutral model fallback. Eight artwork files were added; the existing Mistral, Granite, Gemma and Cisco artwork remains unchanged. No brand colors are replaced by role colors.

| Added asset | Authoritative artwork and applicable terms | Classification / presentation |
|---|---|---|
| `identities/models/ornith.png` | [Ornith project's documentation image](https://github.com/ornith-ai/Ornith-1/blob/7ad11eb9ea871255fcf78006077a12a9843cf57a/assets/ornith_logo.png), under the repository's [MIT documentation license](https://github.com/ornith-ai/Ornith-1/blob/7ad11eb9ea871255fcf78006077a12a9843cf57a/LICENSE); copyright deepreinforce.ai, retained `ornith-LICENSE.txt` | Family/project artwork. The existing mascot is isolated by the recorded square crop and proportional downsampling; no redrawing, generated artwork or color substitution. Original and resulting hashes, crop coordinates and dimensions are recorded. |
| `identities/models/openai.svg` | [Official brand-logo archive](https://cdn.openai.com/brand/openai-logos.zip), `OpenAI-logos/SVGs/OAI_OpenAI-Blossom_White.svg`; [conditional brand permission](https://openai.com/brand/) | **Publisher**, for verified gpt-oss IDs. Original white asset and prescribed internal clear space; acknowledge OpenAI ownership, no affiliation or endorsement. Not a generic compatible-endpoint logo, app branding or Llama mark. Permission is conditional/revocable, not an open-art license. |
| `identities/models/liquid.svg` | [Liquid AI documentation favicon](https://github.com/Liquid4All/docs/blob/177982c2af74d7711bed400e4a1995d963b535ac/favicon.svg), under the documentation's [CC-BY-SA-4.0 license](https://github.com/Liquid4All/docs/blob/177982c2af74d7711bed400e4a1995d963b535ac/LICENSE), retained `liquid-LICENSE.txt` | **Publisher**, for LFM. Attribution Liquid AI / Liquid4All; unchanged artwork and license retained. This is independent of the LFM weight license. Original black glyph and white backing. |
| `identities/models/deepseek.svg` | [Official standalone icon](https://github.com/deepseek-ai/awesome-deepseek-integration/blob/94a834802fd1489db4ced41f3a23c669cb8644b1/docs/_logo%20svg/ICON.svg), [brand-use conditions](https://github.com/deepseek-ai/awesome-deepseek-integration/blob/94a834802fd1489db4ced41f3a23c669cb8644b1/docs/_logo%20svg/guidelines.md) | **Publisher**. The installed DeepSeek integration supports identifying use; mere catalog presence does not. Preserve accuracy and complete artwork; no implied partnership; permission revocable. Passive class fill is converted equivalently; source paths/colors remain. |
| `identities/models/huggingface.svg` | [Pinned official icon](https://huggingface.co/datasets/huggingface/brand-assets/resolve/233827f481bf0f0f413795f1f3cd1b131f77e55a/hf-logo.svg), linked from the [brand page offering project use](https://huggingface.co/brand) | **Publisher**, for established SmolLM lineage. It does not identify every repository hosted on Hugging Face. Original colors and full artwork. |
| `identities/models/tii.svg` | [Official full publisher mark](https://webfiles.tii.ae/static/tii-logo-dark.svg), [public MediaKit](https://www.tii.ae/mediakit) and [brand guidelines](https://webfiles.tii.ae/2023-04/TII_BrandGuidelines_V1-2023.pdf) | **Publisher**, for Falcon. Full mark, light backing, clear space and **40px online minimum** retained. Public media-kit identifying use is documented; no blanket open-art license or partnership is claimed. The unlicensed Falcon-H1 repository image is not bundled. |
| `identities/models/nomic.png` | [Nomic documentation artwork in GPT4All](https://github.com/nomic-ai/gpt4all/blob/b666d16db5aeab8b91aaf7963adcee9c643734d7/gpt4all-bindings/python/docs/assets/nomic.png), [MIT license](https://github.com/nomic-ai/gpt4all/blob/b666d16db5aeab8b91aaf7963adcee9c643734d7/LICENSE.txt), retained `nomic-LICENSE.txt` | **Publisher**, for nomic-embed-text. Original pixels/proportions and full wordmark on a light backing. Nomic copyright retained. |
| `identities/models/bigcode.png` | [Official BigCode website header image](https://github.com/bigcode-project/bigcode-website/blob/d228cdc83d108f3f9ea30e3f727e60a1e1cc6a6a/static/flow.png), [MIT license](https://github.com/bigcode-project/bigcode-website/blob/d228cdc83d108f3f9ea30e3f727e60a1e1cc6a6a/LICENSE), retained `bigcode-LICENSE.txt` including inherited theme notice | **Publisher/project**, for StarCoder2. Full unchanged original PNG and brand colors. |

Retrieval date: **2026-10-21**. Source/content hashes, source archive information, sanitization and presentation surfaces are in the existing manifest. The strict existing asset validator accepts all 30 files with no hash drift. Passive SVG conversion rejects unknown content rather than weakening the validator. Model-weight licenses are never used as artwork grants.

### Precise remaining gaps

The 18 remaining installed fallbacks span ten families. Exact IDs, publishers, converters and individual reasons are preserved in the coverage report.

| Family / installed count | Specific unresolved graphical-use condition |
|---|---|
| NVIDIA/Nemotron — 6 | [NVIDIA brand rules](https://www.nvidia.com/en-us/about-nvidia/legal-info/logo-brand-usage/) require written authorization; the eye cannot be separated from its wordmark. No independently usable Nemotron-family artwork grant was established. |
| Qwen — 4 | [Qwen terms, section V](https://qwen.ai/termsservice) reserve graphical marks. The source repository's Apache statement concerns code; it does not resolve the logo grant. |
| Microsoft/Phi — 2 | [Microsoft trademark guidance](https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks) reserves graphical-brand use; no separate Phi-family artwork permission was established. |
| Meta Llama — 1; Meta Muse — 1 | [Meta Open Source's trademark policy](https://opensource.fb.com/legal/trademark/) distinguishes permitted plain-name identification from graphical marks requiring written permission. A nested MIT documentation file does not override that restriction. Muse is a separate family, not Llama. |
| Zyphra/Zamba2 — 1 | [Website terms section 5](https://www.zyphra.com/legal/terms-of-use) limit graphic reuse to evaluation or separate written permission. Zamba2 code licensing does not grant external HF-hosted image rights. |
| Poolside/Laguna — 1 | [Trademark guidelines](https://poolside.ai/legal/trademark-guidelines) distinguish plain-text identification from narrowly conditioned graphical integration uses; the public logo ZIP alone does not establish a general library-artwork grant. |
| Cohere Labs/North — 1 | [Terms section 9](https://cohere.com/terms-of-use) require written consent for graphical marks. No separate North-family asset grant was established. |
| Intel/NeuralChat — 1 | [Intel's third-party logo guidance](https://www.intel.com/content/www/us/en/support/articles/000015080/programs.html) requires license/written permission. Its verified Mistral lineage is retained without borrowing Mistral's logo as if Intel published that base artifact. |

These are identified models with intentionally neutral artwork, not unknown publishers. The top-100 snapshot is byte-for-byte unchanged (four family, four publisher, 92 fallback records); installed integration does not upgrade unrelated catalog-only records.

## Original identity baseline

The sections below retain the original implementation/source review; their 22-asset and discovery counts are historical and superseded by the installed-model audit above.

## Composition and hardware

Ten original SVG pictograms share Aurora-compatible violet planes, readable
strokes and cyan highlights. These are original device illustrations, not brand
logos. They represent discrete GPU, CPU, integrated GPU, unified architecture,
shared memory, NPU, host, independent endpoints, hybrid CPU/GPU and unknown hardware.

Compose the graphic with separate text badges for manufacturer, device count,
host locality, memory type, execution mode and evidence source. NVIDIA, AMD and
Intel discrete devices reuse the GPU graphic with the correct manufacturer word
label. Apple Silicon and other unified-memory systems reuse the unified graphic
with explicit labels, without copying Apple's trademark artwork. Multiple GPUs
reuse one GPU illustration and a count badge. Remote multi-GPU hosts add a remote
badge. Independent endpoints use a separate host-topology illustration.

A count does not add GPU memory, establish tensor parallelism, or imply pooling
across hosts. Shared/unified memory is distinct from dedicated VRAM. NPU execution
must be established by runtime evidence or a supported explicit configuration;
the presence of an NPU device alone is insufficient. Unknown and manual hardware
retain their source labels and are never presented as detected.

## Official provider assets

All six existing runner presets have an identity. Five have official artwork;
Other compatible uses an original neutral endpoint pictogram and the connection's
configured name. Presets do not add adapters or promise endpoint compatibility.
No cloud provider, PrismML/Bonsai integration, new runtime, or model weights are
included.

| Identity | Authoritative source | Available terms / presentation |
|---|---|---|
| Ollama | [Official project `docs/ollama-logo.svg`](https://github.com/ollama/ollama/blob/f580b5484a58c8370c35d669555bf887783a3f68/docs/ollama-logo.svg) | Project MIT license retained in `identities/licenses/ollama-LICENSE.txt`. Original black artwork uses a light surface. |
| vLLM | [Official project documentation icon](https://github.com/vllm-project/vllm/blob/fc84883989269c6d7cfd1281b1c35af584ad95d8/docs/assets/logos/vllm-logo-only-light.png) | Project Apache-2.0 license retained. Original PNG and brand colors; light surface. |
| llama.cpp | [Official project `media/llama1-logo.svg`](https://github.com/ggml-org/llama.cpp/blob/9febe63d5a379f8568bae7116a5b2ba844a4a4a6/media/llama1-logo.svg) | Project MIT license retained. Full official lockup, uncropped; passive class-based fills converted to presentation attributes. It is a runner identity, never a substitute for Meta Llama. |
| LM Studio | [Official standalone app icon](https://lmstudio.ai/assets/marketing/brand/download/logos/lm-studio-icon-color.svg), [brand terms](https://lmstudio.ai/brand) | Official brand guidelines permit product identification, require unchanged artwork/colors/clear space, prohibit implied endorsement, and reserve withdrawal. Provided standalone app icon; no reconstructed wordmark. Passive fill/gradient CSS converted to presentation attributes. |
| LocalAI | [Official project documentation logo](https://github.com/mudler/LocalAI/blob/7f7b10fba9d7445e5ea8a7202e4e3af2325fce65/docs/assets/images/logos/logo.svg) | Project MIT license retained. Original paths and white artwork on a dark surface; passive CSS converted to presentation attributes. |
| Other compatible | Original LegionSPL endpoint pictogram | Repository license; no borrowed OpenAI or provider trademark. |

Retrieval date: **2026-10-21**. Project license files concern the artwork files in
those repositories; no model-weight license is used to license a logo. General
trademark permission or endorsement is not claimed. Retained license copies are
under `assets/legion/identities/licenses/`.

## Model and publisher artwork

Three existing official family/project icons remain: Mistral/Ministral, IBM
Granite, and Google Gemma. Cisco Foundation AI is correctly classified as a
**publisher** identity, not a fabricated Foundation-Sec family logo. Existing
source and license details remain in
[Model Library artwork](model-library-logo-sources.md).

The additional [Sentence Transformers documentation logo](https://github.com/UKPLab/sentence-transformers/blob/b83a7f57c677f09c64596e5b80b0a53c7fd78035/docs/img/logo.svg)
is an official **project/publisher** identity. Its Apache-2.0 project license is
retained locally. Only an obsolete `enable-background` attribute was removed;
paths, colors and proportions remain. It identifies the publishing project,
not the upstream MiniLM model family, Microsoft, or other base-model publishers.
Namespace matching must be reviewed and exact; an arbitrary name substring is
never publisher or lineage evidence.

The top-100 snapshot retrieved **2026-10-21T16:18:37Z** resolves four records to
approved family artwork and four to the Sentence Transformers publisher artwork.
The remaining **92 records** retain explicit local neutral fallbacks. These are
record counts; deduplicated artwork totals below count each SVG once.

The original neutral model pictogram handles unknown/custom IDs and unapproved
artwork. Sharing a neutral asset does not merge exact endpoint IDs. The top-100
snapshot retains a per-record resolution/fallback reason; catalog records do not
become installed, recommended, assigned or provider-compatible merely by being
imported. Unsupported task types remain separate from role recommendations.

Specific reviewed limitations:

- **Meta Llama:** official company-mark permission is not recorded. The approved
  neutral fallback remains; no OpenAI or llama.cpp logo is substituted.
- **DeepSeek:** its [official brand guidelines](https://github.com/deepseek-ai/awesome-deepseek-integration/blob/main/docs/_logo%20svg/guidelines.md)
  condition artwork use on actual model/API integration. A catalog-only record
  does not establish that condition, so its neutral fallback remains.
- **Qwen:** official project documentation references externally hosted artwork,
  while its README license language discusses weights/code. A separate reusable
  logo grant was not established in this review; the neutral fallback remains.
- Other publishers without a reviewed applicable artwork grant retain explicit
  fallbacks. An organization avatar is not assumed licensed or a model-family
  mark. These are deliberate identity resolutions, not fabricated official logos.

## Validation and explicit maintenance

`scripts/visual_identity_assets.py` is the shared offline reader and validator.
It accepts a bounded passive SVG subset, rejects scripts, foreign objects, hrefs,
external paint references, CSS, entities, processing instructions, duplicate IDs
and unbounded dimensions. Reviewed upstream passive fill styles were converted
to equivalent presentation attributes before bundling. PNG assets have bounded
dimensions/size, complete chunk structure and validated checksums. The browser
checks that all current assets actually decode.

The explicit local manifest audit is read-only by default:

```sh
.venv/bin/python scripts/visual_identity_assets.py --dry-run
```

After reviewing a deliberate local artwork update, refresh hashes atomically:

```sh
.venv/bin/python scripts/visual_identity_assets.py --write
```

Neither command downloads assets or opens model configuration. They preserve
reviewed source/license metadata, report changed hashes and are idempotent.
The consolidated top-100 maintenance command also invokes this audit; see
[the catalog maintenance documentation](model-identity-refresh.md). New logo
acquisition remains an explicit source/terms review, not a background job.

## Evidence

The contact sheet is illustrative artwork composition, **not live telemetry**:

- Desktop contact sheet.
- Narrow contact sheet.
- Offline HTML.
- Machine-readable browser report.

Commands:

```sh
PYTHONPATH=.:scripts .venv/bin/python -m pytest -q scripts/tests/test_visual_identity_assets.py
.venv/bin/python scripts/tests/render_identity_contact_sheet.py
node scripts/tests/capture_identity_contact_sheet.cjs
```

**39 focused tests passed.** Both contact-sheet viewports (1440×1200 and 390×844)
load all 29 image instances, report no document overflow, and make zero external
requests. Desktop and narrow captures were opened and inspected. Manifest totals
are **22 unique assets**: 10 original hardware pictograms, one original endpoint
pictogram, five official provider logos, three official family icons, two official
publisher/project icons and one original model fallback. Runtime hardware state
and the actual Models-page screenshots are covered by the consolidated handoff.
