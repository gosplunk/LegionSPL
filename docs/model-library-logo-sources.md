# Model Library identity and artwork

The Model Library uses bundled assets and a reviewed offline identifier catalog.
Opening Settings does not fetch brand assets or metadata from external services.
Publisher names identify upstream model families; they do not imply endorsement,
verified weights, endpoint compatibility, model availability, or an assigned role.
The exact connection and native model ID remain visible and authoritative.

## Assets and attribution

Assets were retrieved on 2026-10-21. Upstream SVG bytes are preserved, including
their colors, proportions and internal clear space. Do not recolor or substitute
another company's mark. SHA-256 digests and precise source URLs are recorded in
[`assets/legion/models/sources.json`](https://github.com/gosplunk/LegionSPL/blob/main/assets/legion/models/sources.json).

| Local asset | Official source | Usage and retained terms |
|---|---|---|
| `mistral.svg` | [Mistral brand resources](https://mistral.ai/brand), `Mistral_Logos_2026.zip`, `Icon/Gradient/RGB/SVG/Mistral-Icon-Gradient-RGB.svg` | Official current Mistral icon, also used to identify the upstream publisher of Ministral. Mistral's brand guidelines welcome responsible identifying use and require unchanged proportions, colors and clear space. The current 2026 icon differs from the older mockup artwork. Do not place a colored frame or background around it. |
| `granite.svg` | [IBM Granite documentation project](https://github.com/ibm-granite/docs/blob/3143babc6c70fbb368c7e8baec7c476e34ea9765/static/images/granite-icon.svg) | Granite project pictogram, not the IBM corporate eight-bar logo. Repository Apache-2.0 license is retained as `LICENSE-Granite.txt`. Used for customary identification of the project; no endorsement or general trademark license is claimed. Original black strokes need a light presentation surface. |
| `gemma.svg` | [Google DeepMind Gemma repository](https://github.com/google-deepmind/gemma/blob/9e1f74131ba9d45e5fe6ae7bb3941d9f2abb39c3/docs/images/icon.svg) | Official Gemma project artwork; repository Apache-2.0 license is retained as `LICENSE-Gemma.txt`. Original gradient is unchanged. |
| `foundation_sec.svg` | [Cisco Foundation AI project](https://github.com/cisco-foundation-ai/vulnerability-localization-benchmark/blob/fa50b671aa0b954d73691d6ef8d592d42a2ac1e0/docs/white-logo-no-text.svg) | Official Cisco Foundation AI mark. Repository license and notice are retained as `LICENSE-Foundation-AI.txt` and `NOTICE-Foundation-AI.txt`; only the mark is bundled, not benchmark data. Original white artwork needs a dark surface. |
| `unknown.svg` | Original LegionSPL artwork created for this UI | Neutral model/chip symbol, under the repository's license. Used for unknown models and the Meta Llama logo fallback described below. |

Apache-2.0 licenses cover the respective project files and reserve trademarks
apart from customary origin identification. Bundled licenses concern these
assets; they are not statements about the licensing of model weights. No model
weights, datasets, or external benchmark content are bundled.

**Meta Llama:** the mockup's OpenAI mark is incorrect. Metadata explicitly
identifies Meta as Llama's publisher, using a neutral model icon. [Meta's official
company-brand guidance](https://www.meta.com/brand/resources/meta/company-brand/)
requires approval for its company logo; no such permission is recorded in this
repository. The neutral asset avoids implying that permission. It is not an
official Llama logo, and llama.cpp's runner logo is not substituted for it. The
[official Llama 3.1 license, section 5(a)](https://github.com/meta-llama/llama-models/blob/main/models/llama3_1/LICENSE)
also distinguishes limited word-mark attribution from broader trademark rights;
the model library does not infer permission for a graphical family mark from a
model-code license.

## Metadata sources and matching

[`catalog.json`](https://github.com/gosplunk/LegionSPL/blob/main/assets/legion/models/catalog.json) is the single presentation
catalog consumed by `scripts/model_library_metadata.py`. Matching uses exact
reviewed Ollama aliases and full-string expressions for specific publisher
namespaces, model generations, sizes and variants. Arbitrary occurrences of
`granite`, `gemma`, `llama`, or a publisher name do not establish a family.
Unknown IDs retain a neutral icon and description. IDs are never lowercased,
trimmed, rewritten, or converted into another provider's tags.

Descriptions deliberately avoid benchmark scores, recommended roles, inferred
parameter counts, and claims that a server supports capabilities such as vision
or structured output. They summarize these primary project sources:

- [Mistral AI's Ministral 3 model card](https://huggingface.co/mistralai/Ministral-3-3B-Reasoning-2512).
- [IBM Granite language models](https://github.com/ibm-granite/granite-4.0-language-models).
- [Google DeepMind Gemma](https://github.com/google-deepmind/gemma).
- [Cisco Foundation AI's Foundation-Sec model card](https://huggingface.co/fdtn-ai/Foundation-Sec-8B), which identifies the publisher and Llama 3.1 foundation. Foundation-Sec is not a separate company.
- [Meta's Llama models repository](https://github.com/meta-llama/llama-models).

The exact known [TechyShishy Ministral repack](https://ollama.com/TechyShishy/ministral-3)
and [EnlistedGhost GGUF conversion](https://huggingface.co/EnlistedGhost/Ministral-3-3B-Reasoning-2512-GGUF)
identify Mistral as the upstream family and explicitly describe the converter as
a third party, not the upstream publisher. In contrast, the
[Foundation-Sec reasoning GGUF](https://huggingface.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q8_0-GGUF)
is published under Cisco Foundation AI's `fdtn-ai` namespace and is not labeled an
unaffiliated conversion. A namespace match still cannot authenticate the weights
behind a user-configured endpoint's arbitrary served-model name.

## API behavior and maintenance

Provider configuration and health responses add `model_library_metadata`, a map
from exact model ID to family, display name, publisher, description, local logo
path, provenance, source URL and conversion note. Saved/active pairs keep their
connection identities. Metadata includes configured, discovered and missing
assigned IDs without granting availability to any of them. The same model ID on
two connections may share a label while retaining separate health and assignment
state. Metadata contains no connection credentials or raw investigation content.

To add a family or alias, verify its primary publisher/model card, add a precise
catalog entry and tests, and record asset provenance and license. Do not add a
catch-all substring rule, runtime lookup, or automatic model download.
