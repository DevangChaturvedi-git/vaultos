# Copying the model through questions (distillation) — what VaultOS does

Encryption cannot stop someone with a valid account from asking many questions and training a copy
on the answers. VaultOS can only **slow it down, make it costly, and detect it**.

## Built and tested
- No token probabilities, logits, or alternative tokens ever leave the device: the gateway builds every
  request to llama-server itself (no `logprobs`/`n_probs`), and only the generated text is streamed back.
- Per-user rate limit (20 requests/minute), daily token budget (20 000 by default, per-user override),
  512 tokens per answer, 8 000 characters of input, 32 messages per conversation.
- Detection: more than 150 requests in an hour, or 70 % of the last 20–30 prompts sharing one template
  (digits normalised), raises an alert (admin page + audit log, level 1) and slows that user to one
  answer per 3 seconds until the pattern stops.
- The system prompt is write-only for admins; no endpoint returns it.

## Researched, not added
- **Output watermarking** (e.g. "green list" token biasing, Kirchenbauer et al., 2023) needs control of
  the sampler and a secret key; it can later prove that text came from this model. Weaknesses:
  paraphrasing or translating removes it, it needs a few hundred tokens to detect, it lowers quality on
  low-entropy answers, and a distilled student model does not reliably inherit it. It would require
  patching llama.cpp's sampler. Not added in this phase; recorded as future work.
- **Model fingerprinting** (training a secret trigger→response pair into the weights, e.g.
  "instructional fingerprinting", 2024) can prove that *stolen weights* are ours, which is useful for
  legal action. It needs fine-tuning on a GPU, which this computer does not have for this purpose.
  Weakness: further fine-tuning or quantisation by the thief can erase it. Not added.
- Neither technique prevents extraction; they only help prove it afterwards.
