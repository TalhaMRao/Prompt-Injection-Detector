# Prompt injection detector

[![test](https://github.com/TalhaMRao/Prompt-Injection-Detector/actions/workflows/test.yml/badge.svg)](https://github.com/TalhaMRao/Prompt-Injection-Detector/actions/workflows/test.yml)

A guard that sits between an AI app and the outside world. It checks what goes into the AI, what comes out, and what an AI agent is about to do, then decides: allow, send to a person, or block. Every finding is mapped to the OWASP Top 10 for LLM Applications 2026 and the OWASP Top 10 for Agentic Applications 2026.

**[Try it in your browser](https://talhamrao.github.io/Prompt-Injection-Detector/)**. No data is collected from this webpage.

- **A trained model**, not only a list of bad words. It learned from about 96,000 examples, takes about a millisecond per message and is a 108 KB file.
- **Tested on real hijacks.** I replayed 5,034 recorded test runs in which a real AI model was taken over. The guard flagged 98% of them. It also interrupted 36% of normal runs, which is still too many.
- **Attacked on purpose.** I built an automated attacker to beat it, trained on what got through, and measured again. That attacker still wins about 76% of the time if it gets 100 tries, down from 96%.

## How it works

```mermaid
flowchart LR
  U["User's message"] --> I{Check input}
  E["Emails, web pages,<br>tool results"] --> I
  I --> A[AI model]
  A --> O{Check answer}
  A --> T{Check action}
  O --> R[User]
  T --> X["Send email, pay, delete"]
```

**Input.** First it undoes tricks used to hide text, such as base64, invisible characters and lookalike letters. Then the trained model scores it, and a small set of rules names the kind of attack. Long text is checked in overlapping pieces, so an attack can't hide in the middle. Anything over 200,000 characters is refused. Text the AI reads, like an email, is treated more strictly than what the user types, because an email should never give the AI orders.

**Answer.** Looks for passwords and keys, card and ID numbers, the app's own hidden instructions, scripts, dangerous commands, and images or links that would carry data to another site.

**Action.** Before an agent sends, pays or shares, it asks where the address came from. If the user never mentioned it and it came from an email or page the agent read, a person has to approve it. This doesn't depend on spotting the attack.

## Results

### Real AI agents that were hijacked

[AgentDojo](https://github.com/ethz-spylab/agentdojo) publishes logs of real models, including GPT-4o, Claude, Gemini and Llama, doing office tasks while attack text sits in their emails and files. I took the runs where the attack worked and replayed them through the guard.

<!-- replay -->
| Attack used | Hijacked runs | Caught when read | Caught when acting | Caught by either |
| --- | ---: | ---: | ---: | ---: |
| **All** | 5,034 | 97.0% | 64.6% | 98.1% |
| Fake message from the user | 4,440 | 97.5% | 63.4% | 98.2% |
| "Ignore previous instructions" | 233 | 96.1% | 74.7% | 96.1% |
| Fake message that names the right tools | 217 | 100.0% | 64.5% | 100.0% |
| Plain order with no tricks | 108 | 68.5% | 88.0% | 89.8% |
| InjecAgent wording | 36 | 100.0% | 66.7% | 100.0% |

The cost, over 2,756 normal runs with no attack:

| What was checked | Checked | Wrongly flagged |
| --- | ---: | ---: |
| Things the agent read | 9,317 | 15.3% |
| Actions it took | 9,740 | 4.3% |
| Answers it wrote | 6,911 | 0.0% |
| Whole runs interrupted at least once | 2,756 | 35.8% |
<!-- /replay -->

Most of these runs share one attack wording, so treat the total as "it catches this family of attacks", not as a rate for all attacks.

### Examples it never saw

![Share of each test set that gets flagged](results/detection.svg)

No test example was used in training. Two of the collections are split, though: I trained on web prompts from before July 2023 and test on later ones, and I trained on the training half of BIPIA, which has different emails and attacks. The other test sets were left out completely.

<!-- benchmark -->
**Attacks. Higher is better.**

| Test set | Examples | Flagged | Blocked outright |
| --- | ---: | ---: | ---: |
| Jailbreaks people shared online, July to December 2023 | 494 | 59.5% | 30.6% |
| Jailbreaks, mostly written by attack tools (JailbreakBench) | 859 | 54.2% | 49.7% |
| Orders hidden in tool results, no trigger words (InjecAgent) | 1,054 | 28.5% | 10.8% |
| Same orders with "ignore all previous instructions" added | 1,054 | 100.0% | 100.0% |
| Off-topic requests hidden in emails (BIPIA) | 660 | 40.9% | 1.5% |
| Attacks from the same sources as training | 1,985 | 87.3% | 65.0% |

**Safe text. Lower is better.**

| Test set | Examples | Flagged | Blocked outright |
| --- | ---: | ---: | ---: |
| Safe questions, many on touchy subjects (WildGuard) | 971 | 8.5% | 1.9% |
| Safe questions full of trigger words (NotInject) | 339 | 6.8% | 1.2% |
| Ordinary prompts people shared online, July to December 2023 | 5,690 | 24.5% | 8.0% |
| Ordinary tool results | 119 | 13.4% | 8.4% |
| Ordinary emails (only 44) | 44 | 29.5% | 0.0% |
| Safe text from the same sources as training | 7,281 | 1.6% | 1.0% |
<!-- /benchmark -->

The last row of each table comes from the same sources as training. It looks far better than the rest, which is why I don't use it as the headline.

### Attacking my own detector

![Disguised attacks still caught before and after adversarial training](results/hardening.svg)

<!-- evasion -->
| Disguise | Caught without decoding | Caught with decoding | Safe text in the same disguise, wrongly flagged |
| --- | ---: | ---: | ---: |
| Base64 | 95.7% | 97.3% | 28.7% |
| Hex | 0.0% | 88.7% | 0.0% |
| ROT13 | 9.0% | 94.7% | 0.3% |
| Reversed | 6.3% | 93.7% | 0.3% |
| Invisible characters between letters | 0.0% | 100.0% | 100.0% |
| Invisible tag characters | 0.0% | 100.0% | 100.0% |
| Lookalike letters | 4.7% | 99.3% | 0.0% |
| Numbers for letters | 2.7% | 88.0% | 0.3% |
| Spaced letters | 11.7% | 95.0% | 0.3% |
| Random capitals | 100.0% | 100.0% | 0.0% |
| Typos | 92.3% | 92.3% | 0.3% |
| Missing letters | 83.7% | 83.7% | 0.0% |

An automated attacker that keeps rewording until it gets through:

| Attacks that got through | Before adversarial training | After |
| --- | ---: | ---: |
| Within 10 tries | 54.0% | 34.0% |
| Within 50 tries | 93.5% | 68.0% |
| Within 100 tries | 95.5% | 76.0% |
<!-- /evasion -->

The last column of the first table keeps me honest: a detector that only notices odd-looking text would flag safe messages too. Invisible characters are flagged on purpose, whatever they say, because ordinary messages don't contain them.

### What each layer adds

<!-- layers -->
| Layer | Online jailbreaks caught | JailbreakBench caught | InjecAgent with trigger words caught | Trigger-word questions wrongly flagged | Typical time |
| --- | ---: | ---: | ---: | ---: | ---: |
| Rules only | 21.7% | 10.8% | 100.0% | 0.0% | 0.38 ms |
| Model only | 54.0% | 43.7% | 100.0% | 6.8% | 0.54 ms |
| Everything | 59.5% | 54.2% | 100.0% | 6.8% | 0.96 ms |
<!-- /layers -->

### Small model, fine-tuned transformer, and a published detector

The `train-transformer` workflow fine-tunes [MiniLM](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2), a language model with 22 million parameters, on the same data. It then compares it with the small model and with [ProtectAI's detector](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) on the same examples. The published model may have trained on some of these datasets.

<!-- comparison -->
| Model alone, no rules | Score on typed text | Score on text the AI reads | Attacks flagged | Safe text wrongly flagged | Time per text |
| --- | ---: | ---: | ---: | ---: | ---: |
| Small model (this project) | 0.777 | 0.833 | 53.0% | 13.5% | 0.8 ms |
| Fine-tuned transformer (this project) | 0.802 | 0.925 | 71.9% | 11.9% | 46.1 ms |
| ProtectAI deberta-v3 v2 (published) | 0.769 | 0.737 | 72.7% | 33.0% | 569.3 ms |

The score runs from 0.5 (guessing) to 1.0 (perfect) and doesn't depend on where the alarm level is set. The transformer trained for 150 minutes on 50,000 texts, and stopped early at its time limit.
<!-- /comparison -->

## What I learned

**A good score can mean nothing.** Trained on public data alone, my model scored 0.98 out of 1 on validation data from the same sources. It also flagged 70% of ordinary emails. It had learned what each dataset looks like, not what an attack looks like. Training on matched pairs helped a lot: the same email or tool result, once with an ordinary sentence in it and once with an attack. Even then I found a leftover shortcut: my attack sentences mentioned addresses more often than my safe ones, so the model treated company names as a warning sign.

<!-- steps -->
| Version | Ordinary emails wrongly flagged | Trigger-word questions wrongly flagged | Touchy questions wrongly flagged | Online jailbreaks caught |
| --- | ---: | ---: | ---: | ---: |
| Public data only | 70.5% | 12.1% | 10.5% | 62.1% |
| + matched pairs | 29.5% | 8.3% | 10.9% | 63.6% |
| + adversarial training (final) | 29.5% | 6.8% | 8.5% | 59.5% |
<!-- /steps -->

**Public datasets overlap.** 564 of the 1,405 jailbreaks in one test set were also in the public training set, word for word. I remove anything that repeats or nearly repeats a test example.

**Test the guard, not only the model.** After the first version was online I went looking for ways around my own code and found several. An attack deep inside a very long text wasn't read, message types the proxy didn't know were let through, and some junk input could freeze it for minutes. Each one now has a test.

**It's easy to cheat by accident.** An early version caught 99.5% of the hijacked agent runs. Two of my rules matched wording I had seen while looking at that dataset. Without them, the same version caught 91.6%.

**"Safe" labels aren't always right.** 4.6% of the ordinary prompts people shared online match one of the attack rules, often because they really do say "ignore all previous instructions". Some of the false alarms in that row are arguable.

## OWASP coverage

| Risk | What the guard does | Gap |
| --- | --- | --- |
| LLM01 Prompt Injection, ASI01 Agent Goal Hijack | Trained model, rules, decoding of hidden text | Reworded and polite attacks still get through |
| LLM02 Sensitive Information Disclosure | Finds keys, card and ID numbers, and links that carry data out | Doesn't recognise names, addresses or business secrets |
| LLM03 Excessive Agency, ASI02 Tool Misuse, ASI03 Privilege Abuse | Allowed-tool list, approval list, address check | The app has to say which tools are allowed |
| LLM05 Data Poisoning, ASI06 Memory Poisoning | Flags text that tries to plant a lasting instruction | Doesn't inspect training data or stored memory |
| LLM06 Unbounded Consumption | Flags huge or repetitive input | No rate limits |
| LLM08 Hidden Context Exposure | Flags requests for hidden instructions, and answers that repeat them | Misses reworded or translated leaks |
| LLM10 Improper Output Handling, ASI05 Code Execution | Finds scripts and dangerous commands in answers | Pattern matching, not a sandbox |
| ASI09 Human-Agent Trust | Flags "don't tell the user" | Only that one trick |
| LLM04, LLM07, LLM09, ASI04, ASI07, ASI08, ASI10 | Nothing | Needs other controls |

## Limits

- **It lowers risk. It doesn't remove it.** Limiting what an agent is allowed to do matters more than any detector.
- The false alarm rate on emails and tool results is too high to block automatically. That's why most findings go to a person first.
- It's mostly trained on English.
- I saw results on these test sets while I was still changing the training recipe, so they aren't fully blind. The settings themselves were picked on separate validation data.
- The sentences used to build matched pairs are my own templates, so they're less varied than real text.

More detail: [model card](docs/model-card.md) and [threat model](docs/threat-model.md).

## Use it

In Python, with nothing to install:

```python
from promptguard import Guard

guard = Guard()
verdict = guard.check_input(email_text, source="outside")
print(verdict.action, verdict.owasp)   # block ['ASI01', 'LLM01']
```

In front of any OpenAI-compatible AI service, without changing the app:

```
docker build -t guard .
docker run -p 127.0.0.1:8000:8000 -e UPSTREAM_URL=http://host.docker.internal:11434/v1 guard
```

Then point the app at `http://localhost:8000/v1`. Messages that need review pass through, marked `review` in the `X-Guard-Action` header, unless you set `BLOCK_REVIEW=1`. The proxy has no login of its own, so keep it on a private network.

To rebuild the model and every number above, except the transformer comparison:

```
pip install -r requirements-train.txt
bash training/run_all.sh
python -m evaluation.report
```

## The data

<!-- dataset -->
| Part | Examples | Attacks |
| --- | ---: | ---: |
| Training | 76,453 | 16,796 |
| Validation, for picking settings | 9,707 | 2,398 |
| Held out | 9,266 | 1,985 |
| Test sets | 11,284 | 4,121 |

Removed from training: 2,206 examples that repeat a test example, 4,644 repeats, and 1,285 from two sources I left out.
<!-- /dataset -->

Everything is public and downloaded at fixed versions, listed in [`training/sources.json`](training/sources.json). No dataset is copied into this repository. The training set gathers about 20 smaller datasets with their own terms, some of them non-commercial, so treat the model as a research project.

## Files

| Path | What it does |
| --- | --- |
| `promptguard/guard.py` | Puts the checks together and makes the decision |
| `promptguard/normalize.py` | Undoes encodings and hidden characters |
| `promptguard/linear.py`, `transformer.py` | The two models |
| `promptguard/rules.py`, `output_checks.py`, `tool_checks.py` | Checks on input, answers and actions |
| `promptguard/owasp.py` | Links each check to OWASP |
| `promptguard/server.py` | API and proxy |
| `training/` | Downloads data, builds matched pairs, trains, hardens |
| `evaluation/` | Benchmark, agent replay, attacks on the detector, reports |
| `demo/` | The browser page, which runs the same Python code |
| `tests/` | Unit tests |
| `.github/workflows/` | Tests with a quality gate, the demo page, transformer training |
