# AI integration guide

How to connect language models, and how to control what they get. OriSOC works without one.

- [Do you need a model](#do-you-need-a-model)
- [Add a provider](#add-a-provider)
- [Several providers](#several-providers)
- [A model on this server](#a-model-on-this-server)
- [The policy](#the-policy)
- [What is checked in an answer](#what-is-checked-in-an-answer)
- [The log of requests](#the-log-of-requests)
- [What was tested](#what-was-tested)

## Do you need a model

| | Fixed rules | With a language model |
|---|---|---|
| Finds the evidence | Yes | The same tools |
| Understands | The usual questions of a SOC in many wordings, English only | Also unusual wordings, and other languages as far as the model knows them |
| Text | Correct and plain | Reads better, connects facts, can be wrong |
| Cost | None | Money for each request, or a strong computer |
| Data leaves the platform | Never | Only with a hosted model, and only what the policy allows |

Begin without one. Add a model when people use the assistant and miss something.

## Add a provider

**AI settings, Providers, Add a provider.** Administrators of the platform can do this, because a provider makes this
server connect to an address.

| Setting | Meaning |
|---|---|
| Interface | `OpenAI-compatible`: OpenAI, Azure OpenAI, Mistral, Groq, OpenRouter, vLLM, Ollama, LM Studio, llama.cpp and other servers with `/chat/completions`. `Anthropic`: the Messages API. |
| Address | The part before `/chat/completions`, such as `https://api.openai.com/v1`. Empty for OpenAI and Anthropic themselves. |
| Model | The name as the provider writes it |
| Credential with the key | A name from Integrations, Credentials. It is stored encrypted and never shown again. |
| Runs inside the organization | Turns the limits for hosted models off. Set it only when nothing leaves your network. |
| Order | 1 is asked first |
| Tokens, temperature, seconds, retries | Limits for each request. Leave the temperature empty for models that do not take one. |
| Asks for JSON | Turn it off when a server refuses `response_format` |

**Test** sends a harmless question, and shows whether the answer has the right form, how long it took, and what it used.

Examples:

| Provider | Interface | Address | Model |
|---|---|---|---|
| OpenAI | OpenAI-compatible | empty | A chat model of your account |
| Azure OpenAI | OpenAI-compatible | `https://NAME.openai.azure.com/openai/v1` | Name of your deployment |
| Anthropic | Anthropic | empty | A Claude model of your account |
| Ollama on this computer | OpenAI-compatible | `http://host.docker.internal:11434/v1` | `qwen3:8b` |
| vLLM on another server | OpenAI-compatible | `https://llm.company.example/v1` | As in its `--served-model-name` |

Ollama only listens on its own computer by default. Set `OLLAMA_HOST=0.0.0.0` for it, and close port 11434 in the
firewall for everybody else.

For installations from files, `.env` takes [one provider](CONFIGURATION.md) as well. It is asked after those of the
console.

### Approve a hosted model

**A hosted model gets nothing before somebody approved it**, also after an upgrade from 0.5. **AI settings → Approve**:

| Question | Why |
|---|---|
| What may it see? | Only questions, also totals, also summaries of alerts and cases, or also fields of single events. The policy can allow less, never more. |
| For what? | `search`, `summary`, `investigation`, `assistant`, `workflow` |
| Until when? | At most a year. Then nothing is sent. |
| Does the provider train with your data? How long does it keep it, where, and where is that written? | OriSOC cannot check a contract. It writes down who read it. A provider that trains with your data can only be approved for questions. |

A change of the address, the model, its exact version or the region ends the approval. Each attempt is checked again, so **Take back** also stops the second try of a request that is
already running.

Under **Version, limits and prices**: an answer of another version than the approved one is not used. Requests in a minute, requests at the same time, tokens, and a budget for a month. When a budget is
used, the next approved model is asked, and then the fixed rules. Without a price there is no cost and no budget.

OriSOC sends only to the address that is entered. It refuses redirects, a hosted model at a private address, and a local one at a public address. Let your firewall allow only these addresses
too.

## Several providers

```mermaid
flowchart LR
    question["Question"] --> policy{"Policy<br/>allows it?"}
    policy -- "yes" --> first["Provider 1"]
    first -- "error, timeout<br/>or unusable answer" --> second["Provider 2"]
    second -- "error" --> rules["Fixed rules"]
    policy -- "no" --> rules
    first & second & rules --> answer["Answer, with the name<br/>of who wrote it"]
```

A provider that failed is left out for a minute. A usual order is a local model first and a hosted one second, or the
other way round for better texts. Each one only gets what the policy allows for it: when hosted models may not have
event data, the local one is asked, and otherwise the rules answer.

## A model on this server

The file `docker-compose.local-ai.yml` adds a model server (llama.cpp) in a network without a way to the internet.

```sh
mkdir -p models
# Download a model in GGUF format from a source that you trust, and check its license and its checksum.
cp ~/Downloads/qwen2.5-7b-instruct-q4_k_m.gguf models/
```

```sh
# .env
COMPOSE_FILE=docker-compose.yml:docker-compose.tls.yml:docker-compose.local-ai.yml
LOCAL_AI_MODEL=qwen2.5-7b-instruct-q4_k_m.gguf
```

```sh
docker compose up -d
docker compose logs -f llm        # wait for "server is listening"
```

With Ansible, put the model into a folder on the server, and add this to `local.yml`:

```yaml
orisoc_compose_files: [docker-compose.local-ai.yml]
orisoc_settings:
  LOCAL_AI_MODEL: qwen2.5-7b-instruct-q4_k_m.gguf
  LOCAL_AI_DIR: /srv/models
```

Then add the provider: OpenAI-compatible, `http://llm:8080/v1`, any model name, no credential, **Runs inside the
organization**, 300 seconds.

| Model size | Memory | What to expect |
|---|---|---|
| 3 billion parameters, 4 bits | 4 GB | Follows the form, and words simple answers. Often chooses the wrong searches; the fixed rules then take over. On 2 CPU cores, one answer took one to three minutes. |
| 7 to 14 billion, 4 bits | 8 to 14 GB | Not tested here |
| Larger, on a graphics card | From 24 GB of card memory | Not tested here. The only way to answers in seconds. |

Do not run a model on the processor of a busy SIEM: it takes all cores, and detection gets slower. Another server
is better.

## The policy

**AI settings, Policy.** Each tenant has its own. Administrators of the tenant can change it.

![The policy for language models](images/ai-policy.png)

| Setting | Default | Meaning |
|---|---|---|
| Use language models | on | Off: only the fixed rules, everywhere |
| Allow hosted models | on | Off: only models inside the organization |
| Totals and counts | off | Results without names, to explain them |
| Summaries of alerts and cases | off | Rule names, times, counts, reasons |
| Fields of single events | off | Without it, a hosted model cannot see any event |
| Replace names | on | Users, computers, internal addresses and domains are sent as `user_1`, `host_2`, and put back in the answer |
| Fields that are never sent | none | For example `command_line` or `url` |
| Texts to remove | none | Expressions such as `PROJECT-[0-9]+`. What fits is sent as `[removed]`. |
| Requests per hour, tokens per day | no limit | Then the fixed rules answer |
| Keep requests, keep conversations | 90 days | After that they are deleted |

With the defaults, a hosted model gets the **question** and the list of tools, and nothing from your logs. Anything
more is a decision that somebody has to make.

Always, also for local models: passwords, keys, tokens and card numbers are removed; the original log line, credentials
and settings are never sent; and text from logs is marked as untrusted.

Before you turn on more for a hosted model, ask who else has to agree: the data protection officer, the works council,
or a customer whose logs you keep.

### Names and free text

Every request to a hosted model passes one check, whatever asked for it, and also when it is the fallback after a model
of your own:

1. **Free text stays inside**: messages, command lines, web addresses, notes and runbooks are replaced by
   `[kept inside]`, unless the policy shares them. Nobody can foresee what they contain.
2. **Names become stand-ins** such as `account_x1`. OriSOC knows the accounts, people, assets and computers of the
   tenant, takes more words from the policy, and finds names in sentences by patterns, such as "for user", home
   folders and `DOMAIN\name`. Internal addresses, phone numbers and account numbers are replaced too.
3. **Secrets** are removed, as before. The answer gets the names back. The log of requests keeps what was sent.

Patterns do not find every name. If no name may ever leave, use a model on your own server, or none.

## Knowledge of your team

**Knowledge** holds runbooks, procedures, policies and lessons. The assistant finds approved ones, for example for "Is
there a runbook for phishing?", and cites them with their revision. A draft, an expired document, or one that the person
may not read is not found, and is not mentioned either. A change is a draft again until somebody else approves it. When a
person loses a right, earlier answers that used it are hidden too.

## Compare models

`python -m app.cli.evaluate` asks 24 fixed questions about the demo data, some of which must not be carried out or
cannot be answered, and checks evidence, honesty and time. It prints the share of good answers for each group. Run it
for each model that you consider. The set holds no data of customers.

## What is checked in an answer

A model writes text. It cannot do anything, and its text is checked before you see it:

| Check | When it fails |
|---|---|
| The answer has the agreed form | Next provider, then the fixed rules |
| A tool exists, and the person has the permission for it | The call is ignored |
| Arguments of a tool are valid, and searches are in the search language | The call is ignored. A model cannot write SQL for the assistant. |
| A fact names evidence that exists | The sentence is removed |
| Names and numbers in a sentence are in the evidence | The sentence is removed, and the answer says so |

Under **Questions as SQL**, a model does write SQL. A parser checks it against a list of tables, columns and functions,
writes it again from the checked parts, and a read-only account with limits runs it.
[Security](SECURITY_HARDENING.md#assistant) has the details.

**Reports** can begin with sentences of a model. There, each number has to stand in the part that the sentence names, and the sums are counted by OriSOC and never by a model. See the [reporting guide](REPORTING_GUIDE.md#sentences-by-a-language-model).

**A model never decides.** It cannot approve, set the state of a control, accept a risk, change a payment or send anything to an authority. The functions for that do not exist for it, and a test keeps it so.

What cannot be checked: whether a hypothesis is right, whether advice is good, and whether something important was left
out.

## The log of requests

**AI settings, Log** keeps every request: who asked, why, which provider and model, how long, how many tokens, whether it
worked, which class of data was included, and the text that was sent and received, after secrets were removed. Nobody
can change an entry, in the console or in the database account of the application. It answers the question "What did
we send to them?".

`GET /api/v1/ai/usage` has the totals for each provider.

## What was tested

| | |
|---|---|
| Interface of OpenAI | With llama.cpp and the model Qwen2.5 3B on a processor, and with simulated answers and errors |
| Interface of Anthropic | With simulated answers and errors |
| Hosted services | **Not tested.** No account was available. |
| Fallback, limits, policy, replaced names | Automated tests |
| Quality of the texts of large models | Not measured |
