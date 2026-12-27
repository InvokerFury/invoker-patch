# AI

People can ask questions about their hosts in their own language. A language model
looks up what it needs and answers with references to the records it used. It only
reads, and only what the person who asks may see. Why it is built this way:
[ADR-0012](../architecture/adr/0012-ai-gateway.md).

AI is off until an administrator turns it on. Everything else works without it, and
goes on when a provider fails.

## Set it up

1. *Platform → AI Settings → Add provider*. Choose the provider, enter the model and the
   API key, and the prices if costs should be shown or limited.
2. *Test* sends one short request that holds nothing of yours. It works while AI is off.
   When the model is not known, it lists those that the provider offers.
3. *Turn on and limits*: set the limits and turn AI on.
4. *AIOps → Ask AI*, or the ✦ icon in the top bar, which opens it beside any page. On the page of
   a host it diagnoses that host. The content of the page is not sent.

| Provider | Address | Key |
|---|---|---|
| Anthropic, OpenAI, Google Gemini | known; enter one only for a gateway of your own | needed |
| Ollama | needed, such as `https://llm.example.com:11434` | optional |
| Other server with the OpenAI format (`/v1/chat/completions`), such as vLLM | needed | optional |

- The model must be able to call tools.
- Without TLS only `localhost` is accepted. Put a proxy with TLS in front of Ollama on
  another machine; its CA certificate can be entered.
- Providers of customers must have a public address, unless `customers.private_destinations`
  is set ([customers](tenants.md)).
- Connections use the [outbound proxy](proxy.md).
- Claude Opus 5.6 needs 30 days of data retention at Anthropic. Accounts with zero data
  retention choose another model.

## What is sent

To the provider that answers: the question, and the records looked up for it, such as
host names, addresses, versions, measurements, checks, alerts, CVEs, and of security
events the title, addresses and user name. Never sent:
credentials of the platform, and arguments of processes.

Before that, text is searched for passwords, tokens, keys, email addresses and card
numbers, which are replaced by marks like `[secret]`. This finds known forms, not every
possible secret. If no host name may leave your network, use a model on your own server.

What a provider does with the data is a matter of your contract with it.

## What the AI can do

*AI Settings* shows the list. It is part of the program:

| Tool | Permission |
|---|---|
| Find hosts | `hosts.read` |
| Metrics of a host | `metrics.read` |
| Service checks | `metrics.read` |
| Alerts | `notifications.read` |
| Vulnerabilities of a host | `vulnerabilities.read` |
| The last hour of a host compared with what is usual, and the forecast of its filesystems | `metrics.read` |
| Services and containers of a host with a problem | `inventory.read` |
| Package changes of a host | `inventory.read` |
| Patch jobs and restarts on a host | `patches.read` |
| Runbooks that a person could run | `runbooks.read` |
| Runs of runbooks on a host: which steps worked, and what they printed if you allow it | `runbooks.read` |
| Security incidents, one with its figures, its events, and earlier ones like it | `security_events.read` |
| Security events by host, address, user and severity: their main fields, not as received | `security_events.read` |

The person needs the permission at the moment of use. Limits to host groups apply. With
an API token, the permissions of the token count.

An answer can be wrong. It names the records behind it, and says so when there is none.
A mark `[no record]` stands where the model named a record that it never got.

## Diagnosis

*Diagnose* on a host, or on an alert under *Notifications*, asks what is wrong with that host. Say what you
noticed, or leave it empty. The result comes in the language that you write in.

The platform itself looks up the first records, so each diagnosis begins with the same ones: the host, its
alerts, its use in the last 24 hours, the comparison and forecast below, service checks, services and
containers with a problem, package changes, patch jobs and restarts of the last 7 days, the last two runs of [runbooks](runbooks.md) and the list of runbooks. The model can look up more.

| Part | What it holds |
|---|---|
| What the records show | Facts. Each has at least one record behind it |
| Possible causes | Assumptions, with what speaks against them |
| What is not known | What would decide between the causes |
| What you can do | Steps for a person, with their side effects |

- A statement that names no record goes back to the model once. If it still names none, it is shown apart with a warning.
- A cause with no record behind it has low confidence at most, and with one record medium.
- That a named record really shows the statement is not checked by code. Open the record.
- *Compared with what is usual* is calculated by the platform: the mean of the last hour against the same time of day
  (an hour more or less) on the 14 days before. *Higher* and *lower* mean outside the range of eight in ten of those
  hours, and far enough from their median to matter. It needs 5 days of history, otherwise it is *unknown*.
- Logs are not collected by themselves. Run the runbook *Look into a service* first, turn on *The AI may read what
  runbooks printed* in *AI Settings* and diagnose again: the log is then one of the records. Without that, the
  result can only name the log to read.
- A step can suggest a runbook. *Prepare* opens the form with host, runbook and service filled in. You check and
  send it, and a restart still needs its approval. The AI cannot do either.
- Nothing is changed on the host by a diagnosis.

## Triage of an incident

*Ask the AI* on a [security incident](incidents.md#ai-triage) suggests whether it is a real attack.

## Limits and costs

| Setting | Default |
|---|---|
| Tokens per month (UTC) | 2,000,000 |
| Costs per month | no limit |
| Requests per minute | 30 |

- One question needs several requests, at most 10. Each request counts with the most it can
  use until the answer is there.
- After a timeout this highest figure stays, because the provider may charge for it.
- Costs come from the prices you enter. The provider's bill is what counts.
- With a limit in money, providers without a price are not asked.
- One person can have 3 open questions, a customer 20. Two of a customer are answered at a
  time, four in each worker. An answer takes at most 15 minutes, one request 5.

## When a provider fails

The next one in the order takes over. Problems that can pass are tried once more first.
After three failures in a row, or at once when the key or the model is wrong, a provider is
paused for 5 minutes, then longer, up to an hour. Saving it ends the pause. A request that a
provider did not accept, for example because it is too long for the model, does not count. *AI Settings*
shows the last error.

| Message | What to do |
|---|---|
| the provider refused the key or the account | Enter a new key; check the balance of the account |
| does not know the model or the address | *Test* lists the models |
| limits the number of requests | Lower *Requests per minute*, or ask the provider for more |
| the answer was not understood | The server does not use the chosen format |
| The model did not come to an answer | Ask a narrower question, or use a larger model |

Metrics of the worker: `invoker_ai_requests_total` by outcome and
`invoker_ai_questions_total` by result.

## Records

A question is visible only to the person who asked it, a triage to those who see its incident. Its answer is hidden from them, and
from their API tokens, when they may no longer see everything it is based on. The audit log has the question's
length, not its text (`ai.ask`), and for each run the tools used and refused, the model and
the result (`ai.run`). Changes of settings and providers are recorded without the key.

Questions and answers are deleted after `retention.ai_questions_days` (90 by default), the
figures of use after 400 days.

Keys are encrypted with the [master key](notifications.md#channel-credentials), never shown again,
and renewed by `invoker-api rotate-secrets`. A new address needs the key again.

## Not covered

- Tested against stand-ins for all four formats, not yet with an account at Anthropic,
  OpenAI or Google, nor with a real Ollama.
- Actions of its own. The AI can suggest a runbook, but not start or approve one.
- A chat with follow-up questions: each question stands alone.

## Permissions and API

`ai.use` asks questions (administrators, security analysts, patch operators), `ai.write`
manages providers and limits (administrators), `settings.read` shows them. `ai.use` is also
kept by users limited to host groups.

```
GET  /api/v1/ai/status
GET  /api/v1/ai/questions
POST /api/v1/ai/questions            {"question": "Which hosts are offline?"}
GET  /api/v1/ai/questions/{id}       until status is answered or failed
POST /api/v1/ai/diagnoses            {"host_id": "...", "alert_id": 12, "question": "Slow since 9"}
GET  /api/v1/ai/settings, PUT
GET  /api/v1/ai/providers, POST;  PUT, DELETE /api/v1/ai/providers/{id}
POST /api/v1/ai/providers/{id}/test
GET  /api/v1/ai/usage, /api/v1/ai/tools
```

A diagnosis is read like a question. `alert_id` and `question` are optional, and an alert needs `notifications.read`.

Prices and costs in the API are millionths of a US dollar: `5000000` is $5.
