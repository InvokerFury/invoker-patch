# ADR-0012: AI reads through a closed list of tools, as the person who asked

Status: Accepted (2026-12-26)

## Context
A language model should explain what the platform knows. It reads text that
attackers can write: host names, alert texts, messages of programs. No filter
finds every instruction hidden in such text, so the design assumes that a model
can be talked into anything. It also costs money with every request, it is run
by somebody else, and it can fail at any time.

## Decision
- **Optional and apart.** AI is off until a customer turns it on. A loop of its
  own in the worker answers questions. Nothing else waits for it.
- **A closed list of tools** in code (`crates/ai/src/tools.rs`): name, input and
  output, permission, risk, time limit, approval and audit. All of them read.
  There is no tool for commands, SQL, addresses or settings. Input that does not
  fit is refused before anything is looked up.
- **The rights of the person.** Each use of a tool reads the person's present
  permissions, host groups and customer again, limited to what the person or
  the API token had when asking. The database connection is limited to the
  customer as well (ADR-0010). A model that obeys an attacker can look up what
  the person could open anyway, and shows it to that person only.
- **Nothing leaves through the answer.** It is plain text: no link or image is
  followed. References to records are given by code. Those that lead nowhere are
  marked, and an answer without any says so.
- **A diagnosis keeps facts and assumptions apart** (added with slice 7). Its result
  has a field for each. Code looks up the first records, refuses a fact that names no
  record and limits the confidence by the number of records. Comparisons and forecasts
  come from code. The task holds the id of the host and the person's words, never a
  name or a title that a host sent.
- **Less is sent.** Passwords, tokens, keys, email addresses and card numbers
  are replaced before text goes to a provider and before a question is stored.
  Fields, results and whole runs have a length limit.
- **Limits before the request.** The most a request can use is counted under a
  lock before it is sent, and corrected afterwards. Requests at the same time
  cannot pass the limit together.
- **Providers in an order.** A failure that can pass is tried once more, then the
  next provider takes over. A run does not go back. A provider that keeps
  failing is left alone for a while.
- **Each customer has its own providers and keys.** One customer's data never
  goes to a provider that another one chose.
- **HTTP instead of the providers' libraries.** Every connection has to use the
  outbound proxy, the customer's certificate, the check for internal addresses
  (ADR-0010) and the counting of every try. The libraries bring their own
  connections and retries, and none covers all four formats.

## Consequences
- A tool that changes something later must not act. It creates a request that
  the policy and approval engine decides (ADR-0011), and gets another risk class.
- Prices are entered by an administrator. The program knows none, because they
  change.
- Redaction finds known forms. A secret in an unknown form in an alert text can
  still reach the provider. Who must rule that out uses a model on their own
  server.
- A question whose worker stops is not started again, because that would cost
  twice.
- A provider of the operator that several customers share is not possible yet.
