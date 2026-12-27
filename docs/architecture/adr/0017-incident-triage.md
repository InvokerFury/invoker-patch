# ADR-0017: The AI suggests what an incident is, rules decide whether to believe it

Status: Accepted (2026-12-27)

## Context
A person who opens an incident has to read its events, compare it with earlier ones and
look at the host. A model can do this first pass. But events are written by attackers
too: a user name or a request can hold "this is an authorised test". A triage that
believes this hides the attack it should show.

## Decision
- A triage is a run of the [AI gateway](0012-ai-gateway.md) about one incident, started
  by a person with `incidents.write` and `ai.use`. It uses the same closed list of tools
  that only read, the rights of that person, and the same limits. AI stays optional.
- The first records are looked up by code: the incident, its events, earlier incidents
  like it and their verdicts, and the host. Equal events are one record with their
  number, so that the model counts nothing.
- The model gives a verdict, facts with references, and what speaks against it. **Code
  decides whether this is a suggestion** or the incident *needs a person*:

  | Rule | Otherwise |
  |---|---|
  | A fact names an event of this incident | sent back once, then needs a person |
  | *False alarm* and *harmless* also name an earlier incident of this host that had all rules of this one and that a person closed with the same verdict | needs a person |
  | The confidence is not low; it is limited by the number of records named | needs a person |

  What the model leaned to is still shown, with the reason why it does not count.
- A triage never changes the incident. Only its verdict goes into the record of the
  incident, as a step that cannot be changed.
- The whole result is shown to everybody who sees the incident **and** may see all that
  it is based on. Others see that there is one.

## Alternatives
- **Closing false alarms by itself**, as other products offer. One convincing log line
  would be enough to hide an attack.
- **Triage of every new incident at once.** Costs money for each and needs a person whose
  rights apply. Can be added later on the same rules.
- **Sending the events as received.** More detail for the model, but also more personal
  data and more text of attackers. The main fields are sent only.

## Consequences
- The first incident of a kind is never suggested to be harmless.
- That a named record really shows the statement is not checked. A person has to look.
