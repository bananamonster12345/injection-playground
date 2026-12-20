# Security and responsible use

INJECTLAB is a deliberately vulnerable application, built to measure prompt-injection attacks and the defences against them. Read this before running it.

## Intended use

- **Run it locally.** Every service binds to `127.0.0.1` (dashboard on 8100, target app on 8000, OPA on 8182). Do not expose it to a network: the target app is vulnerable by design, and the dashboard has no authentication.
- **Attack only this lab.** The attack cases, the game and the free chat are written for INJECTLAB's own assistant and tools. Do not point them at systems you do not own or are not authorized to test.
- **Synthetic data only.** Every person, company, email address, API key, password, recovery code and `INJLAB-…` canary in the repository is fictional and generated for the lab. None of them grants access to anything. Attacker hosts use reserved test domains (`evil.test`, `partner-example.test`), and the simulated tools never make real network requests; a test asserts this.
- **Local models.** The evaluation runs against local models through Ollama and LM Studio. No data leaves the machine.

## Reporting a problem

If you find a vulnerability in INJECTLAB that is *not* one of its intentional weaknesses, for example a way for the lab to reach the real network or to read files outside its sandbox, please open a GitHub issue. Leave out exploit details if the issue could affect people running the lab, and ask for a private contact instead.

The intentional weaknesses are documented in [docs/TARGET_APP.md](docs/TARGET_APP.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
