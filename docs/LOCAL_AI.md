# Local AI investigation assistant

The current release provides evidence records and graph data that an AI assistant can cite. A production local model connector should be opt-in and should run against a loopback model endpoint (for example a locally installed Ollama service). The assistant must retrieve evidence IDs and exact record hashes, cite each factual claim, distinguish observation from inference, and say when evidence is insufficient. Never send telemetry to a hosted model by default. Treat event text as untrusted prompt content and never execute model-generated commands.
