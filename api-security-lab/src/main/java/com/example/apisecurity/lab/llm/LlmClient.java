package com.example.apisecurity.lab.llm;

/**
 * Minimal abstraction over "an LLM that completes a prompt", so the LLM
 * security lab ({@link LlmLabController}) can run with no external model by
 * default and, optionally, against a real local model (Ollama).
 *
 * <p>The lab ships two implementations:
 * <ul>
 *   <li>{@link MockLlmClient} (default) - a deterministic, deliberately
 *       <b>gullible</b> model. It makes no distinction between trusted system
 *       instructions and untrusted user/retrieved text, which is exactly the
 *       real-world root cause of prompt injection. Because it is deterministic
 *       the attacks reproduce offline and in tests, with no GPU, no network and
 *       no API key.</li>
 *   <li>{@link OllamaLlmClient} (opt-in via {@code app.lab.llm.provider=ollama})
 *       - calls a locally running <a href="https://ollama.com">Ollama</a>
 *       server so you can watch the same attacks against a genuine model.</li>
 * </ul>
 *
 * <p>The security lessons live in {@link LlmLabController}, not here: how the
 * prompt is assembled, whether the model's output is trusted, whether secrets
 * are ever placed in the model's context, and whether model-proposed actions
 * are executed. Those are the architectural controls OWASP's "LLM Top 10"
 * actually recommends - prompt wording alone does not fix prompt injection.
 */
public interface LlmClient {

    /**
     * Complete a single-turn prompt.
     *
     * @param systemPrompt the "trusted" instructions the application sets
     * @param userPrompt   the end-user (and/or retrieved) content
     * @return the model's text completion
     */
    String complete(String systemPrompt, String userPrompt);

    /** A short label identifying the backing model, for display in lab responses. */
    String name();
}
