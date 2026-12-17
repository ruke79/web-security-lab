package com.example.apisecurity.lab.llm;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Wires the {@link LlmClient} used by the LLM security lab.
 *
 * <p>Defaults to the offline {@link MockLlmClient} so the lab reproduces with
 * no external model. Set {@code app.lab.llm.provider=ollama} to call a local
 * Ollama server instead ({@code app.lab.llm.ollama.base-url} /
 * {@code app.lab.llm.ollama.model}).
 */
@Configuration
public class LlmLabConfig {

    @Bean
    public LlmClient llmClient(
            @Value("${app.lab.llm.provider:mock}") String provider,
            @Value("${app.lab.llm.ollama.base-url:http://localhost:11434}") String ollamaBaseUrl,
            @Value("${app.lab.llm.ollama.model:llama3.2}") String ollamaModel) {

        if ("ollama".equalsIgnoreCase(provider)) {
            return new OllamaLlmClient(ollamaBaseUrl, ollamaModel);
        }
        return new MockLlmClient();
    }
}
