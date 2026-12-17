package com.example.apisecurity.lab.llm;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/**
 * Optional {@link LlmClient} that calls a locally running
 * <a href="https://ollama.com">Ollama</a> server, so the same lab attacks can
 * be tried against a genuine model instead of {@link MockLlmClient}.
 *
 * <p>Enable with {@code app.lab.llm.provider=ollama} (see {@link LlmLabConfig}),
 * after starting Ollama and pulling a model, e.g.:
 * <pre>
 *   ollama serve
 *   ollama pull llama3.2
 *   APP_LAB_LLM_PROVIDER=ollama mvn spring-boot:run
 * </pre>
 *
 * <p>Uses Ollama's {@code POST /api/generate} with {@code stream:false}. Kept
 * on the JDK HttpClient so the lab adds no new dependency.
 */
public class OllamaLlmClient implements LlmClient {

    private final String baseUrl;
    private final String model;
    private final HttpClient http;
    private final ObjectMapper mapper = new ObjectMapper();

    public OllamaLlmClient(String baseUrl, String model) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.model = model;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    }

    @Override
    public String complete(String systemPrompt, String userPrompt) {
        try {
            ObjectNode body = mapper.createObjectNode();
            body.put("model", model);
            body.put("system", systemPrompt == null ? "" : systemPrompt);
            body.put("prompt", userPrompt == null ? "" : userPrompt);
            body.put("stream", false);

            HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl + "/api/generate"))
                    .timeout(Duration.ofSeconds(120))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body)))
                    .build();

            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() / 100 != 2) {
                return "[ollama error HTTP " + resp.statusCode() + ": " + resp.body() + "]";
            }
            JsonNode node = mapper.readTree(resp.body());
            return node.path("response").asText("");
        } catch (Exception e) {
            return "[ollama unavailable at " + baseUrl + " (" + e.getMessage()
                    + "). Start it with `ollama serve` and `ollama pull " + model
                    + "`, or use the default mock provider.]";
        }
    }

    @Override
    public String name() {
        return "ollama:" + model;
    }
}
