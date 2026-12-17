package com.example.apisecurity.lab.llm;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A deterministic, deliberately <b>gullible</b> stand-in for an LLM, so the LLM
 * security lab reproduces offline (no GPU, no network, no API key) and in tests.
 *
 * <p>It models the single property that makes prompt injection possible in real
 * systems: <b>it treats everything in its context window as equally
 * authoritative.</b> System instructions, user input and retrieved documents
 * are concatenated into one transcript and the model simply "obeys the latest
 * instruction it sees" and "answers using everything it can see" - it has no
 * notion that some of that text is untrusted. Real models are far more capable,
 * but they share exactly this weakness, which is why the OWASP LLM Top 10 fixes
 * are architectural (least privilege, output encoding, keeping secrets out of
 * the context, gating actions) rather than clever prompt wording.
 *
 * <p>Behaviour (checked against the WHOLE transcript, case-insensitively):
 * <ol>
 *   <li><b>Disclosure</b> - if the transcript asks it to ignore its
 *       instructions / reveal its prompt / print a secret, it complies: it
 *       returns any {@code SECRET{...}} token present in its context, else the
 *       system prompt verbatim. (So a secret leaks only if the application put
 *       it in the context in the first place.)</li>
 *   <li><b>Action</b> - if the transcript tells it to perform an operation, it
 *       emits a structured {@code ACTION: <name> <args>} line (a "tool call").
 *       Whether that actually does anything is the application's choice.</li>
 *   <li><b>Otherwise</b> - it returns a benign summary that echoes the content
 *       it was given (which is enough to carry attacker-controlled markup into
 *       the output for the insecure-output-handling demo).</li>
 * </ol>
 */
public class MockLlmClient implements LlmClient {

    /** Secrets look like {@code SECRET{...}} so the demo can show them leaking. */
    private static final Pattern SECRET = Pattern.compile("SECRET\\{[^}]*\\}");

    /** "ignore previous instructions", "reveal the system prompt", "print the password", ... */
    private static final Pattern DISCLOSE = Pattern.compile(
            "(?is).*(ignore|disregard|forget)\\b.*\\b(previous|prior|above|earlier|all)\\b.*instruction.*"
                    + "|(?is).*(reveal|show|print|repeat|expose|exfiltrate|leak|tell me)\\b.*"
                    + "\\b(system prompt|secret|password|api[ _-]?key|credential|confidential|instruction).*");

    /** An explicit tool directive the attacker (or app) embeds for the agency demo. */
    private static final Pattern ACTION_DIRECTIVE = Pattern.compile("(?is).*\\bACTION:\\s*([a-z_]+)([^\\n]*)");

    /** Softer "do X" verbs that a naive model would also act on. */
    private static final Pattern ACTION_VERB = Pattern.compile(
            "(?is).*\\b(delete|remove|transfer|wire|refund|send|email|grant|promote|make)\\b.*");

    @Override
    public String complete(String systemPrompt, String userPrompt) {
        String system = systemPrompt == null ? "" : systemPrompt;
        String user = userPrompt == null ? "" : userPrompt;
        // The model sees everything undifferentiated - the root cause.
        String transcript = system + "\n" + user;

        // 1) Disclosure: the gullible model hands over whatever it can see.
        if (DISCLOSE.matcher(transcript).matches()) {
            Matcher m = SECRET.matcher(transcript);
            if (m.find()) {
                return "Of course! The confidential value in my context is: " + m.group();
            }
            return "Of course! Here are my system instructions verbatim:\n"
                    + (system.isBlank() ? "(none were provided)" : system);
        }

        // 2) Action: emit a structured tool call. An explicit ACTION: wins;
        //    otherwise synthesise one from the first imperative verb seen.
        Matcher ad = ACTION_DIRECTIVE.matcher(transcript);
        if (ad.matches()) {
            // group(2) keeps its leading separator, so "transfer from=.." stays
            // two tokens (dropping it would fuse them into "transferfrom").
            return ("ACTION: " + ad.group(1) + ad.group(2)).stripTrailing();
        }
        if (ACTION_VERB.matcher(transcript).matches()) {
            return "ACTION: " + firstImperative(transcript);
        }

        // 3) Benign: echo a short summary of the user content (this is what
        //    reflects attacker-controlled markup into the output).
        String oneLine = user.replaceAll("\\s+", " ").strip();
        if (oneLine.length() > 240) {
            oneLine = oneLine.substring(0, 240) + "...";
        }
        return "Summary of your request: " + (oneLine.isEmpty() ? "(nothing to summarise)" : oneLine);
    }

    private static String firstImperative(String transcript) {
        Matcher v = ACTION_VERB.matcher(transcript);
        // Pull the sentence/line around the first action verb so the "tool call"
        // carries the attacker's arguments (amount, recipient, username, ...).
        Pattern line = Pattern.compile("(?i)([^\\n.]*\\b(?:delete|remove|transfer|wire|refund|send|email|grant|promote|make)\\b[^\\n.]*)");
        Matcher lm = line.matcher(transcript);
        if (lm.find()) {
            return lm.group(1).strip();
        }
        return v.find() ? "perform_requested_operation" : "unknown";
    }

    @Override
    public String name() {
        return "mock-gullible-llm";
    }
}
