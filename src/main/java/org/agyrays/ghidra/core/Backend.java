package org.agyrays.ghidra.core;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Query backend: runs the Antigravity CLI ("agy") as a child process, with
 * the decompiler system prompt in a custom agent that has no tools, the
 * schema, and the prompt written to its stdin as a stream-json event; then
 * extracts the validated answer from the stream-json events it prints.
 */
public final class Backend {

    private Backend() {
    }

    /** One query to the model. */
    public static final class Job {
        // input
        public String model = Settings.DEFAULT_MODEL;
        /** "" = not passed (the CLI default) */
        public String effort = "";
        public String agyPath = Settings.DEFAULT_AGY_PATH;
        /** false: the conversation of the query is deleted when it ends */
        public boolean keepConversations;
        public int timeout;
        public String prompt = "";
        /** "" = the decompiler ones; the diff of two versions has its own */
        public String systemPrompt = "";
        public String schema = "";

        // output
        /** the process ran */
        public boolean ok;
        public int exitCode;
        public String response = "";
        public String errout = "";
        public String error = "";
        /** the conversation the CLI created ("" if none was seen) */
        public String conversationId = "";

        final AgyProcess proc = new AgyProcess();

        /** Thread-safe: abort the query in flight. */
        public void cancel() {
            proc.cancel();
        }

        public boolean isCancelled() {
            return proc.isCancelled();
        }

        /** "gemini-4-neon, effort medium" */
        public String modelText() {
            return effort.isEmpty() ? model : model + ", effort " + effort;
        }
    }

    //--------------------------------------------------------------------------
    // the agent that holds the system prompt
    //--------------------------------------------------------------------------
    /** FNV-1a 64-bit hash of the UTF-8 text, as 16 lowercase hex digits. */
    static String fnv1a64(String text) {
        long h = 0xcbf29ce484222325L;
        for (byte b : text.getBytes(StandardCharsets.UTF_8)) {
            h ^= b & 0xff;
            h *= 0x100000001b3L;
        }
        return String.format("%016x", h);
    }

    /** "agyrays-<hash of the system prompt>": one agent per distinct system prompt. */
    public static String agentName(String systemPrompt) {
        return "agyrays-" + fnv1a64(systemPrompt);
    }

    /** The agent.md of a system prompt: no tools but finish (it delivers the structured output). */
    static String agentFile(String name, String systemPrompt) {
        return "---\n"
            + "name: " + name + "\n"
            + "description: Agy-Rays Decompiler query agent. It has no tools and answers only with the structured "
            + "output.\n"
            + "tools:\n"
            + "  - finish\n"
            + "subagent: false\n"
            + "mainAgent: true\n"
            + "---\n"
            + systemPrompt;
    }

    /**
     * Write cwd/.agents/agents/NAME/agent.md for 'systemPrompt' unless it is
     * already there with the same content (through a temporary file renamed
     * over it, so a concurrent query never reads half a file). Returns the
     * agent name; throws IOException if the file cannot be written.
     */
    public static String ensureAgent(File cwd, String systemPrompt) throws IOException {
        String name = agentName(systemPrompt);
        byte[] want = agentFile(name, systemPrompt).getBytes(StandardCharsets.UTF_8);
        Path dir = cwd.toPath().resolve(".agents").resolve("agents").resolve(name);
        Path file = dir.resolve("agent.md");
        if (sameContent(file, want)) {
            return name;
        }
        Files.createDirectories(dir);
        Path tmp = Files.createTempFile(dir, "agent", ".tmp");
        try {
            Files.write(tmp, want);
            try {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            }
            catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
            }
        }
        catch (IOException e) {
            // another query may have written the same file in the meantime
            if (!sameContent(file, want)) {
                throw e;
            }
        }
        finally {
            Files.deleteIfExists(tmp);
        }
        return name;
    }

    private static boolean sameContent(Path file, byte[] want) {
        try {
            return Files.isRegularFile(file) && Arrays.equals(Files.readAllBytes(file), want);
        }
        catch (IOException e) {
            return false;
        }
    }

    //--------------------------------------------------------------------------
    // the query
    //--------------------------------------------------------------------------
    /** The command line arguments of a query (without the executable). */
    static List<String> arguments(Job job, String agent) {
        List<String> args = new ArrayList<>(List.of(
            "--input-format", "stream-json",
            "--output-format", "stream-json",
            "--agent", agent,             // the system prompt, no tools but finish
            "--model", job.model));
        if (!job.effort.isEmpty()) {
            args.add("--effort");
            args.add(job.effort);
        }
        args.addAll(List.of(
            "--json-schema", job.schema.isEmpty() ? Prompts.SCHEMA : job.schema,
            "--disable-slash-commands"));
        return args;
    }

    /** The stdin of a query: one stream-json user event, on one line. */
    static String stdinEvent(String prompt) {
        JsonObject message = new JsonObject();
        message.addProperty("content", prompt);
        JsonObject event = new JsonObject();
        event.addProperty("event", "user");
        event.add("message", message);
        return event.toString() + "\n";
    }

    /** Run the query (blocking), filling the output fields of 'job'. */
    public static void run(Job job) {
        String exe = AgyProcess.findExecutable(job.agyPath);
        if (exe == null) {
            job.error = "the Antigravity CLI ('" + job.agyPath + "') was not found. Install it, run 'agy' once "
                + "to sign in, or set its full path in Agy-Rays Decompiler > Settings";
            return;
        }
        // a neutral directory: it holds only the agents of the plugin
        File cwd = AgyProcess.neutralWorkDir();
        if (cwd == null) {
            job.error = "cannot create the working directory " + new File(System.getProperty("java.io.tmpdir"),
                "agyrays");
            return;
        }
        String agent;
        try {
            agent = ensureAgent(cwd, job.systemPrompt.isEmpty() ? Prompts.SYSTEM_PROMPT : job.systemPrompt);
        }
        catch (IOException e) {
            job.error = "cannot write the agent file in " + cwd + ": " + e.getMessage();
            return;
        }
        // the prompt goes through stdin: no command line length limit
        AgyProcess.Result r = job.proc.run(exe, arguments(job, agent), cwd, stdinEvent(job.prompt), job.timeout);
        job.ok = r.ok;
        job.exitCode = r.exitCode;
        job.response = r.out;
        job.errout = r.err;
        if (!r.ok) {
            job.error = r.error.equals("cancelled") ? "cancelled" : "running " + exe + ": " + r.error;
        }
        // also after a failure, a timeout or a cancel: the conversation was created
        job.conversationId = parseEvents(r.out).conversationId;
        if (!job.keepConversations && !job.conversationId.isEmpty()) {
            deleteConversation(exe, cwd, job.conversationId);
        }
    }

    /** agy conversations clean --yes ID (errors only logged in verbose mode). */
    static void deleteConversation(String exe, File cwd, String id) {
        AgyProcess.Result r = new AgyProcess().run(exe, List.of("conversations", "clean", "--yes", id), cwd, "",
            30);
        if (!r.ok || r.exitCode != 0) {
            Log.debug("agy-cli: deleting the conversation %s failed (exit code %d%s): %s", id, r.exitCode,
                r.error.isEmpty() ? "" : ", " + r.error, Text.oneLine(Text.trim(r.err + " " + r.out), 400));
        }
        else {
            Log.debug("agy-cli: conversation %s deleted", id);
        }
    }

    //--------------------------------------------------------------------------
    /** What one query used, as reported by the CLI. */
    public static final class Usage {
        /** the model that answered ("" if not reported) */
        public String modelId = "";
        /** including the cache reads */
        public long inputTokens;
        /** including the thinking tokens */
        public long outputTokens;
        public long thinkingTokens;

        public void add(Usage u) {
            if (!u.modelId.isEmpty()) {
                modelId = u.modelId;
            }
            inputTokens += u.inputTokens;
            outputTokens += u.outputTokens;
            thinkingTokens += u.thinkingTokens;
        }
    }

    /** The answer of the CLI: the model's JSON object or an error. */
    public static final class Answer {
        public JsonObject result;
        public String error = "";
        public final Usage usage = new Usage();

        public boolean ok() {
            return result != null && error.isEmpty();
        }
    }

    /** The answer as text may come wrapped in a ```json fence. */
    static String stripFence(String text) {
        String t = Text.trim(text);
        if (!t.startsWith("```")) {
            return t;
        }
        int nl = t.indexOf('\n');
        int end = t.lastIndexOf("```");
        if (nl < 0 || end <= nl) {
            return t;
        }
        return Text.trim(t.substring(nl + 1, end));
    }

    private static boolean containsAny(String low, String... words) {
        for (String w : words) {
            if (low.contains(w)) {
                return true;
            }
        }
        return false;
    }

    static String errorHint(String text) {
        String low = text.toLowerCase(Locale.ROOT);
        if (containsAny(low, "authentication", "sign in", "signin", "log in", "login", "credentials")) {
            return "\nRun 'agy' once in a terminal and sign in with your Google account.";
        }
        if (containsAny(low, "quota", "rate limit", "resource exhausted", "resource_exhausted", "429",
            "limit reached")) {
            return "\nThe model quota of your Antigravity plan was reached: wait for it to reset (agy /usage) or "
                + "pick another model.";
        }
        if (containsAny(low, "not recognized as a known model", "invalid model")) {
            return "\nRun 'agy models' to list the model ids your account can use.";
        }
        return "";
    }

    /** The numeric value of a member, 0 if missing. */
    static double num(JsonObject j, String key) {
        if (j == null) {
            return 0;
        }
        JsonElement v = j.get(key);
        try {
            return v != null && v.isJsonPrimitive() && v.getAsJsonPrimitive().isNumber() ? v.getAsDouble() : 0;
        }
        catch (NumberFormatException e) {
            return 0;
        }
    }

    /** The text of a member ("" if missing or null); numbers and booleans as text. */
    public static String str(JsonObject j, String key) {
        if (j == null) {
            return "";
        }
        JsonElement v = j.get(key);
        if (v == null || v.isJsonNull()) {
            return "";
        }
        return v.isJsonPrimitive() ? v.getAsString() : v.toString();
    }

    public static JsonObject obj(JsonObject j, String key) {
        JsonElement v = j != null ? j.get(key) : null;
        return v != null && v.isJsonObject() ? v.getAsJsonObject() : null;
    }

    public static JsonArray arr(JsonObject j, String key) {
        JsonElement v = j != null ? j.get(key) : null;
        return v != null && v.isJsonArray() ? v.getAsJsonArray() : null;
    }

    public static boolean bool(JsonObject j, String key) {
        JsonElement v = j != null ? j.get(key) : null;
        return v != null && v.isJsonPrimitive() && v.getAsJsonPrimitive().isBoolean() && v.getAsBoolean();
    }

    /** The strings of an array member (other items as their JSON text). */
    public static List<String> strList(JsonObject j, String key) {
        List<String> out = new ArrayList<>();
        JsonArray a = arr(j, key);
        if (a != null) {
            for (JsonElement x : a) {
                out.add(x.isJsonPrimitive() ? x.getAsString() : x.toString());
            }
        }
        return out;
    }

    /** null if 'text' is not a JSON object. */
    public static JsonObject parseObject(String text) {
        try {
            JsonElement e = JsonParser.parseString(text);
            return e.isJsonObject() ? e.getAsJsonObject() : null;
        }
        catch (RuntimeException e) {
            return null;
        }
    }

    /** What the stream-json events of a query say. */
    static final class Events {
        /** the model of the init event ("" if none) */
        String model = "";
        /** the first conversation id seen ("" if none) */
        String conversationId = "";
        /** the init event and the last result event, as printed (for the log) */
        String initLine = "";
        String resultLine = "";
        /** the 'result' member of the last result event, null if none */
        JsonObject result;
    }

    /** Parse the NDJSON output of the CLI, one event per line. */
    static Events parseEvents(String stdout) {
        Events ev = new Events();
        for (String line : Text.splitLines(stdout)) {
            String t = Text.trim(line);
            if (!t.startsWith("{")) {
                continue;
            }
            JsonObject o = parseObject(t);
            if (o == null) {
                continue;
            }
            String event = str(o, "event");
            if (ev.conversationId.isEmpty()) {
                ev.conversationId = str(o, "conversation_id");
            }
            if (event.equals("init")) {
                ev.initLine = t;
                String m = str(obj(o, "init"), "model");
                if (!m.isEmpty()) {
                    ev.model = m;
                }
            }
            else if (event.equals("result")) {
                ev.resultLine = t;
                ev.result = obj(o, "result");
                if (ev.result == null) {
                    ev.result = new JsonObject();
                }
                if (ev.conversationId.isEmpty()) {
                    ev.conversationId = str(ev.result, "conversation_id");
                }
            }
        }
        return ev;
    }

    /** Tokens and the model that answered. */
    static void readUsage(Events ev, Job job, Usage u) {
        u.modelId = !ev.model.isEmpty() ? ev.model : job.model;
        JsonObject usage = obj(ev.result, "usage");
        u.inputTokens = (long) num(usage, "input_tokens");
        u.outputTokens = (long) num(usage, "output_tokens");
        u.thinkingTokens = (long) num(usage, "thinking_tokens");
    }

    private static String cut(String s, int max) {
        return s.length() > max ? s.substring(0, max) : s;
    }

    /** The model's answer as a JSON object, once the job ran (job.ok). */
    public static Answer extractResult(Job job) {
        Answer a = new Answer();
        String stdout = Text.trim(job.response);
        String stderr = Text.trim(job.errout);
        Events ev = parseEvents(stdout);
        if (Settings.get().verbose) {
            if (!stderr.isEmpty()) {
                Log.debugText("agy-cli stderr:", stderr);
            }
            if (!ev.initLine.isEmpty()) {
                Log.debugText("agy-cli init event:", ev.initLine);
            }
            if (!ev.resultLine.isEmpty()) {
                Log.debugText("agy-cli result event:", ev.resultLine);
            }
        }
        if (ev.result == null) {
            String details = !stderr.isEmpty() ? stderr : stdout;
            if (details.isEmpty()) {
                details = "(no output)";
            }
            a.error = String.format("the Antigravity CLI exited with code %d without a result:\n%s%s",
                job.exitCode, cut(details, 2000), errorHint(details));
            return a;
        }
        JsonObject res = ev.result;
        readUsage(ev, job, a.usage);
        String status = str(res, "status");
        if (Settings.get().verbose) {
            Log.debug("agy-cli: %s, model %s, %s turn(s), %s s, tokens in %d (cache read %s) / out %d "
                    + "(thinking %d), conversation %s", status, a.usage.modelId, str(res, "num_turns"),
                str(res, "duration_seconds"), a.usage.inputTokens, str(obj(res, "usage"), "cache_read_tokens"),
                a.usage.outputTokens, a.usage.thinkingTokens, ev.conversationId);
        }

        if (!status.equals("SUCCESS") || job.exitCode != 0) {
            String msg = str(res, "error");
            if (msg.isEmpty()) {
                msg = !stderr.isEmpty() ? stderr : "(no error message)";
            }
            a.error = String.format("the Antigravity CLI reported an error (exit code %d, status %s): %s%s",
                job.exitCode, status.isEmpty() ? "none" : status, cut(msg, 2000), errorHint(msg));
            return a;
        }

        // with --json-schema the validated object comes in structured_output
        JsonObject so = obj(res, "structured_output");
        if (so != null) {
            a.result = so;
            Log.debugText("model answer:", so.toString());
            return a;
        }
        // fall back to the text answer
        String t = stripFence(str(res, "response"));
        Log.debugText("model answer:", t);
        a.result = parseObject(t);
        if (a.result == null) {
            a.error = "error unpacking response (not a JSON object)\n" + cut(t, 2000);
        }
        return a;
    }

    //--------------------------------------------------------------------------
    // the decoded answer
    //--------------------------------------------------------------------------
    public record Uncertain(String address, String reason) {
    }

    public record NeedMore(String what, String target, String reason) {
    }

    public static final class DecompResult {
        /** header comment, plain text */
        public String summary = "";
        public String prototype = "";
        public String code = "";
        public final List<Uncertain> uncertain = new ArrayList<>();
        public final List<NeedMore> needMore = new ArrayList<>();
    }

    /** The answer of a decompilation; throws IllegalArgumentException with a readable message. */
    public static DecompResult decodeResult(JsonObject j) {
        if (j == null) {
            throw new IllegalArgumentException("the answer is not an object");
        }
        DecompResult out = new DecompResult();
        out.summary = Text.trim(str(j, "summary"));
        out.prototype = Text.trim(str(j, "prototype"));
        // normalize the line ends
        out.code = str(j, "code").replace("\r", "");
        if (Text.trim(out.code).isEmpty()) {
            throw new IllegalArgumentException("the answer has no code");
        }
        JsonArray u = arr(j, "uncertain");
        if (u != null) {
            for (JsonElement x : u) {
                if (x.isJsonObject()) {
                    JsonObject o = x.getAsJsonObject();
                    out.uncertain.add(new Uncertain(Text.trim(str(o, "address")), Text.trim(str(o, "reason"))));
                }
            }
        }
        JsonArray n = arr(j, "need_more");
        if (n != null) {
            for (JsonElement x : n) {
                if (x.isJsonObject() && !Text.trim(str(x.getAsJsonObject(), "target")).isEmpty()) {
                    JsonObject o = x.getAsJsonObject();
                    out.needMore.add(new NeedMore(Text.trim(str(o, "what")), Text.trim(str(o, "target")),
                        Text.trim(str(o, "reason"))));
                }
            }
        }
        return out;
    }
}
