package org.agyrays.ghidra.program;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.CancelledListener;
import ghidra.util.task.TaskMonitor;
import org.agyrays.ghidra.core.Backend;
import org.agyrays.ghidra.core.Log;
import org.agyrays.ghidra.core.Models;
import org.agyrays.ghidra.core.Settings;
import org.agyrays.ghidra.core.Text;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * One decompilation, possibly over several need_more rounds. run() blocks: the plugin calls it from
 * a Ghidra task, whose monitor (or cancel()) stops the query.
 */
public final class Decompilation {

    /** need_more rounds per decompilation */
    public static final int MAX_ROUNDS = 2;

    /** What the view shows while the query runs and when it is over. */
    public interface Listener {
        void status(Program program, Address entry, List<String> lines);

        void result(Program program, Address entry, Cache.Entry entry2, Cache.State state);
    }

    public final Program program;
    public final Address entry;
    public final String funcName;
    public final String model;
    /** "" = the CLI default */
    public final String effort;
    /** Settings.CONTEXT_...: what the context gives of the function */
    public final String context;
    private final Listener listener;

    private int round;
    /** Collected.ghidraNote of the context */
    private String contextNote = "";
    private String basePrompt = "";
    private final StringBuilder requested = new StringBuilder();
    private final Set<String> seen = new HashSet<>();
    private final List<String> ignored = new ArrayList<>();
    private final Backend.Usage usage = new Backend.Usage();
    private volatile Backend.Job job;
    private volatile boolean cancelled;
    private long startedMs;

    public Decompilation(Function f, String model, Listener listener) {
        this(f, model, Settings.get().context, listener);
    }

    /** With another context mode than the one of the settings. */
    public Decompilation(Function f, String model, String context, Listener listener) {
        this.program = f.getProgram();
        this.entry = f.getEntryPoint();
        this.funcName = Names.functionName(f);
        this.model = model;
        this.effort = Models.effectiveEffort(model, Settings.get().effort);
        this.context = Settings.contextOf(context);
        this.listener = listener;
    }

    /** "gemini-4-neon, effort medium" (and the context when it is not the listing alone) */
    public String modelText() {
        String s = effort.isEmpty() ? model : model + ", effort " + effort;
        if (!context.equals(Settings.CONTEXT_LISTING)) {
            s += ", " + Settings.contextLabel(context);
        }
        return s;
    }

    public boolean isCancelled() {
        return cancelled;
    }

    /** Thread-safe: stop the query, no more rounds. */
    public void cancel() {
        cancelled = true;
        Backend.Job j = job;
        if (j != null) {
            j.cancel();
        }
    }

    private Function function() {
        return program.getFunctionManager().getFunctionAt(entry);
    }

    private void status(String... lines) {
        listener.status(program, entry, List.of(lines));
    }

    /** Collect, query (with the need_more rounds), validate, cache and show. */
    public void run(TaskMonitor monitor) {
        CancelledListener cl = this::cancel;
        monitor.addCancelledListener(cl);
        try {
            runRounds(monitor);
        }
        catch (CancelledException e) {
            cancelled = true;
            status("Agy-Rays Decompiler: the decompilation of " + funcName + " was cancelled.",
                "Agy-Rays Decompiler > Regenerate tries again.");
        }
        catch (Exception e) {
            Log.error("decompiling %s failed: %s", funcName, e);
            status("Agy-Rays Decompiler: decompiling " + funcName + " failed:", String.valueOf(e),
                "Agy-Rays Decompiler > Regenerate tries again.");
        }
        finally {
            monitor.removeCancelledListener(cl);
        }
    }

    private void runRounds(TaskMonitor monitor) throws CancelledException {
        Function f = function();
        if (f == null) {
            status("Agy-Rays Decompiler: " + Names.hex(entry) + " is not a function.");
            return;
        }
        monitor.setMessage("Agy-Rays Decompiler: collecting the context of " + funcName);
        Collector collector = new Collector(program, monitor).context(context);
        Collector.Collected col = collector.collect(f, 0);
        if (!col.error.isEmpty()) {
            Log.error("%s", col.error);
            status("Agy-Rays Decompiler: " + col.error + ".");
            return;
        }
        Log.debugText("input:", col.text);
        basePrompt = col.text;
        contextNote = col.ghidraNote;
        startedMs = System.currentTimeMillis();
        Log.info("decompiling %s (%d instructions, %d chars of context) with %s...", funcName, col.ninsns,
            col.text.length(), modelText());

        Settings s = Settings.get();
        for (; ; ) {
            if (cancelled) {
                throw new CancelledException();
            }
            Backend.Job j = newJob();
            job = j;
            List<String> st = new ArrayList<>();
            st.add("Agy-Rays Decompiler: decompiling " + funcName + " with " + modelText() + "...");
            if (round > 0) {
                st.add(String.format("Asking for more context (round %d/%d).", round, MAX_ROUNDS));
            }
            st.add("It can take a while (it depends on the size of the function, the connection and the model's own "
                + "processing). Cancel in the task monitor (or Agy-Rays Decompiler > Cancel) stops it.");
            listener.status(program, entry, st);
            monitor.setMessage(Models.displayName(model) + " is decompiling " + funcName + " (" + modelText() + ")"
                + (round > 0 ? String.format(", round %d/%d", round, MAX_ROUNDS) : ""));
            Backend.run(j);
            if (cancelled || monitor.isCancelled()) {
                throw new CancelledException();
            }

            String err = "";
            Backend.DecompResult res = null;
            Backend.Answer ans;
            if (!j.ok) {
                err = j.error;
            }
            else {
                ans = Backend.extractResult(j);
                usage.add(ans.usage);
                if (!ans.ok()) {
                    err = ans.error;
                }
                else {
                    try {
                        res = Backend.decodeResult(ans.result);
                    }
                    catch (IllegalArgumentException e) {
                        err = "error unpacking the answer (" + e.getMessage() + ")";
                    }
                }
            }
            if (!err.isEmpty()) {
                Log.error("decompiling %s with '%s' failed: %s", funcName, model, err);
                List<String> lines = new ArrayList<>();
                lines.add("Agy-Rays Decompiler: decompiling " + funcName + " with " + modelText() + " failed:");
                lines.addAll(Text.splitLines(err));
                lines.add("Agy-Rays Decompiler > Regenerate tries again.");
                listener.status(program, entry, lines);
                return;
            }
            f = function();
            if (f == null) {
                Log.error("%s is no longer a function: the answer is dropped", Names.hex(entry));
                return;
            }
            Log.debug("%s round %d: %d uncertain, %d context request(s)", funcName, round, res.uncertain.size(),
                res.needMore.size());
            for (Backend.NeedMore n : res.needMore) {
                Log.debug("  need_more %s %s: %s", n.what(), n.target(), n.reason());
            }

            List<String> missing = new ArrayList<>();
            if (!res.needMore.isEmpty()) {
                if (round < MAX_ROUNDS) {
                    int before = ignored.size();
                    String extra = collector.collectRequested(res.needMore, seen, s.budget / 2, ignored);
                    if (!extra.isEmpty()) {
                        round++;
                        requested.append(extra);
                        Log.info("%s: the model asked for more context (round %d/%d)", funcName, round, MAX_ROUNDS);
                        continue;
                    }
                    missing.addAll(ignored.subList(before, ignored.size()));
                }
                else {
                    for (Backend.NeedMore n : res.needMore) {
                        missing.add(n.what() + " " + n.target() + ": " + n.reason() + " (no rounds left)");
                    }
                }
            }
            finish(f, res, missing, monitor);
            return;
        }
    }

    private Backend.Job newJob() {
        Settings s = Settings.get();
        Backend.Job j = new Backend.Job();
        j.model = model;
        j.effort = effort;
        j.agyPath = s.agyPath;
        j.keepConversations = s.keepConversations;
        j.timeout = s.timeout;
        StringBuilder prompt = new StringBuilder(basePrompt);
        if (requested.length() > 0) {
            prompt.append("== Requested context ==\n").append(requested);
        }
        if (!ignored.isEmpty()) {
            prompt.append("== Requests that could not be served ==\n");
            for (String i : ignored) {
                prompt.append("  ").append(i).append('\n');
            }
        }
        if (round > 0) {
            prompt.append(String.format("\nThis is round %d of %d: ", round, MAX_ROUNDS));
            prompt.append(round >= MAX_ROUNDS
                ? "no more context can be requested, give your final answer with need_more empty.\n"
                : "ask for more context only if it is really needed.\n");
            Log.debugText("requested context (round " + round + "):", requested.toString());
        }
        j.prompt = prompt.toString();
        return j;
    }

    private void finish(Function f, Backend.DecompResult res, List<String> missing, TaskMonitor monitor)
        throws CancelledException {
        Cache.Entry e = new Cache.Entry();
        e.bytesHash = Cache.bytesHash(f);
        e.namesHash = Cache.namesHash(f);
        e.model = model;
        e.effort = effort;
        e.modelId = usage.modelId;
        e.date = Text.now();
        e.inputTokens = usage.inputTokens;
        e.outputTokens = usage.outputTokens;
        e.thinkingTokens = usage.thinkingTokens;
        e.summary = res.summary;
        e.prototype = res.prototype;
        e.code = res.code;
        e.uncertain.addAll(res.uncertain);
        e.warnings.addAll(Validator.validate(f, res, monitor));
        e.missing.addAll(missing);
        e.rounds = round;
        e.context = context;
        e.contextNote = contextNote;
        Cache.save(f, e);
        double secs = (System.currentTimeMillis() - startedMs) / 1000.0;
        Log.info("%s decompiled by %s in %.1f s (%d extra round(s), %d warning(s), %d uncertain, "
                + "%d in / %d out tokens, %d thinking)", funcName, e.modelUsed(), secs, round,
            e.warnings.size(), e.uncertain.size(), e.inputTokens, e.outputTokens, e.thinkingTokens);
        for (String w : e.warnings) {
            Log.info("  warning: %s", w);
        }
        listener.result(program, entry, e, Cache.State.VALID);
    }
}
