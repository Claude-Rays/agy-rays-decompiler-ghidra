package org.agyrays.ghidra.program;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.util.PropertyMapManager;
import ghidra.program.model.util.StringPropertyMap;
import org.agyrays.ghidra.core.Backend;
import org.agyrays.ghidra.core.Log;
import org.agyrays.ghidra.core.Settings;
import org.agyrays.ghidra.core.Text;

import java.util.ArrayList;
import java.util.List;

/**
 * Results cached in the program: a string property map of the program, keyed by the entry point of the function, so
 * the cache is saved with the program. The hash of the function bytes decides if a result is still valid; the hash of
 * the callee names only marks it stale.
 */
public final class Cache {

    static final String MAP_NAME = "Agy-Rays Decompiler";
    static final String DIFF_MAP_NAME = "Agy-Rays Decompiler diff";
    private static final int CACHE_VERSION = 1;

    private Cache() {
    }

    public static final class Entry {
        public String bytesHash = "";
        public String namesHash = "";
        /** as asked: an alias or an id */
        public String model = "";
        /** the model that answered ("" if unknown) */
        public String modelId = "";
        /** "" = the CLI default */
        public String effort = "";
        public String date = "";
        /** all rounds */
        public long inputTokens;
        /** including the thinking tokens */
        public long outputTokens;
        public long thinkingTokens;
        public String summary = "";
        public String prototype = "";
        public String code = "";
        public final List<Backend.Uncertain> uncertain = new ArrayList<>();
        /** validation */
        public final List<String> warnings = new ArrayList<>();
        /** need_more left unanswered */
        public final List<String> missing = new ArrayList<>();
        /** need_more rounds served */
        public int rounds;
        /** the context mode (Settings.CONTEXT_...) the result was made from */
        public String context = Settings.CONTEXT_LISTING;
        /** why the C of Ghidra's decompiler was not sent although the mode asks for it ("" if it was) */
        public String contextNote = "";

        /** "gemini-4-neon -> gemini-4-neon-high, effort high" */
        public String modelUsed() {
            String s = model;
            if (!modelId.isEmpty() && !modelId.equals(model)) {
                s += " -> " + modelId;
            }
            if (!effort.isEmpty()) {
                s += ", effort " + effort;
            }
            return s;
        }
    }

    public enum State {
        /** nothing cached (or the bytes changed: dropped) */
        NONE,
        VALID,
        /** the callee names changed */
        STALE,
    }

    //--------------------------------------------------------------------------
    /** FNV-1a of the chunks of the function: their bounds and bytes. */
    public static String bytesHash(Function f) {
        Text.Fnv h = new Text.Fnv();
        Program program = f.getProgram();
        for (AddressRange r : f.getBody()) {
            h.addLong(r.getMinAddress().getOffset());
            h.addLong(r.getMaxAddress().getOffset() + 1);
            long len = r.getLength();
            if (len > 0 && len < (1 << 24)) {
                byte[] buf = new byte[(int) len];
                try {
                    int got = program.getMemory().getBytes(r.getMinAddress(), buf);
                    h.add(buf, 0, Math.max(got, 0));
                }
                catch (Exception e) {
                    // unreadable bytes: only the bounds count
                }
            }
        }
        return h.toString();
    }

    public static String namesHash(Function f) {
        Text.Fnv h = new Text.Fnv();
        for (Address a : Collector.functionCallees(f)) {
            Function g = Names.functionAt(f.getProgram(), a);
            h.add(g != null ? Names.functionName(g) : Names.nameAt(f.getProgram(), a));
        }
        return h.toString();
    }

    //--------------------------------------------------------------------------
    static StringPropertyMap map(Program program, String name, boolean create) {
        PropertyMapManager pm = program.getUsrPropertyManager();
        StringPropertyMap m = pm.getStringPropertyMap(name);
        if (m == null && create) {
            try {
                m = pm.createStringPropertyMap(name);
            }
            catch (Exception e) {
                m = pm.getStringPropertyMap(name);
            }
        }
        return m;
    }

    /** Run 'body' in a transaction of the program (the writes of the cache). */
    static void write(Program program, String what, Runnable body) {
        int tx = program.startTransaction(what);
        boolean ok = false;
        try {
            body.run();
            ok = true;
        }
        finally {
            program.endTransaction(tx, ok);
        }
    }

    static String getString(Program program, String mapName, Address a) {
        StringPropertyMap m = map(program, mapName, false);
        return m != null ? m.getString(a) : null;
    }

    static void putString(Program program, String mapName, Address a, String text, String what) {
        write(program, what, () -> {
            StringPropertyMap m = map(program, mapName, true);
            if (m != null) {
                m.add(a, text);
            }
        });
    }

    static void removeString(Program program, String mapName, Address a) {
        StringPropertyMap m = map(program, mapName, false);
        if (m != null && m.getString(a) != null) {
            write(program, "Agy-Rays Decompiler: drop cached result", () -> m.remove(a));
        }
    }

    //--------------------------------------------------------------------------
    static JsonArray strArray(List<String> v) {
        JsonArray a = new JsonArray();
        for (String s : v) {
            a.add(s);
        }
        return a;
    }

    /** The cached result of 'f' (into 'out'). */
    public static State load(Function f, Entry out) {
        Program program = f.getProgram();
        Address ea = f.getEntryPoint();
        String text = getString(program, MAP_NAME, ea);
        if (text == null || text.isEmpty()) {
            return State.NONE;
        }
        JsonObject j = Backend.parseObject(text);
        if (j == null) {
            Log.error("the cached result of %s cannot be read: dropped", Names.hex(ea));
            delete(f);
            return State.NONE;
        }
        Entry e = out;
        e.bytesHash = Backend.str(j, "bytes_hash");
        e.namesHash = Backend.str(j, "names_hash");
        e.model = Backend.str(j, "model");
        e.modelId = Backend.str(j, "model_id");
        e.effort = Backend.str(j, "effort");
        e.date = Backend.str(j, "date");
        e.inputTokens = (long) parseDouble(Backend.str(j, "input_tokens"));
        e.outputTokens = (long) parseDouble(Backend.str(j, "output_tokens"));
        e.thinkingTokens = (long) parseDouble(Backend.str(j, "thinking_tokens"));
        e.summary = Backend.str(j, "summary");
        e.prototype = Backend.str(j, "prototype");
        e.code = Backend.str(j, "code");
        e.rounds = (int) parseDouble(Backend.str(j, "rounds"));
        // results of the versions without the setting were made from the listing
        e.context = Settings.contextOf(Backend.str(j, "context"));
        e.contextNote = Backend.str(j, "context_note");
        e.uncertain.clear();
        JsonArray u = Backend.arr(j, "uncertain");
        if (u != null) {
            for (JsonElement x : u) {
                if (x.isJsonObject()) {
                    e.uncertain.add(new Backend.Uncertain(Backend.str(x.getAsJsonObject(), "address"),
                        Backend.str(x.getAsJsonObject(), "reason")));
                }
            }
        }
        e.warnings.clear();
        e.warnings.addAll(Backend.strList(j, "warnings"));
        e.missing.clear();
        e.missing.addAll(Backend.strList(j, "missing"));

        if (!e.bytesHash.equals(bytesHash(f))) {
            Log.info("the bytes of %s changed since it was decompiled: the cached result is dropped", Names.hex(ea));
            delete(f);
            return State.NONE;
        }
        return e.namesHash.equals(namesHash(f)) ? State.VALID : State.STALE;
    }

    private static double parseDouble(String s) {
        try {
            return s.isEmpty() ? 0 : Double.parseDouble(s);
        }
        catch (NumberFormatException e) {
            return 0;
        }
    }

    public static void save(Function f, Entry e) {
        JsonObject j = new JsonObject();
        j.addProperty("version", CACHE_VERSION);
        j.addProperty("bytes_hash", e.bytesHash);
        j.addProperty("names_hash", e.namesHash);
        j.addProperty("model", e.model);
        j.addProperty("model_id", e.modelId);
        j.addProperty("effort", e.effort);
        j.addProperty("date", e.date);
        j.addProperty("rounds", Integer.toString(e.rounds));
        j.addProperty("context", e.context);
        j.addProperty("context_note", e.contextNote);
        j.addProperty("input_tokens", Long.toString(e.inputTokens));
        j.addProperty("output_tokens", Long.toString(e.outputTokens));
        j.addProperty("thinking_tokens", Long.toString(e.thinkingTokens));
        j.addProperty("summary", e.summary);
        j.addProperty("prototype", e.prototype);
        j.addProperty("code", e.code);
        JsonArray u = new JsonArray();
        for (Backend.Uncertain x : e.uncertain) {
            JsonObject o = new JsonObject();
            o.addProperty("address", x.address());
            o.addProperty("reason", x.reason());
            u.add(o);
        }
        j.add("uncertain", u);
        j.add("warnings", strArray(e.warnings));
        j.add("missing", strArray(e.missing));
        try {
            putString(f.getProgram(), MAP_NAME, f.getEntryPoint(), j.toString(),
                "Agy-Rays Decompiler: cache result");
        }
        catch (Exception ex) {
            Log.error("could not save the result of %s in the program: %s", Names.hex(f.getEntryPoint()),
                ex.getMessage());
        }
    }

    public static void delete(Function f) {
        try {
            removeString(f.getProgram(), MAP_NAME, f.getEntryPoint());
        }
        catch (Exception e) {
            Log.error("could not drop the cached result of %s: %s", Names.hex(f.getEntryPoint()), e.getMessage());
        }
    }

    //--------------------------------------------------------------------------
    // the diff of two versions: one entry per function of the open program
    //--------------------------------------------------------------------------
    /** The cached response, null if none for this pair, orientation and bytes of A. */
    public static JsonObject loadDiff(Function f, String aHash, String bKey, boolean aIsNew) {
        String text = getString(f.getProgram(), DIFF_MAP_NAME, f.getEntryPoint());
        JsonObject j = text != null ? Backend.parseObject(text) : null;
        JsonObject r = Backend.obj(j, "response");
        // another pair, another orientation, or the bytes of A changed
        if (r == null || !Backend.str(j, "a_bytes_hash").equals(aHash) || !Backend.str(j, "b_key").equals(bKey)
            || Backend.bool(j, "a_is_new") != aIsNew) {
            return null;
        }
        return r;
    }

    public static void saveDiff(Function f, String aHash, String bKey, boolean aIsNew, JsonObject response) {
        JsonObject j = new JsonObject();
        j.addProperty("version", CACHE_VERSION);
        j.addProperty("a_bytes_hash", aHash);
        j.addProperty("b_key", bKey);
        j.addProperty("a_is_new", aIsNew);
        j.add("response", response);
        try {
            putString(f.getProgram(), DIFF_MAP_NAME, f.getEntryPoint(), j.toString(), "Agy-Rays Decompiler: cache diff");
        }
        catch (Exception ex) {
            Log.error("could not save the diff of %s in the program: %s", Names.hex(f.getEntryPoint()), ex.getMessage());
        }
    }
}
