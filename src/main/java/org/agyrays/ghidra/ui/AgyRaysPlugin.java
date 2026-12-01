package org.agyrays.ghidra.ui;

import docking.ActionContext;
import docking.action.DockingAction;
import docking.action.KeyBindingData;
import docking.action.MenuData;
import docking.widgets.OptionDialog;
import ghidra.app.context.ProgramLocationActionContext;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.app.services.ConsoleService;
import ghidra.app.services.GoToService;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.framework.preferences.Preferences;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramUserData;
import ghidra.program.util.ProgramLocation;
import ghidra.util.Msg;
import ghidra.util.Swing;
import ghidra.util.task.Task;
import ghidra.util.task.TaskLauncher;
import ghidra.util.task.TaskMonitor;
import org.agyrays.ghidra.api.AgyRaysService;
import org.agyrays.ghidra.core.Log;
import org.agyrays.ghidra.core.Models;
import org.agyrays.ghidra.core.Settings;
import org.agyrays.ghidra.core.Text;
import org.agyrays.ghidra.program.Cache;
import org.agyrays.ghidra.program.Collector;
import org.agyrays.ghidra.program.Decompilation;
import org.agyrays.ghidra.program.Names;
import org.agyrays.ghidra.program.PairDiff;

import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Agy-Rays Decompiler for Ghidra: decompile the current function
 * with a model of the Antigravity CLI from its disassembly and Ghidra's C. The context is collected and the query
 * runs in a Ghidra task (its dialog has Cancel); the answer is validated,
 * cached in the program and shown in a view per function.
 */
@PluginInfo(
    status = PluginStatus.RELEASED,
    packageName = "Agy-Rays Decompiler",
    category = PluginCategoryNames.ANALYSIS,
    shortDescription = "Decompile a function with the Antigravity CLI from its disassembly and Ghidra's C",
    description = "Agy-Rays Decompiler for Ghidra " + AgyRaysPlugin.VERSION + ": decompiles the current function with "
        + "a model of the Antigravity CLI (Gemini, Claude...) working from the disassembly and the C of Ghidra's "
        + "decompiler, validates the answer against the listing and caches it in the program. Also provides the API "
        + "used by Diaphora-ng to diff the pseudo-code of two versions of a function.",
    servicesRequired = {},
    servicesProvided = {AgyRaysService.class}
)
public class AgyRaysPlugin extends ProgramPlugin implements AgyRaysService {

    public static final String VERSION = "0.1.0-beta";
    private static final String AUTHOR = "ClaudeMonkey";
    private static final String REPO = "Claude-Rays/agy-rays-decompiler-ghidra";
    private static final String MENU = "Agy-Rays Decompiler";
    private static final String GROUP = "AgyRays";
    private static final String OPEN_VIEWS = "agyrays.open_views";

    private static final String[] LOGO_LINES = {
        "+----------------------------------------------------------------------+",
        "|  Agy-Rays Decompiler for Ghidra - Antigravity + listing + Ghidra's C |",
        "+----------------------------------------------------------------------+",
    };

    /** The open views, per program and function. */
    private final Map<Program, Map<Address, CodeProvider>> views = new HashMap<>();
    /** The decompilations in progress, per program and function. */
    private final Map<Program, Map<Address, Decompilation>> requests = new HashMap<>();
    private final List<DockingAction> modelActions = new ArrayList<>();

    public AgyRaysPlugin(PluginTool tool) {
        super(tool);
    }

    @Override
    protected void init() {
        super.init();
        Settings.get().load(Preferences::getProperty);
        Log.setSinks(this::consoleInfo, this::consoleError);
        for (String line : LOGO_LINES) {
            Log.raw(line);
        }
        Log.raw(String.format("Agy-Rays Decompiler for Ghidra %s by %s (%s)", VERSION, AUTHOR, REPO));
        Settings s = Settings.get();
        Log.info("version %s loaded, default model: %s, models: %s, agy: %s", VERSION, s.defaultModel,
            s.modelsStr(), s.agyPath);
        Log.info("disclaimer: treat the output of this plugin as a hypothesis, not as the truth, "
            + "especially on hostile binaries");
        createActions();
    }

    @Override
    protected void dispose() {
        for (Map<Address, Decompilation> m : requests.values()) {
            for (Decompilation d : m.values()) {
                d.cancel();
            }
        }
        requests.clear();
        for (Map<Address, CodeProvider> m : views.values()) {
            for (CodeProvider v : m.values()) {
                tool.removeComponentProvider(v);
            }
        }
        views.clear();
        Log.setSinks(null, null);
        super.dispose();
    }

    private void consoleInfo(String msg) {
        ConsoleService c = tool.getService(ConsoleService.class);
        if (c != null) {
            c.println(msg);
        }
        Msg.info(this, msg);
    }

    private void consoleError(String msg) {
        ConsoleService c = tool.getService(ConsoleService.class);
        if (c != null) {
            c.printlnError(msg);
        }
        Msg.error(this, msg);
    }

    //--------------------------------------------------------------------------
    // actions
    //--------------------------------------------------------------------------
    private interface Body {
        void run(ActionContext context);
    }

    /** A popup action of the code views (listing, decompiler) and / or of our views. */
    private final class PopupAction extends DockingAction {
        private final boolean inCode;
        private final boolean inView;
        private final Body body;

        PopupAction(String name, String[] path, String description, boolean inCode, boolean inView, Body body) {
            super(name.replace('.', '_'), AgyRaysPlugin.this.getName());
            this.inCode = inCode;
            this.inView = inView;
            this.body = body;
            setPopupMenuData(new MenuData(path, null, GROUP));
            setDescription(description);
        }

        @Override
        public boolean isValidContext(ActionContext context) {
            return (inView && context instanceof CodeProvider.Context)
                || (inCode && context instanceof ProgramLocationActionContext);
        }

        @Override
        public boolean isAddToPopup(ActionContext context) {
            return isValidContext(context);
        }

        @Override
        public void actionPerformed(ActionContext context) {
            try {
                body.run(context);
            }
            catch (Exception e) {
                Msg.showError(AgyRaysPlugin.this, null, MENU, "Agy-Rays Decompiler error: " + e.getMessage(), e);
            }
        }
    }

    private void addMainMenu(String name, String description, Body body, KeyBindingData keys) {
        // the popup actions have the same texts: another action name
        DockingAction a = new DockingAction("Main menu " + name, getName()) {
            @Override
            public void actionPerformed(ActionContext context) {
                try {
                    body.run(context);
                }
                catch (Exception e) {
                    Msg.showError(AgyRaysPlugin.this, null, MENU, "Agy-Rays Decompiler error: " + e.getMessage(), e);
                }
            }
        };
        a.setMenuBarData(new MenuData(new String[]{MENU, name}, null, GROUP));
        a.setDescription(description);
        if (keys != null) {
            a.setKeyBindingData(keys);
        }
        tool.addAction(a);
    }

    private static String[] path(String... items) {
        String[] out = new String[items.length + 1];
        out[0] = MENU;
        System.arraycopy(items, 0, out, 1, items.length);
        return out;
    }

    private void createActions() {
        Settings s = Settings.get();
        PopupAction decompile = new PopupAction("Decompile", path("Decompile"),
            "Decompile the current function with the default model (" + s.defaultModel + "), or show its cached result",
            true, false, ctx -> decompile(targetFunction(ctx), Settings.get().defaultModel, true));
        decompile.setKeyBindingData(new KeyBindingData(KeyEvent.VK_F5, InputEvent.CTRL_DOWN_MASK
            | InputEvent.ALT_DOWN_MASK));
        tool.addAction(decompile);
        tool.addAction(new PopupAction("Regenerate", path("Regenerate"),
            "Decompile this function again with the default model, ignoring (and replacing) its cached result",
            false, true, ctx -> decompile(targetFunction(ctx), Settings.get().defaultModel, false)));
        for (String c : Settings.CONTEXTS) {
            String label = Settings.contextLabel(c);
            tool.addAction(new PopupAction("Decompile with context " + c, path("Decompile with context", label),
                "Decompile the current function with the default model from: " + label + ", ignoring the cached result",
                true, true, ctx -> decompile(targetFunction(ctx), Settings.get().defaultModel, c, false)));
        }
        tool.addAction(new PopupAction("Apply summary as function comment", path("Apply summary as function comment"),
            "Write the summary of the result as the function comment in the program", false, true,
            ctx -> applyComment(targetFunction(ctx))));
        tool.addAction(new PopupAction("Copy code", path("Copy code"),
            "Copy the C code to the clipboard", false, true, this::copyCode));
        tool.addAction(new PopupAction("Cancel", path("Cancel"),
            "Cancel the decompilation in progress for this function", true, true,
            ctx -> cancel(targetFunction(ctx))));
        tool.addAction(new PopupAction("Show collected context", path("Show collected context"),
            "Print the context that would be sent for the current function to the console (nothing is sent)",
            true, false, ctx -> showContext(targetFunction(ctx))));
        tool.addAction(new PopupAction("Settings", path("Settings"),
            "Antigravity CLI path, models, effort, timeout, limits, conversations and verbose logging",
            true, true, ctx -> editSettings()));

        addMainMenu("Decompile the current function", "Decompile the function at the cursor with the default model",
            ctx -> decompile(currentFunction(), Settings.get().defaultModel, true), null);
        addMainMenu("Show collected context", "Print the context that would be sent for the current function",
            ctx -> showContext(currentFunction()), null);
        addMainMenu("Settings",
            "Antigravity CLI path, models, effort, timeout, limits, conversations and verbose logging",
            ctx -> editSettings(), null);
        createModelActions();
    }

    /** The other models: decompile again with a stronger (or cheaper) model. */
    private void createModelActions() {
        for (DockingAction a : modelActions) {
            tool.removeAction(a);
        }
        modelActions.clear();
        Settings s = Settings.get();
        for (String m : s.menuModels()) {
            if (m.equals(s.defaultModel)) {
                continue;
            }
            String label = Models.menuLabel(m);
            String desc = m + " (" + Models.description(m) + ")";
            PopupAction other = new PopupAction("Other model " + m, path("Other model", label),
                "Decompile the current function with " + desc + ", ignoring the cached result", true, false,
                ctx -> decompile(targetFunction(ctx), m, false));
            PopupAction regen = new PopupAction("Regenerate with other model " + m,
                path("Regenerate with other model", label),
                "Decompile this function again with " + desc + ", ignoring its cached result", false, true,
                ctx -> decompile(targetFunction(ctx), m, false));
            modelActions.add(other);
            modelActions.add(regen);
            tool.addAction(other);
            tool.addAction(regen);
        }
    }

    private Function currentFunction() {
        if (currentProgram == null || currentLocation == null) {
            return null;
        }
        return currentProgram.getFunctionManager().getFunctionContaining(currentLocation.getAddress());
    }

    private Function targetFunction(ActionContext ctx) {
        if (ctx instanceof CodeProvider.Context vc) {
            return vc.view().function();
        }
        if (ctx instanceof ProgramLocationActionContext pc) {
            Program p = pc.getProgram();
            ProgramLocation loc = pc.getLocation();
            Address a = loc != null ? loc.getAddress() : pc.getAddress();
            if (p != null && a != null) {
                return p.getFunctionManager().getFunctionContaining(a);
            }
        }
        return currentFunction();
    }

    //--------------------------------------------------------------------------
    // views
    //--------------------------------------------------------------------------
    private CodeProvider findView(Program p, Address entry) {
        Map<Address, CodeProvider> m = views.get(p);
        return m != null ? m.get(entry) : null;
    }

    /** The view of the function, created (and shown) if needed. */
    private CodeProvider view(Program p, Address entry, boolean show) {
        CodeProvider v = findView(p, entry);
        if (v == null) {
            v = new CodeProvider(this, p, entry);
            views.computeIfAbsent(p, k -> new LinkedHashMap<>()).put(entry, v);
            tool.addComponentProvider(v, show);
            saveOpenViews(p);
        }
        else if (show) {
            tool.showComponentProvider(v, true);
            v.toFront();
        }
        return v;
    }

    void viewClosed(CodeProvider v) {
        Map<Address, CodeProvider> m = views.get(v.program);
        // a transient provider is removed from the tool by its closeComponent()
        if (m != null && m.get(v.entry) == v) {
            m.remove(v.entry);
            saveOpenViews(v.program);
        }
    }

    /**
     * The open views are saved with the program (its user data) and reopened
     * from the cache.
     */
    private void saveOpenViews(Program p) {
        if (p == null || p.isClosed()) {
            return;
        }
        Map<Address, CodeProvider> m = views.get(p);
        List<String> list = new ArrayList<>();
        if (m != null) {
            for (Address a : m.keySet()) {
                list.add(a.toString());
            }
        }
        try {
            ProgramUserData ud = p.getProgramUserData();
            int tx = ud.startTransaction();
            try {
                ud.setStringProperty(OPEN_VIEWS, String.join(",", list));
            }
            finally {
                ud.endTransaction(tx);
            }
        }
        catch (Exception e) {
            Log.debug("could not save the open views: %s", e);
        }
    }

    @Override
    protected void programOpened(Program p) {
        String saved;
        try {
            saved = p.getProgramUserData().getStringProperty(OPEN_VIEWS, "");
        }
        catch (Exception e) {
            return;
        }
        if (saved == null || saved.isBlank()) {
            return;
        }
        // nothing is queried: a function whose cached result is gone shows a note
        Swing.runLater(() -> {
            if (p.isClosed()) {
                return;
            }
            Set<Address> seen = new LinkedHashSet<>();
            for (String s : saved.split(",")) {
                s = s.trim();
                int slash = s.lastIndexOf('/');
                Address a = p.getAddressFactory().getAddress(slash >= 0 ? s.substring(0, slash) : s);
                Function f = a != null ? p.getFunctionManager().getFunctionAt(a) : null;
                if (f == null || !seen.add(a)) {
                    continue;
                }
                CodeProvider v = view(p, a, true);
                Cache.Entry e = new Cache.Entry();
                Cache.State st = Cache.load(f, e);
                if (st != Cache.State.NONE) {
                    v.showResult(e, st);
                }
                else {
                    v.showStatus(List.of("Agy-Rays Decompiler: no cached result for this function (never "
                        + "finished, or its bytes changed).", "Agy-Rays Decompiler > Regenerate decompiles it."));
                }
            }
        });
    }

    @Override
    protected void programClosed(Program p) {
        Map<Address, Decompilation> r = requests.remove(p);
        if (r != null) {
            for (Decompilation d : r.values()) {
                d.cancel();
            }
        }
        Map<Address, CodeProvider> m = views.remove(p);
        if (m != null) {
            for (CodeProvider v : m.values()) {
                tool.removeComponentProvider(v);
            }
        }
    }

    /** Show the cached result of every open view again (after a display setting changed). */
    private void refreshViews() {
        for (Map<Address, CodeProvider> m : views.values()) {
            for (CodeProvider v : m.values()) {
                Function f = v.function();
                if (f == null || !v.hasResult()) {
                    continue;
                }
                Cache.Entry e = new Cache.Entry();
                Cache.State st = Cache.load(f, e);
                if (st != Cache.State.NONE) {
                    v.showResult(e, st);
                }
            }
        }
    }

    void goTo(Program p, Address a) {
        GoToService gs = tool.getService(GoToService.class);
        if (gs != null) {
            gs.goTo(new ProgramLocation(p, a), p);
        }
    }

    /** Double click on a function in a view: its view, from the cache or with a new query. */
    void openFunction(Function f) {
        Swing.runLater(() -> decompile(f, Settings.get().defaultModel, true));
    }

    /** What a decompilation shows in the view of its function (called from the task thread). */
    private Decompilation.Listener listener() {
        return new Decompilation.Listener() {
            @Override
            public void status(Program p, Address entry, List<String> lines) {
                Swing.runLater(() -> {
                    if (!p.isClosed()) {
                        view(p, entry, false).showStatus(lines);
                    }
                });
            }

            @Override
            public void result(Program p, Address entry, Cache.Entry e, Cache.State state) {
                Swing.runLater(() -> {
                    if (!p.isClosed()) {
                        view(p, entry, true).showResult(e, state);
                    }
                });
            }
        };
    }

    //--------------------------------------------------------------------------
    // commands
    //--------------------------------------------------------------------------
    private void decompile(Function f, String model, boolean useCache) {
        decompile(f, model, Settings.get().context, useCache);
    }

    private void decompile(Function f, String model, String context, boolean useCache) {
        if (f == null) {
            Log.error("the cursor is not in a function");
            tool.setStatusInfo("Agy-Rays Decompiler: the cursor is not in a function", true);
            return;
        }
        if (f.isExternal()) {
            Log.error("%s is an import: there is no code to decompile", Names.functionName(f));
            return;
        }
        Program p = f.getProgram();
        Address entry = f.getEntryPoint();
        String name = Names.functionName(f);
        Map<Address, Decompilation> running = requests.computeIfAbsent(p, k -> new HashMap<>());
        if (running.containsKey(entry)) {
            Log.info("%s is already being decompiled (Agy-Rays Decompiler > Cancel to stop it)", name);
            view(p, entry, true);
            return;
        }
        if (useCache) {
            Cache.Entry cached = new Cache.Entry();
            Cache.State cachedState = Cache.load(f, cached);
            if (cachedState != Cache.State.NONE) {
                Log.info("%s: cached result (%s, %s)%s", name, cached.modelUsed(), cached.date,
                    cachedState == Cache.State.STALE ? ", stale: the callee names changed" : "");
                view(p, entry, true).showResult(cached, cachedState);
                return;
            }
        }
        Decompilation d = new Decompilation(f, model, context, listener());
        running.put(entry, d);
        view(p, entry, true).showStatus(List.of("Agy-Rays Decompiler: collecting the context of " + name + "..."));
        Task task = new Task("Agy-Rays Decompiler: " + name + " (" + d.modelText() + ")", true, false, false) {
            @Override
            public void run(TaskMonitor monitor) {
                try {
                    d.run(monitor);
                }
                finally {
                    Swing.runLater(() -> {
                        Map<Address, Decompilation> m = requests.get(p);
                        if (m != null && m.get(entry) == d) {
                            m.remove(entry);
                        }
                    });
                }
            }
        };
        new TaskLauncher(task, tool.getToolFrame(), 0);
    }

    private void cancel(Function f) {
        Map<Address, Decompilation> m = f != null ? requests.get(f.getProgram()) : null;
        Decompilation d = m != null ? m.get(f.getEntryPoint()) : null;
        if (d != null) {
            d.cancel();
            Log.info("cancelling the decompilation of %s", d.funcName);
        }
        else {
            Log.info("nothing to cancel");
        }
    }

    private void copyCode(ActionContext ctx) {
        if (!(ctx instanceof CodeProvider.Context vc) || vc.view().code().isEmpty()) {
            Log.info("there is no code to copy yet");
            return;
        }
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(vc.view().code()), null);
        Log.info("code copied to the clipboard");
    }

    /** The summary of the result, as the regular function comment (undoable). */
    private void applyComment(Function f) {
        if (f == null) {
            Log.error("the view is not on a function");
            return;
        }
        Cache.Entry e = new Cache.Entry();
        if (Cache.load(f, e) == Cache.State.NONE || Text.trim(e.summary).isEmpty()) {
            Log.info("there is no summary to apply (Agy-Rays Decompiler > Regenerate makes one)");
            return;
        }
        String summary = Text.trim(e.summary);
        String old = f.getComment();
        if (old != null && !Text.trim(old).isEmpty() && !Text.trim(old).equals(summary)
            && OptionDialog.showYesNoDialog(tool.getToolFrame(), MENU, "The function already has a comment:\n\n"
                + Text.oneLine(old, 400) + "\n\nReplace it with the summary of Agy-Rays Decompiler?")
            != OptionDialog.YES_OPTION) {
            return;
        }
        Program p = f.getProgram();
        int tx = p.startTransaction("Agy-Rays Decompiler: apply summary as function comment");
        boolean ok = false;
        try {
            f.setComment(summary);
            ok = true;
        }
        finally {
            p.endTransaction(tx, ok);
        }
        Log.info("summary applied as the comment of %s", Names.hex(f.getEntryPoint()));
    }

    /** What the collector extracts, without sending it. */
    private void showContext(Function f) {
        if (f == null) {
            Log.error("the cursor is not in a function");
            return;
        }
        Task task = new Task("Agy-Rays Decompiler: collecting the context", true, false, true) {
            @Override
            public void run(TaskMonitor monitor) throws ghidra.util.exception.CancelledException {
                Collector.Collected col = new Collector(f.getProgram(), monitor).collect(f, 0);
                if (!col.error.isEmpty()) {
                    Log.error("%s", col.error);
                    return;
                }
                Log.info("collected context of %s (%s, %d chars, about %d tokens):", Names.hex(f.getEntryPoint()),
                    Settings.contextLabel(col.context), col.text.length(), col.text.length() / 4);
                if (!col.ghidraNote.isEmpty()) {
                    Log.info("%s", col.ghidraNote);
                }
                for (String line : Text.splitLines(col.text)) {
                    Log.raw(line);
                }
                for (var sz : col.sizes) {
                    Log.info("section %-36s %6d chars", sz.title(), sz.chars());
                }
            }
        };
        new TaskLauncher(task, tool.getToolFrame(), 0);
    }

    private void editSettings() {
        tool.showDialog(new SettingsDialog(this));
    }

    void settingsChanged(boolean menusChanged, boolean annotationsChanged) {
        Settings s = Settings.get();
        s.save(Preferences::setProperty);
        Preferences.store();
        if (annotationsChanged) {
            refreshViews();
        }
        if (menusChanged) {
            createModelActions();
        }
        Log.info("settings saved: agy=%s default model=%s extra models=%s effort=%s timeout=%d max insns=%d "
            + "budget=%d keep conversations=%s", s.agyPath, s.defaultModel, s.modelsStr(), s.effort, s.timeout,
            s.maxInsns, s.budget, s.keepConversations);
    }

    //--------------------------------------------------------------------------
    // AgyRaysService (Diaphora-ng)
    //--------------------------------------------------------------------------
    @Override
    public int apiVersion() {
        return API_VERSION;
    }

    @Override
    public String diffFunctions(String requestJson) {
        Program p = currentProgram;
        if (!Swing.isSwingThread()) {
            return PairDiff.diffFunctions(p, requestJson, TaskMonitor.DUMMY);
        }
        String[] out = new String[1];
        Task task = new Task("Agy-Rays Decompiler: diff", true, false, true) {
            @Override
            public void run(TaskMonitor monitor) {
                out[0] = PairDiff.diffFunctions(p, requestJson, monitor);
            }
        };
        // a modal task: blocks until it is over
        new TaskLauncher(task, tool.getToolFrame(), 0);
        return out[0] != null ? out[0] : "{\"ok\":false,\"error\":\"cancelled\"}";
    }

    @Override
    public String diffFunctions(Program program, String requestJson, TaskMonitor monitor) {
        return PairDiff.diffFunctions(program, requestJson, monitor);
    }
}
