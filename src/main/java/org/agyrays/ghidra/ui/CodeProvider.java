package org.agyrays.ghidra.ui;

import docking.ActionContext;
import docking.ComponentProvider;
import docking.DefaultActionContext;
import docking.WindowPosition;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import org.agyrays.ghidra.core.Backend;
import org.agyrays.ghidra.core.CodeNav;
import org.agyrays.ghidra.core.CodeShaper;
import org.agyrays.ghidra.core.Models;
import org.agyrays.ghidra.core.Settings;
import org.agyrays.ghidra.core.Text;
import org.agyrays.ghidra.program.Cache;
import org.agyrays.ghidra.program.Names;

import javax.swing.JComponent;
import javax.swing.JScrollPane;
import javax.swing.JTextPane;
import javax.swing.text.BadLocationException;
import javax.swing.text.Element;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;
import java.awt.Color;
import java.awt.Font;
import java.awt.event.InputEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The code view of one function: "Agy-Rays Decompiler: <function>", read only,
 * with the C code colored by a simple highlighter. Double click on another
 * function opens its view (decompiling it if needed; Shift+double click: the
 * listing), on any other name jumps to it, on any other place of a line to the
 * address of its annotation (or of the closest line above).
 */
public final class CodeProvider extends ComponentProvider {

    static final String TITLE_PREFIX = "Agy-Rays Decompiler: ";

    /** The action context of the view. */
    public static final class Context extends DefaultActionContext {
        Context(CodeProvider p) {
            super(p, p.pane);
        }

        public CodeProvider view() {
            return (CodeProvider) getComponentProvider();
        }
    }

    private final AgyRaysPlugin plugin;
    final Program program;
    final Address entry;
    private final JTextPane pane = new JTextPane();
    private final JScrollPane scroll = new JScrollPane(pane);
    /** the text of each line, as shown */
    private final List<String> lines = new ArrayList<>();
    /** the address of each line (its first annotation, NO_ADDRESS if none) */
    private final List<Long> lineAddrs = new ArrayList<>();
    /** plain code as shown, for Copy code */
    private String code = "";
    /**
     * what the function refers to, by every name the code may use for it
     * (qualified, without templates, last component; no spaces); null marks a
     * name shared by several addresses
     */
    private final Map<String, Address> names = new HashMap<>();
    private final Set<String> ambiguous = new LinkedHashSet<>();

    CodeProvider(AgyRaysPlugin plugin, Program program, Address entry) {
        super(plugin.getTool(), "Agy-Rays Decompiler", plugin.getName(), Context.class);
        this.plugin = plugin;
        this.program = program;
        this.entry = entry;
        setTransient();
        setDefaultWindowPosition(WindowPosition.RIGHT);
        setWindowMenuGroup("Agy-Rays Decompiler");
        setTitles();
        pane.setEditable(false);
        pane.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        pane.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && e.getButton() == MouseEvent.BUTTON1) {
                    doubleClick(e);
                }
            }
        });
        collectNames();
    }

    private String functionTitle() {
        Function f = function();
        return f != null ? Names.functionName(f) : Names.hex(entry);
    }

    Function function() {
        return program.isClosed() ? null : program.getFunctionManager().getFunctionAt(entry);
    }

    @Override
    public JComponent getComponent() {
        return scroll;
    }

    @Override
    public ActionContext getActionContext(MouseEvent event) {
        return new Context(this);
    }

    @Override
    public void closeComponent() {
        super.closeComponent();
        plugin.viewClosed(this);
    }

    /** The code shown (without the header), "" if none. */
    String code() {
        return code;
    }

    boolean hasResult() {
        return !code.isEmpty();
    }

    //--------------------------------------------------------------------------
    // content
    //--------------------------------------------------------------------------
    private void setContent(List<Highlighter.Span[]> content, List<Long> addrs) {
        lines.clear();
        lineAddrs.clear();
        StyledDocument doc = pane.getStyledDocument();
        boolean dark = Highlighter.isDark(pane.getBackground());
        try {
            doc.remove(0, doc.getLength());
            for (int i = 0; i < content.size(); i++) {
                StringBuilder text = new StringBuilder();
                for (Highlighter.Span sp : content.get(i)) {
                    SimpleAttributeSet a = new SimpleAttributeSet();
                    Color c = Highlighter.color(sp.kind(), dark);
                    if (c != null) {
                        StyleConstants.setForeground(a, c);
                    }
                    if (sp.kind() == Highlighter.Kind.KEYWORD) {
                        StyleConstants.setBold(a, true);
                    }
                    doc.insertString(doc.getLength(), sp.text(), a);
                    text.append(sp.text());
                }
                if (i + 1 < content.size()) {
                    doc.insertString(doc.getLength(), "\n", null);
                }
                lines.add(text.toString());
                lineAddrs.add(i < addrs.size() ? addrs.get(i) : CodeShaper.NO_ADDRESS);
            }
        }
        catch (BadLocationException e) {
            // cannot happen: always at the end
        }
        pane.setCaretPosition(0);
    }

    /** "Agy-Rays Decompiler: main", tab "main" */
    private void setTitles() {
        String name = functionTitle();
        setTitle(TITLE_PREFIX + name);
        setTabText(name);
    }

    private static Highlighter.Span[] note(Highlighter.Kind k, String text) {
        return new Highlighter.Span[]{new Highlighter.Span("// " + CodeShaper.cleanLine(text), k)};
    }

    private static void addNote(List<Highlighter.Span[]> content, Highlighter.Kind k, String text) {
        for (String l : Text.splitLines(text)) {
            content.add(note(k, l));
        }
    }

    /** A status message, e.g. while the query runs. */
    void showStatus(List<String> status) {
        List<Highlighter.Span[]> content = new ArrayList<>();
        for (String s : status) {
            addNote(content, Highlighter.Kind.NOTE, s);
        }
        setContent(content, List.of());
        code = "";
        setTitles();
    }

    /** A result: header notes, summary and code. */
    void showResult(Cache.Entry e, Cache.State state) {
        List<Highlighter.Span[]> content = new ArrayList<>();
        String from = switch (Settings.contextOf(e.context)) {
            case Settings.CONTEXT_BOTH -> "from the disassembly and the C of Ghidra's decompiler";
            case Settings.CONTEXT_GHIDRA -> "from the C of Ghidra's decompiler and the plain disassembly";
            default -> "from the disassembly";
        };
        addNote(content, Highlighter.Kind.NOTE, String.format("Agy-Rays Decompiler: C reconstructed by %s (%s, %s) "
            + "%s. Plausible, not proven: check it against the listing.", Models.displayName(e.model), e.modelUsed(),
            e.date, from));
        if (e.inputTokens > 0 || e.outputTokens > 0) {
            addNote(content, Highlighter.Kind.NOTE, String.format("Usage: %d input / %d output tokens (%d thinking), "
                + "counted against your Antigravity plan quota.", e.inputTokens, e.outputTokens, e.thinkingTokens));
        }
        if (!e.contextNote.isEmpty()) {
            addNote(content, Highlighter.Kind.NOTE, e.contextNote + ": made from the listing alone.");
        }
        if (e.rounds > 0) {
            addNote(content, Highlighter.Kind.NOTE, String.format("Context asked by the model: %d extra round(s).",
                e.rounds));
        }
        if (state == Cache.State.STALE) {
            addNote(content, Highlighter.Kind.ERROR, "STALE: the names of the called functions changed since this was "
                + "generated (Agy-Rays Decompiler > Regenerate).");
        }
        for (String w : e.warnings) {
            addNote(content, Highlighter.Kind.ERROR, "WARNING: " + w);
        }
        for (Backend.Uncertain u : e.uncertain) {
            addNote(content, Highlighter.Kind.UNCERTAIN, "UNCERTAIN " + u.address() + ": " + u.reason());
        }
        for (String m : e.missing) {
            addNote(content, Highlighter.Kind.ERROR, "CONTEXT NOT GIVEN: " + m);
        }
        content.add(new Highlighter.Span[0]);
        List<Long> addrs = new ArrayList<>();
        for (int i = 0; i < content.size(); i++) {
            addrs.add(CodeShaper.NO_ADDRESS);
        }

        // the header comment written by the model, before the code
        String full = CodeShaper.summaryComment(e.summary) + e.code;
        CodeShaper.Shaped shaped = CodeShaper.shape(full, Settings.get().showAnnotations);
        Highlighter hl = new Highlighter(program);
        StringBuilder shown = new StringBuilder();
        for (int i = 0; i < shaped.lines.size(); i++) {
            String l = CodeShaper.cleanLine(shaped.lines.get(i));
            content.add(hl.line(l).toArray(new Highlighter.Span[0]));
            addrs.add(shaped.addresses.get(i));
            shown.append(shaped.lines.get(i)).append('\n');
        }
        setContent(content, addrs);
        code = shown.toString();
        setTitles();
    }

    //--------------------------------------------------------------------------
    // navigation
    //--------------------------------------------------------------------------
    private void addName(String name, Address a) {
        String key = CodeNav.noSpaces(name);
        if (key.isEmpty() || ambiguous.contains(key)) {
            return;
        }
        Address old = names.get(key);
        if (old == null) {
            names.put(key, a);
        }
        else if (!old.equals(a)) {
            names.remove(key);
            ambiguous.add(key);
        }
    }

    /** The functions and data the function refers to, by all their names. */
    private void collectNames() {
        names.clear();
        ambiguous.clear();
        Function f = function();
        if (f == null) {
            return;
        }
        Set<Address> targets = new LinkedHashSet<>();
        InstructionIterator it = program.getListing().getInstructions(f.getBody(), true);
        while (it.hasNext()) {
            Instruction insn = it.next();
            for (Reference r : insn.getReferencesFrom()) {
                Address to = r.getToAddress();
                if (r.isStackReference() || r.isRegisterReference() || f.getBody().contains(to)) {
                    continue;
                }
                if (r.getReferenceType().isFlow() && !r.getReferenceType().isCall() && !r.getReferenceType().isJump()) {
                    continue;
                }
                targets.add(to);
            }
        }
        for (Address t : targets) {
            Function g = Names.functionAt(program, t);
            Address dest = g != null && !g.isExternal() ? g.getEntryPoint() : t;
            for (String n : Names.calleeNameVariants(program, t)) {
                addName(n, dest);
            }
            for (String n : Names.qualifiedNames(program, t)) {
                addName(Names.stripTemplates(n), dest);
            }
        }
    }

    /** The line and column under the mouse, null if none. */
    private int[] lineColumn(MouseEvent e) {
        int pos = pane.viewToModel2D(e.getPoint());
        if (pos < 0) {
            return null;
        }
        Element root = pane.getDocument().getDefaultRootElement();
        int line = root.getElementIndex(pos);
        if (line < 0 || line >= lines.size()) {
            return null;
        }
        int col = pos - root.getElement(line).getStartOffset();
        return new int[]{line, col};
    }

    private void doubleClick(MouseEvent e) {
        int[] lc = lineColumn(e);
        if (lc == null || program.isClosed()) {
            return;
        }
        String line = lines.get(lc[0]);
        int x = lc[1];
        boolean shift = (e.getModifiersEx() & InputEvent.SHIFT_DOWN_MASK) != 0;
        Address target = null;
        boolean isName = false;

        long note = CodeNav.annotationAt(line, x);
        if (note != CodeShaper.NO_ADDRESS) {
            target = Names.toAddress(program, note);
        }
        else {
            // a name the function refers to, possibly qualified
            String q = CodeNav.noSpaces(CodeNav.qualifiedToken(line, x));
            for (String key : new String[]{q, Names.stripTemplates(q)}) {
                if (!key.isEmpty() && names.containsKey(key)) {
                    target = names.get(key);
                    isName = true;
                    break;
                }
            }
            if (target == null) {
                // any other name or a number under the cursor
                String tok = CodeNav.wordAt(line, x);
                if (!tok.isEmpty() && !Highlighter.KEYWORDS.contains(tok)
                    && (!Character.isDigit(tok.charAt(0)) || tok.startsWith("0x"))) {
                    target = Names.parseAddress(program, tok);
                    isName = target != null && !Character.isDigit(tok.charAt(0));
                }
            }
        }
        // another function: its view, like the decompiler does (Shift+double click
        // goes to the listing instead)
        if (isName && target != null && !target.equals(entry) && !shift) {
            Function g = program.getFunctionManager().getFunctionAt(target);
            if (g != null && !g.isThunk() && !g.isExternal()) {
                plugin.openFunction(g);
                return;
            }
        }
        // the address of the line, or of the closest line above
        for (int i = lc[0]; target == null && i >= 0; i--) {
            long a = i < lineAddrs.size() ? lineAddrs.get(i) : CodeShaper.NO_ADDRESS;
            if (a != CodeShaper.NO_ADDRESS) {
                target = Names.toAddress(program, a);
            }
        }
        if (target != null) {
            plugin.goTo(program, target);
        }
    }
}
