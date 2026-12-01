package org.agyrays.ghidra.core;

import java.util.List;
import java.util.Locale;

/**
 * Built-in catalog of the models of the Antigravity CLI: the models offered in
 * Settings and in the "Other model" menus, with the effort levels they accept.
 * Update CATALOG when the models of Antigravity change ('agy models').
 */
public final class Models {

    private Models() {
    }

    /**
     * One model.
     *
     * @param id      what goes to "agy --model"
     * @param name    display name
     * @param efforts the "agy --effort" levels the model accepts, lowest first
     * @param effort  the level passed when the setting is auto
     */
    public record ModelInfo(String id, String name, List<String> efforts, String effort) {
    }

    // The first one is the default model. Gemini 4 Argon, Gemini 3.8 Flash and
    // GPT-OSS 120B leave Antigravity on 2026-11-30: they can still be typed in
    // the extra models.
    private static final List<ModelInfo> CATALOG = List.of(
        new ModelInfo("gemini-4-neon", "Gemini 4 Neon", List.of("low", "medium", "high", "xhigh"), "medium"),
        new ModelInfo("gemini-4-carbon", "Gemini 4 Carbon", List.of("low", "medium", "high"), "medium"),
        new ModelInfo("gemini-4-hydrogen", "Gemini 4 Hydrogen", List.of("low", "medium", "high", "xhigh"), "high"),
        new ModelInfo("claude-opus-5-5", "Claude Opus 5.5", List.of("low", "medium", "high"), "medium"),
        new ModelInfo("claude-sonnet-5-5", "Claude Sonnet 5.5", List.of("low", "medium", "high"), "high"));

    /** The effort levels of "agy --effort", lowest first. */
    public static final List<String> EFFORT_LEVELS = List.of("low", "medium", "high", "xhigh", "max");

    public static List<ModelInfo> catalog() {
        return CATALOG;
    }

    /** null if 'id' is not in the catalog. */
    public static ModelInfo find(String id) {
        for (ModelInfo m : CATALOG) {
            if (m.id().equals(id)) {
                return m;
            }
        }
        return null;
    }

    /** The display name of a model: the catalog name, else the id. */
    public static String displayName(String id) {
        ModelInfo m = find(id);
        return m != null ? m.name() : id;
    }

    /**
     * The effort to pass for 'model' ("" = do not pass --effort). A catalog
     * model gets its auto effort, or the forced level clamped to the levels it
     * accepts (the highest one not above it, else its lowest). A model outside
     * the catalog: nothing when its id carries the effort ("...-high"), else
     * the forced level (auto = the CLI default).
     */
    public static String effectiveEffort(String model, String setting) {
        String forced = setting == null ? "" : Text.trim(setting).toLowerCase(Locale.ROOT);
        boolean auto = forced.isEmpty() || forced.equals("auto") || !EFFORT_LEVELS.contains(forced);
        ModelInfo m = find(model);
        if (m == null) {
            String id = model == null ? "" : model.toLowerCase(Locale.ROOT);
            for (String level : EFFORT_LEVELS) {
                if (id.endsWith("-" + level)) {
                    return "";
                }
            }
            return auto ? "" : forced;
        }
        if (auto) {
            return m.effort();
        }
        if (m.efforts().contains(forced)) {
            return forced;
        }
        int want = EFFORT_LEVELS.indexOf(forced);
        String best = "";
        for (String level : m.efforts()) {
            if (EFFORT_LEVELS.indexOf(level) <= want) {
                best = level;
            }
        }
        return !best.isEmpty() ? best : m.efforts().get(0);
    }

    /** Short menu label: "Gemini 4 Neon (gemini-4-neon)"; the id if unknown. */
    public static String menuLabel(String id) {
        ModelInfo m = find(id);
        return m == null ? id : m.name() + " (" + m.id() + ")";
    }

    /** Longer description: "Gemini 4 Neon, effort low/medium/high/xhigh, auto effort medium". */
    public static String description(String id) {
        ModelInfo m = find(id);
        if (m == null) {
            return id;
        }
        return m.name() + ", effort " + String.join("/", m.efforts()) + ", auto effort " + m.effort();
    }

    /** Settings combobox item: "gemini-4-neon        Gemini 4 Neon, effort ...". */
    public static String comboItem(String id) {
        if (find(id) == null) {
            return id;
        }
        return Text.pad(id, 20) + " " + description(id);
    }

    /** The model id at the start of a combobox item (its first word). */
    public static String fromComboItem(String item) {
        String t = Text.trim(item);
        int e = 0;
        while (e < t.length() && t.charAt(e) != ' ' && t.charAt(e) != '\t') {
            e++;
        }
        return t.substring(0, e);
    }
}
