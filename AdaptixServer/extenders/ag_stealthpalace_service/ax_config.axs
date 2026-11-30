
var metadata = {
    name: "StealthPalace",
    description: "StealthPalace RDLL loader - directory browser & agent compiler"
};

// ─── Globals ──────────────────────────────────────────────────────────────────
// Only one dialog is on screen at a time; the *_widget handles point at the
// widgets that service callbacks are allowed to touch. Never open dialogs from
// data_handler(): service callbacks run inside sync-packet processing and a
// native dialog shown from there renders as a ghost title bar. All dialogs are
// therefore opened from click handlers / after exec() returned.

var g_settings = {
    wrap_dll: true
};

var g_native_save_dialog = true;   // false = use the built-in path field instead of QFileDialog

var g_draft = null;          // last snapshot of the compile window (for reopening)
var g_status_line = null;    // status label of the settings dialog
var g_run_log = null;        // log box of the compile-progress dialog
var g_run_status = null;     // status label of the compile-progress dialog
var g_artifact_name = "";    // suggested save name (Output Name + format extension)
var g_result = null;         // { filename, data, saved } of the last compile
var g_compiling = false;

// ─── Entry points ─────────────────────────────────────────────────────────────

function InitService() {
    ax.log("StealthPalace service loaded.");

    ax.service_command("ag_stealthpalace", "load_settings", null);

    let action_compile = menu.create_action("StealthPalace - Compile Agent", function () {
        openCompileWindow();
    });
    menu.add_main_axscript(action_compile);
}

// ─── Service callbacks ────────────────────────────────────────────────────────

function handleLoad(response) {
    if (!response.success) {
        ax.log("Failed to load settings: " + (response.error || "unknown error"));
        return;
    }

    try {
        let loaded = JSON.parse(response.output || "{}");
        if (typeof loaded.wrap_dll === "undefined") loaded.wrap_dll = true;
        if (typeof loaded.sleep_obf === "undefined") loaded.sleep_obf = false;
        if (typeof loaded.sleep_obf_technique === "undefined") loaded.sleep_obf_technique = "kraken mask";
        if (typeof loaded.stomp_dll_technique === "undefined") loaded.stomp_dll_technique = "loadlibraryex";
        g_settings = loaded;
        ax.log("StealthPalace settings synchronized.");
    } catch (e) {
        ax.log("Error parsing settings: " + e);
    }
}

function appendLog(message) {
    if (!message.endsWith("\n")) message += "\n";
    if (g_run_log !== null) {
        g_run_log.appendText(message);
    } else {
        ax.log(message.trim());
    }
}

function logResponse(response) {
    appendLog(response.success ? response.output : ("Error: " + (response.error || "unknown")));
}

function setRunStatus(text) {
    if (g_run_status !== null) g_run_status.setText(text);
}

function setMainStatus(text) {
    if (g_status_line !== null) g_status_line.setText(text);
}

function approxSize(base64Data) {
    let padding = 0;
    if (base64Data.endsWith("==")) padding = 2;
    else if (base64Data.endsWith("=")) padding = 1;
    return ax.format_size(Math.floor(base64Data.length * 3 / 4) - padding);
}

function handleCompileResult(response) {
    g_compiling = false;

    if (!response.success || !response.data) {
        appendLog("Error: " + (response.error || "no artifact data received from service"));
        setRunStatus("Compile failed.");
        return;
    }

    g_result = {
        filename: response.filename || "artifact.bin",
        format: (g_draft && g_draft.format) ? g_draft.format.toLowerCase() : "bin",
        data: response.data,
        saved: ""
    };

    appendLog("Artifact ready: " + g_result.filename + " (" + approxSize(g_result.data) + ")");
    setRunStatus("Artifact ready: " + g_result.filename + "  \u2014  press \"Save\" to write it to disk.");
}

function data_handler(data) {
    let response = JSON.parse(data);

    switch (response.action) {
        case "load_settings_result":
            handleLoad(response);
            break;
        case "save_settings_log":
        case "load_settings_log":
        case "compile_log":
            logResponse(response);
            break;
        case "compile_result":
            handleCompileResult(response);
            break;
        default:
            ax.log("Unknown command from service: " + response.command);
    }
}

// ─── Validation helpers ───────────────────────────────────────────────────────

function endsWith(str, suffix) {
    return str.indexOf(suffix, str.length - suffix.length) !== -1;
}

function isDllName(value) {
    let trimmed = value.trim();
    return trimmed !== "" && endsWith(trimmed.toLowerCase(), ".dll");
}

function validateDraft(draft, requireDll) {
    if (requireDll && (!draft.dll_content || draft.dll_content === "")) {
        return "Agent DLL is required: use the folder icon to pick agent.dll.";
    }
    if (["exe", "dll", "bin", "svc"].indexOf(draft.format.toLowerCase()) === -1) {
        return "Unknown output format: " + draft.format;
    }
    if (draft.out.trim() === "") {
        return "Output Name cannot be empty.";
    }
    if (draft.stomp_enabled) {
        if (!isDllName(draft.host_dll)) {
            return "A valid Host DLL name is required when Stomp is enabled (e.g. wmp.dll).";
        }
        if (!isDllName(draft.stomp_dll)) {
            return "A valid Stomp DLL name is required when Stomp is enabled (e.g. wmp.dll).";
        }
    }
    return "";
}

// Shape persisted server-side (ag_stealthpalace SaveSettings); the base64 DLL
// payload is deliberately left out so saving settings stays cheap.
function settingsForService(draft) {
    return {
        format: draft.format,
        out: draft.out,
        pic: draft.pic,
        output_dir: draft.output_dir,
        wrap_dll: draft.wrap_dll,
        debug: draft.debug,
        skip_coff: draft.skip_coff,
        skip_link: draft.skip_link,
        host_dll: draft.host_dll,
        stomp_dll: draft.stomp_dll,
        stomp_dll_technique: draft.stomp_dll_technique,
        sleep_obf: draft.sleep_obf,
        sleep_obf_technique: draft.sleep_obf_technique
    };
}

// ─── Compile window ───────────────────────────────────────────────────────────

function openCompileWindow() {
    ax.log("Opening Compile Agent window...");

    let notice = "";

    // The built-in OK button always accepts and closes the dialog, so
    // validation runs after exec() returned. On failure the window is
    // reopened pre-filled from g_draft so nothing typed is lost.
    for (let attempt = 0; attempt < 12; attempt++) {
        if (!buildCompileWindow(notice)) return;   // Close / Cancel

        let error = validateDraft(g_draft, true);
        if (error === "") {
            startCompile(g_draft);
            return;
        }
        notice = error;
        ax.log("Validation failed: " + error);
    }
}

function buildCompileWindow(notice) {
    // Group 1: Input
    let fileSelectorDll = form.create_selector_file();
    fileSelectorDll.setPlaceholder("/path/to/agent.dll");

    let container = form.create_container();
    container.put("dll_content", fileSelectorDll);

    let src = g_draft || g_settings;

    if (g_draft && g_draft.dll) {
        container.fromJson(g_draft.dll);
    }

    let grid_input = form.create_gridlayout();
    grid_input.addWidget(form.create_label("Agent DLL (required):"), 0, 0, 1, 1);
    grid_input.addWidget(fileSelectorDll, 0, 1, 1, 1);
    let grp_input = form.create_groupbox("Input", false);
    let panel_input = form.create_panel();
    panel_input.setLayout(grid_input);
    grp_input.setPanel(panel_input);

    // Group 2: Build Options
    let comboFormat = form.create_combo();
    let formatItems = ["Exe", "Dll", "Bin", "Svc"];
    comboFormat.addItems(formatItems);

    let txt_out = form.create_textline();
    let txt_outdir = form.create_textline();
    txt_outdir.setPlaceholder("~/ or /home/user/output");

    let grid_build = form.create_gridlayout();
    grid_build.addWidget(form.create_label("Output Format:"), 0, 0, 1, 1);
    grid_build.addWidget(comboFormat, 0, 1, 1, 1);
    grid_build.addWidget(form.create_label("Output Name:"), 1, 0, 1, 1);
    grid_build.addWidget(txt_out, 1, 1, 1, 1);
    grid_build.addWidget(form.create_label("Save Folder:"), 2, 0, 1, 1);
    grid_build.addWidget(txt_outdir, 2, 1, 1, 1);
    let grp_build = form.create_groupbox("Build Options", false);
    let panel_build = form.create_panel();
    panel_build.setLayout(grid_build);
    grp_build.setPanel(panel_build);

    // Group 3: Flags
    let chk_wrap_dll  = form.create_check("Enable DLL wrapping hook");
    let chk_debug     = form.create_check("Debug (-mconsole)");
    let chk_skip_coff = form.create_check("Skip COFF (reuse .o)");
    let chk_skip_link = form.create_check("Skip Link (reuse agent.bin)");

    let grid_flags = form.create_gridlayout();
    grid_flags.addWidget(chk_wrap_dll, 0, 0, 1, 1);
    grid_flags.addWidget(chk_debug, 1, 0, 1, 1);
    grid_flags.addWidget(chk_skip_coff, 2, 0, 1, 1);
    grid_flags.addWidget(chk_skip_link, 3, 0, 1, 1);
    let grp_flags = form.create_groupbox("Compiler Flags", false);
    let panel_flags = form.create_panel();
    panel_flags.setLayout(grid_flags);
    grp_flags.setPanel(panel_flags);

    // Group 4: Stomp
    let textlineHostDll = form.create_textline();
    textlineHostDll.setPlaceholder("e.g. wmp.dll");
    let textlineStompDll = form.create_textline();
    textlineStompDll.setPlaceholder("e.g. wmp.dll");
    let comboStompTechnique = form.create_combo();
    let stompTechItems = ["LoadLibraryEx", "NtCreateSection + NtMapViewOfSection", "Phantom"];
    comboStompTechnique.addItems(stompTechItems);
    let grid_stomp = form.create_gridlayout();
    grid_stomp.addWidget(form.create_label("Host DLL:"), 0, 0, 1, 1);
    grid_stomp.addWidget(textlineHostDll, 0, 1, 1, 1);
    grid_stomp.addWidget(form.create_label("Stomp DLL:"), 1, 0, 1, 1);
    grid_stomp.addWidget(textlineStompDll, 1, 1, 1, 1);
    grid_stomp.addWidget(form.create_label("Technique:"), 2, 0, 1, 1);
    grid_stomp.addWidget(comboStompTechnique, 2, 1, 1, 1);
    let panel_stomp = form.create_panel();
    panel_stomp.setLayout(grid_stomp);
    let grp_stomp = form.create_groupbox("Stomp Options (optional)", true);
    grp_stomp.setPanel(panel_stomp);

    // Group 5: Sleep Obfuscation
    let comboSleepObf = form.create_combo();
    let sleepObfItems = ["Kraken Mask"];
    comboSleepObf.addItems(sleepObfItems);
    let grid_sleep = form.create_gridlayout();
    grid_sleep.addWidget(form.create_label("Technique:"), 0, 0, 1, 1);
    grid_sleep.addWidget(comboSleepObf, 0, 1, 1, 1);
    let panel_sleep = form.create_panel();
    panel_sleep.setLayout(grid_sleep);
    let grp_sleep = form.create_groupbox("Sleep Obfuscation (optional)", true);
    grp_sleep.setPanel(panel_sleep);

    // ── Prefill from the previous snapshot / persisted settings ──
    if (src.format) {
        let idx = formatItems.findIndex(function (i) { return i.toLowerCase() === src.format.toLowerCase(); });
        if (idx !== -1) comboFormat.setCurrentIndex(idx);
    }
    txt_out.setText(src.out || "agent");
    txt_outdir.setText(src.output_dir || "~/");
    chk_wrap_dll.setChecked(src.wrap_dll !== false);
    chk_debug.setChecked(!!src.debug);
    chk_skip_coff.setChecked(!!src.skip_coff);
    chk_skip_link.setChecked(!!src.skip_link);
    chk_skip_link.setEnabled((src.format || "exe").toLowerCase() !== "bin");

    if (src.host_dll || src.stomp_dll || src.stomp_enabled) {
        grp_stomp.setChecked(true);
        panel_stomp.setEnabled(true);
        textlineHostDll.setText(src.host_dll || "");
        textlineStompDll.setText(src.stomp_dll || "");
        let techIdx = stompTechItems.findIndex(function (i) {
            return i.toLowerCase() === (src.stomp_dll_technique || "loadlibraryex").toLowerCase();
        });
        if (techIdx !== -1) comboStompTechnique.setCurrentIndex(techIdx);
    } else {
        grp_stomp.setChecked(false);
        panel_stomp.setEnabled(false);
    }

    if (src.sleep_obf) {
        grp_sleep.setChecked(true);
        panel_sleep.setEnabled(true);
        let sleepIdx = sleepObfItems.findIndex(function (i) {
            return i.toLowerCase() === (src.sleep_obf_technique || "kraken mask").toLowerCase();
        });
        if (sleepIdx !== -1) comboSleepObf.setCurrentIndex(sleepIdx);
    } else {
        grp_sleep.setChecked(false);
        panel_sleep.setEnabled(false);
    }

    // ── Collect current field values into g_draft ──
    function collectDraft() {
        g_draft = {
            dll: container.toJson(),
            dll_content: JSON.parse(container.toJson()).dll_content || "",
            format: comboFormat.currentText(),
            out: txt_out.text(),
            pic: txt_out.text() + ".bin",
            output_dir: txt_outdir.text(),
            wrap_dll: chk_wrap_dll.isChecked(),
            debug: chk_debug.isChecked(),
            skip_coff: chk_skip_coff.isChecked(),
            skip_link: chk_skip_link.isChecked(),
            stomp_enabled: grp_stomp.isChecked(),
            host_dll: grp_stomp.isChecked() ? textlineHostDll.text() : "",
            stomp_dll: grp_stomp.isChecked() ? textlineStompDll.text() : "",
            stomp_dll_technique: grp_stomp.isChecked() ? comboStompTechnique.currentText().toLowerCase() : "loadlibraryex",
            sleep_obf: grp_sleep.isChecked(),
            sleep_obf_technique: grp_sleep.isChecked() ? comboSleepObf.currentText().toLowerCase() : "kraken mask"
        };
        return g_draft;
    }

    // ── Buttons / signals ──
    let btn_save = form.create_button("Save Settings");
    let lbl_status = form.create_label(notice || "");
    g_status_line = lbl_status;

    form.connect(grp_stomp, "clicked", function (checked) {
        panel_stomp.setEnabled(checked);
    });

    form.connect(grp_sleep, "clicked", function (checked) {
        panel_sleep.setEnabled(checked);
    });

    form.connect(comboFormat, "currentTextChanged", function (text) {
        chk_skip_link.setEnabled(text.toLowerCase() !== "bin");
    });

    form.connect(btn_save, "clicked", function () {
        let draft = collectDraft();
        let error = validateDraft(draft, false);
        if (error !== "") {
            setMainStatus(error);
            appendLog("Error: " + error);
            return;
        }
        let payload = settingsForService(draft);
        g_settings = payload;
        ax.service_command("ag_stealthpalace", "save_settings", payload);
        setMainStatus("Settings saved.");
        ax.log("Settings cached and saved to service.");
    });

    // ── Layout ──
    let main_layout = form.create_vlayout();
    main_layout.addWidget(grp_input);
    main_layout.addWidget(grp_build);
    main_layout.addWidget(grp_flags);
    main_layout.addWidget(grp_stomp);
    main_layout.addWidget(grp_sleep);

    let contentWidget = form.create_panel();
    contentWidget.setLayout(main_layout);

    let scrollArea = form.create_scrollarea();
    scrollArea.setPanel(contentWidget);
    scrollArea.setWidgetResizable(true);

    let dialogLayout = form.create_vlayout();
    dialogLayout.addWidget(scrollArea);
    dialogLayout.addWidget(btn_save);
    dialogLayout.addWidget(lbl_status);

    let dialog = form.create_dialog("StealthPalace — Compile Agent");
    dialog.setSize(620, 520);
    dialog.setButtonsText("\u25B6 Compile", "Close");
    dialog.setLayout(dialogLayout);

    let accepted = dialog.exec();

    collectDraft();        // keep whatever the user typed, for a reopen or for Cancel
    g_status_line = null;

    return accepted;
}

// ─── Compile progress dialog ──────────────────────────────────────────────────

function buildPayload(draft) {
    return {
        dll: draft.dll,
        format: draft.format,
        out: draft.out,
        pic: draft.pic,
        wrap_dll: draft.wrap_dll,
        debug: draft.debug,
        skip_coff: draft.skip_coff,
        skip_link: draft.skip_link,
        host_dll: draft.host_dll,
        stomp_dll: draft.stomp_dll,
        stomp_dll_technique: draft.stomp_dll_technique,
        sleep_obf: draft.sleep_obf,
        sleep_obf_technique: draft.sleep_obf_technique
    };
}

function startCompile(draft) {
    g_compiling = true;
    g_result = null;

    // Default save name: Output Name field + extension from Output Format.
    let ext = draft.format.toLowerCase();
    let base = draft.out.trim();
    g_artifact_name = base.endsWith("." + ext) ? base : base + "." + ext;

    let txt_log = form.create_textmulti();
    txt_log.setReadOnly(true);
    txt_log.setText("Submitting build request to ag_stealthpalace...\n");

    let lbl_status = form.create_label("Compiling...");

    let dialogLayout = form.create_vlayout();
    dialogLayout.addWidget(txt_log);
    dialogLayout.addWidget(lbl_status);

    g_run_log = txt_log;
    g_run_status = lbl_status;

    let dialog = form.create_dialog("StealthPalace — " + g_artifact_name);
    dialog.setSize(700, 460);
    dialog.setButtonsText("Save", "Close");
    dialog.setLayout(dialogLayout);

    ax.service_command("ag_stealthpalace", "run_compile", buildPayload(draft));

    let wantSave = dialog.exec();

    g_run_log = null;
    g_run_status = null;

    if (wantSave) {
        saveArtifactFlow();
    } else if (g_compiling) {
        ax.log("Compile still running and the dialog was closed — the artifact cannot be saved. Re-run the compile if you need it.");
    }
}

// ─── Save artifact ────────────────────────────────────────────────────────────
// Preferred path is ax.prompt_save_file() — a real native QFileDialog. It is
// only ever called from button handlers / after dialog exec(), never from
// data_handler(), which is where it used to render as a ghost title bar.
// Set g_native_save_dialog = false to fall back to the built-in path field.

function writeArtifact(path) {
    if (ax.file_write_binary(path, g_result.data)) {
        g_result.saved = path;
        appendLog("Artifact saved to: " + path);
        setRunStatus("Saved: " + path);
        ax.log("StealthPalace artifact saved to: " + path);
        return true;
    }
    ax.show_message("Save Error", "Failed to write artifact to:\n" + path);
    return false;
}

function defaultSaveDir() {
    let dir = (g_settings.output_dir && g_settings.output_dir.trim() !== "")
        ? g_settings.output_dir.trim()
        : (g_draft && g_draft.output_dir ? g_draft.output_dir.trim() : "~/");
    while (dir.endsWith("/") || dir.endsWith("\\")) {
        dir = dir.substring(0, dir.length - 1);
    }
    return dir;
}

function saveArtifactFlow() {
    if (!g_result || !g_result.data) {
        ax.show_message("No artifact", g_compiling
            ? "The build is still running. Wait for the status line to report the artifact, then press \"Save\"."
            : "There is no compiled artifact yet. Run a compile first.");
        return;
    }

    let dir = defaultSaveDir();
    let name = (g_artifact_name && g_artifact_name.trim() !== "") ? g_artifact_name.trim() : g_result.filename;
    let suggested = dir + "/" + name;

    if (g_native_save_dialog) {
        let path = ax.prompt_save_file(suggested,
            "All files (*);;Binaries (*.bin);;Executables (*.exe);;Libraries (*.dll)");
        if (!path || path.trim() === "") {
            appendLog("Save cancelled by user.");
            return;
        }
        path = path.trim();
        // QFileDialog can return without an extension if the user typed a bare name.
        if (path.substring(path.lastIndexOf("/") + 1).indexOf(".") === -1) {
            path += "." + g_result.format;
        }
        writeArtifact(path);
        return;
    }

    // Widget fallback (plain Qt path field).
    let txt_path = form.create_textline();
    txt_path.setText(suggested);

    let lbl_info = form.create_label(
        "Artifact: " + g_result.filename + "  (" + approxSize(g_result.data) + ")\n" +
        "Full path (~ is expanded to the home directory)"
    );

    let dialogLayout = form.create_vlayout();
    dialogLayout.addWidget(lbl_info);
    dialogLayout.addWidget(txt_path);

    let dialog = form.create_dialog("StealthPalace — Save artifact");
    dialog.setSize(560, 160);
    dialog.setButtonsText("Save", "Cancel");
    dialog.setLayout(dialogLayout);

    if (!dialog.exec()) {
        appendLog("Save cancelled by user.");
        return;
    }

    let path = txt_path.text().trim();
    if (path === "") {
        ax.show_message("Save Error", "Output path cannot be empty.");
        return;
    }

    if (!path.startsWith("~") && ax.file_exists(path) &&
        !ax.prompt_confirm("Overwrite", "Overwrite existing file?\n" + path)) {
        appendLog("Save cancelled by user.");
        return;
    }

    writeArtifact(path);
}
