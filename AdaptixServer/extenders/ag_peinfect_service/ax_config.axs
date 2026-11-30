var metadata = {
    name: "PEInfect",
    description: "pe-infector shellcode injection - wrap any Windows PE with an agent .bin"
};

// ─── Globals ──────────────────────────────────────────────────────────────────
// Only one dialog is on screen at a time; the *_widget handles point at the
// widgets that service callbacks are allowed to touch. Never open dialogs from
// data_handler(): service callbacks run inside sync-packet processing and a
// native dialog shown from there renders as a ghost title bar. All dialogs are
// therefore opened from click handlers / after exec() returned.

var g_settings = {
    method: "auto",
    output_dir: "~/"
};

var g_native_save_dialog = true;   // false = use the built-in path field instead of QFileDialog

var g_draft = null;          // last snapshot of the inject window (for reopening)
var g_status_line = null;    // status label of the settings dialog
var g_run_log = null;        // log box of the inject-progress dialog
var g_run_status = null;     // status label of the inject-progress dialog
var g_artifact_name = "";    // suggested save name (Output Name + .exe)
var g_result = null;         // { filename, data, saved } of the last infection
var g_infecting = false;

var g_methods = ["Auto", "Section", "Overwrite"];

// ─── Entry points ─────────────────────────────────────────────────────────────

function InitService() {
    ax.log("PEInfect service loaded.");

    ax.service_command("ag_peinfect", "load_settings", null);

    let action_infect = menu.create_action("PE Infect - Inject Shellcode", function () {
        openInfectWindow();
    });
    menu.add_main_axscript(action_infect);
}

// ─── Service callbacks ────────────────────────────────────────────────────────

function handleLoad(response) {
    if (!response.success) {
        ax.log("Failed to load settings: " + (response.error || "unknown error"));
        return;
    }

    try {
        let loaded = JSON.parse(response.output || "{}");
        if (typeof loaded.method === "undefined" || loaded.method === "") loaded.method = "auto";
        if (typeof loaded.output_dir === "undefined" || loaded.output_dir === "") loaded.output_dir = "~/";
        g_settings = loaded;
        ax.log("PEInfect settings synchronized.");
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

function handleInfectResult(response) {
    g_infecting = false;

    if (!response.success || !response.data) {
        appendLog("Error: " + (response.error || "no artifact data received from service"));
        setRunStatus("Infection failed.");
        return;
    }

    g_result = {
        filename: response.filename || "infected.exe",
        format: "exe",
        data: response.data,
        saved: ""
    };

    if (response.output) appendLog(response.output);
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
        case "infect_log":
            logResponse(response);
            break;
        case "infect_result":
            handleInfectResult(response);
            break;
        default:
            ax.log("Unknown command from service: " + response.command);
    }
}

// ─── Validation helpers ───────────────────────────────────────────────────────

function validateDraft(draft) {
    if (!draft.target_content) {
        return "Target executable is required: use the folder icon to pick the .exe to infect.";
    }
    if (!draft.shellcode_content) {
        return "Shellcode file is required: use the folder icon to pick the agent .bin.";
    }
    if (g_methods.map(function (m) { return m.toLowerCase(); }).indexOf(draft.method.toLowerCase()) === -1) {
        return "Unknown injection method: " + draft.method;
    }
    return "";
}

// Shape persisted server-side (ag_peinfect SaveSettings); the base64 file
// payloads are deliberately left out so saving settings stays cheap.
function settingsForService(draft) {
    return {
        method: draft.method,
        out: draft.out,
        output_dir: draft.output_dir
    };
}

// ─── Inject window ────────────────────────────────────────────────────────────

function openInfectWindow() {
    ax.log("Opening Inject Shellcode window...");

    let notice = "";

    // The built-in OK button always accepts and closes the dialog, so
    // validation runs after exec() returned. On failure the window is
    // reopened pre-filled from g_draft so nothing typed is lost.
    for (let attempt = 0; attempt < 12; attempt++) {
        if (!buildInfectWindow(notice)) return;   // Close / Cancel

        let error = validateDraft(g_draft);
        if (error === "") {
            startInfect(g_draft);
            return;
        }
        notice = error;
        ax.log("Validation failed: " + error);
    }
}

function buildInfectWindow(notice) {
    // Group 1: Input
    let fileSelectorTarget = form.create_selector_file();
    fileSelectorTarget.setPlaceholder("/path/to/notepad++.exe");

    let containerTarget = form.create_container();
    containerTarget.put("target_content", fileSelectorTarget);

    let fileSelectorShellcode = form.create_selector_file();
    fileSelectorShellcode.setPlaceholder("/path/to/agent.bin");

    let containerShellcode = form.create_container();
    containerShellcode.put("shellcode_content", fileSelectorShellcode);

    let src = g_draft || g_settings;

    if (g_draft && g_draft.target) {
        containerTarget.fromJson(g_draft.target);
    }
    if (g_draft && g_draft.shellcode) {
        containerShellcode.fromJson(g_draft.shellcode);
    }

    let grid_input = form.create_gridlayout();
    grid_input.addWidget(form.create_label("Target Executable (required):"), 0, 0, 1, 1);
    grid_input.addWidget(fileSelectorTarget, 0, 1, 1, 1);
    grid_input.addWidget(form.create_label("Shellcode File (required):"), 1, 0, 1, 1);
    grid_input.addWidget(fileSelectorShellcode, 1, 1, 1, 1);
    let grp_input = form.create_groupbox("Input", false);
    let panel_input = form.create_panel();
    panel_input.setLayout(grid_input);
    grp_input.setPanel(panel_input);

    // Group 2: Injection Options
    let comboMethod = form.create_combo();
    comboMethod.addItems(g_methods);

    let txt_out = form.create_textline();
    txt_out.setPlaceholder("empty = <target>_infected");
    let txt_outdir = form.create_textline();
    txt_outdir.setPlaceholder("~/ or /home/user/output");

    let grid_inject = form.create_gridlayout();
    grid_inject.addWidget(form.create_label("Injection Method:"), 0, 0, 1, 1);
    grid_inject.addWidget(comboMethod, 0, 1, 1, 1);
    grid_inject.addWidget(form.create_label("Output Name:"), 1, 0, 1, 1);
    grid_inject.addWidget(txt_out, 1, 1, 1, 1);
    grid_inject.addWidget(form.create_label("Save Folder:"), 2, 0, 1, 1);
    grid_inject.addWidget(txt_outdir, 2, 1, 1, 1);
    let grp_inject = form.create_groupbox("Injection Options", false);
    let panel_inject = form.create_panel();
    panel_inject.setLayout(grid_inject);
    grp_inject.setPanel(panel_inject);

    // ── Prefill from the previous snapshot / persisted settings ──
    if (src.method) {
        let idx = g_methods.findIndex(function (m) { return m.toLowerCase() === src.method.toLowerCase(); });
        if (idx !== -1) comboMethod.setCurrentIndex(idx);
    }
    txt_out.setText(src.out || "");
    txt_outdir.setText(src.output_dir || "~/");

    // ── Collect current field values into g_draft ──
    function collectDraft() {
        let targetJson = containerTarget.toJson();
        let shellcodeJson = containerShellcode.toJson();
        let targetObj = {};
        let shellcodeObj = {};
        try { targetObj = JSON.parse(targetJson); } catch (e) { /* empty selector */ }
        try { shellcodeObj = JSON.parse(shellcodeJson); } catch (e) { /* empty selector */ }

        g_draft = {
            target: targetJson,
            target_content: targetObj.target_content || "",
            target_name: targetObj.target_content_name || (g_draft ? g_draft.target_name : ""),
            shellcode: shellcodeJson,
            shellcode_content: shellcodeObj.shellcode_content || "",
            shellcode_name: shellcodeObj.shellcode_content_name || (g_draft ? g_draft.shellcode_name : ""),
            method: comboMethod.currentText(),
            out: txt_out.text(),
            output_dir: txt_outdir.text(),
        };
        return g_draft;
    }

    // ── Buttons / signals ──
    let btn_save = form.create_button("Save Settings");
    let lbl_status = form.create_label(notice || "");
    g_status_line = lbl_status;

    form.connect(btn_save, "clicked", function () {
        let draft = collectDraft();
        let error = validateDraft(draft);
        if (error !== "") {
            setMainStatus(error);
            appendLog("Error: " + error);
            return;
        }
        let payload = settingsForService(draft);
        g_settings = payload;
        ax.service_command("ag_peinfect", "save_settings", payload);
        setMainStatus("Settings saved.");
        ax.log("Settings cached and saved to service.");
    });

    // ── Layout ──
    let main_layout = form.create_vlayout();
    main_layout.addWidget(grp_input);
    main_layout.addWidget(grp_inject);

    let contentWidget = form.create_panel();
    contentWidget.setLayout(main_layout);

    let scrollArea = form.create_scrollarea();
    scrollArea.setPanel(contentWidget);
    scrollArea.setWidgetResizable(true);

    let dialogLayout = form.create_vlayout();
    dialogLayout.addWidget(scrollArea);
    dialogLayout.addWidget(btn_save);
    dialogLayout.addWidget(lbl_status);

    let dialog = form.create_dialog("PEInfect \u2014 Inject Shellcode");
    dialog.setSize(620, 420);
    dialog.setButtonsText("\u25B6 Inject", "Close");
    dialog.setLayout(dialogLayout);

    let accepted = dialog.exec();

    collectDraft();        // keep whatever the user typed, for a reopen or for Cancel
    g_status_line = null;

    return accepted;
}

// ─── Inject progress dialog ───────────────────────────────────────────────────

function buildPayload(draft) {
    return {
        target: draft.target,
        target_name: draft.target_name,
        shellcode: draft.shellcode,
        shellcode_name: draft.shellcode_name,
        method: draft.method.toLowerCase(),
        out: draft.out
    };
}

function startInfect(draft) {
    g_infecting = true;
    g_result = null;

    // Default save name: Output Name field (or <target>_infected) + ".exe".
    let base = draft.out.trim();
    if (base === "") {
        let t = draft.target_name || "pe_target";
        let dot = t.lastIndexOf(".");
        base = (dot > 0 ? t.substring(0, dot) : t) + "_infected";
    }
    g_artifact_name = base.toLowerCase().endsWith(".exe") ? base : base + ".exe";

    let txt_log = form.create_textmulti();
    txt_log.setReadOnly(true);
    txt_log.setText("Submitting infection request to ag_peinfect...\n");

    let lbl_status = form.create_label("Injecting...");

    let dialogLayout = form.create_vlayout();
    dialogLayout.addWidget(txt_log);
    dialogLayout.addWidget(lbl_status);

    g_run_log = txt_log;
    g_run_status = lbl_status;

    let dialog = form.create_dialog("PEInfect \u2014 " + g_artifact_name);
    dialog.setSize(700, 460);
    dialog.setButtonsText("Save", "Close");
    dialog.setLayout(dialogLayout);

    ax.service_command("ag_peinfect", "run_infect", buildPayload(draft));

    let wantSave = dialog.exec();

    g_run_log = null;
    g_run_status = null;

    if (wantSave) {
        saveArtifactFlow();
    } else if (g_infecting) {
        ax.log("Infection still running and the dialog was closed \u2014 the artifact cannot be saved. Re-run the infection if you need it.");
    }
}

// ─── Save artifact ────────────────────────────────────────────────────────────
// Preferred path is ax.prompt_save_file() \u2014 a real native QFileDialog. It is
// only ever called from button handlers / after dialog exec(), never from
// data_handler(), which is where it used to render as a ghost title bar.
// Set g_native_save_dialog = false to fall back to the built-in path field.

function writeArtifact(path) {
    if (ax.file_write_binary(path, g_result.data)) {
        g_result.saved = path;
        appendLog("Artifact saved to: " + path);
        setRunStatus("Saved: " + path);
        ax.log("PEInfect artifact saved to: " + path);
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
        ax.show_message("No artifact", g_infecting
            ? "The infection is still running. Wait for the status line to report the artifact, then press \"Save\"."
            : "There is no infected artifact yet. Run an infection first.");
        return;
    }

    let dir = defaultSaveDir();
    let name = (g_artifact_name && g_artifact_name.trim() !== "") ? g_artifact_name.trim() : g_result.filename;
    let suggested = dir + "/" + name;

    if (g_native_save_dialog) {
        let path = ax.prompt_save_file(suggested,
            "Executables (*.exe);;All files (*)");
        if (!path || path.trim() === "") {
            appendLog("Save cancelled by user.");
            return;
        }
        path = path.trim();
        // QFileDialog can return without an extension if the user typed a bare name.
        if (path.substring(path.lastIndexOf("/") + 1).indexOf(".") === -1) {
            path += ".exe";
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

    let dialog = form.create_dialog("PEInfect \u2014 Save artifact");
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
