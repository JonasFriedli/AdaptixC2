package main

import (
	"encoding/json"
	"fmt"
	"strings"

	adaptix "github.com/Adaptix-Framework/axc2"
)

// ─── Consts ──────────────────────────────────────────────────────────────────

const (
	ServiceName = "ag_peinfect"
)

// ─── Interfaces ───────────────────────────────────────────────────────────────

type Teamserver interface {
	TsServiceSendDataClient(operator string, service string, data string)
	TsExtenderDataSave(extenderName string, key string, value []byte) error
	TsExtenderDataLoad(extenderName string, key string) ([]byte, error)
}

// ─── Globals ──────────────────────────────────────────────────────────────────

var (
	Ts        Teamserver
	ModuleDir string
	Settings  = defaultSettings()
)

// ─── Service Type ─────────────────────────────────────────────────────────────

type PluginService struct{}

// ─── Request Shapes ───────────────────────────────────────────────────────────

// InfectParams is the payload sent by ax_config.axs with "run_infect".
// Target/Shellcode carry the base64 file content produced by
// form.create_selector_file() containers (see container.toJson()).
type InfectParams struct {
	Target        string `json:"target"`
	TargetName    string `json:"target_name"`
	Shellcode     string `json:"shellcode"`
	ShellcodeName string `json:"shellcode_name"`
	Method        string `json:"method"`
	Out           string `json:"out"`
}

// SaveSettings is what gets persisted server-side with TsExtenderDataSave.
type SaveSettings struct {
	Method    string `json:"method"`
	Out       string `json:"out"`
	OutputDir string `json:"output_dir"`
}

// ─── Response Shapes ──────────────────────────────────────────────────────────

type Result struct {
	Action   string `json:"action"`
	Success  bool   `json:"success"`
	Output   string `json:"output,omitempty"`
	Error    string `json:"error,omitempty"`
	Data     string `json:"data,omitempty"`
	Filename string `json:"filename,omitempty"`
}

// ─── JSON Transport Helpers ──────────────────────────────────────────────────

func sendJSON(operator string, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		fmt.Printf("[%s] JSON marshal failure: %v\n", ServiceName, err)
		return
	}
	Ts.TsServiceSendDataClient(operator, ServiceName, string(data))
}

func sendError(operator, action, msg string) {
	sendJSON(operator, Result{
		Action:  action,
		Success: false,
		Error:   msg,
	})
}

func sendSuccess(operator, action, msg string) {
	sendJSON(operator, Result{
		Action:  action,
		Success: true,
		Output:  msg,
	})
}

func sendLog(operator, action, msg string) {
	sendSuccess(operator, action, msg)
}

// ─── Settings ─────────────────────────────────────────────────────────────────

func defaultSettings() SaveSettings {
	return SaveSettings{
		Method:    "auto",
		Out:       "",
		OutputDir: "~/",
	}
}

// ─── InitPlugin ───────────────────────────────────────────────────────────────

func InitPlugin(ts any, moduleDir string, serviceConfig string) adaptix.PluginService {
	Ts = ts.(Teamserver)
	ModuleDir = moduleDir

	fmt.Printf("[%s] InitPlugin → service registered and ready\n", ServiceName)

	loadSettings, err := Ts.TsExtenderDataLoad(ServiceName, "settings")
	if err == nil {
		s := defaultSettings()
		if err := json.Unmarshal(loadSettings, &s); err == nil {
			Settings = s
			fmt.Printf("[%s] Loaded saved settings: %+v\n", ServiceName, Settings)
		} else {
			fmt.Printf("[%s] Failed to parse saved settings: %v\n", ServiceName, err)
		}
	} else {
		fmt.Printf("[%s] No saved settings found, using defaults\n", ServiceName)
	}

	return &PluginService{}
}

// ─── Dispatcher Entry ─────────────────────────────────────────────────────────

func (p *PluginService) Call(operator string, function string, args string) {

	fmt.Printf("[%s] RPC: operator=%q function=%q\n", ServiceName, operator, function)

	switch strings.ToLower(function) {

	case "run_infect":
		go handleInfect(operator, args)

	case "save_settings":
		handleSaveSettings(operator, args)

	case "load_settings":
		handleLoadSettings(operator)

	default:
		sendError(operator, "error", fmt.Sprintf("unknown function: %s", function))
	}
}

// ─── Settings Handlers ────────────────────────────────────────────────────────

func handleSaveSettings(operator string, args string) {
	var s SaveSettings
	if err := json.Unmarshal([]byte(args), &s); err != nil {
		sendError(operator, "save_settings_log", fmt.Sprintf("invalid args: %v", err))
		return
	}

	if err := Ts.TsExtenderDataSave(ServiceName, "settings", []byte(args)); err != nil {
		sendError(operator, "save_settings_log", fmt.Sprintf("failed to persist settings: %v", err))
		return
	}

	Settings = s
	sendSuccess(operator, "save_settings_log", "Settings saved.")
}

func handleLoadSettings(operator string) {
	sendJSON(operator, Result{
		Action:  "load_settings_result",
		Success: true,
		Output:  marshalOrEmpty(Settings),
	})
}

func marshalOrEmpty(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(data)
}
